package com.privacyguard.platform.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.system.OsConstants
import android.util.Log
import com.privacyguard.app.MainActivity
import com.privacyguard.app.PrivacyGuardApplication
import com.privacyguard.app.core.blocklist.CuratedAdDomains
import com.privacyguard.app.core.stats.ActiveConnectionInfo
import com.privacyguard.app.core.stats.ActivityInfo
import com.privacyguard.app.core.stats.AppStat
import com.privacyguard.app.core.stats.StatsManager
import com.privacyguard.app.data.db.AppDatabase
import com.privacyguard.app.data.db.ConfigDatabase
import com.privacyguard.app.data.db.ConnectionEntity
import com.privacyguard.app.data.db.ConnectionLogger
import com.privacyguard.app.data.db.DnsQueryEntity
import com.privacyguard.app.data.db.TlsAlertEntity
import com.privacyguard.app.data.local.preferences.SettingsPreferences
import com.privacyguard.app.data.repository.BlocklistRepo
import com.privacyguard.app.data.repository.BlocklistSyncBus
import com.privacyguard.app.data.repository.DnsAnomalyRepo
import com.privacyguard.app.data.repository.MetadataRepo
import com.privacyguard.app.data.repository.RuleSyncBus
import com.privacyguard.app.data.repository.RulesRepo
import com.privacyguard.core.filter.FilterEngine
import com.privacyguard.core.filter.FilterRule
import com.privacyguard.core.metadata.EncryptionStatus
import com.privacyguard.core.metadata.MetadataEngine
import com.privacyguard.core.packet.IpPacket
import com.privacyguard.core.packet.Ipv6Packet
import com.privacyguard.core.packet.TcpPacket
import com.privacyguard.core.packet.UdpPacket
import com.privacyguard.core.session.Session
import com.privacyguard.core.session.SessionKey
import com.privacyguard.core.session.SessionTable
import com.privacyguard.core.tls.CipherRisk
import com.privacyguard.core.tls.CipherSuiteAnalyzer
import com.privacyguard.core.tls.ClientHelloParser
import com.privacyguard.core.tls.CtMonitor
import com.privacyguard.app.core.blocklist.BlocklistCache
import com.privacyguard.core.tls.Ja3Fingerprinter
import com.privacyguard.vpn.firewall.AppFilter
import com.privacyguard.vpn.firewall.DnsBypassGuard
import com.privacyguard.vpn.firewall.DomainFilter
import com.privacyguard.vpn.firewall.QuicGate
import com.privacyguard.vpn.forwarder.DnsHandler
import com.privacyguard.vpn.forwarder.TcpForwarder
import com.privacyguard.vpn.forwarder.UdpForwarder
import com.privacyguard.vpn.inspector.DnsAnomalyDetector
import com.privacyguard.vpn.inspector.EncryptionEnforcer
import com.privacyguard.vpn.interception.TlsInterception
import com.privacyguard.vpn.interception.TlsInterceptionFactory
import com.privacyguard.vpn.tunnel.TunInterface
import com.privacyguard.vpn.tunnel.TunReader
import com.privacyguard.vpn.tunnel.TunWriter
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * The local VPN: owns the TUN interface and wires packets from it through the
 * filters to the TCP/UDP forwarders (IPv4 and IPv6 alike).
 *
 * Startup runs off the main thread (database open, rule and blocklist load, and
 * in enterprise builds the CA) and the tunnel is only established once every
 * filter is loaded, so there is no window in which traffic flows unfiltered.
 */
class PrivacyVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + com.privacyguard.vpn.WorkerGuard.coroutineHandler)
    /** History writes that must complete even while this service shuts down. */
    private val persistScope = PrivacyGuardApplication.appScope

    private lateinit var metadataEngine: MetadataEngine
    private lateinit var dnsHandler: DnsHandler
    private lateinit var dnsAnomalyDetector: DnsAnomalyDetector
    private lateinit var filterEngine: FilterEngine
    private lateinit var domainFilter: DomainFilter
    // Malware and phishing hosts, at every level: a plain Allow rule does not open them.
    private val securityFilter = DomainFilter()
    private lateinit var appFilter: AppFilter
    private lateinit var encEnforcer: EncryptionEnforcer
    private lateinit var sessionTable: SessionTable
    private lateinit var appTracker: AppTracker
    private lateinit var notifHelper: NotificationHelper
    private lateinit var tunInterface: TunInterface
    private lateinit var tunReader: TunReader
    private lateinit var tunWriter: TunWriter
    private lateinit var tcpForwarder: TcpForwarder
    private lateinit var udpForwarder: UdpForwarder
    private lateinit var connectionLogger: ConnectionLogger
    private lateinit var rulesRepo: RulesRepo
    private lateinit var blocklistRepo: BlocklistRepo
    private lateinit var metadataRepo: MetadataRepo
    private lateinit var dnsAnomalyRepo: DnsAnomalyRepo
    private lateinit var interception: TlsInterception

    // Read per UDP packet; SettingsPreferences is a singleton holding the values in memory.
    private fun dualVpnSettings() = SettingsPreferences.getInstance(this).getDualVpnConfig()
    private lateinit var ctMonitor: CtMonitor
    private lateinit var tlsFingerprintMonitor: com.privacyguard.app.vpn.TlsFingerprintMonitor
    private lateinit var sensorWatcher: com.privacyguard.app.adprivacy.SensorUsageWatcher

    private var tunFd: ParcelFileDescriptor? = null
    private val totalCleartext = AtomicLong(0)

    // Touched from the TUN reader, forwarder, reaper and IO threads alike (BoundedSet locks).
    // Capped, oldest first (bug-fix round 2): each new hash, package or domain used to stay
    // for the whole run. Past the cap an old one may be notified once more, which is harmless.
    private val ja3NotifiedHashes = com.privacyguard.core.utils.BoundedSet<String>(NOTIFIED_MAX)
    private val cleartextNotifiedPackages = com.privacyguard.core.utils.BoundedSet<String>(NOTIFIED_MAX)
    private val backgroundBlockNotifiedPackages = com.privacyguard.core.utils.BoundedSet<String>(NOTIFIED_MAX)
    private val ctNotifiedDomains = com.privacyguard.core.utils.BoundedSet<String>(NOTIFIED_MAX)

    // "Clear data" in Settings: drop what this run remembers, or it is saved back.
    private val dataClearListener = com.privacyguard.app.data.repository.LocalDataEraser.Listener {
        if (::metadataEngine.isInitialized) metadataEngine.clear()
        if (::tlsFingerprintMonitor.isInitialized) tlsFingerprintMonitor.clearCache()
        cleartextNotifiedPackages.clear()
        ctNotifiedDomains.clear()
        totalCleartext.set(0)
        StatsManager.reset()
    }
    @Volatile private var blockCleartextRuleActive = false

    /** Guards the tunnel's lifetime: establishing it vs. tearing it down. */
    private val lifecycleLock = Any()
    @Volatile private var startJob: Job? = null
    @Volatile private var stopRequested = false
    @Volatile private var receiverRegistered = false
    // The last 24 h block count shown, so an inspection change can redraw the notification.
    @Volatile private var lastBlockCount = 0L
    // Held strongly: SharedPreferences keeps its change listeners only weakly.
    private var inspectionStatusWatch: AutoCloseable? = null
    private var languageWatch: AutoCloseable? = null

    companion object {
        /** Entries per "already notified" set: far more apps or alerts than a phone produces in a run. */
        private const val NOTIFIED_MAX = 1_024
        private const val TAG = "PrivacyVpnService"
        /** Virtual resolver inside the tunnel subnet; see DnsHandler. */
        private const val TUNNEL_DNS_V4 = "10.0.0.1"
        // After a QUIC flow is blocked for its SNI, its later packets are dropped this long.
        private const val QUIC_BLOCK_MEMORY_MS = 120_000L
        // The ongoing notification's block count (BlockStats.today): refreshed at most this often.
        private const val BLOCK_COUNT_REFRESH_MS = 10_000L
        // No SNI mismatch findings right after start: apps still use DNS answers cached before.
        private const val SNI_MISMATCH_GRACE_MS = 5 * 60_000L
        const val ACTION_STOP = "com.privacyguard.action.STOP_VPN"
        private const val DNS_ATTRIBUTION_WINDOW_MS = 60_000L
        /** How often a live connection is re-checked against the rules. */
        private const val FILTER_RECHECK_MS = 1_000L
        /** Retries of one blocked attempt within this window are logged once. */
        /** Same app, name and verdict within this window is the same lookup. */
        private const val DNS_REPEAT_MS = 10_000L
        private const val PROFILE_SAVE_MS = 60_000L

        private val _isRunningFlow = MutableStateFlow(false)
        val isRunningFlow: StateFlow<Boolean> = _isRunningFlow.asStateFlow()

        /**
         * What Home shows (DESIGN_SPEC_1.1.md §6.1): starting, running or stopped, read at
         * the first frame so the status never flashes "off" while protection is on.
         * STOPPED is published only after BootReceiver.markVpnStopped, so a stop the user
         * asked for is never mistaken for an unexpected one.
         */
        private val _state = MutableStateFlow(State.STOPPED)
        val state: StateFlow<State> = _state.asStateFlow()

        @Volatile var isRunning = false
            private set

        /** From onCreate to onDestroy, so also while starting: the watchdog leaves it alone. */
        @Volatile var isCreated = false
            private set

        @Volatile private var running: PrivacyVpnService? = null

        /**
         * Diagnostics: a real lookup over the VPN's own upstream path. The app's own
         * sockets go through the tunnel, where port 53 to outside resolvers is dropped
         * on purpose, so only the service can test this. Null when protection is off.
         */
        fun probeUpstreamDns(): Boolean? = running?.takeIf { it::dnsHandler.isInitialized }?.dnsHandler?.probeUpstream()

        fun startIntent(ctx: Context) = Intent(ctx, PrivacyVpnService::class.java)
        fun stopIntent(ctx: Context) = Intent(ctx, PrivacyVpnService::class.java).also { it.action = ACTION_STOP }
    }

    /** Published as [state]; see there. */
    enum class State { STOPPED, STARTING, RUNNING }

    override fun onCreate() {
        super.onCreate()
        isCreated = true
        Log.i(TAG, "VPN service created")
    }

    /**
     * Android took the VPN away: another VPN app was started, the user disconnected
     * it in Android's VPN settings, or (seen on Android 13) Always-on VPN was turned
     * off there. That is a stop, not a drop: no drop alert, no restart. When Always-on
     * was just turned off, the notification says exactly that.
     */
    override fun onRevoke() {
        // Consent still ours: Always-on was not handed to another VPN app.
        val alwaysOnTurnedOff = alwaysOnSeen && !isAlwaysOnNow() && prepare(this) == null
        Log.w(TAG, "VPN revoked by Android (Always-on turned off: $alwaysOnTurnedOff)")
        // Recorded before the stop, so Home already reads the reason when it sees "stopped".
        com.privacyguard.app.vpn.UnexpectedStop.forRevoke(consentStillOurs = prepare(this) == null)
            ?.let { com.privacyguard.app.vpn.UnexpectedStop.record(this, it) }
        stopVpn()
        if (alwaysOnTurnedOff) NotificationHelper(this).postAlwaysOnTurnedOff()
        super.onRevoke()
    }

    /** Last seen Always-on state (refreshed every 10 s while running), for [onRevoke]. */
    @Volatile private var alwaysOnSeen = false

    private fun isAlwaysOnNow(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && runCatching { isAlwaysOn }.getOrDefault(false)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Log.i(TAG, "onStartCommand action=${intent?.action}")
        if (intent?.action == ACTION_STOP) { stopVpn(); return START_NOT_STICKY }
        if (!isRunning && startJob?.isActive != true) startVpn()
        return START_STICKY
    }

    /**
     * A language change made in Android 13+'s "App language" screen (or the system
     * language) reaches the service as a configuration change: redraw the notification
     * in the new language. The tunnel is untouched.
     */
    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged(newConfig)
        if (isRunning) notifHelper.updateVpnNotification(lastBlockCount, MainActivity::class.java)
    }

    /**
     * Android's own binder for this service (it carries onRevoke), held here while the
     * service lives. Android gets a [WeakForwardingBinder] to it instead: Android keeps
     * that reference long after onDestroy, and the real one would keep this whole
     * service, filters and lists included, in memory.
     */
    @Volatile private var systemBinder: android.os.IBinder? = null

    override fun onBind(intent: Intent?): android.os.IBinder? {
        val fresh = super.onBind(intent) ?: return null
        // One real binder per service, however often Android asks.
        val real = systemBinder ?: fresh.also { systemBinder = it }
        return WeakForwardingBinder(real)
    }

    override fun onDestroy() {
        Log.i(TAG, "VPN service destroyed")
        com.privacyguard.app.data.repository.LocalDataEraser.unregister(dataClearListener)
        stopVpn()
        scope.cancel()
        systemBinder = null
        isCreated = false
        super.onDestroy()
    }

    private fun startVpn() {
        Log.i(TAG, "startVpn() — building components")
        stopRequested = false
        // Foreground at once (we were started with startForegroundService); the
        // slow part runs in the background.
        notifHelper = NotificationHelper(this).also { it.createChannels() }
        startForeground(
            NotificationHelper.NOTIFICATION_ID_VPN,
            notifHelper.buildVpnActiveNotification(lastBlockCount, MainActivity::class.java),
        )
        // The notification says when HTTPS inspection is on; redraw it the moment a
        // switch in the app or an MDM policy changes that, not at the next block.
        inspectionStatusWatch?.close()
        inspectionStatusWatch = TlsInterceptionFactory.observeStatus(this) {
            if (isRunning) notifHelper.updateVpnNotification(lastBlockCount, MainActivity::class.java)
        }
        // Settings › Language: the notification follows at once; protection keeps running.
        languageWatch?.close()
        languageWatch = com.privacyguard.app.core.locale.AppLanguage.observe(this) {
            if (isRunning) notifHelper.updateVpnNotification(lastBlockCount, MainActivity::class.java)
        }
        // Watched from now on: if this process dies while starting or running, the
        // watcher process restarts protection (ProtectionWatcher / ProtectionWatchdog).
        watcher.bind()
        keepBackupArmed()
        notifHelper.cancelProtectionStopped()
        // A new start: whatever stopped protection last time is no longer the current state.
        com.privacyguard.app.vpn.UnexpectedStop.clear(this)
        _state.value = State.STARTING
        startJob = scope.launch {
            try {
                startVpnInternal()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                Log.e(TAG, "FATAL: startVpn crashed: ${e.javaClass.simpleName}")
                runCatching { releaseResources() }
            }
        }
    }

    private suspend fun startVpnInternal() {
        // VPN permission revoked (another VPN app took over): establish() cannot
        // work, and boot must stop trying.
        if (prepare(this) != null) {
            Log.w(TAG, "VPN permission not granted; not starting")
            com.privacyguard.app.vpn.BootReceiver.markVpnStopped(this)
            releaseResources()
            return
        }

        // Fail closed (V-18): take every route now, before anything slow. Nothing
        // reads the tunnel until the filters are loaded and the readers start in
        // establishTunnel, so packets wait in the kernel's queue (and are dropped
        // when it is full) instead of reaching a resolver unfiltered. After a crash
        // the lists took 3.5 s to load, and blocked names resolved meanwhile.
        val pendingFd = openTun() ?: run {
            com.privacyguard.app.vpn.BootReceiver.markVpnStopped(this)
            releaseResources()
            return
        }
        synchronized(lifecycleLock) {
            if (stopRequested) { runCatching { pendingFd.close() }; return }
            tunFd = pendingFd
        }

        val db = buildDatabase()
        val settings = SettingsPreferences.getInstance(this)

        filterEngine = FilterEngine()
        domainFilter = DomainFilter()
        appFilter = AppFilter { uid -> packageManager.getNameForUid(uid) }
        appTracker = AppTracker(this, appFilter)

        connectionLogger = ConnectionLogger.getInstance(db.connectionDao())
        rulesRepo = RulesRepo(configDatabase().rulesDao(), filterEngine)
        blocklistRepo = BlocklistRepo(db.blocklistDao(), configDatabase().blocklistToggleDao())
        metadataRepo = MetadataRepo(db.connectionProfileDao())
        dnsAnomalyRepo = DnsAnomalyRepo(db.dnsAnomalyDao())
        metadataEngine = MetadataEngine()
        // Saved profiles first: counts accumulate across VPN restarts.
        runCatching { metadataEngine.seed(metadataRepo.recent()) }
        encEnforcer = EncryptionEnforcer()

        // ── Filters first: the tunnel must never carry traffic they have not seen ──
        rulesRepo.loadIntoEngine()
        blockCleartextRuleActive = hasBlockCleartextRule()
        filterEngine.blockLevel = parseBlockLevel(settings.protectionLevel.value)
        blocklistVersionLoaded = BlocklistSyncBus.version.value
        // The last loaded lists, from a fingerprint file (BlocklistCache), are read in one go; reading them
        // from the encrypted database takes about half a minute on a phone. The
        // database is read right after, in case the lists changed while protection was off.
        // Once after the update from 1.0.0 the file is 1.0.0's (checked like a download).
        // Any failure here means the database path below: slower, never less filtering.
        val cached = runCatching { BlocklistCache.read(this, filterEngine.blockLevel.name) }
            .onFailure { Log.w(TAG, "Start-up cache not read: ${it.javaClass.simpleName}") }
            .getOrNull()
        if (cached != null) {
            cached.applyTo(domainFilter, securityFilter)
            Log.i(TAG, "Blocklists from ${if (cached.fromLegacyFile) "1.0 cache" else "cache"}: ${domainFilter.size} names")
            scope.launch { reloadBlocklists() }
        } else {
            reloadBlocklists()
        }
        currentCoroutineContext().ensureActive()

        dnsAnomalyDetector = DnsAnomalyDetector()
        dnsAnomalyDetector.anomalyListener = DnsAnomalyDetector.AnomalyListener { anomaly ->
            scope.launch {
                val stored = dnsAnomalyRepo.save(anomaly, com.privacyguard.app.core.network.NetworkIdentity.current(applicationContext).key)
                // Notify only for what was stored: the same app and host at most once a day.
                if (stored && anomaly.severity >= 8) {
                    notifHelper.postSuspiciousAlert(
                        appName = appTracker.labelForPackage(anomaly.packageName) ?: anomaly.packageName,
                        domain = anomaly.domain,
                        mainActivityClass = MainActivity::class.java,
                    )
                }
            }
        }

        sessionTable = SessionTable()
        sessionTable.addListener(SessionLifecycleListener())
        // Refusals and early closes at the session limits are counted for Diagnostics.
        sessionTable.limitListener = object : SessionTable.LimitListener {
            override fun onRefused(key: com.privacyguard.core.session.SessionKey) = StatsManager.recordConnectionRefusedAtLimit()
            override fun onEvicted(key: com.privacyguard.core.session.SessionKey) = StatsManager.recordUdpSessionEvicted()
        }

        ctMonitor = CtMonitor(baseline = com.privacyguard.core.tls.SharedPrefsCtBaselineStore(this)) { domain, entries ->
            val detail = entries.firstOrNull()?.let { "issuer: ${it.issuerName.take(60)}" }
            scope.launch {
                db.tlsAlertDao().insert(TlsAlertEntity(
                    timestamp = System.currentTimeMillis(),
                    alertType = "CT_NEW_CERT",
                    hash = null,
                    severity = 4,
                    sni = domain,
                    detail = detail,
                ))
                if (ctNotifiedDomains.add(domain)) {
                    notifHelper.postCtCertAlert(domain, entries.size, MainActivity::class.java)
                }
            }
        }
        // HTTPS inspection exists only in enterprise builds; consumer gets a no-op.
        // A start after a stop without a new service: end the earlier one first (bug-fix round 2).
        if (::interception.isInitialized) interception.shutdown()
        interception = TlsInterceptionFactory.create(this, db, ::protect)
        tlsFingerprintMonitor = com.privacyguard.app.vpn.TlsFingerprintMonitor(
            context = this,
            db = db,
            scope = scope,
            onAlert = { label, pkg, sni -> notifHelper.postTlsFingerprintChange(label, pkg, sni, MainActivity::class.java) },
            labelFor = { uid, pkg -> resolvedAppLabel(uid, pkg) },
        )
        currentCoroutineContext().ensureActive()

        synchronized(lifecycleLock) {
            if (stopRequested) return
            establishTunnel(db, settings, pendingFd)
            isRunning = true
            running = this
            _isRunningFlow.value = true
            _state.value = State.RUNNING
        }
        // Blocks from earlier today, before a restart, still count.
        scheduleBlockCountRefresh()
        refreshBlockCountAtMidnight()
        com.privacyguard.app.vpn.BootReceiver.markVpnActive(this)
        // Up again by any path (alarm, Resume now, the switch, boot): a pause is over (D1).
        com.privacyguard.app.vpn.ProtectionPause.onProtectionStarted(this)
        com.privacyguard.vpn.WorkerGuard.onWorkerDied = ::onWorkerDied
        watchSettings(settings)
        com.privacyguard.app.data.repository.LocalDataEraser.register(dataClearListener)
        startLiveStats()
        scope.launch {
            appTracker.preloadInstalledApps()
            com.privacyguard.app.core.tracker.ExodusUpdater.initialize(applicationContext)
            com.privacyguard.app.core.tracker.ExodusUpdater.refresh(applicationContext)
        }
        Log.i(TAG, "VPN fully started — all pillars active")
    }

    /**
     * The TUN interface with every route, or null if the system refused it (VPN
     * permission gone). Opening a new one while one is up hands traffic over to it.
     */
    private fun openTun(): ParcelFileDescriptor? {
        Log.i(TAG, "Calling Builder().establish() — requesting TUN fd")
        return Builder()
            .setSession(getString(com.privacyguard.app.R.string.app_name)) // the VPN name Android shows
            .addAddress("10.0.0.2", 24)
            .addAddress("fd00:1:fd00:1::2", 64)
            // The tunnel's own address: DnsHandler answers every UDP/53 query and
            // forwards it to the configured upstream, so apps never learn (or
            // prefer) a public resolver they could reach around the blocklist.
            .addDnsServer(TUNNEL_DNS_V4)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .setMtu(UdpForwarder.TUN_MTU)
            .apply {
                // From Android 10 the VPN of an app targeting API 29+ counts as metered
                // unless it says otherwise (setMetered defaults to true). The tunnel then hid
                // Wi-Fi from every app behind it: "Wi-Fi only" downloads, backups and updates
                // waited, and our own weekly list refresh (UNMETERED) never ran while
                // protection was on (Galaxy Note20, Android 13, 2026-11-10). false: Android
                // takes meteredness from the underlying network (the default network, since
                // none is set), so mobile data stays metered.
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) setMetered(false)
            }
            .establish()
            .also {
                if (it == null) Log.e(TAG, "establish() returned null — VPN permission not granted")
                else Log.i(TAG, "TUN fd established")
            }
    }

    /**
     * Starts every thread that serves the TUN interface [fd] (from [openTun]); packets
     * that waited in it since it opened are read from here on. Caller holds [lifecycleLock].
     */
    private fun establishTunnel(db: AppDatabase, settings: SettingsPreferences, fd: ParcelFileDescriptor) {
        tunFd = fd
        tunnelStartedAt = System.currentTimeMillis()
        tunInterface = TunInterface(fd.fileDescriptor)
        tunWriter = TunWriter(tunInterface).also { it.start() }
        failIfDebugHookArmed()

        dnsHandler = DnsHandler(
            filterEngine = filterEngine,
            tunWriter = tunWriter,
            anomalyDetector = dnsAnomalyDetector,
            upstreamDns = validUpstream(settings.upstreamDns.value),
            dohEnabled = settings.dohEnabled.value,
            dohProvider = settings.dohProvider.value,
            protectSocket = { sock -> protect(sock) },
            protectTcpSocket = { sock -> protect(sock) },
            domainFilter = domainFilter,
            securityFilter = securityFilter,
            adSdkPolicy = com.privacyguard.app.adprivacy.AdSdkPolicy(enabled = { settings.adSdkBlockingEnabled.value }),
            dualVpnConfig = { settings.getDualVpnConfig() },
            // ADR 0015: the setting applies at Strict only.
            stripEch = { settings.stripEch.value && filterEngine.blockLevel == FilterEngine.BlockLevel.STRICT },
        ).also { h ->
            h.resolvedListener = DnsHandler.ResolvedListener { ip, hostname -> onDnsResolved(ip, hostname) }
            // Signs about the network itself: stored like DNS anomalies, owned by "network".
            h.networkSignalListener = DnsHandler.NetworkSignalListener { type, domain, detail -> reportNetworkSignal(type, domain, detail) }
            h.queryListener = DnsHandler.QueryListener { ownerPackage, domain, wasBlocked ->
                val pkg = ownerPackage?.takeIf { it.isNotBlank() } ?: "Unknown"
                // One row per lookup: A + AAAA (+ HTTPS) and retries of it are one entry.
                if (dnsRepeats.isRepeat("$pkg|${domain.lowercase()}|$wasBlocked", System.currentTimeMillis())) return@QueryListener
                val appName = if (pkg != "Unknown") appTracker.labelForPackage(pkg).orEmpty() else "Unknown"
                val idle = isPhoneIdle()
                val foreground = if (pkg != "Unknown") foregroundDetector.stateOf(pkg) else null
                persistScope.launch {
                    db.dnsQueryDao().insert(DnsQueryEntity(
                        timestamp = System.currentTimeMillis(),
                        appPackage = pkg,
                        appName = appName,
                        domain = com.privacyguard.core.utils.Hostnames.display(domain),
                        wasBlocked = wasBlocked,
                        phoneWasIdle = idle,
                        appForeground = foreground,
                    ))
                }
            }
        }

        sensorWatcher = com.privacyguard.app.adprivacy.SensorUsageWatcher(
            context = this,
            dao = db.sensorEventDao(),
            scope = scope,
            foreground = foregroundDetector,
        ).also { it.start() }

        sessionTable.startReaper()
        tcpForwarder = TcpForwarder(
            sessionTable, tunWriter, encEnforcer, filterEngine, ::protect,
            interception,
            dualVpnConfig = { settings.getDualVpnConfig() },
            onClientHello = { session, bytes ->
                inspectTlsClientHello(bytes, session.ownerUid, session.ownerPackage ?: appTracker.packageForUid(session.ownerUid))
            },
            nameBlocked = { pkg, host -> dnsHandler.blockReasonFor(host, pkg) },
            onSniBlocked = { session, _ ->
                if (session.blockSource == com.privacyguard.core.session.BlockSource.HTTP) recordHttpNameBlock() else recordSniBlock()
            },
            dohBlocked = { session, sni -> dohClientHelloBlocked(sni, session.key, session.ownerPackage) },
            onDohBlocked = { recordBlock() },
            onSni = { session, sni, rejected -> onSniSeen(session, sni, rejected) },
            // Same rule as QuicGate.failsClosed: an unreadable ClientHello is reset at Standard and Strict.
            failsClosed = { filterEngine.blockLevel >= FilterEngine.BlockLevel.STANDARD },
            onHelloUnreadable = { StatsManager.incrementTlsUnreadableDropped() },
            onHttpUnreadable = { StatsManager.incrementHttpUnreadableDropped() },
        ).also { it.start() }
        udpForwarder = UdpForwarder(sessionTable, tunWriter, ::protect).also { it.start() }

        tunReader = TunReader(tunInterface).also {
            it.addHandler { ip -> onPacket(ip) }
            it.addIpv6Handler { raw -> onIpv6Packet(raw) }
            it.start()
        }
        Log.i(TAG, "Forwarders and TunReader started")

        // Not exported on every API level: below Android 13 a plain registerReceiver
        // is exported, so any app could stop protection. ContextCompat guards older
        // versions with the app-private DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION.
        androidx.core.content.ContextCompat.registerReceiver(
            this, stopReceiver, IntentFilter(NotificationHelper.ACTION_STOP_VPN),
            androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        receiverRegistered = true

        com.privacyguard.app.vpn.KillSwitch.attach(this)
        alwaysOnSeen = isAlwaysOnNow()
    }

    /** Applies setting and rule changes to the running tunnel. */
    private fun watchSettings(settings: SettingsPreferences) {
        // Retried on failure: a collector that died would leave later changes unapplied.
        scope.launch {
            com.privacyguard.vpn.WorkerGuard.applyEach(RuleSyncBus.version, "rules") {
                rulesRepo.loadIntoEngine()
                blockCleartextRuleActive = hasBlockCleartextRule()
            }
        }
        // The version current at startup was loaded before the tunnel came up; only
        // newer ones need another load (each one reads every list again).
        scope.launch {
            BlocklistSyncBus.version.collect { v ->
                if (v != blocklistVersionLoaded) { blocklistVersionLoaded = v; reloadBlocklists() }
            }
        }
        // Opt-in: CT checks send contacted domains to crt.sh. Turning it off stops at once.
        scope.launch { settings.ctMonitoringEnabled.collect { ctMonitor.setEnabled(it) } }
        scope.launch { settings.dohEnabled.collect { dnsHandler.dohEnabled = it } }
        scope.launch { settings.dohProvider.collect { dnsHandler.dohProvider = it } }
        scope.launch { settings.upstreamDns.collect { dnsHandler.upstreamDns = validUpstream(it) } }
        scope.launch {
            com.privacyguard.vpn.WorkerGuard.applyEach(settings.protectionLevel, "protection level") {
                val level = parseBlockLevel(it)
                // The level changes only once its lists are loaded (reloadBlocklists).
                if (level != filterEngine.blockLevel) reloadBlocklists(level)
            }
        }
    }

    /**
     * The DNS filter blocks only the categories of the current protection level
     * (see [com.privacyguard.core.filter.ProtectionLevels]). Risk scoring still
     * knows every listed tracker: knowing a host is a tracker is not blocking it.
     */
    private val blocklistReloadLock = kotlinx.coroutines.sync.Mutex()
    @Volatile private var blocklistVersionLoaded = -1L

    /** [newLevel]: a protection level change, set on the engine only once its lists loaded. */
    private suspend fun reloadBlocklists(newLevel: FilterEngine.BlockLevel? = null) = blocklistReloadLock.withLock {
        val level = newLevel ?: filterEngine.blockLevel
        val lists = blocklistRepo.levelLists(level)
        val blocked = lists.blocked
        val security = lists.security
        domainFilter.rebuild(blocked)
        securityFilter.rebuild(security)
        // Encrypted DNS endpoints for the bypass guard, not DNS blocking (its built-in lists always apply).
        DnsBypassGuard.update(
            blocklistRepo.domainsIn(setOf(com.privacyguard.app.data.repository.BlocklistRepo.CAT_DOH)),
            blocklistRepo.domainsIn(setOf(com.privacyguard.app.data.repository.BlocklistRepo.CAT_DOH_IP)),
        )
        filterEngine.blockLevel = level
        writeStartupCaches(level)
        Log.i(TAG, "Blocklists loaded: ${domainFilter.size} names at $level")
        // Risk scoring only, not blocking: load it after the tunnel is up. At startup
        // this read of every list held the tunnel back for minutes.
        scope.launch(Dispatchers.IO) {
            runCatching { metadataEngine.knownTrackers.rebuild(blocklistRepo.domainsNotIn(com.privacyguard.app.data.repository.BlocklistRepo.BYPASS_CATEGORIES) + CuratedAdDomains.all) }
                .onFailure { Log.w(TAG, "Known trackers not loaded: ${it.javaClass.simpleName}") }
        }
    }

    private val fillingLevelCaches = java.util.concurrent.atomic.AtomicBoolean(false)

    /**
     * Writes the start-up file of [level] from the filters just loaded, then the file of
     * any level that has none yet (after the update from 1.0.0, which kept only the level
     * in use), so a level changed while protection is off starts without waiting for the
     * database. Off the start path and the packet thread: the arrays are taken now (they
     * are never changed once published), the files are written on IO.
     */
    private fun writeStartupCaches(level: FilterEngine.BlockLevel) {
        val blocked = domainFilter.fingerprints()
        val security = securityFilter.fingerprints()
        scope.launch(Dispatchers.IO) {
            runCatching { BlocklistCache.write(this@PrivacyVpnService, level.name, blocked, security) }
                .onFailure { Log.w(TAG, "Start-up cache not written: ${it.javaClass.simpleName}") }
            if (!fillingLevelCaches.compareAndSet(false, true)) return@launch
            try {
                for (other in FilterEngine.BlockLevel.values()) {
                    if (other == level || BlocklistCache.exists(this@PrivacyVpnService, other.name)) continue
                    ensureActive()
                    // The malware list is the same at every level: only the level's own lists are read.
                    runCatching {
                        val otherBlocked = DomainFilter().apply { rebuild(blocklistRepo.levelBlocked(other)) }
                        BlocklistCache.write(this@PrivacyVpnService, other.name, otherBlocked.fingerprints(), security)
                    }.onFailure { Log.w(TAG, "Start-up cache not written: ${it.javaClass.simpleName}") }
                }
            } finally {
                fillingLevelCaches.set(false)
            }
        }
    }

    private suspend fun hasBlockCleartextRule(): Boolean =
        configDatabase().rulesDao().getAllRules().any {
            it.enabled &&
                it.action == FilterRule.Action.DENY.name &&
                it.matchEncryption == EncryptionStatus.CLEARTEXT.name
        }

    private fun parseBlockLevel(level: String): FilterEngine.BlockLevel =
        com.privacyguard.core.filter.ProtectionLevels.parse(level)

    /** A stored upstream that is not an IP literal would need a DNS lookup through this very tunnel. */
    private fun validUpstream(value: String): String =
        value.trim().takeIf { DnsHandler.isIpLiteral(it) } ?: DnsHandler.DEFAULT_UPSTREAM_DNS

    /**
     * Debug builds only (DebugHooksReceiver FAIL_NEXT_START): fails once, right after
     * the tunnel is up, the worst moment, to prove a half-started VPN is torn down.
     * BuildConfig.DEBUG is a compile-time false in release, so R8 removes this.
     */
    private fun failIfDebugHookArmed() {
        if (!com.privacyguard.app.BuildConfig.DEBUG) return
        val prefs = getSharedPreferences("debug_hooks", MODE_PRIVATE)
        if (!prefs.getBoolean("fail_next_start", false)) return
        prefs.edit().putBoolean("fail_next_start", false).commit()
        throw IllegalStateException("Debug hook: simulated startup failure")
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Packet path (TUN reader thread)
    // ─────────────────────────────────────────────────────────────────────────

    private fun onPacket(ip: IpPacket) {
        StatsManager.recordPacket(ip.totalLength.toLong())

        when (ip.protocol) {
            IpPacket.PROTO_UDP -> {
                val udp = UdpPacket.parse(ip) ?: return
                onUdp(ip.sourceIp, ip.destinationIp, udp.sourcePort, udp.destinationPort, udp.data, ip to udp)
            }
            IpPacket.PROTO_TCP -> {
                val tcp = TcpPacket.parse(ip) ?: return
                onTcp(ip.sourceIp, ip.destinationIp, tcp)
            }
        }
    }

    /**
     * IPv6 TCP and UDP go through the same forwarders as IPv4 (flow control, TLS
     * fingerprinting, inspection and history). Other next headers, including
     * extension headers, are dropped.
     */
    private fun onIpv6Packet(raw: ByteArray) {
        val ipv6 = Ipv6Packet.parse(raw)
        if (ipv6 == null) {
            StatsManager.recordIpv6Blocked(raw.size.toLong())
            return
        }
        StatsManager.recordPacket(raw.size.toLong())
        val off = Ipv6Packet.HEADER_LEN
        val end = minOf(raw.size, off + ipv6.payloadLength)
        when (ipv6.nextHeader) {
            Ipv6Packet.PROTO_TCP -> {
                val tcp = TcpPacket.parse(raw, off, end) ?: return
                onTcp(ipv6.sourceIp, ipv6.destinationIp, tcp)
            }
            Ipv6Packet.PROTO_UDP -> {
                if (end < off + 8) return
                val srcPort = ((raw[off].toInt() and 0xFF) shl 8) or (raw[off + 1].toInt() and 0xFF)
                val dstPort = ((raw[off + 2].toInt() and 0xFF) shl 8) or (raw[off + 3].toInt() and 0xFF)
                val udpLen = ((raw[off + 4].toInt() and 0xFF) shl 8) or (raw[off + 5].toInt() and 0xFF)
                if (udpLen < 8) return
                val data = raw.copyOfRange(off + 8, minOf(off + udpLen, end))
                onUdp(ipv6.sourceIp, ipv6.destinationIp, srcPort, dstPort, data, null)
            }
            else -> StatsManager.recordIpv6Blocked(raw.size.toLong())
        }
    }

    private fun onTcp(srcIp: String, dstIp: String, tcp: TcpPacket) {
        val dstPort = tcp.destinationPort
        val bypass = dnsBypassAt(dstIp, dstPort, IpPacket.PROTO_TCP)
        if (bypass != null || DnsBypassGuard.isUnfilteredPlainDns(dstPort)) {
            // Dropping the SYN makes the app fall back to plain DNS through the tunnel.
            recordBlock()
            if (tcp.isSyn) logBlockedAttempt(SessionKey.of(srcIp, tcp.sourcePort, dstIp, dstPort, IpPacket.PROTO_TCP), blockSource = bypass)
            return
        }
        val key = SessionKey.of(srcIp, tcp.sourcePort, dstIp, dstPort, IpPacket.PROTO_TCP)
        val existing = sessionTable.get(key)
        if (existing != null && !tcp.isSyn) {
            if (blockedOnRecheck(existing)) {
                tcpForwarder.reset(key)
                return
            }
            tcpForwarder.handle(key, tcp, existing.ownerUid, existing.ownerPackage)
            return
        }
        if (!tcp.isSyn) {
            // No session and not a SYN: the forwarder answers with a reset.
            tcpForwarder.handle(key, tcp)
            return
        }

        // A new connection: the owner is looked up once, here, not per packet.
        val uid = resolveOwnerUid(OsConstants.IPPROTO_TCP, key)
        val pkg = appTracker.packageForUid(uid)
        val decision = filterEngine.evaluate(uid, pkg, null, dstIp, dstPort, IpPacket.PROTO_TCP,
            isBackground = isKnownBackground(pkg))
        if (decision.isBlocked) {
            onBlocked(decision, pkg, dstIp, key)
            logBlockedAttempt(key, uid, pkg)
            return
        }
        tcpForwarder.handle(key, tcp, uid, pkg)
        sessionTable.get(key)?.let { onSessionOpened(it, pkg) }
    }

    /** Encrypted DNS stopped before any data (DnsBypassGuard.blockedBeforeData). */
    private fun dnsBypassAt(dstIp: String, dstPort: Int, protocol: Int): com.privacyguard.core.session.BlockSource? =
        DnsBypassGuard.blockedBeforeData(dstIp, dstPort) { filterEngine.userAllowsAddress(it, dstPort, protocol) }

    /** The DNS-bypass check on a TLS or QUIC ClientHello, with the user's Allow rules. */
    private fun dohClientHelloBlocked(sni: String?, key: SessionKey, pkg: String?): Boolean =
        DnsBypassGuard.blocksClientHello(
            sni, key.destinationIp, key.destinationPort,
            userAllowsName = { dnsHandler.nameBlockPolicy.userAllows(it, pkg) },
            userAllowsAddress = { filterEngine.userAllowsAddress(it, key.destinationPort, key.protocol) },
        )

    /** [v4] is the IPv4 packet and its parsed UDP header, needed by DnsHandler; null for IPv6. */
    private fun onUdp(
        srcIp: String, dstIp: String, srcPort: Int, dstPort: Int,
        data: ByteArray, v4: Pair<IpPacket, UdpPacket>?,
    ) {
        // DNS over TLS/QUIC and DoH by IP would skip the blocklist. IPv6 never reaches
        // DnsHandler (the tunnel only offers an IPv4 resolver), so plain DNS over
        // IPv6 is dropped as well and the app falls back to it.
        val bypass = dnsBypassAt(dstIp, dstPort, IpPacket.PROTO_UDP)
        if (bypass != null || (v4 == null && DnsBypassGuard.isUnfilteredPlainDns(dstPort))) {
            recordBlock()
            logBlockedAttempt(SessionKey.of(srcIp, srcPort, dstIp, dstPort, IpPacket.PROTO_UDP), blockSource = bypass)
            return
        }
        // Plain DNS goes to DnsHandler on every packet, before any session lookup, so
        // no UDP session to port 53 can carry queries past the blocklist (V-02).
        if (v4 != null && dstPort == DnsHandler.DNS_PORT) {
            val pkg = appTracker.packageForUid(resolveOwnerUid(OsConstants.IPPROTO_UDP,
                SessionKey.of(srcIp, srcPort, dstIp, dstPort, IpPacket.PROTO_UDP)))
            dnsHandler.handle(v4.first, v4.second, pkg)
            return
        }
        val key = SessionKey.of(srcIp, srcPort, dstIp, dstPort, IpPacket.PROTO_UDP)
        // A QUIC flow whose SNI was blocked: drop the rest of it (later packets have
        // short headers and no SNI, so they would otherwise start a new session).
        // Likewise when QUIC is off or the flow was dropped as unreadable, before the
        // owner lookup and rules run for every datagram.
        if (dstPort == 443 && (isBlockedQuicFlow(key) || quicGate.dropsWithoutLooking(key, data))) return
        val existing = sessionTable.get(key)
        if (existing != null) {
            if (blockedOnRecheck(existing)) {
                existing.blocked = true
                sessionTable.remove(key)
                return
            }
            if (dualVpnSettings().dropsUdp(dstPort)) return
            if (dstPort == 443) {
                when (val v = quicGate.onOpenFlow(key, data, existing.quicSniChecked)) {
                    QuicGate.Verdict.Drop -> {
                        // Unreadable at Standard/Strict: end the session so the app retries.
                        if (!quicGate.dropsAllQuic()) sessionTable.remove(key)
                        return
                    }
                    QuicGate.Verdict.Hold -> return   // never for an open flow
                    is QuicGate.Verdict.Forward -> {
                        val hello = v.hello
                        if (hello != null) {
                            val source = quicHelloBlockSource(key, hello, existing.ownerPackage)
                            if (source != null) {
                                existing.blockSource = source
                                hello.sni?.let { existing.tlsSni = it }
                                existing.blocked = true
                                sessionTable.remove(key)
                                return
                            }
                            applyQuicHello(existing, hello)
                        } else if (v.inspected) {
                            existing.quicSniChecked = true
                        }
                    }
                }
            }
            udpForwarder.handle(key, data, existing.ownerUid, existing.ownerPackage)
            return
        }

        // A held QUIC flow has no session yet: its owner was looked up on its first
        // datagram and kept with it, so the binder call is not repeated per datagram.
        val uid = (if (dstPort == 443) quicGate.pendingOwnerUid(key) else null)
            ?: resolveOwnerUid(OsConstants.IPPROTO_UDP, key)
        val pkg = appTracker.packageForUid(uid)
        // Dual-hop carries TCP only. QUIC is always dropped so apps retry over TCP
        // through the chain; other UDP only when the user asked for it.
        if (dualVpnSettings().dropsUdp(dstPort)) return
        val decision = filterEngine.evaluate(uid, pkg, null, dstIp, dstPort, IpPacket.PROTO_UDP,
            isBackground = isKnownBackground(pkg))
        if (decision.isBlocked) {
            onBlocked(decision, pkg, dstIp, key)
            logBlockedAttempt(key, uid, pkg)
            return
        }
        // QUIC (UDP/443): dropped when off, held until the ClientHello is complete at
        // Standard/Strict, and its SNI gets the same decision as DNS (QuicGate).
        var held = emptyList<ByteArray>()
        var hello: com.privacyguard.core.tls.ClientHello? = null
        var inspected = false
        if (dstPort == 443) {
            when (val v = quicGate.onNewFlow(key, data, ownerUid = uid)) {
                QuicGate.Verdict.Drop, QuicGate.Verdict.Hold -> return
                is QuicGate.Verdict.Forward -> {
                    v.hello?.let { h ->
                        quicHelloBlockSource(key, h, pkg)?.let { source ->
                            logBlockedAttempt(key, uid, pkg, sni = h.sni, blockSource = source)
                            return
                        }
                    }
                    held = v.held; hello = v.hello; inspected = v.inspected
                }
            }
        }
        // Held datagrams first, in the order the app sent them.
        for (d in held) udpForwarder.handle(key, d, uid, pkg)
        udpForwarder.handle(key, data, uid, pkg)
        sessionTable.get(key)?.let { session ->
            if (!session.encryptionClassified) {
                session.encryptionStatus = encEnforcer.inspectUdp(held.firstOrNull() ?: data)
                session.encryptionClassified = true
            }
            if (hello != null) applyQuicHello(session, hello) else if (inspected) session.quicSniChecked = true
            onSessionOpened(session, pkg)
        }
    }

    // ── QUIC: the ClientHello in the client's Initial packets (V-07) ─────────

    private val quicGate = QuicGate<SessionKey>(
        userChoice = { SettingsPreferences.getInstance(this).blockQuicChoice.value },
        level = { filterEngine.blockLevel },
        interceptionBlocksQuic = { interception.blockQuic },
        onUnreadableFlow = { StatsManager.incrementQuicUnreadableDropped() },
        onHoldLimitFlow = { StatsManager.incrementQuicHoldLimitDropped() },
        onQuicOffFlow = { StatsManager.incrementQuicOffDropped() },
    )

    /** QUIC flows dropped for their SNI, with the time they were blocked. */
    private val blockedQuicFlows = ConcurrentHashMap<SessionKey, Long>()

    private fun isBlockedQuicFlow(key: SessionKey): Boolean {
        val at = blockedQuicFlows[key] ?: return false
        if (System.currentTimeMillis() - at < QUIC_BLOCK_MEMORY_MS) return true
        blockedQuicFlows.remove(key)
        return false
    }

    /** Why the flow's SNI stops it (a DoH endpoint, or the shared name decision), or null. QUIC, not SNI: TCP and QUIC blocks stay apart. */
    private fun quicHelloBlockSource(
        key: SessionKey, hello: com.privacyguard.core.tls.ClientHello, pkg: String?,
    ): com.privacyguard.core.session.BlockSource? {
        val sni = hello.sni
        val source = when {
            // A DoH name, or no name to a listed DoH address (see DnsBypassGuard).
            dohClientHelloBlocked(sni, key, pkg) -> com.privacyguard.core.session.BlockSource.DOH
            sni != null && dnsHandler.blockReasonFor(sni, pkg) != null -> com.privacyguard.core.session.BlockSource.QUIC
            else -> return null
        }
        if (blockedQuicFlows.size > 4_096) blockedQuicFlows.clear()
        blockedQuicFlows[key] = System.currentTimeMillis()
        if (source == com.privacyguard.core.session.BlockSource.QUIC) recordQuicNameBlock() else recordBlock()
        return source
    }

    private fun applyQuicHello(session: Session, hello: com.privacyguard.core.tls.ClientHello) {
        session.quicSniChecked = true
        onSniSeen(session, hello.sni, hello.sniRejected)
        hello.sni?.let { session.tlsSni = it }
    }

    // ── SNI checks (TLS and QUIC, V-06) ─────────────────────────────────────

    /**
     * Flags an invalid SNI, or one that names another site than DNS gave this
     * address out for (SniCheck). Runs before the SNI becomes the session's host.
     */
    private fun onSniSeen(session: Session, sni: String?, rejected: Boolean) {
        val dstIp = session.key.destinationIp
        val dnsName = hostByIp[dstIp]
        val finding = com.privacyguard.core.tls.SniCheck.evaluate(
            sni, rejected, dnsName, sniWasResolved = sni != null && resolvedNames.containsKey(sni),
        ) ?: return
        val mismatch = finding.kind == com.privacyguard.core.tls.SniCheck.Kind.SNI_MISMATCH
        // Apps keep DNS answers from before the tunnel started; give their caches time.
        if (mismatch && System.currentTimeMillis() - tunnelStartedAt < SNI_MISMATCH_GRACE_MS) return
        if (mismatch) {
            session.sniMismatch = true
            if (session.resolvedHostname == null) session.resolvedHostname = dnsName
        }
        val pkg = session.ownerPackage?.takeIf { it.isNotBlank() } ?: "Unknown"
        dnsAnomalyDetector.anomalyListener?.onAnomaly(DnsAnomalyDetector.Anomaly(
            timestamp = System.currentTimeMillis(),
            packageName = pkg,
            domain = finding.sni ?: dnsName ?: dstIp,
            type = if (mismatch) DnsAnomalyDetector.AnomalyType.SNI_MISMATCH else DnsAnomalyDetector.AnomalyType.INVALID_SNI,
            description = if (mismatch) "Claimed ${finding.sni}; DNS gave this address out for $dnsName" else "Server name is not a hostname ($dstIp)",
            severity = if (mismatch) 6 else 7,
        ))
    }

    /** Records the app and screen state once, and any hostname DNS already gave this address. */
    private fun onSessionOpened(session: Session, pkg: String?) {
        if (!session.appStateCaptured) {
            // Once per connection (a retransmitted SYN comes here again). Allowed on purpose,
            // since blocking unknown owners would break system traffic (F-16), but counted
            // and shown in Diagnostics so the gap in per-app rules is visible.
            if (session.ownerUid < 0) StatsManager.recordUnknownOwnerAllowed()
            captureStartState(session, pkg)
        }
        session.filterCheckedAt = System.currentTimeMillis()
        if (session.resolvedHostname == null) {
            hostByIp[session.key.destinationIp]?.let { session.resolvedHostname = it }
        }
    }

    /**
     * Rules apply to live connections too ("block in background", a new rule), but
     * are only re-evaluated about once a second per connection, not per packet.
     */
    private fun blockedOnRecheck(session: Session): Boolean {
        val now = System.currentTimeMillis()
        if (now - session.filterCheckedAt < FILTER_RECHECK_MS) return false
        session.filterCheckedAt = now
        val pkg = session.ownerPackage
        val decision = filterEngine.evaluate(
            session.ownerUid, pkg, null, session.key.destinationIp, session.key.destinationPort,
            session.key.protocol, isBackground = isKnownBackground(pkg),
        )
        if (decision.isBlocked) {
            onBlocked(decision, pkg, session.key.destinationIp)
            return true
        }
        // And by its name (F-9): a Block rule or list update added after the connection
        // opened applies to it too, with the same decision a new connection would get.
        val source = com.privacyguard.vpn.forwarder.NameRecheck.sourceFor(session) { name, p -> dnsHandler.blockReasonFor(name, p) }
            ?: return false
        session.blockSource = source
        session.blocked = true
        when (source) {
            com.privacyguard.core.session.BlockSource.QUIC -> recordQuicNameBlock()
            com.privacyguard.core.session.BlockSource.HTTP -> recordHttpNameBlock()
            else -> recordSniBlock()
        }
        return true
    }

    /** Collapses the record types and retries of one DNS lookup into one stored row. */
    private val dnsRepeats = com.privacyguard.core.utils.RepeatFilter(DNS_REPEAT_MS)

    /** Five-tuples already logged as blocked: retransmissions are one attempt, not new ones. */
    private val blockAttempts = com.privacyguard.core.session.BlockAttempts()

    /** One history row per app, host and source per minute; the retries are only counted. */
    private val blockRowGate = com.privacyguard.core.session.BlockRowGate()

    /**
     * Records a connection attempt CoreLock dropped before any session existed
     * (a rule, or a DNS-bypass guard), so blocked numbers count connections too, not
     * only DNS lookups. Retransmissions within [com.privacyguard.core.session.BlockAttempts.WINDOW_MS] are ignored; new
     * attempts to the same place within a minute are merged ([blockRowGate]).
     */
    private fun logBlockedAttempt(
        key: SessionKey, knownUid: Int? = null, knownPkg: String? = null,
        sni: String? = null, blockSource: com.privacyguard.core.session.BlockSource? = null,
    ) {
        val now = System.currentTimeMillis()
        if (!blockAttempts.record(key, now)) return

        val proto = if (key.protocol == IpPacket.PROTO_TCP) OsConstants.IPPROTO_TCP else OsConstants.IPPROTO_UDP
        val uid = knownUid ?: resolveOwnerUid(proto, key)
        val dstIp = key.destinationIp
        if (!gateBlockedRow(uid, sni ?: hostByIp[dstIp] ?: dstIp, key, blockSource, now)) return
        val pkg = resolvedPackageName(uid, knownPkg ?: appTracker.packageForUid(uid))
        val isIpv6 = dstIp.contains(':')
        connectionLogger.log(ConnectionEntity(
            appUid = uid,
            appName = resolvedAppLabel(uid, pkg),
            packageName = pkg,
            domain = hostByIp[dstIp],
            destinationIp = dstIp,
            destinationPort = key.destinationPort,
            destinationIpv6 = if (isIpv6) dstIp else null,
            isIPv6 = isIpv6,
            sniHostname = sni,
            protocol = key.protocolName,
            timestamp = now,
            wasBlocked = true,
            blockSource = blockSource?.name,
            foreground = pkg.takeIf { it.isNotBlank() }?.let { foregroundDetector.stateOf(it) },
            wasBackground = pkg.isNotBlank() && foregroundDetector.stateOf(pkg) == false,
            screenOn = !isPhoneIdle(),
            networkKey = com.privacyguard.app.core.network.NetworkIdentity.current(applicationContext).key,
        ))
    }

    /** [blockRowGate] for one blocked attempt, counted either way (StatsManager.recordBlockedRow). */
    private fun gateBlockedRow(
        uid: Int, host: String, key: SessionKey,
        source: com.privacyguard.core.session.BlockSource?, now: Long,
    ): Boolean {
        val write = blockRowGate.shouldWrite(uid, host, key.destinationPort, key.protocolName, source, now)
        StatsManager.recordBlockedRow(write)
        return write
    }

    /**
     * [key]: the blocked tuple, for a packet without a session. Its rule's hit count goes
     * up once per attempt ([com.privacyguard.core.session.BlockAttempts.countsAsHit]), not
     * once per retransmitted packet: that was a database write per packet. Null for an open
     * session the recheck closed, which runs at most once per recheck interval.
     */
    private fun onBlocked(decision: FilterEngine.Decision, pkg: String?, destination: String, key: SessionKey? = null) {
        recordBlock()
        val countsAsHit = key == null || blockAttempts.countsAsHit(key, System.currentTimeMillis())
        if (countsAsHit) decision.matchedRule?.id?.let { id -> scope.launch { configDatabase().rulesDao().incrementHitCount(id) } }
        if (decision.matchedRule?.matchBackground == true && !pkg.isNullOrBlank() &&
            backgroundBlockNotifiedPackages.add(pkg)) {
            notifHelper.postBackgroundBlockAlert(pkg, destination, MainActivity::class.java)
        }
    }

    /**
     * Runs once per TCP session on the complete ClientHello (TcpForwarder
     * reassembles it), for IPv4 and IPv6 alike.
     */
    private fun inspectTlsClientHello(data: ByteArray, uid: Int, pkg: String?) {
        val hello = ClientHelloParser.parse(data) ?: return
        val db = buildDatabase()

        tlsFingerprintMonitor.onClientHello(uid, pkg, hello)

        // JA3 threat check
        val ja3Alert = Ja3Fingerprinter.inspectHash(hello.ja3Hash(), hello, pkg)
        if (ja3Alert != null) {
            persistScope.launch {
                db.tlsAlertDao().insert(TlsAlertEntity(
                    timestamp   = ja3Alert.timestamp,
                    alertType   = "JA3_THREAT",
                    hash        = ja3Alert.hash,
                    ja3String   = ja3Alert.ja3String,
                    malwareName = ja3Alert.malwareName,
                    category    = ja3Alert.category,
                    severity    = ja3Alert.severity,
                    sni         = ja3Alert.sni,
                    packageName = ja3Alert.packageName,
                ))
            }
            // No package or SNI: warnings survive R8, and logcat is readable via adb/bug reports.
            Log.w(TAG, "JA3 THREAT: ${ja3Alert.malwareName} hash=${ja3Alert.hash}")
            if (ja3NotifiedHashes.add(ja3Alert.hash)) {
                notifHelper.postJa3ThreatAlert(
                    malwareName = ja3Alert.malwareName,
                    packageName = ja3Alert.packageName,
                    sni = ja3Alert.sni,
                    mainActivityClass = MainActivity::class.java,
                )
            }
        }

        // Cipher suite weakness check
        val cipherReport = CipherSuiteAnalyzer.analyze(hello)
        if (cipherReport.riskLevel == CipherRisk.CRITICAL || cipherReport.riskLevel == CipherRisk.HIGH) {
            persistScope.launch {
                db.tlsAlertDao().insert(TlsAlertEntity(
                    timestamp   = System.currentTimeMillis(),
                    alertType   = "WEAK_CIPHER",
                    severity    = if (cipherReport.riskLevel == CipherRisk.CRITICAL) 9 else 6,
                    sni         = hello.sni,
                    packageName = pkg,
                    category    = "CIPHER_WEAKNESS",
                    detail      = cipherReport.issues.take(3).joinToString("; "),
                ))
            }
        }

        // Register SNI with CT monitor
        hello.sni?.let { ctMonitor.addDomain(it) }  // ignored while CT checks are off
    }

    private fun recordBlock() {
        StatsManager.incrementBlocked()
        scheduleBlockCountRefresh()
    }

    private val blockCountRefreshPending = java.util.concurrent.atomic.AtomicBoolean(false)

    /**
     * Shows Home's "Blocked today" in the ongoing notification (BlockStats.today): the
     * stored rows of BlockStats, not this service's raw counter, which also counted
     * retried lookups and SYNs and so never matched. At most one query per
     * [BLOCK_COUNT_REFRESH_MS]; the wait also lets ConnectionLogger write its batch.
     */
    private fun scheduleBlockCountRefresh() {
        if (!blockCountRefreshPending.compareAndSet(false, true)) return
        scope.launch {
            kotlinx.coroutines.delay(BLOCK_COUNT_REFRESH_MS)
            blockCountRefreshPending.set(false)
            val now = System.currentTimeMillis()
            val count = runCatching {
                com.privacyguard.app.data.repository.BlockStats(buildDatabase()).today(now)
            }.getOrNull() ?: return@launch
            lastBlockCount = count.toLong()
            // Not after stop: notify() would post the notification again once it was removed.
            if (isRunning) notifHelper.updateVpnNotification(lastBlockCount, MainActivity::class.java)
        }
    }

    /**
     * "Today" starts again at midnight even when nothing is blocked then, so the
     * notification never keeps showing yesterday's number. Ends with [scope].
     */
    private fun refreshBlockCountAtMidnight() {
        scope.launch {
            while (isActive) {
                val now = System.currentTimeMillis()
                val next = java.util.Calendar.getInstance().apply {
                    timeInMillis = com.privacyguard.app.data.repository.BlockStats.startOfDay(now)
                    add(java.util.Calendar.DAY_OF_MONTH, 1)  // right on days of 23 or 25 hours too
                }.timeInMillis
                // A minute late, so the new day has surely begun.
                kotlinx.coroutines.delay((next - now).coerceAtLeast(0L) + 60_000L)
                scheduleBlockCountRefresh()
            }
        }
    }

    /** A TLS or QUIC connection stopped by its server name: a block, counted apart from DNS. */
    private fun recordSniBlock() {
        recordBlock()
        StatsManager.incrementSniBlocked()
    }

    private fun recordHttpNameBlock() {
        recordBlock()
        StatsManager.incrementHttpNameBlocked()
    }

    private fun recordQuicNameBlock() {
        recordBlock()
        StatsManager.incrementQuicNameBlocked()
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Sessions and history
    // ─────────────────────────────────────────────────────────────────────────

    private inner class SessionLifecycleListener : SessionTable.Listener {
        override fun onSessionCreated(session: Session) {
            val resolvedPackage = resolvedPackageName(session.ownerUid, session.ownerPackage)
            val appLabel = resolvedAppLabel(session.ownerUid, resolvedPackage)
            StatsManager.update {
                copy(activeConnections = activeConnections + ActiveConnectionInfo(
                    id = session.key.toString(),
                    appName = appLabel,
                    packageName = resolvedPackage,
                    destination = "${session.key.destinationIp}:${session.key.destinationPort}",
                    destinationIp = session.key.destinationIp,
                    destinationPort = session.key.destinationPort,
                    protocol = session.key.protocolName,
                    isBlocked = false,
                    bytesTransferred = 0L,
                    hostName = session.hostname ?: hostByIp[session.key.destinationIp],
                    securityInfo = session.encryptionStatus.name,
                    encryptionInfo = session.tlsVersion?.name ?: "",
                ))
            }
        }

        override fun onSessionClosed(session: Session) {
            val sessionId = session.key.toString()
            StatsManager.update {
                copy(activeConnections = activeConnections.filter { it.id != sessionId })
            }

            com.privacyguard.app.vpn.UidMapper.evict(session.key.sourcePort, session.key.protocol)
            val snapshot = session.snapshot()
            if (snapshot.encryptionStatus == EncryptionStatus.CLEARTEXT &&
                !com.privacyguard.app.core.network.LocalNetwork.isLocalAddress(snapshot.key.destinationIp) &&
                !com.privacyguard.app.core.network.ConnectivityProbes.isProbe(snapshot.ownerPackage, snapshot.hostname)) {
                totalCleartext.incrementAndGet()
                val pkg = snapshot.ownerPackage
                if (!pkg.isNullOrBlank() && cleartextNotifiedPackages.add(pkg)) {
                    val settings = SettingsPreferences.getInstance(applicationContext)
                    if (!blockCleartextRuleActive && settings.shouldShowNotification(
                            com.privacyguard.app.domain.model.NotificationType.CONNECTION_BLOCKED)) {
                        notifHelper.postCleartextAlert(
                            packageName = pkg,
                            destination = snapshot.hostname ?: snapshot.key.destinationIp,
                            mainActivityClass = MainActivity::class.java,
                        )
                    }
                }
            }

            // In-memory work happens now, so a shutdown that closes every session at
            // once still records them all before the final profile save.
            metadataEngine.record(
                snapshot = snapshot,
                isBackground = snapshot.wasBackground,
                encStatus = snapshot.encryptionStatus,
                tlsVer = snapshot.tlsVersion,
                sni = snapshot.tlsSni,
            )

            val resolvedPackage = resolvedPackageName(snapshot.ownerUid, snapshot.ownerPackage)
            val appLabel = resolvedAppLabel(snapshot.ownerUid, resolvedPackage)
            val dstIp = snapshot.key.destinationIp
            val isIpv6 = dstIp.contains(':')
            val hostname = snapshot.hostname ?: hostByIp[dstIp]
            val sessionBytes = snapshot.bytesFromDevice + snapshot.bytesToDevice
            closedSessionBytes.addAndGet(sessionBytes)
            // Sessions that never moved a byte are failed or abandoned connection
            // attempts (e.g. browser pre-connects); they are not history, unless we
            // ended them on purpose: then they are a blocked attempt, merged with the
            // app's retries to the same place (blockRowGate).
            val writeRow = if (snapshot.blocked) {
                gateBlockedRow(snapshot.ownerUid, snapshot.tlsSni ?: hostname ?: dstIp, snapshot.key,
                    snapshot.blockSource, System.currentTimeMillis())
            } else sessionBytes > 0
            if (writeRow) connectionLogger.log(ConnectionEntity(
                appUid = snapshot.ownerUid,
                appName = appLabel,
                packageName = resolvedPackage,
                domain = hostname,
                destinationIp = dstIp,
                destinationPort = snapshot.key.destinationPort,
                destinationIpv6 = if (isIpv6) dstIp else null,
                isIPv6 = isIpv6,
                sniHostname = snapshot.tlsSni,
                protocol = snapshot.key.protocolName,
                bytesSent = snapshot.bytesFromDevice,
                bytesReceived = snapshot.bytesToDevice,
                wasBlocked = snapshot.blocked,
                blockSource = snapshot.blockSource?.name,
                timestamp = snapshot.createdAt,
                durationMs = snapshot.ageMs,
                encryptionStatus = snapshot.encryptionStatus.name,
                tlsVersion = snapshot.tlsVersion?.name,
                wasBackground = snapshot.wasBackground,
                foreground = snapshot.foregroundAtStart,
                screenOn = snapshot.screenOnAtStart,
                networkKey = com.privacyguard.app.core.network.NetworkIdentity.current(applicationContext).key,
            ))

            persistScope.launch {
                // Credit resolver lookups to the app that used the answer (see attributeRecent).
                if (!hostname.isNullOrBlank() && resolvedPackage.isNotBlank() && sessionBytes > 0) {
                    runCatching {
                        buildDatabase().dnsQueryDao().attributeRecent(
                            hostname, resolvedPackage, appLabel,
                            snapshot.createdAt - DNS_ATTRIBUTION_WINDOW_MS, snapshot.createdAt + 2_000L,
                        )
                    }
                }
            }

            StatsManager.update {
                val existing = appStats.find { it.packageName == resolvedPackage }
                val updatedStat = existing?.copy(
                    bytesTransferred = existing.bytesTransferred + sessionBytes,
                ) ?: AppStat(
                    uid = snapshot.ownerUid,
                    packageName = resolvedPackage,
                    appName = appLabel,
                    blockedCount = 0L,
                    bytesTransferred = sessionBytes,
                )
                copy(
                    recentActivity = (listOf(ActivityInfo(
                        appName = appLabel,
                        description = hostname ?: dstIp,
                        timeMillis = snapshot.createdAt,
                        isBlocked = snapshot.blocked,
                    )) + recentActivity).take(50),
                    appStats = (appStats.filter { it.packageName != resolvedPackage } + updatedStat)
                        .sortedByDescending { it.bytesTransferred }
                        .take(50),
                )
            }
        }
    }

    // ── Live sessions ─────────────────────────────────────────────────────────

    /** Bytes of every session closed since the VPN started (for throughput). */
    private val closedSessionBytes = AtomicLong(0)
    private val trafficMeter = com.privacyguard.app.core.stats.LiveTrafficMeter()

    /**
     * Once a second, rebuilds the live list from the session table itself: bytes up
     * and down, rate, the TLS status and host as they are now. Created/closed events
     * alone left every live row at 0 bytes and "unknown" forever.
     */
    private fun startLiveStats() {
        scope.launch {
            var ticks = 0
            while (isRunning) {
                runCatching { publishLiveStats() }
                if (ticks++ % 10 == 0) {
                    alwaysOnSeen = isAlwaysOnNow()
                    probeNetworkOnce()
                }
                kotlinx.coroutines.delay(1_000)
            }
        }
        // Behaviour profiles: every app's, once a minute (and once more on stop), so a
        // killed VPN process loses at most a minute of counts.
        scope.launch {
            var lastSaved = metadataEngine.totalRecorded.get()
            while (isRunning) {
                kotlinx.coroutines.delay(PROFILE_SAVE_MS)
                val recorded = metadataEngine.totalRecorded.get()
                if (recorded != lastSaved) {
                    lastSaved = recorded
                    runCatching { metadataRepo.saveAll(metadataEngine.allProfiles()) }
                    runCatching { notifyBehaviorChanges() }
                }
            }
        }
    }

    /**
     * Large background uploads and other HIGH behaviour findings, as a notification.
     * Runs here, not on a screen, so it works while the app is closed.
     */
    private fun notifyBehaviorChanges() {
        val prefs = getSharedPreferences(com.privacyguard.app.core.behavior.BehaviorNotifier.PREFS, MODE_PRIVATE)
        val notified = prefs.all.mapNotNull { (k, v) -> (v as? Long)?.let { k to it } }.toMap()
        val findings = com.privacyguard.app.core.behavior.BehaviorDnaAnalyzer
            .summarizeAll(metadataEngine.allProfiles()).flatMap { it.findings }
        val (due, record) = com.privacyguard.app.core.behavior.BehaviorNotifier.select(findings, notified, System.currentTimeMillis())
        if (due.isEmpty() && record.size == notified.size) return
        prefs.edit().clear().apply { record.forEach { (k, t) -> putLong(k, t) } }.apply()
        due.forEach { f ->
            notifHelper.postBehaviorAlert(
                packageName = f.packageName,
                title = com.privacyguard.app.ui.text.FindingText.title(this, f),
                summary = com.privacyguard.app.ui.text.FindingText.summary(this, f),
                mainActivityClass = MainActivity::class.java,
            )
        }
    }

    /** Networks already checked for DNS hijacking in this VPN session. */
    private val probedNetworks = ConcurrentHashMap.newKeySet<String>()

    /**
     * Once per network: does it answer a name that cannot exist? Only with plain DNS;
     * with DoH on, the network cannot see or change DNS at all.
     */
    private fun probeNetworkOnce() {
        if (!::dnsHandler.isInitialized || dnsHandler.dohEnabled) return
        val key = com.privacyguard.app.core.network.NetworkIdentity.current(applicationContext).key
        if (key == "offline" || !probedNetworks.add(key)) return
        scope.launch {
            if (dnsHandler.probeHijack() == true) {
                reportNetworkSignal(com.privacyguard.app.core.network.NetworkSignals.DNS_HIJACK, "invalid",
                    "A name that cannot exist was answered with an address")
            }
        }
    }

    private fun reportNetworkSignal(type: String, domain: String, detail: String) {
        val severity = when (type) {
            com.privacyguard.app.core.network.NetworkSignals.TLS_INTERCEPTION -> 9
            com.privacyguard.app.core.network.NetworkSignals.DNS_HIJACK -> 8
            else -> 6
        }
        val anomaly = DnsAnomalyDetector.Anomaly(
            timestamp = System.currentTimeMillis(),
            packageName = com.privacyguard.app.core.network.NetworkSignals.NETWORK_OWNER,
            domain = domain,
            type = DnsAnomalyDetector.AnomalyType.valueOf(type),
            description = detail,
            severity = severity,
        )
        // Same path as app anomalies: stored with the network key, deduplicated per day,
        // notified when severe.
        dnsAnomalyDetector.anomalyListener?.onAnomaly(anomaly)
    }

    private fun publishLiveStats() {
        val sessions = sessionTable.allSessions().filter { !it.isClosed }
        val rates = trafficMeter.tick(
            now = System.currentTimeMillis(),
            liveBytes = sessions.associate { it.key.toString() to (it.bytesFromDevice.get() + it.bytesToDevice.get()) },
            closedBytesTotal = closedSessionBytes.get(),
        )
        val live = sessions.map { s ->
            val id = s.key.toString()
            val pkg = resolvedPackageName(s.ownerUid, s.ownerPackage)
            val sent = s.bytesFromDevice.get()
            val received = s.bytesToDevice.get()
            ActiveConnectionInfo(
                id = id,
                appName = resolvedAppLabel(s.ownerUid, pkg),
                packageName = pkg,
                destination = "${s.key.destinationIp}:${s.key.destinationPort}",
                destinationIp = s.key.destinationIp,
                destinationPort = s.key.destinationPort,
                protocol = s.key.protocolName,
                isBlocked = s.blocked,
                bytesTransferred = sent + received,
                hostName = s.hostname ?: hostByIp[s.key.destinationIp],
                securityInfo = s.encryptionStatus.name,
                encryptionInfo = s.tlsVersion?.name ?: "",
                bytesSent = sent,
                bytesReceived = received,
                bytesPerSec = rates.perSession[id] ?: 0L,
            )
        }
        StatsManager.update { copy(activeConnections = live, throughputBytesPerSec = rates.total) }
    }

    private fun resolvedPackageName(uid: Int, packageName: String?): String =
        packageName?.takeIf { it.isNotBlank() }
            ?: appTracker.packageForUid(uid)
            ?: ""

    private val foregroundDetector by lazy { ForegroundAppDetector(this) }

    // ── DNS names by address ──────────────────────────────────────────────────

    /** Last DNS name seen for each answer address, in canonical text form. */
    private val hostByIp = ConcurrentHashMap<String, String>()

    /** Names looked up through our DNS, with when (for SniCheck: was the SNI resolved?). */
    private val resolvedNames = ConcurrentHashMap<String, Long>()

    private fun onDnsResolved(ip: String, hostname: String) {
        val address = normalizeIp(ip)
        if (hostByIp.size > 8_192) hostByIp.clear()
        hostByIp[address] = hostname
        if (resolvedNames.size > 16_384) resolvedNames.clear()
        resolvedNames[hostname.lowercase().trimEnd('.')] = System.currentTimeMillis()
        sessionTable.allSessions()
            .filter { it.key.destinationIp == address && it.resolvedHostname == null }
            .forEach { it.resolvedHostname = hostname }
        StatsManager.update {
            copy(activeConnections = activeConnections.map { conn ->
                if (conn.destinationIp == address && conn.hostName == null) conn.copy(hostName = hostname) else conn
            })
        }
    }

    /**
     * One spelling per address ("2a03:2880::1" vs the expanded form), matching what
     * Ipv6Packet.parseAddress produces for session keys. Textual only:
     * InetAddress.getByName would start a DNS lookup for anything malformed.
     */
    private fun normalizeIp(ip: String): String {
        if (!ip.contains(':')) return ip
        return runCatching {
            val bytes = ByteArray(16)
            Ipv6Packet.writeAddress(bytes, 0, ip)
            Ipv6Packet.parseAddress(bytes, 0)
        }.getOrDefault(ip)
    }

    /**
     * True only when Usage Access confirms the app is not on screen. Unknown counts as
     * foreground so "block in background" rules never block an app the user is using
     * on a guess.
     */
    private fun isKnownBackground(pkg: String?): Boolean =
        pkg != null && foregroundDetector.stateOf(pkg) == false

    private fun captureStartState(session: Session, pkg: String?) {
        val fg = pkg?.let { foregroundDetector.stateOf(it) }
        session.foregroundAtStart = fg
        session.wasBackground = fg == false
        session.screenOnAtStart = !isPhoneIdle()
        session.appStateCaptured = true
    }

    private fun isPhoneIdle(): Boolean {
        val powerManager = getSystemService(Context.POWER_SERVICE) as? PowerManager
        return powerManager?.isInteractive == false
    }

    private fun resolvedAppLabel(uid: Int, packageName: String?): String {
        val resolvedPackage = resolvedPackageName(uid, packageName)
        return when {
            resolvedPackage.isNotBlank() -> appTracker.labelForPackage(resolvedPackage) ?: resolvedPackage
            uid >= 0 -> appTracker.labelForUid(uid)
            else -> "Unknown"
        }
    }

    /**
     * Owner of a new connection. Android's endpoint-aware API (Q+) comes first; the
     * port-only /proc fallback could match CoreLock's own protected upstream
     * socket and credit other apps' traffic to us. One binder call per connection.
     */
    private fun resolveOwnerUid(protocol: Int, key: SessionKey): Int {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val ownerUid = runCatching {
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                cm?.getConnectionOwnerUid(
                    protocol,
                    InetSocketAddress(key.sourceIp, key.sourcePort),
                    InetSocketAddress(key.destinationIp, key.destinationPort),
                ) ?: -1
            }.getOrDefault(-1)
            if (ownerUid >= 0) return ownerUid
        }
        return com.privacyguard.app.vpn.UidMapper.uidForSrcPort(key.sourcePort, key.protocol, applicationInfo.uid)
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Shutdown
    // ─────────────────────────────────────────────────────────────────────────

    private fun stopVpn() {
        stopRequested = true
        startJob?.cancel()
        inspectionStatusWatch?.close()
        inspectionStatusWatch = null
        languageWatch?.close()
        languageWatch = null
        // Stopped on purpose (or for good): nothing for the watchdog to report.
        com.privacyguard.vpn.WorkerGuard.onWorkerDied = null
        watcher.stop()
        com.privacyguard.app.vpn.ProtectionWatchdog.disarm(this)
        val wasRunning = isRunning
        isRunning = false
        _isRunningFlow.value = false
        com.privacyguard.app.vpn.BootReceiver.markVpnStopped(this)
        releaseResources()
        if (wasRunning && ::metadataRepo.isInitialized && ::metadataEngine.isInitialized) {
            // After releaseResources: closing the sessions recorded them into the engine.
            val profiles = metadataEngine.allProfiles()
            persistScope.launch { metadataRepo.saveAll(profiles) }
        }
    }

    private fun releaseResources() = synchronized(lifecycleLock) { releaseResourcesLocked() }

    /**
     * Tears down whatever startup managed to build: also used when startup fails
     * half way, so the TUN fd and the forwarder threads never outlive a failed start.
     */
    private fun releaseResourcesLocked() {
        isRunning = false
        running = null
        _isRunningFlow.value = false
        _state.value = State.STOPPED
        // Nothing passes through the tunnel any more; an open capture would only grow stale.
        com.privacyguard.app.core.pcap.PcapWriter.stopCapture()
        if (::ctMonitor.isInitialized) ctMonitor.stop()
        teardownTunnelLocked()
        // HTTPS inspection ends with protection: its connections, workers and certificates
        // would otherwise outlive the tunnel (bug-fix round 2). Not in teardownTunnelLocked,
        // which a tunnel rebuild also uses while protection stays on.
        if (::interception.isInitialized) interception.shutdown()
        StatsManager.reset()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /**
     * Closes the TUN interface and stops every thread that serves it, leaving the
     * service, its filters and its foreground notification in place: [establishTunnel]
     * can build it again. Caller holds [lifecycleLock].
     */
    private fun teardownTunnelLocked() {
        if (receiverRegistered) {
            runCatching { unregisterReceiver(stopReceiver) }
            receiverRegistered = false
        }
        com.privacyguard.app.vpn.KillSwitch.detach()
        if (::tunReader.isInitialized) tunReader.stop()
        if (::sensorWatcher.isInitialized) sensorWatcher.stop()
        if (::tcpForwarder.isInitialized) tcpForwarder.stop()
        if (::udpForwarder.isInitialized) udpForwarder.stop()
        if (::dnsHandler.isInitialized) dnsHandler.shutdown()
        if (::sessionTable.isInitialized) sessionTable.clear()
        if (::tunWriter.isInitialized) tunWriter.stop()
        com.privacyguard.app.vpn.UidMapper.clear()
        runCatching { tunFd?.close() }
        tunFd = null
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Recovery
    // ─────────────────────────────────────────────────────────────────────────

    private val restartBudget = com.privacyguard.vpn.RestartBudget()

    /**
     * A packet-path thread died (see WorkerGuard). Without it the tunnel carries
     * nothing, so it is rebuilt in place; the process, the filters and the foreground
     * notification stay. Past the budget, protection stops and the user is told.
     */
    private fun onWorkerDied(worker: String) {
        // Not on the dying thread, which is still unwinding.
        scope.launch {
            if (stopRequested) return@launch
            if (!restartBudget.tryAcquire(System.currentTimeMillis())) {
                Log.e(TAG, "Packet path keeps failing; stopping protection")
                com.privacyguard.app.vpn.UnexpectedStop.record(this@PrivacyVpnService, com.privacyguard.app.vpn.UnexpectedStop.Reason.PACKET_PATH_FAILED)
                stopVpn()
                notifHelper.postProtectionStopped()
                return@launch
            }
            Log.w(TAG, "Worker $worker died; rebuilding the tunnel")
            val rebuilt = synchronized(lifecycleLock) {
                if (stopRequested) return@launch
                // The new interface before the old one closes: Android hands traffic
                // over to it, so there is no moment without a tunnel.
                val fresh = openTun()
                teardownTunnelLocked()
                if (fresh == null) {
                    com.privacyguard.app.vpn.UnexpectedStop.record(this@PrivacyVpnService, com.privacyguard.app.vpn.UnexpectedStop.Reason.PACKET_PATH_FAILED)
                    com.privacyguard.app.vpn.BootReceiver.markVpnStopped(this@PrivacyVpnService)
                    releaseResourcesLocked()
                    false
                } else {
                    establishTunnel(buildDatabase(), SettingsPreferences.getInstance(this@PrivacyVpnService), fresh)
                    true
                }
            }
            if (rebuilt) Log.i(TAG, "Tunnel rebuilt after $worker died")
            else notifHelper.postProtectionStopped()
        }
    }

    private val watcher by lazy { com.privacyguard.app.vpn.ProtectionWatcher.Client(this) }
    private var backupJob: kotlinx.coroutines.Job? = null

    /**
     * Pushes the non-wakeup backup alarm ahead while protection is meant to run. This
     * loop does not run while the phone sleeps; the alarm then comes due but waits
     * for the next wakeup, finds the service alive and does nothing.
     */
    private fun keepBackupArmed() {
        backupJob?.cancel()
        backupJob = scope.launch {
            while (!stopRequested) {
                com.privacyguard.app.vpn.ProtectionWatchdog.armBackup(this@PrivacyVpnService)
                kotlinx.coroutines.delay(com.privacyguard.app.vpn.ProtectionWatchdog.BACKUP_REARM_MS)
            }
        }
    }

    @Volatile private var tunnelStartedAt = 0L

    private val stopReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == NotificationHelper.ACTION_STOP_VPN) stopVpn()
        }
    }

    private fun buildDatabase(): AppDatabase = AppDatabase.getInstance(this)
    private fun configDatabase(): ConfigDatabase = ConfigDatabase.getInstance(this)
}
