package com.privacyguard.app.core.security

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecureSecretStore private constructor(
    private val prefs: SharedPreferences,
) {
    companion object {
        private const val PREFS_NAME = "privacyguard_secure_store"
        private const val KEY_ALIAS = "pg_master_key_v1"
        private const val AES_MODE = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val KEY_INSTALLATION_SECRET = "installation_secret"
        // Separate Keystore key for secrets the VPN service needs while the screen
        // is locked (database passphrase, SIEM keys, VPN credentials), so it must
        // not require an unlocked device (the master key does).
        private const val BACKGROUND_KEY_ALIAS = "pg_background_key_v1"
        private const val KEY_DB_PASSPHRASE = "db_passphrase_v1"

        @Volatile
        private var INSTANCE: SecureSecretStore? = null

        fun getInstance(context: Context): SecureSecretStore {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: SecureSecretStore(
                    context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                ).also { INSTANCE = it }
            }
        }
    }

    /**
     * Creates the master key and installation secret. Runs from Application.onCreate,
     * which can happen while the device is locked (always-on VPN, WorkManager), when
     * the unlocked-only master key is unusable, so it checks presence without
     * decrypting and leaves a locked-device failure for the next launch.
     */
    fun bootstrap() {
        if (prefs.contains(KEY_INSTALLATION_SECRET)) return
        val seed = ByteArray(32)
        try {
            SecureRandom().nextBytes(seed)
            putBytes(KEY_INSTALLATION_SECRET, seed)
        } catch (e: GeneralSecurityException) {
            Log.w("SecureSecretStore", "Deferring bootstrap: keystore unavailable (device locked?): ${e.javaClass.simpleName}")
        } catch (e: ProviderException) {
            // Keystore reports key-generation failures as this RuntimeException, and
            // some devices refuse an unlocked-device-required key when no secure lock
            // screen is set. Escaping here would crash Application.onCreate, and with
            // it the VPN service, on every start.
            Log.w("SecureSecretStore", "Deferring bootstrap: master key could not be created: ${e.javaClass.simpleName}")
        } finally {
            seed.fill(0)
        }
    }

    fun putString(name: String, value: String) {
        putBytes(name, value.toByteArray(StandardCharsets.UTF_8))
    }

    fun getString(name: String): String? {
        val bytes = getBytes(name) ?: return null
        return try {
            String(bytes, StandardCharsets.UTF_8)
        } finally {
            bytes.fill(0)
        }
    }

    fun remove(name: String) {
        prefs.edit().remove(name).apply()
    }

    fun hasDatabasePassphrase(): Boolean = prefs.contains(KEY_DB_PASSPHRASE)

    /**
     * SQLCipher passphrase: 64 ASCII hex characters from 32 random bytes, wrapped
     * by [BACKGROUND_KEY_ALIAS]. The caller owns the returned array and should zero it.
     */
    @Synchronized
    fun getOrCreateDatabasePassphrase(): ByteArray {
        getBytes(KEY_DB_PASSPHRASE, BACKGROUND_KEY_ALIAS)?.let { return it }
        val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val hex = raw.joinToString("") { "%02x".format(it) }.toByteArray(StandardCharsets.US_ASCII)
        raw.fill(0)
        putBytes(KEY_DB_PASSPHRASE, hex.copyOf(), BACKGROUND_KEY_ALIAS, commit = true)
        return hex
    }

    /** Forgets the database passphrase; only for when the database itself is being deleted. */
    @Synchronized
    fun resetDatabasePassphrase() {
        prefs.edit().remove(KEY_DB_PASSPHRASE).commit()
    }

    /** A secret the VPN service may read while locked. An empty value removes it. */
    fun putBackgroundSecret(name: String, value: String) {
        if (value.isEmpty()) remove(name)
        else putBytes(name, value.toByteArray(StandardCharsets.UTF_8), BACKGROUND_KEY_ALIAS)
    }

    fun getBackgroundSecret(name: String): String? {
        val bytes = runCatching { getBytes(name, BACKGROUND_KEY_ALIAS) }.getOrNull() ?: return null
        return try {
            String(bytes, StandardCharsets.UTF_8)
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Encrypts data kept in files outside the SQLCipher databases (e.g. queued SIEM
     * batches) with the background Keystore key. Returns IV + ciphertext.
     */
    fun encryptBlob(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(AES_MODE)
        cipher.init(Cipher.ENCRYPT_MODE, ensureKey(BACKGROUND_KEY_ALIAS, requireUnlocked = false))
        return cipher.iv + cipher.doFinal(plain)
    }

    /** Reverses [encryptBlob]; throws GeneralSecurityException if the data was tampered with. */
    fun decryptBlob(blob: ByteArray): ByteArray {
        require(blob.size > 12) { "blob too short" }
        val cipher = Cipher.getInstance(AES_MODE)
        cipher.init(
            Cipher.DECRYPT_MODE,
            ensureKey(BACKGROUND_KEY_ALIAS, requireUnlocked = false),
            GCMParameterSpec(GCM_TAG_BITS, blob.copyOfRange(0, 12)),
        )
        return cipher.doFinal(blob, 12, blob.size - 12)
    }

    /** Moves a secret that older versions kept in plain SharedPreferences into this store. */
    fun migratePlaintext(from: SharedPreferences, prefKey: String, name: String) {
        val legacy = from.getString(prefKey, null) ?: return
        if (legacy.isNotEmpty() && getBackgroundSecret(name) == null) putBackgroundSecret(name, legacy)
        from.edit().remove(prefKey).commit()
    }

    /**
     * True only when the master key really lives in a TEE or StrongBox. This used to
     * return true whenever the key existed, so a software-only Keystore (emulators,
     * some low-end devices) was reported as hardware-backed in the security posture.
     */
    fun isHardwareBacked(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return false
        return runCatching {
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val key = keyStore.getKey(KEY_ALIAS, null) as? SecretKey ?: return false
            val info = javax.crypto.SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                .getKeySpec(key, android.security.keystore.KeyInfo::class.java) as android.security.keystore.KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                    info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
            } else {
                @Suppress("DEPRECATION")
                info.isInsideSecureHardware
            }
        }.getOrDefault(false)
    }

    private fun putBytes(name: String, value: ByteArray, alias: String = KEY_ALIAS, commit: Boolean = false) {
        val key = ensureKey(alias, requireUnlocked = alias == KEY_ALIAS)
        val cipher = Cipher.getInstance(AES_MODE)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val encrypted = try {
            cipher.doFinal(value)
        } finally {
            value.fill(0)
        }
        val payload = cipher.iv + encrypted
        val editor = prefs.edit().putString(name, Base64.encodeToString(payload, Base64.NO_WRAP))
        if (commit) editor.commit() else editor.apply()
        payload.fill(0)
        encrypted.fill(0)
    }

    private fun getBytes(name: String, alias: String = KEY_ALIAS): ByteArray? {
        val payload = prefs.getString(name, null) ?: return null
        val decoded = Base64.decode(payload, Base64.NO_WRAP)
        if (decoded.size <= 12) return null
        val iv = decoded.copyOfRange(0, 12)
        val ciphertext = decoded.copyOfRange(12, decoded.size)
        val cipher = Cipher.getInstance(AES_MODE)
        cipher.init(
            Cipher.DECRYPT_MODE,
            ensureKey(alias, requireUnlocked = alias == KEY_ALIAS),
            GCMParameterSpec(GCM_TAG_BITS, iv),
        )
        return try {
            cipher.doFinal(ciphertext)
        } finally {
            decoded.fill(0)
            iv.fill(0)
            ciphertext.fill(0)
        }
    }

    private fun ensureKey(alias: String = KEY_ALIAS, requireUnlocked: Boolean = true): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = (keyStore.getKey(alias, null) as? SecretKey)
        if (existing != null) return existing

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)

        if (requireUnlocked && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(true)
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }
}

