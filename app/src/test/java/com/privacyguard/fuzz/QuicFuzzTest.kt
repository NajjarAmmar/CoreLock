package com.privacyguard.fuzz

import com.privacyguard.core.filter.FilterEngine.BlockLevel
import com.privacyguard.core.tls.QuicInitial
import com.privacyguard.core.tls.QuicSniTracker
import com.privacyguard.core.tls.QuicTestPackets.clientHello
import com.privacyguard.core.tls.QuicTestPackets.clientHelloWithNames
import com.privacyguard.core.tls.QuicTestPackets.crypto
import com.privacyguard.core.tls.QuicTestPackets.initial
import com.privacyguard.core.tls.QuicTestPackets.shortHeader
import com.privacyguard.core.tls.QuicTestPackets.splitHello
import com.privacyguard.vpn.firewall.QuicGate
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/**
 * Fuzz targets for the QUIC path (plan: every parser of untrusted data gets one).
 *
 * An Initial is encrypted (AEAD), so mutating the datagram mostly tests the
 * authentication check. These targets mutate the decrypted frames and encrypt them
 * again with the test helper, so the frame parser and the reassembly behind it get
 * hostile input too. Fixed seeds: a failure prints its input and can be replayed.
 */
class QuicFuzzTest {

    private val chSmall = clientHello("news.example.org")
    private val chLarge = clientHello("big.example.org", filler = 1400)

    @Test
    fun initial_header_layer() {
        val (a, b) = splitHello("split.example.org")
        val seeds = listOf(initial(crypto(0, chSmall), pn = 0), a, b, shortHeader(),
            initial(crypto(0, chSmall), pn = 0, version = QuicInitial.VERSION_2))
        Fuzz.run("QuicInitial datagram", seeds, iterations = 20_000) { d ->
            QuicInitial.isLongHeader(d)
            QuicInitial.cryptoFrames(d)
        }
    }

    @Test
    fun initial_frames_after_decryption() {
        val seeds = listOf(
            crypto(0, chSmall),
            crypto(0, chLarge.copyOfRange(0, 900)) + crypto(900, chLarge.copyOfRange(900, chLarge.size)),
            byteArrayOf(0x01, 0x00) + crypto(0, chSmall) + byteArrayOf(0x02, 0x00, 0x00, 0x00, 0x00),   // PING, ACK
        )
        Fuzz.run("QuicInitial frames", seeds, iterations = 8_000) { frames ->
            if (frames.size > 1_400) return@run                     // must fit one datagram
            val chunks = QuicInitial.cryptoFrames(initial(frames, pn = 0)) ?: return@run
            for (c in chunks) assertTrue("offset ${c.offset}", c.offset >= 0)
        }
    }

    /**
     * The CRYPTO reassembler on its own (QuicSniTracker): mutated frame sequences, cut
     * into up to four Initials of one flow and offered in order. No exception, and a
     * released hello never carries more datagrams than the tracker may hold.
     */
    @Test
    fun crypto_reassembly() {
        val seeds = listOf(
            crypto(0, chLarge.copyOfRange(0, 700)) + crypto(700, chLarge.copyOfRange(700, chLarge.size)),
            crypto(900, chLarge.copyOfRange(900, chLarge.size)) + crypto(0, chLarge.copyOfRange(0, 900)),
            crypto(0, chSmall) + crypto(0, chSmall),                                 // duplicate
            crypto(0, chLarge.copyOfRange(0, 500)) + crypto(400, chLarge.copyOfRange(400, chLarge.size)),  // overlap
        )
        Fuzz.run("QuicSniTracker reassembly", seeds, iterations = 3_000) { frames ->
            val tracker = QuicSniTracker<Int>(now = { 0L })
            val parts = 1 + (frames.firstOrNull()?.toInt()?.and(3) ?: 0)
            val size = (frames.size + parts - 1) / parts
            for (i in 0 until parts) {
                val piece = frames.copyOfRange(minOf(frames.size, i * size), minOf(frames.size, (i + 1) * size))
                if (piece.isEmpty() || piece.size > 1_400) continue
                val r = tracker.offer(7, initial(piece, pn = i), hold = true)
                if (r is QuicSniTracker.Result.Hello) assertTrue(r.held.size <= QuicSniTracker.MAX_DATAGRAMS)
            }
        }
    }

    /**
     * Mutated ClientHellos with repeated server_name, through the gate at Standard: a hello
     * the parser calls unreadable is never forwarded, and a forwarded name always comes
     * from a hello the parser reads the same way.
     */
    @Test
    fun repeated_server_name_through_the_gate() {
        val seeds = listOf(
            clientHelloWithNames("news.example.org", "ads.example.com"),
            clientHelloWithNames("ads.example.com", "ads.example.com"),
            clientHelloWithNames("news.example.org", "bad name!.example"),
            clientHelloWithNames("news.example.org"),
        )
        Fuzz.run("QUIC repeated server_name", seeds, rngSeed = 0x51C, iterations = 5_000) { msg ->
            if (msg.size < 4 || msg.size > 1_100) return@run                   // one datagram
            // Only messages whose length field is honest, so the gate sees what parseHandshake sees.
            val declared = ((msg[1].toInt() and 0xFF) shl 16) or ((msg[2].toInt() and 0xFF) shl 8) or (msg[3].toInt() and 0xFF)
            if (declared != msg.size - 4) return@run
            val parsed = com.privacyguard.core.tls.ClientHelloParser.parseHandshake(msg)
            val gate = QuicGate<Int>(userChoice = { false }, level = { BlockLevel.STANDARD }, now = { 0L })
            val v = gate.onNewFlow(1, initial(crypto(0, msg), pn = 0))
            if (parsed?.sniUnreadable == true) assertTrue("unreadable hello forwarded", v !is QuicGate.Verdict.Forward)
            if (v is QuicGate.Verdict.Forward && v.hello?.sni != null) {
                assertTrue(parsed?.sni == v.hello?.sni)
                assertTrue("name forwarded from ${serverNameCount(msg)} server_name extensions", serverNameCount(msg) == 1)
            }
        }
    }

    /** server_name extensions in a bare ClientHello message, walked independently of the parser. */
    private fun serverNameCount(m: ByteArray): Int {
        fun u16At(i: Int) = ((m[i].toInt() and 0xFF) shl 8) or (m[i + 1].toInt() and 0xFF)
        var p = 4 + 2 + 32
        if (p >= m.size) return 0
        p += 1 + (m[p].toInt() and 0xFF)
        if (p + 2 > m.size) return 0
        p += 2 + u16At(p)
        if (p >= m.size) return 0
        p += 1 + (m[p].toInt() and 0xFF)
        if (p + 2 > m.size) return 0
        val extEnd = minOf(m.size, p + 2 + u16At(p)); p += 2
        var count = 0
        while (p + 4 <= extEnd) {
            val type = u16At(p); val len = u16At(p + 2); p += 4
            if (type == 0) count++
            p = minOf(p + len, extEnd)
        }
        return count
    }

    @Test
    fun varints() {
        Fuzz.run("QuicInitial.readVarint", listOf(byteArrayOf(0x25), byteArrayOf(0x7b, 0xbd.toByte()), ByteArray(8) { 0xFF.toByte() })) { d ->
            for (p in 0..d.size) QuicInitial.readVarint(d, p)   // callers never pass a negative position
        }
    }

    /**
     * Sequences of hostile Initials over a few flows, through the gate at Standard:
     * crafted CRYPTO offsets and lengths, duplicates, gaps, overlaps, timeouts, flows
     * evicted. Invariant: a flow's released datagrams are its own, in the order they
     * were held, and nothing over the global limit is ever held.
     */
    @Test
    fun reassembly_and_holding_sequences() {
        val rng = Random(20261105 + Fuzz.seedOffset)
        var clock = 1_000_000L
        val gate = QuicGate<Int>(userChoice = { false }, level = { BlockLevel.STANDARD }, now = { clock })
        val tracker = QuicSniTracker<Int>(now = { clock })
        val held = HashMap<Int, MutableList<ByteArray>>()
        val open = HashMap<Int, Boolean>()
        var holds = 0; var drops = 0; var released = 0; var hellos = 0
        val pieces = (0 until chLarge.size step 300).map { it to chLarge.copyOfRange(it, minOf(chLarge.size, it + 300)) }

        fun hostileFrames(): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            repeat(rng.nextInt(1, 4)) {
                val (off, data) = pieces.random(rng)
                // Conflicting bytes now end a flow, so the mix keeps most frames honest:
                // otherwise few flows would live long enough to reach the deep states.
                when (rng.nextInt(12)) {
                    0 -> out.write(crypto(rng.nextInt(0, 20_000), data))  // past the cap, or a gap
                    1, 3, 4 -> {
                        // A true overlap: the bytes of the hello at the shifted offset.
                        val o = (off + rng.nextInt(-50, 50)).coerceIn(0, chLarge.size - 1)
                        out.write(crypto(o, chLarge.copyOfRange(o, minOf(chLarge.size, o + data.size))))
                    }
                    // A conflicting overlap: another piece's bytes at a shifted offset (dropped).
                    2 -> out.write(crypto(off + rng.nextInt(-50, 50).coerceAtLeast(-off), data))
                    5 -> out.write(crypto(off, rng.nextBytes(data.size)))   // garbage at the right offset
                    else -> out.write(crypto(off, data))
                }
            }
            return out.toByteArray()
        }

        repeat(30_000 * Fuzz.scale) { step ->
            val key = rng.nextInt(10)
            clock += if (rng.nextInt(50) == 0) QuicSniTracker.HOLD_TIMEOUT_MS + 1 else rng.nextLong(0, 200)
            val d = when (rng.nextInt(10)) {
                0 -> shortHeader(rng.nextInt(1, 1300))
                1 -> rng.nextBytes(rng.nextInt(0, 1300))
                else -> initial(hostileFrames(), pn = rng.nextInt(0, 1000))
            }
            try {
                tracker.offer(key, d, hold = rng.nextBoolean())
                // As the service calls it: onNewFlow until the gate forwards (the session
                // opens), then onOpenFlow with the session's flag; sessions end at random.
                if (rng.nextInt(40) == 0) open.remove(key)
                val openInspected = open[key]
                val v = if (openInspected != null) gate.onOpenFlow(key, d, openInspected) else gate.onNewFlow(key, d)
                when (v) {
                    QuicGate.Verdict.Hold -> { holds++; held.getOrPut(key) { mutableListOf() } += d }
                    QuicGate.Verdict.Drop -> { drops++; held.remove(key) }
                    is QuicGate.Verdict.Forward -> {
                        if (openInspected == null) open[key] = v.inspected
                        if (v.hello != null) hellos++
                        if (v.held.isNotEmpty()) released++
                        val mine = held.remove(key).orEmpty()
                        // Released datagrams: only this flow's, in order (the gate may have
                        // discarded older ones after a timeout or eviction, never added any).
                        var i = 0
                        for (r in v.held) {
                            while (i < mine.size && mine[i] !== r) i++
                            assertTrue("step $step (seed offset ${Fuzz.seedOffset}): flow $key released a datagram it never held", i < mine.size)
                            i++
                        }
                        assertTrue(v.held.sumOf { it.size } <= QuicSniTracker.MAX_HELD_BYTES)
                    }
                }
            } catch (e: AssertionError) {
                throw e
            } catch (t: Throwable) {
                throw AssertionError("step $step (seed offset ${Fuzz.seedOffset}) threw ${t::class.java.simpleName} for flow $key", t)
            }
        }
        println("QUIC sequences: $holds held, $drops dropped, $hellos hellos read, $released released held datagrams")
        // The target must reach the deep states, or it tests nothing.
        assertTrue(holds > 1_000 && drops > 100 && hellos > 50 && released > 20)
    }
}
