package com.privacyguard.core.tls

import java.security.MessageDigest

data class ClientHello(
    val tlsVersion: Int,
    val cipherSuites: List<Int>,
    val compressionMethods: List<Int>,
    val extensions: List<Int>,
    val supportedGroups: List<Int>,
    val ecPointFormats: List<Int>,
    val sni: String?,
    val alpn: List<String>,
    val supportedVersions: List<Int>,
    // JA4 hashes these in wire order, so they are kept unsorted.
    val signatureAlgorithms: List<Int> = emptyList(),
    /** An SNI was sent but was not a valid hostname (then [sni] is null). */
    val sniRejected: Boolean = false,
    /**
     * [sniRejected], and not even a local name or an IP literal: bytes that are no name.
     * Only this fails closed at Standard and Strict (plan 0.2, review 2026-11-05).
     */
    val sniUnreadable: Boolean = false,
) {
    fun ja3String(): String {
        val version = tlsVersion.toString()
        val ciphers = cipherSuites.filter { !isGrease(it) }.joinToString("-")
        val exts = extensions.filter { !isGrease(it) }.joinToString("-")
        val curves = supportedGroups.filter { !isGrease(it) }.joinToString("-")
        val pointFormats = ecPointFormats.joinToString("-")
        return "$version,$ciphers,$exts,$curves,$pointFormats"
    }

    fun ja3Hash(): String {
        val md = MessageDigest.getInstance("MD5")
        return md.digest(ja3String().toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }

    companion object {
        fun isGrease(value: Int): Boolean {
            val lo = value and 0xFF
            val hi = (value ushr 8) and 0xFF
            return hi == lo && (lo and 0x0F) == 0x0A
        }
    }
}

object ClientHelloParser {

    fun parse(data: ByteArray): ClientHello? {
        if (data.size < 9) return null
        if (data[0].toInt() and 0xFF != 0x16) return null // not TLS handshake record
        var pos = 5
        if (pos >= data.size || data[pos].toInt() and 0xFF != 0x01) return null // not ClientHello
        pos += 4 // handshake type (1) + length (3)

        if (pos + 2 > data.size) return null
        val clientVersion = readU16(data, pos); pos += 2
        pos += 32 // random
        if (pos >= data.size) return null
        val sessionIdLen = data[pos].toInt() and 0xFF; pos += 1 + sessionIdLen

        if (pos + 2 > data.size) return null
        val cipherLen = readU16(data, pos); pos += 2
        val ciphers = mutableListOf<Int>()
        val cipherEnd = pos + cipherLen
        while (pos + 1 < cipherEnd && pos + 1 < data.size) {
            ciphers += readU16(data, pos); pos += 2
        }
        pos = cipherEnd

        if (pos >= data.size) return null
        val comprLen = data[pos].toInt() and 0xFF; pos++
        val comprMethods = (0 until comprLen).map { i ->
            if (pos + i < data.size) data[pos + i].toInt() and 0xFF else 0
        }
        pos += comprLen

        if (pos + 2 > data.size) return ClientHello(
            clientVersion, ciphers, comprMethods, emptyList(), emptyList(),
            emptyList(), null, emptyList(), emptyList()
        )

        val extTotal = readU16(data, pos); pos += 2
        val extEnd = (pos + extTotal).coerceAtMost(data.size)

        val extTypes = mutableListOf<Int>()
        val groups = mutableListOf<Int>()
        val pointFmts = mutableListOf<Int>()
        val versions = mutableListOf<Int>()
        var sni: String? = null
        var sniSeen = false
        var sniRejected = false
        var sniUnreadable = false
        val alpn = mutableListOf<String>()
        val sigAlgs = mutableListOf<Int>()

        while (pos + 4 <= extEnd) {
            val eType = readU16(data, pos); pos += 2
            val eLen = readU16(data, pos); pos += 2
            // Inside the extensions block, as a server reads it: bytes past its declared end
            // belong to no extension (the fuzzer found a name read from there).
            val eEnd = (pos + eLen).coerceAtMost(extEnd)
            extTypes += eType
            when (eType) {
                0x0000 -> if (sniSeen) {
                    // A second server_name: TLS forbids repeating an extension (RFC 8446
                    // §4.2), and which copy a server reads is not ours to guess. Keeping the
                    // last one let a blocked first name through, so the name is unreadable
                    // (dropped at Standard and Strict). Later copies can't undo this.
                    sni = null
                    sniRejected = true
                    sniUnreadable = true
                } else {
                    sniSeen = true
                    sni = parseSni(data, pos, eEnd)
                    sniRejected = sni == null && eLen > 0
                    if (sniRejected) sniUnreadable = !sniIsLocalOrLiteral(data, pos, eEnd)
                }
                0x000a -> parseGroups(data, pos, eEnd, groups)
                0x000b -> parsePointFormats(data, pos, eEnd, pointFmts)
                0x000d -> parseGroups(data, pos, eEnd, sigAlgs) // same u16-list layout
                0x0010 -> parseAlpn(data, pos, eEnd, alpn)
                0x002b -> parseSupportedVersions(data, pos, eEnd, versions)
            }
            pos = eEnd
        }

        return ClientHello(clientVersion, ciphers, comprMethods, extTypes, groups,
            pointFmts, sni, alpn, versions, sigAlgs, sniRejected, sniUnreadable)
    }

    /**
     * Parses a bare ClientHello handshake message (type 1, 3-byte length, body), as
     * QUIC carries it in CRYPTO frames, by giving it the TLS record header [parse] expects.
     */
    fun parseHandshake(message: ByteArray): ClientHello? {
        if (message.size < 4 || message[0].toInt() != 0x01 || message.size > 0xFFFF) return null
        val record = ByteArray(5 + message.size)
        record[0] = 0x16; record[1] = 0x03; record[2] = 0x01
        record[3] = (message.size ushr 8).toByte(); record[4] = message.size.toByte()
        message.copyInto(record, 5)
        return parse(record)
    }

    private fun parseSni(data: ByteArray, start: Int, end: Int): String? {
        var p = start
        if (p + 2 > end) return null
        p += 2 // list length
        if (p >= end || data[p].toInt() and 0xFF != 0) return null // name type ≠ host_name
        p++
        if (p + 2 > end) return null
        val nameLen = readU16(data, p); p += 2
        // Within this extension, as a server reads it: past its end are the next extension's
        // bytes, and a name read there is one the server never sees (it refuses the hello).
        if (p + nameLen > end) return null
        // Attacker-chosen: only a real hostname is kept (no bidi text, HTML, IP literal).
        return com.privacyguard.core.utils.Hostnames.validSni(data, p, nameLen)
    }

    /** The same header walk as [parseSni]; false when the name can't even be located. */
    private fun sniIsLocalOrLiteral(data: ByteArray, start: Int, end: Int): Boolean {
        var p = start + 2
        if (p >= end || data[p].toInt() and 0xFF != 0) return false
        p++
        if (p + 2 > end) return false
        val nameLen = readU16(data, p); p += 2
        // Within this extension: past its end are the next extension's bytes, not the name.
        if (p + nameLen > end) return false
        return com.privacyguard.core.utils.Hostnames.isLocalNameOrIpLiteral(data, p, nameLen)
    }

    private fun parseGroups(data: ByteArray, start: Int, end: Int, out: MutableList<Int>) {
        var p = start
        if (p + 2 > end) return
        val listLen = readU16(data, p); p += 2
        val listEnd = (p + listLen).coerceAtMost(end)
        while (p + 1 < listEnd) { out += readU16(data, p); p += 2 }
    }

    private fun parsePointFormats(data: ByteArray, start: Int, end: Int, out: MutableList<Int>) {
        var p = start
        if (p >= end) return
        val len = data[p].toInt() and 0xFF; p++
        repeat(len) { i -> if (p + i < data.size) out += data[p + i].toInt() and 0xFF }
    }

    private fun parseAlpn(data: ByteArray, start: Int, end: Int, out: MutableList<String>) {
        var p = start
        if (p + 2 > end) return
        p += 2 // list length
        while (p < end) {
            if (p >= data.size) break
            val protoLen = data[p].toInt() and 0xFF; p++
            // Latin-1 maps each byte to one char, so JA4 can recover the raw bytes.
            if (p + protoLen <= data.size) out += String(data, p, protoLen, Charsets.ISO_8859_1)
            p += protoLen
        }
    }

    private fun parseSupportedVersions(data: ByteArray, start: Int, end: Int, out: MutableList<Int>) {
        var p = start
        if (p >= end) return
        val len = data[p].toInt() and 0xFF; p++
        var i = 0
        while (i + 1 < len && p + i + 1 < data.size) { out += readU16(data, p + i); i += 2 }
    }

    private fun readU16(data: ByteArray, off: Int): Int =
        ((data[off].toInt() and 0xFF) shl 8) or (data[off + 1].toInt() and 0xFF)
}
