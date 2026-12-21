package com.dohfrag.app.vpn

import java.io.ByteArrayOutputStream

object DnsMessageParser {

    /**
     * Extracts the first question domain name (QNAME) from a raw DNS wire-format message.
     */
    fun extractQueryDomain(dnsPacket: ByteArray): String? {
        if (dnsPacket.size < 13) return null
        val qdCount = ((dnsPacket[4].toInt() and 0xFF) shl 8) or (dnsPacket[5].toInt() and 0xFF)
        if (qdCount <= 0) return null

        val sb = StringBuilder()
        var pos = 12
        var jumps = 0
        while (pos < dnsPacket.size && jumps < 10) {
            val len = dnsPacket[pos].toInt() and 0xFF
            if (len == 0) break
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= dnsPacket.size) return null
                pos = ((len and 0x3F) shl 8) or (dnsPacket[pos + 1].toInt() and 0xFF)
                jumps++
                continue
            }
            pos++
            if (pos + len > dnsPacket.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(dnsPacket, pos, len, Charsets.US_ASCII))
            pos += len
        }
        return sb.toString().ifEmpty { null }
    }

    /**
     * Builds a cache key from the question section (ignoring the 2-byte transaction ID).
     */
    fun extractCacheKey(dnsPacket: ByteArray): String? {
        if (dnsPacket.size < 17) return null
        var pos = 12
        val sb = StringBuilder()
        while (pos < dnsPacket.size) {
            val len = dnsPacket[pos].toInt() and 0xFF
            pos++
            if (len == 0) break
            if ((len and 0xC0) != 0 || pos + len > dnsPacket.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(dnsPacket, pos, len, Charsets.US_ASCII).lowercase())
            pos += len
        }
        if (pos + 4 > dnsPacket.size) return null
        val qType = ((dnsPacket[pos].toInt() and 0xFF) shl 8) or (dnsPacket[pos + 1].toInt() and 0xFF)
        val qClass = ((dnsPacket[pos + 2].toInt() and 0xFF) shl 8) or (dnsPacket[pos + 3].toInt() and 0xFF)
        return "$sb|$qType|$qClass"
    }

    /**
     * Builds a standard DNS A-record query packet for testing DoH connectivity.
     */
    fun buildTestQuery(domain: String, txId: Int = 0x1234): ByteArray {
        val out = ByteArrayOutputStream()
        // Header (12 bytes)
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01) // RD = 1
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT = 0
        out.write(0x00); out.write(0x00) // NSCOUNT = 0
        out.write(0x00); out.write(0x00) // ARCOUNT = 0

        for (label in domain.split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size and 0xFF)
            out.write(bytes)
        }
        out.write(0x00) // Root label
        out.write(0x00); out.write(0x01) // QTYPE = A
        out.write(0x00); out.write(0x01) // QCLASS = IN
        return out.toByteArray()
    }
}
