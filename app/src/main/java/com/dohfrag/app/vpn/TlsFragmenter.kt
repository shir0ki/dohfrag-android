package com.dohfrag.app.vpn

import com.dohfrag.app.data.FragmentProfile
import java.io.ByteArrayOutputStream

object TlsFragmenter {

    data class SniInfo(
        val hostname: String,
        val startOffset: Int,
        val endOffset: Int
    )

    /**
     * Checks whether the given TCP payload starts with a TLS Handshake ClientHello record.
     */
    fun isTlsClientHello(data: ByteArray): Boolean {
        if (data.size < 6) return false
        val contentType = data[0].toInt() and 0xFF
        val majorVersion = data[1].toInt() and 0xFF
        val minorVersion = data[2].toInt() and 0xFF
        val handshakeType = data[5].toInt() and 0xFF
        return contentType == 0x16 &&
            majorVersion == 0x03 &&
            minorVersion in 0x00..0x04 &&
            handshakeType == 0x01
    }

    /**
     * Extracts the SNI hostname and its exact byte range [startOffset, endOffset) inside [data].
     */
    fun findSni(data: ByteArray): SniInfo? {
        if (!isTlsClientHello(data) || data.size < 43) return null
        try {
            var pos = 5 + 4 + 2 + 32 // record(5) + hsHeader(4) + clientVersion(2) + random(32)
            if (pos >= data.size) return null

            val sessionIdLen = data[pos].toInt() and 0xFF
            pos += 1 + sessionIdLen
            if (pos + 2 > data.size) return null

            val cipherSuitesLen = readUShort(data, pos)
            pos += 2 + cipherSuitesLen
            if (pos + 1 > data.size) return null

            val compressionLen = data[pos].toInt() and 0xFF
            pos += 1 + compressionLen
            if (pos + 2 > data.size) return null

            val extensionsLen = readUShort(data, pos)
            pos += 2
            val extensionsEnd = (pos + extensionsLen).coerceAtMost(data.size)

            while (pos + 4 <= extensionsEnd) {
                val extType = readUShort(data, pos)
                val extLen = readUShort(data, pos + 2)
                pos += 4
                if (pos + extLen > extensionsEnd) break

                if (extType == 0x0000 && extLen >= 5) { // server_name extension
                    val listLen = readUShort(data, pos)
                    var sniPos = pos + 2
                    val sniEnd = (sniPos + listLen).coerceAtMost(pos + extLen)
                    while (sniPos + 3 <= sniEnd) {
                        val nameType = data[sniPos].toInt() and 0xFF
                        val nameLen = readUShort(data, sniPos + 1)
                        sniPos += 3
                        if (sniPos + nameLen > sniEnd) break
                        if (nameType == 0x00) {
                            val host = String(data, sniPos, nameLen, Charsets.US_ASCII)
                            return SniInfo(host, sniPos, sniPos + nameLen)
                        }
                        sniPos += nameLen
                    }
                }
                pos += extLen
            }
        } catch (_: Exception) {
            return null
        }
        return null
    }

    fun extractSni(data: ByteArray): String? = findSni(data)?.hostname

    /**
     * Fragments a payload according to [profile].
     * - When [profile.useTlsRecordSplit] is true and [payload] is a single complete TLS Handshake
     *   record, splits the handshake body into multiple valid TLS Handshake records (0x16),
     *   cutting cleanly across the SNI field when [profile.splitAtSni] is enabled.
     * - Otherwise performs TCP-level chunking, targeting the SNI region when [profile.splitAtSni]
     *   is enabled so the rest of the ClientHello is not unnecessarily diced into tiny packets.
     */
    fun fragmentPayload(
        payload: ByteArray,
        profile: FragmentProfile,
        sniInfo: SniInfo? = findSni(payload)
    ): List<ByteArray> {
        val chunkSize = profile.fragmentSize.coerceAtLeast(1)

        if (profile.useTlsRecordSplit && isSingleCompleteTlsRecord(payload)) {
            val verMajor = payload[1]
            val verMinor = payload[2]
            val body = payload.copyOfRange(5, payload.size)
            val bodyCuts = computeBodyChunks(
                body = body,
                chunkSize = chunkSize,
                sniStart = sniInfo?.let { (it.startOffset - 5).coerceIn(0, body.size) },
                sniEnd = sniInfo?.let { (it.endOffset - 5).coerceIn(0, body.size) },
                splitAtSni = profile.splitAtSni
            )
            return bodyCuts.map { part ->
                wrapTlsHandshakeRecord(verMajor, verMinor, part)
            }
        }

        if (profile.splitAtSni && sniInfo != null) {
            return computeBodyChunks(
                body = payload,
                chunkSize = chunkSize,
                sniStart = sniInfo.startOffset,
                sniEnd = sniInfo.endOffset,
                splitAtSni = true
            )
        }

        return splitIntoChunks(payload, chunkSize)
    }

    fun splitIntoChunks(payload: ByteArray, chunkSize: Int): List<ByteArray> {
        val safeChunkSize = chunkSize.coerceAtLeast(1)
        if (payload.size <= safeChunkSize) return listOf(payload)
        val chunks = ArrayList<ByteArray>((payload.size + safeChunkSize - 1) / safeChunkSize)
        var offset = 0
        while (offset < payload.size) {
            val end = (offset + safeChunkSize).coerceAtMost(payload.size)
            chunks.add(payload.copyOfRange(offset, end))
            offset = end
        }
        return chunks
    }

    private fun computeBodyChunks(
        body: ByteArray,
        chunkSize: Int,
        sniStart: Int?,
        sniEnd: Int?,
        splitAtSni: Boolean
    ): List<ByteArray> {
        if (!splitAtSni || sniStart == null || sniEnd == null || sniEnd <= sniStart) {
            return splitIntoChunks(body, chunkSize)
        }

        val chunks = ArrayList<ByteArray>()
        // 1) Everything before SNI + first 1..2 bytes of SNI
        val firstCut = (sniStart + (chunkSize / 2).coerceAtLeast(1)).coerceAtMost(sniEnd)
        if (firstCut > 0) {
            chunks.add(body.copyOfRange(0, firstCut))
        }
        // 2) Slice across the remainder of the SNI hostname in chunkSize steps
        var cursor = firstCut
        while (cursor < sniEnd) {
            val next = (cursor + chunkSize).coerceAtMost(sniEnd)
            chunks.add(body.copyOfRange(cursor, next))
            cursor = next
        }
        // 3) Remainder of ClientHello after SNI
        if (cursor < body.size) {
            chunks.add(body.copyOfRange(cursor, body.size))
        }
        return chunks.ifEmpty { listOf(body) }
    }

    private fun isSingleCompleteTlsRecord(data: ByteArray): Boolean {
        if (!isTlsClientHello(data)) return false
        val recordLen = readUShort(data, 3)
        return recordLen > 0 && 5 + recordLen == data.size
    }

    private fun wrapTlsHandshakeRecord(
        verMajor: Byte,
        verMinor: Byte,
        bodyPart: ByteArray
    ): ByteArray {
        val out = ByteArrayOutputStream(5 + bodyPart.size)
        out.write(0x16)
        out.write(verMajor.toInt() and 0xFF)
        out.write(verMinor.toInt() and 0xFF)
        out.write((bodyPart.size ushr 8) and 0xFF)
        out.write(bodyPart.size and 0xFF)
        out.write(bodyPart)
        return out.toByteArray()
    }

    private fun readUShort(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }
}
