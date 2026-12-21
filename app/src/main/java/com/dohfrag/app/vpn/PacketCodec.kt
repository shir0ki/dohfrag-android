package com.dohfrag.app.vpn

import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicInteger

object PacketCodec {
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    private val ipIdGenerator = AtomicInteger(1)

    class IpKey(val bytes: ByteArray) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is IpKey) return false
            return bytes.contentEquals(other.bytes)
        }

        override fun hashCode(): Int = bytes.contentHashCode()
    }

    data class IpHeader(
        val version: Int,
        val headerLength: Int,
        val totalLength: Int,
        val protocol: Int,
        val srcIp: ByteArray,
        val dstIp: ByteArray
    ) {
        val isIpv6: Boolean get() = version == 6
        fun srcKey(): IpKey = IpKey(srcIp)
        fun dstKey(): IpKey = IpKey(dstIp)
        fun srcAddress(): InetAddress = InetAddress.getByAddress(srcIp)
        fun dstAddress(): InetAddress = InetAddress.getByAddress(dstIp)
        fun dstIpString(): String = ipBytesToString(dstIp)
    }

    data class UdpPacket(
        val ip: IpHeader,
        val srcPort: Int,
        val dstPort: Int,
        val payload: ByteArray
    )

    data class TcpPacket(
        val ip: IpHeader,
        val srcPort: Int,
        val dstPort: Int,
        val seqNum: Long,
        val ackNum: Long,
        val flags: Int,
        val windowSize: Int,
        val payload: ByteArray
    ) {
        val isSyn: Boolean get() = (flags and TCP_SYN) != 0
        val isAck: Boolean get() = (flags and TCP_ACK) != 0
        val isFin: Boolean get() = (flags and TCP_FIN) != 0
        val isRst: Boolean get() = (flags and TCP_RST) != 0
        val isPsh: Boolean get() = (flags and TCP_PSH) != 0
    }

    fun parseIpHeader(buffer: ByteArray, length: Int): IpHeader? {
        if (length < 20) return null
        val version = (buffer[0].toInt() and 0xFF) ushr 4
        return when (version) {
            4 -> parseIpv4Header(buffer, length)
            6 -> parseIpv6Header(buffer, length)
            else -> null
        }
    }

    fun parseIpv4Header(buffer: ByteArray, length: Int): IpHeader? {
        if (length < 20) return null
        val versionAndIhl = buffer[0].toInt() and 0xFF
        val version = versionAndIhl ushr 4
        if (version != 4) return null
        val ihl = (versionAndIhl and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null

        val totalLength = readUShort(buffer, 2)
        if (totalLength < ihl || totalLength > length) return null

        val protocol = buffer[9].toInt() and 0xFF
        val srcIp = buffer.copyOfRange(12, 16)
        val dstIp = buffer.copyOfRange(16, 20)
        return IpHeader(4, ihl, totalLength, protocol, srcIp, dstIp)
    }

    fun parseIpv6Header(buffer: ByteArray, length: Int): IpHeader? {
        if (length < 40) return null
        val version = (buffer[0].toInt() and 0xFF) ushr 4
        if (version != 6) return null

        val payloadLen = readUShort(buffer, 4)
        val totalLength = 40 + payloadLen
        if (totalLength > length) return null

        val srcIp = buffer.copyOfRange(8, 24)
        val dstIp = buffer.copyOfRange(24, 40)

        var nextHeader = buffer[6].toInt() and 0xFF
        var offset = 40
        // Skip common IPv6 extension headers (Hop-by-Hop=0, Routing=43, DestOpts=60)
        while (nextHeader == 0 || nextHeader == 43 || nextHeader == 60) {
            if (offset + 2 > totalLength) return null
            val nh = buffer[offset].toInt() and 0xFF
            val extLen = ((buffer[offset + 1].toInt() and 0xFF) + 1) * 8
            if (offset + extLen > totalLength) return null
            offset += extLen
            nextHeader = nh
        }

        return IpHeader(6, offset, totalLength, nextHeader, srcIp, dstIp)
    }

    fun parseUdp(buffer: ByteArray, ip: IpHeader): UdpPacket? {
        val offset = ip.headerLength
        if (ip.totalLength < offset + 8) return null
        val srcPort = readUShort(buffer, offset)
        val dstPort = readUShort(buffer, offset + 2)
        val udpLen = readUShort(buffer, offset + 4)
        val payloadLen = (udpLen - 8).coerceAtLeast(0).coerceAtMost(ip.totalLength - offset - 8)
        val payload = buffer.copyOfRange(offset + 8, offset + 8 + payloadLen)
        return UdpPacket(ip, srcPort, dstPort, payload)
    }

    fun parseTcp(buffer: ByteArray, ip: IpHeader): TcpPacket? {
        val offset = ip.headerLength
        if (ip.totalLength < offset + 20) return null
        val srcPort = readUShort(buffer, offset)
        val dstPort = readUShort(buffer, offset + 2)
        val seqNum = readUInt(buffer, offset + 4)
        val ackNum = readUInt(buffer, offset + 8)
        val dataOffset = ((buffer[offset + 12].toInt() and 0xF0) ushr 4) * 4
        if (dataOffset < 20 || ip.totalLength < offset + dataOffset) return null
        val flags = buffer[offset + 13].toInt() and 0xFF
        val windowSize = readUShort(buffer, offset + 14)
        val payloadStart = offset + dataOffset
        val payload = if (payloadStart < ip.totalLength) {
            buffer.copyOfRange(payloadStart, ip.totalLength)
        } else {
            ByteArray(0)
        }
        return TcpPacket(ip, srcPort, dstPort, seqNum, ackNum, flags, windowSize, payload)
    }

    fun buildUdpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val isIpv6 = srcIp.size == 16
        val ipHeaderLen = if (isIpv6) 40 else 20
        val udpLen = 8 + payload.size
        val totalLen = ipHeaderLen + udpLen
        val packet = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(packet)

        if (isIpv6) {
            writeIpv6Header(buf, udpLen, PROTO_UDP, srcIp, dstIp)
        } else {
            writeIpv4Header(buf, packet, totalLen, PROTO_UDP, srcIp, dstIp)
        }

        buf.position(ipHeaderLen)
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0) // Checksum placeholder
        buf.put(payload)

        val udpChecksum = computeTransportChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = PROTO_UDP,
            packet = packet,
            transportOffset = ipHeaderLen,
            transportLength = udpLen
        )
        val finalChecksum = if (udpChecksum == 0) 0xFFFF else udpChecksum
        packet[ipHeaderLen + 6] = (finalChecksum ushr 8).toByte()
        packet[ipHeaderLen + 7] = (finalChecksum and 0xFF).toByte()

        return packet
    }

    fun buildTcpPacket(
        srcIp: ByteArray,
        srcPort: Int,
        dstIp: ByteArray,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int = 65535,
        payload: ByteArray = ByteArray(0)
    ): ByteArray {
        val isIpv6 = srcIp.size == 16
        val ipHeaderLen = if (isIpv6) 40 else 20
        val tcpHeaderLen = 20
        val tcpLen = tcpHeaderLen + payload.size
        val totalLen = ipHeaderLen + tcpLen
        val packet = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(packet)

        if (isIpv6) {
            writeIpv6Header(buf, tcpLen, PROTO_TCP, srcIp, dstIp)
        } else {
            writeIpv4Header(buf, packet, totalLen, PROTO_TCP, srcIp, dstIp)
        }

        buf.position(ipHeaderLen)
        buf.putShort(srcPort.toShort())
        buf.putShort(dstPort.toShort())
        buf.putInt((seqNum and 0xFFFFFFFFL).toInt())
        buf.putInt((ackNum and 0xFFFFFFFFL).toInt())
        buf.put(((tcpHeaderLen / 4) shl 4).toByte())
        buf.put((flags and 0xFF).toByte())
        buf.putShort(windowSize.coerceIn(0, 65535).toShort())
        buf.putShort(0) // Checksum placeholder
        buf.putShort(0) // Urgent pointer
        if (payload.isNotEmpty()) {
            buf.put(payload)
        }

        val tcpChecksum = computeTransportChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = PROTO_TCP,
            packet = packet,
            transportOffset = ipHeaderLen,
            transportLength = tcpLen
        )
        packet[ipHeaderLen + 16] = (tcpChecksum ushr 8).toByte()
        packet[ipHeaderLen + 17] = (tcpChecksum and 0xFF).toByte()

        return packet
    }

    private fun writeIpv4Header(
        buf: ByteBuffer,
        packet: ByteArray,
        totalLen: Int,
        protocol: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        buf.put(0x45.toByte())
        buf.put(0x00.toByte())
        buf.putShort(totalLen.toShort())
        buf.putShort((ipIdGenerator.getAndIncrement() and 0xFFFF).toShort())
        buf.putShort(0x4000.toShort()) // DF
        buf.put(64.toByte()) // TTL
        buf.put(protocol.toByte())
        buf.putShort(0) // Checksum placeholder
        buf.put(srcIp, 0, 4)
        buf.put(dstIp, 0, 4)

        val ipChecksum = computeChecksum(packet, 0, 20)
        packet[10] = (ipChecksum ushr 8).toByte()
        packet[11] = (ipChecksum and 0xFF).toByte()
    }

    private fun writeIpv6Header(
        buf: ByteBuffer,
        payloadLen: Int,
        nextHeader: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        buf.put(0x60.toByte())
        buf.put(0x00.toByte())
        buf.put(0x00.toByte())
        buf.put(0x00.toByte())
        buf.putShort(payloadLen.toShort())
        buf.put(nextHeader.toByte())
        buf.put(64.toByte()) // Hop limit
        buf.put(srcIp, 0, 16)
        buf.put(dstIp, 0, 16)
    }

    fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun computeTransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        packet: ByteArray,
        transportOffset: Int,
        transportLength: Int
    ): Int {
        var sum = 0L

        // Pseudo-header: srcIp + dstIp (works for both 4-byte IPv4 and 16-byte IPv6)
        sum += sumWords(srcIp, 0, srcIp.size)
        sum += sumWords(dstIp, 0, dstIp.size)
        sum += (transportLength ushr 16) and 0xFFFF
        sum += transportLength and 0xFFFF
        sum += protocol and 0xFF

        // Transport header + payload
        sum += sumWords(packet, transportOffset, transportLength)

        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun sumWords(data: ByteArray, offset: Int, length: Int): Long {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        return sum
    }

    fun ipBytesToString(ip: ByteArray): String {
        return runCatching { InetAddress.getByAddress(ip).hostAddress ?: "unknown" }
            .getOrDefault("unknown")
    }

    private fun readUShort(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }

    private fun readUInt(data: ByteArray, offset: Int): Long {
        val v = ((data[offset].toInt() and 0xFF) shl 24) or
            ((data[offset + 1].toInt() and 0xFF) shl 16) or
            ((data[offset + 2].toInt() and 0xFF) shl 8) or
            (data[offset + 3].toInt() and 0xFF)
        return v.toLong() and 0xFFFFFFFFL
    }
}
