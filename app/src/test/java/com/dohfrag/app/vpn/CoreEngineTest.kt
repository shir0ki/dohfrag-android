package com.dohfrag.app.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class CoreEngineTest {

    @Test
    fun `packet codec round-trips UDP packet with valid checksums`() {
        val srcIp = byteArrayOf(10, 8, 0, 1)
        val dstIp = byteArrayOf(10, 8, 0, 2)
        val payload = "hello-doh".toByteArray()

        val raw = PacketCodec.buildUdpPacket(srcIp, 53, dstIp, 54321, payload)
        val ip = PacketCodec.parseIpHeader(raw, raw.size)
        assertNotNull(ip)
        assertEquals(4, ip!!.version)
        assertEquals(PacketCodec.PROTO_UDP, ip.protocol)
        assertEquals("10.8.0.2", ip.dstIpString())
        assertEquals(0, PacketCodec.computeChecksum(raw, 0, ip.headerLength))

        val udp = PacketCodec.parseUdp(raw, ip)
        assertNotNull(udp)
        assertEquals(53, udp!!.srcPort)
        assertEquals(54321, udp.dstPort)
        assertArrayEquals(payload, udp.payload)
    }

    @Test
    fun `packet codec round-trips IPv6 UDP QUIC packet with valid checksum`() {
        val srcIp = java.net.InetAddress.getByName("2001:4860:4826:7700::1").address
        val dstIp = java.net.InetAddress.getByName("fd00:8::2").address
        val payload = "quic-h3-frame".toByteArray()

        val raw = PacketCodec.buildUdpPacket(srcIp, 443, dstIp, 50000, payload)
        val ip = PacketCodec.parseIpHeader(raw, raw.size)
        assertNotNull(ip)
        assertEquals(6, ip!!.version)
        assertTrue(ip.isIpv6)
        assertEquals(PacketCodec.PROTO_UDP, ip.protocol)

        val udp = PacketCodec.parseUdp(raw, ip)
        assertNotNull(udp)
        assertEquals(443, udp!!.srcPort)
        assertEquals(50000, udp.dstPort)
        assertArrayEquals(payload, udp.payload)
        assertEquals(
            0,
            PacketCodec.computeTransportChecksum(
                srcIp = srcIp,
                dstIp = dstIp,
                protocol = PacketCodec.PROTO_UDP,
                packet = raw,
                transportOffset = 40,
                transportLength = 8 + payload.size
            )
        )
    }

    @Test
    fun `packet codec round-trips TCP packet with valid flags and checksum`() {
        val srcIp = byteArrayOf(1, 1, 1, 1)
        val dstIp = byteArrayOf(10, 8, 0, 2)
        val payload = byteArrayOf(1, 2, 3, 4, 5)

        val raw = PacketCodec.buildTcpPacket(
            srcIp = srcIp,
            srcPort = 443,
            dstIp = dstIp,
            dstPort = 40000,
            seqNum = 1000L,
            ackNum = 2000L,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
            payload = payload
        )
        val ip = PacketCodec.parseIpHeader(raw, raw.size)!!
        assertEquals(0, PacketCodec.computeChecksum(raw, 0, ip.headerLength))

        val tcp = PacketCodec.parseTcp(raw, ip)!!
        assertEquals(443, tcp.srcPort)
        assertEquals(40000, tcp.dstPort)
        assertEquals(1000L, tcp.seqNum)
        assertEquals(2000L, tcp.ackNum)
        assertTrue(tcp.isPsh)
        assertTrue(tcp.isAck)
        assertFalse(tcp.isSyn)
        assertArrayEquals(payload, tcp.payload)
    }

    @Test
    fun `dns parser builds and extracts domain name`() {
        val query = DnsMessageParser.buildTestQuery("api.example.com", txId = 0x4242)
        assertEquals("api.example.com", DnsMessageParser.extractQueryDomain(query))
        assertEquals("api.example.com|1|1", DnsMessageParser.extractCacheKey(query))
    }

    @Test
    fun `tls fragmenter detects ClientHello extracts SNI and splits chunks`() {
        val clientHello = buildMinimalTlsClientHello("www.example.org")
        assertTrue(TlsFragmenter.isTlsClientHello(clientHello))
        assertEquals("www.example.org", TlsFragmenter.extractSni(clientHello))

        val chunks = TlsFragmenter.splitIntoChunks(clientHello, 16)
        assertTrue(chunks.size > 1)
        val reassembled = ByteArrayOutputStream()
        chunks.forEach { reassembled.write(it) }
        assertArrayEquals(clientHello, reassembled.toByteArray())
    }

    @Test
    fun `tls record split produces valid handshake records reassembling original body`() {
        val clientHello = buildMinimalTlsClientHello("steamcommunity.com")
        val profile = com.dohfrag.app.data.FragmentProfile(
            fragmentSize = 4,
            fragmentDelayMs = 8L,
            useTlsRecordSplit = true,
            splitAtSni = true
        )
        val records = TlsFragmenter.fragmentPayload(clientHello, profile)
        assertTrue(records.size >= 4)

        val reassembledBody = ByteArrayOutputStream()
        for (rec in records) {
            assertEquals(0x16, rec[0].toInt() and 0xFF)
            assertEquals(0x03, rec[1].toInt() and 0xFF)
            val recLen = ((rec[3].toInt() and 0xFF) shl 8) or (rec[4].toInt() and 0xFF)
            assertEquals(rec.size - 5, recLen)
            reassembledBody.write(rec, 5, recLen)
        }
        assertArrayEquals(
            clientHello.copyOfRange(5, clientHello.size),
            reassembledBody.toByteArray()
        )
    }

    @Test
    fun `domain categories match GitHub Steam Wiki and bypass China CDNs`() {
        val config = com.dohfrag.app.data.AppConfig(
            customDomains = "mycustom.org"
        )
        val gh = config.matchFragmentRule("api.github.com")
        assertNotNull(gh)
        assertEquals("GitHub & 开发者", gh!!.categoryName)
        assertEquals(4, gh.profile.fragmentSize)
        assertFalse(gh.profile.useTlsRecordSplit)

        val steam = config.matchFragmentRule("steamcommunity.com")
        assertNotNull(steam)
        assertEquals("Steam & 游戏（排除下载CDN）", steam!!.categoryName)
        assertEquals(3, steam.profile.fragmentSize)

        val wiki = config.matchFragmentRule("zh.wikipedia.org")
        assertNotNull(wiki)
        assertEquals("维基百科全系（12域）", wiki!!.categoryName)

        val mixed = config.matchFragmentRule("status.discord.com")
        assertNotNull(mixed)
        assertEquals("非 CF 补盲 & 社区", mixed!!.categoryName)

        val custom = config.matchFragmentRule("sub.mycustom.org")
        assertNotNull(custom)
        assertEquals("自定义域名", custom!!.categoryName)

        // Steam download CDN & domestic sites must be bypassed even in Global mode
        val globalConfig = config.copy(
            routingMode = com.dohfrag.app.data.FragmentRoutingMode.GLOBAL_WITH_OVERRIDES
        )
        assertEquals(null, globalConfig.matchFragmentRule("cache.steamcontent.com"))
        assertEquals(null, globalConfig.matchFragmentRule("www.baidu.com"))
        assertEquals(null, globalConfig.matchFragmentRule("apps.apple.com"))
    }

    private fun buildMinimalTlsClientHello(sni: String): ByteArray {
        val hostBytes = sni.toByteArray(Charsets.US_ASCII)
        // Server Name extension
        val sniEntryLen = 1 + 2 + hostBytes.size
        val sniExtBody = ByteArrayOutputStream().apply {
            write((sniEntryLen ushr 8) and 0xFF); write(sniEntryLen and 0xFF)
            write(0x00) // host_name
            write((hostBytes.size ushr 8) and 0xFF); write(hostBytes.size and 0xFF)
            write(hostBytes)
        }.toByteArray()

        val extensions = ByteArrayOutputStream().apply {
            write(0x00); write(0x00) // ext type = server_name
            write((sniExtBody.size ushr 8) and 0xFF); write(sniExtBody.size and 0xFF)
            write(sniExtBody)
        }.toByteArray()

        val body = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // TLS 1.2
            write(ByteArray(32)) // random
            write(0x00) // session id len = 0
            write(0x00); write(0x02); write(0x13); write(0x01) // cipher suites
            write(0x01); write(0x00) // compression methods
            write((extensions.size ushr 8) and 0xFF); write(extensions.size and 0xFF)
            write(extensions)
        }.toByteArray()

        val handshake = ByteArrayOutputStream().apply {
            write(0x01) // ClientHello
            write((body.size ushr 16) and 0xFF)
            write((body.size ushr 8) and 0xFF)
            write(body.size and 0xFF)
            write(body)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(0x16) // Handshake
            write(0x03); write(0x01) // TLS 1.0 record layer
            write((handshake.size ushr 8) and 0xFF)
            write(handshake.size and 0xFF)
            write(handshake)
        }.toByteArray()
    }
}
