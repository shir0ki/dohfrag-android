package com.dohfrag.app.vpn

import android.net.VpnService
import com.dohfrag.app.data.AppConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap

class UdpSessionManager(
    private val vpnService: VpnService,
    private val scope: CoroutineScope,
    private val dohResolver: DohResolver,
    private val configProvider: () -> AppConfig,
    private val writeToTun: (ByteArray) -> Unit
) {
    private data class UdpKey(
        val srcIp: PacketCodec.IpKey,
        val srcPort: Int,
        val dstIp: PacketCodec.IpKey,
        val dstPort: Int
    )

    private val activeSockets = ConcurrentHashMap<UdpKey, DatagramSocket>()

    fun handleUdpPacket(packet: PacketCodec.UdpPacket) {
        // Intercept all DNS queries (IPv4 & IPv6 UDP port 53) and forward via DoH
        if (packet.dstPort == 53) {
            scope.launch(Dispatchers.IO) {
                val dnsResponse = dohResolver.resolve(packet.payload) ?: return@launch
                val responsePacket = PacketCodec.buildUdpPacket(
                    srcIp = packet.ip.dstIp,
                    srcPort = packet.dstPort,
                    dstIp = packet.ip.srcIp,
                    dstPort = packet.srcPort,
                    payload = dnsResponse
                )
                writeToTun(responsePacket)
            }
            return
        }

        val config = configProvider()
        // Optionally block QUIC (UDP 443) so browsers fall back to TCP/TLS 443
        if (config.blockQuic && packet.dstPort == 443) {
            return
        }

        // Forward UDP (including IPv4/IPv6 QUIC / HTTP/3 on port 443, NTP, STUN)
        val key = UdpKey(packet.ip.srcKey(), packet.srcPort, packet.ip.dstKey(), packet.dstPort)
        scope.launch(Dispatchers.IO) {
            forwardUdp(key, packet)
        }
    }

    private fun forwardUdp(key: UdpKey, packet: PacketCodec.UdpPacket) {
        var socket = activeSockets[key]
        val isNew = socket == null
        if (socket == null) {
            val created = DatagramSocket()
            vpnService.protect(created)
            // Keep QUIC (UDP 443) sessions alive longer for HTTP/3 multiplexing
            created.soTimeout = if (key.dstPort == 443) 60_000 else 20_000
            val existing = activeSockets.putIfAbsent(key, created)
            if (existing != null) {
                created.close()
                socket = existing
            } else {
                socket = created
            }
        }

        try {
            val outPacket = DatagramPacket(
                packet.payload,
                packet.payload.size,
                packet.ip.dstAddress(),
                packet.dstPort
            )
            socket.send(outPacket)
        } catch (_: Exception) {
            activeSockets.remove(key)?.close()
            return
        }

        if (isNew) {
            scope.launch(Dispatchers.IO) {
                val recvBuf = ByteArray(2048)
                val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
                try {
                    while (!socket.isClosed) {
                        socket.receive(recvPacket)
                        val data = recvBuf.copyOfRange(0, recvPacket.length)
                        val tunPacket = PacketCodec.buildUdpPacket(
                            srcIp = key.dstIp.bytes,
                            srcPort = key.dstPort,
                            dstIp = key.srcIp.bytes,
                            dstPort = key.srcPort,
                            payload = data
                        )
                        writeToTun(tunPacket)
                    }
                } catch (_: SocketTimeoutException) {
                    // Idle timeout
                } catch (_: Exception) {
                    // Socket closed
                } finally {
                    activeSockets.remove(key)?.close()
                }
            }
        }
    }

    fun closeAll() {
        activeSockets.values.forEach { runCatching { it.close() } }
        activeSockets.clear()
    }
}
