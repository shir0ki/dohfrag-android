package com.dohfrag.app.vpn

import android.net.VpnService
import com.dohfrag.app.data.AppConfig
import com.dohfrag.app.data.LogLevel
import com.dohfrag.app.data.VpnStateHolder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.random.Random

class TcpSessionManager(
    private val vpnService: VpnService,
    private val scope: CoroutineScope,
    private val configProvider: () -> AppConfig,
    private val writeToTun: (ByteArray) -> Unit
) {
    private data class SessionKey(
        val srcIp: PacketCodec.IpKey,
        val srcPort: Int,
        val dstIp: PacketCodec.IpKey,
        val dstPort: Int
    ) {
        val isIpv6: Boolean get() = dstIp.bytes.size == 16
    }

    private enum class TcpState {
        CONNECTING,
        ESTABLISHED,
        CLOSING,
        CLOSED
    }

    private inner class TcpSession(
        val key: SessionKey,
        clientIsn: Long
    ) {
        @Volatile var state: TcpState = TcpState.CONNECTING
        @Volatile var lastActivityMs: Long = System.currentTimeMillis()
        @Volatile var socket: Socket? = null

        // Sequence number of our virtual server side (sent as src=dstIp, dst=srcIp)
        @Volatile var serverSeq: Long = Random.nextLong(10_000L, 1_000_000_000L)
        // Last sequence number acknowledged by the Android client
        @Volatile var clientAck: Long = serverSeq
        // Next expected sequence number from the Android client
        @Volatile var clientNextSeq: Long = (clientIsn + 1L) and 0xFFFFFFFFL

        val firstPayloadProcessed = AtomicBoolean(false)
        val closed = AtomicBoolean(false)
        val outboundQueue = Channel<ByteArray>(capacity = 512)
        var writerJob: Job? = null
        var readerJob: Job? = null

        fun touch() {
            lastActivityMs = System.currentTimeMillis()
        }

        fun start() {
            scope.launch(Dispatchers.IO) {
                try {
                    // Plain Socket allows concurrent full-duplex read() + write() without NIO blockingLock deadlock.
                    // bind() allocates the native FD immediately so vpnService.protect(s) succeeds.
                    val s = Socket()
                    val bindAddr = if (key.isIpv6) {
                        InetAddress.getByName("::")
                    } else {
                        InetAddress.getByName("0.0.0.0")
                    }
                    s.bind(InetSocketAddress(bindAddr, 0))
                    vpnService.protect(s)
                    s.tcpNoDelay = true
                    s.soTimeout = 0
                    s.connect(
                        InetSocketAddress(InetAddress.getByAddress(key.dstIp.bytes), key.dstPort),
                        10_000
                    )
                    if (closed.get()) {
                        s.close()
                        return@launch
                    }
                    socket = s
                    state = TcpState.ESTABLISHED
                    touch()

                    // Send SYN + ACK back to TUN
                    sendTcp(
                        flags = PacketCodec.TCP_SYN or PacketCodec.TCP_ACK,
                        seq = serverSeq,
                        ack = clientNextSeq
                    )
                    serverSeq = (serverSeq + 1L) and 0xFFFFFFFFL
                    clientAck = serverSeq

                    startWriter(s)
                    startReader(s)
                } catch (_: Exception) {
                    sendRst()
                    close()
                }
            }
        }

        private fun startWriter(s: Socket) {
            writerJob = scope.launch(Dispatchers.IO) {
                try {
                    val out = s.getOutputStream()
                    for (payload in outboundQueue) {
                        if (closed.get() || s.isClosed) break
                        touch()
                        val isFirst = firstPayloadProcessed.compareAndSet(false, true)
                        if (isFirst) {
                            writeFirstPayloadWithOptionalFragmentation(out, payload)
                        } else {
                            out.write(payload)
                            out.flush()
                        }
                    }
                } catch (_: Exception) {
                    sendRst()
                    close()
                }
            }
        }

        private suspend fun writeFirstPayloadWithOptionalFragmentation(
            out: java.io.OutputStream,
            payload: ByteArray
        ) {
            val config = configProvider()
            val targetPorts = config.parsedTargetPorts()
            val isTargetPort = key.dstPort in targetPorts
            val isTlsHello = TlsFragmenter.isTlsClientHello(payload)

            val candidate = config.fragmentEnabled && isTargetPort && (
                !config.fragmentTlsOnly || isTlsHello
            )

            if (!candidate) {
                out.write(payload)
                out.flush()
                return
            }

            val sniInfo = if (isTlsHello) TlsFragmenter.findSni(payload) else null
            val matchedRule = config.matchFragmentRule(sniInfo?.hostname)
            if (matchedRule == null) {
                out.write(payload)
                out.flush()
                return
            }

            val profile = matchedRule.profile
            val chunks = TlsFragmenter.fragmentPayload(payload, profile, sniInfo)
            val targetLabel = sniInfo?.hostname ?: "${PacketCodec.ipBytesToString(key.dstIp.bytes)}:${key.dstPort}"
            val modeTag = if (profile.useTlsRecordSplit && isTlsHello) "TLS-Rec" else "TCP"

            VpnStateHolder.incrementFragmentedConnections()
            VpnStateHolder.log(
                "[${matchedRule.categoryName}] $modeTag 分片 $targetLabel (${chunks.size}片 · ${profile.fragmentSize}B/${profile.fragmentDelayMs}ms)",
                LogLevel.SUCCESS
            )

            for ((index, chunk) in chunks.withIndex()) {
                out.write(chunk)
                out.flush()
                if (profile.fragmentDelayMs > 0L && index < chunks.lastIndex) {
                    delay(profile.fragmentDelayMs)
                }
            }
        }

        private fun startReader(s: Socket) {
            readerJob = scope.launch(Dispatchers.IO) {
                // 1300B + 40B IPv6 + 20B TCP = 1360B <= TUN MTU 1400
                val buf = ByteArray(1300)
                try {
                    val input = s.getInputStream()
                    while (!closed.get() && !s.isClosed) {
                        // Simple unscaled TCP window pacing so large downloads don't overflow 64KB window
                        var waitCount = 0
                        while (!closed.get() && ((serverSeq - clientAck) and 0xFFFFFFFFL) > 48_000L && waitCount < 250) {
                            delay(2L)
                            waitCount++
                        }

                        val n = input.read(buf)
                        if (n == -1) {
                            if (state == TcpState.ESTABLISHED || state == TcpState.CLOSING) {
                                state = TcpState.CLOSING
                                sendTcp(
                                    flags = PacketCodec.TCP_FIN or PacketCodec.TCP_ACK,
                                    seq = serverSeq,
                                    ack = clientNextSeq
                                )
                                serverSeq = (serverSeq + 1L) and 0xFFFFFFFFL
                            }
                            break
                        }
                        if (n > 0) {
                            touch()
                            val chunk = buf.copyOfRange(0, n)
                            sendTcp(
                                flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
                                seq = serverSeq,
                                ack = clientNextSeq,
                                payload = chunk
                            )
                            serverSeq = (serverSeq + n.toLong()) and 0xFFFFFFFFL
                        }
                    }
                } catch (_: IOException) {
                    if (!closed.get()) {
                        sendRst()
                    }
                } finally {
                    close()
                }
            }
        }

        fun onClientPacket(packet: PacketCodec.TcpPacket) {
            touch()
            if (packet.isAck) {
                clientAck = packet.ackNum
            }
            if (packet.isRst) {
                close()
                return
            }

            if (packet.isSyn) {
                if (state == TcpState.ESTABLISHED) {
                    sendTcp(
                        flags = PacketCodec.TCP_SYN or PacketCodec.TCP_ACK,
                        seq = (serverSeq - 1L) and 0xFFFFFFFFL,
                        ack = clientNextSeq
                    )
                }
                return
            }

            if (packet.payload.isNotEmpty()) {
                val seqDiff = ((packet.seqNum - clientNextSeq) and 0xFFFFFFFFL)
                if (seqDiff == 0L) {
                    clientNextSeq = (clientNextSeq + packet.payload.size.toLong()) and 0xFFFFFFFFL
                    sendTcp(
                        flags = PacketCodec.TCP_ACK,
                        seq = serverSeq,
                        ack = clientNextSeq
                    )
                    outboundQueue.trySend(packet.payload)
                } else {
                    sendTcp(
                        flags = PacketCodec.TCP_ACK,
                        seq = serverSeq,
                        ack = clientNextSeq
                    )
                }
            }

            if (packet.isFin) {
                val expectedAfterFin = (packet.seqNum + packet.payload.size.toLong() + 1L) and 0xFFFFFFFFL
                clientNextSeq = expectedAfterFin
                sendTcp(
                    flags = PacketCodec.TCP_ACK,
                    seq = serverSeq,
                    ack = clientNextSeq
                )
                outboundQueue.close()
                runCatching { socket?.shutdownOutput() }
                if (state == TcpState.CLOSING) {
                    close()
                } else {
                    state = TcpState.CLOSING
                }
            }
        }

        private fun sendTcp(
            flags: Int,
            seq: Long,
            ack: Long,
            payload: ByteArray = ByteArray(0)
        ) {
            val response = PacketCodec.buildTcpPacket(
                srcIp = key.dstIp.bytes,
                srcPort = key.dstPort,
                dstIp = key.srcIp.bytes,
                dstPort = key.srcPort,
                seqNum = seq,
                ackNum = ack,
                flags = flags,
                windowSize = 65535,
                payload = payload
            )
            writeToTun(response)
        }

        fun sendRst() {
            sendTcp(
                flags = PacketCodec.TCP_RST or PacketCodec.TCP_ACK,
                seq = serverSeq,
                ack = clientNextSeq
            )
        }

        fun close() {
            if (!closed.compareAndSet(false, true)) return
            state = TcpState.CLOSED
            outboundQueue.close()
            writerJob?.cancel()
            readerJob?.cancel()
            runCatching { socket?.close() }
            sessions.remove(key)
            VpnStateHolder.setActiveTcpSessions(sessions.size)
        }
    }

    private val sessions = ConcurrentHashMap<SessionKey, TcpSession>()
    private var reaperJob: Job? = null

    init {
        startReaper()
    }

    private fun startReaper() {
        reaperJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                delay(15_000L)
                val now = System.currentTimeMillis()
                val stale = sessions.values.filter {
                    val timeout = if (it.state == TcpState.CLOSING) 10_000L else 90_000L
                    now - it.lastActivityMs > timeout
                }
                stale.forEach { it.close() }
            }
        }
    }

    fun handleTcpPacket(packet: PacketCodec.TcpPacket) {
        val key = SessionKey(packet.ip.srcKey(), packet.srcPort, packet.ip.dstKey(), packet.dstPort)
        val existing = sessions[key]

        if (existing != null) {
            existing.onClientPacket(packet)
            return
        }

        if (packet.isSyn && !packet.isAck) {
            val session = TcpSession(key, packet.seqNum)
            val prev = sessions.putIfAbsent(key, session)
            if (prev == null) {
                VpnStateHolder.setActiveTcpSessions(sessions.size)
                session.start()
            }
        } else if (!packet.isRst) {
            val rst = PacketCodec.buildTcpPacket(
                srcIp = packet.ip.dstIp,
                srcPort = packet.dstPort,
                dstIp = packet.ip.srcIp,
                dstPort = packet.srcPort,
                seqNum = packet.ackNum,
                ackNum = (packet.seqNum + packet.payload.size.toLong() + if (packet.isFin) 1L else 0L) and 0xFFFFFFFFL,
                flags = PacketCodec.TCP_RST or PacketCodec.TCP_ACK
            )
            writeToTun(rst)
        }
    }

    fun closeAll() {
        reaperJob?.cancel()
        sessions.values.toList().forEach { it.close() }
        sessions.clear()
        VpnStateHolder.setActiveTcpSessions(0)
    }
}
