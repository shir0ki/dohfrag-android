package com.dohfrag.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.dohfrag.app.MainActivity
import com.dohfrag.app.R
import com.dohfrag.app.data.ConfigRepository
import com.dohfrag.app.data.LogLevel
import com.dohfrag.app.data.VpnStateHolder
import com.dohfrag.app.data.VpnStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException

class DohFragVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunnelScope: CoroutineScope? = null
    private var monitorScope: CoroutineScope? = null
    private var tcpManager: TcpSessionManager? = null
    private var udpManager: UdpSessionManager? = null
    private var dohResolver: DohResolver? = null
    private lateinit var configRepository: ConfigRepository
    private val tunWriteLock = Any()

    @Volatile private var userWantsConnected = false
    @Volatile private var isPausingForOtherVpn = false
    private var vpnMonitorCallback: ConnectivityManager.NetworkCallback? = null
    private var resumeCheckJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        configRepository = ConfigRepository.getInstance(this)
        monitorScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                userWantsConnected = false
                isPausingForOtherVpn = false
                stopOtherVpnMonitor()
                stopVpn(userInitiated = true)
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                userWantsConnected = true
                isPausingForOtherVpn = false
                stopOtherVpnMonitor()
                startVpn()
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startVpn() {
        if (vpnInterface != null) return

        VpnStateHolder.setStatus(VpnStatus.CONNECTING)
        val config = configRepository.config.value

        try {
            val builder = Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(1500)
                .addAddress("10.8.0.2", 24)
                .addDnsServer("10.8.0.1")
                .addRoute("0.0.0.0", 0)
                .addAddress("fd00:8::2", 64)
                .addDnsServer("fd00:8::1")
                .addRoute("::", 0)

            // Exclude this app so outbound sockets and OkHttp DoH requests never loop back into TUN
            runCatching { builder.addDisallowedApplication(packageName) }

            val tunFd = builder.establish()
            if (tunFd == null) {
                VpnStateHolder.log("无法建立 VPN 隧道（权限未授予）", LogLevel.ERROR)
                VpnStateHolder.setStatus(VpnStatus.DISCONNECTED)
                userWantsConnected = false
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }

            vpnInterface = tunFd
            startForegroundCompat(
                buildNotification(
                    title = getString(R.string.vpn_notification_title),
                    text = getString(R.string.vpn_notification_text),
                    autoStartOnTap = false
                )
            )

            val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            tunnelScope = scope

            if (!NativeCore.isLoaded) {
                VpnStateHolder.log("Rust 内核未加载，无法启动", LogLevel.ERROR)
                userWantsConnected = false
                stopVpn(userInitiated = true)
                return
            }

            val started = NativeCore.nativeStart(tunFd.fd, NativeCore.serializeConfig(config))
            if (!started) {
                VpnStateHolder.log("Rust 内核启动失败", LogLevel.ERROR)
                userWantsConnected = false
                stopVpn(userInitiated = true)
                return
            }

            // Push live config updates directly into Rust engine without restarting VPN
            scope.launch(Dispatchers.IO) {
                configRepository.config.collect { latest ->
                    if (vpnInterface != null) {
                        NativeCore.nativeUpdateConfig(NativeCore.serializeConfig(latest))
                    }
                }
            }

            VpnStateHolder.resetStats()
            VpnStateHolder.setStatus(VpnStatus.CONNECTED)
            VpnStateHolder.log(
                "服务已启动 | 统一 DoH: ${config.activeDohUrl}",
                LogLevel.SUCCESS
            )
        } catch (e: Exception) {
            VpnStateHolder.log("服务启动失败: ${e.message}", LogLevel.ERROR)
            userWantsConnected = false
            stopVpn(userInitiated = true)
        }
    }

    private fun runTunReadLoop(
        tunFd: ParcelFileDescriptor,
        tcp: TcpSessionManager,
        udp: UdpSessionManager
    ) {
        val input = FileInputStream(tunFd.fileDescriptor)
        val buffer = ByteArray(32767)
        try {
            while (tunnelScope?.isActive == true && vpnInterface != null) {
                val length = input.read(buffer)
                if (length <= 0) continue

                val ipHeader = PacketCodec.parseIpHeader(buffer, length) ?: continue
                when (ipHeader.protocol) {
                    PacketCodec.PROTO_UDP -> {
                        val udpPacket = PacketCodec.parseUdp(buffer, ipHeader) ?: continue
                        udp.handleUdpPacket(udpPacket)
                    }
                    PacketCodec.PROTO_TCP -> {
                        val tcpPacket = PacketCodec.parseTcp(buffer, ipHeader) ?: continue
                        tcp.handleTcpPacket(tcpPacket)
                    }
                }
            }
        } catch (_: IOException) {
            // Expected when VPN interface is closed
        } finally {
            if (!isPausingForOtherVpn) {
                stopVpn(userInitiated = !userWantsConnected)
            }
        }
    }

    private fun teardownTunnelOnly() {
        if (NativeCore.isLoaded) {
            NativeCore.nativeStop()
        }
        tcpManager?.closeAll()
        tcpManager = null
        udpManager?.closeAll()
        udpManager = null
        dohResolver?.clearCache()
        dohResolver = null
        tunnelScope?.cancel()
        tunnelScope = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
    }

    private fun stopVpn(userInitiated: Boolean) {
        val wasRunning = vpnInterface != null || VpnStateHolder.status.value != VpnStatus.DISCONNECTED
        teardownTunnelOnly()

        if (userInitiated) {
            stopOtherVpnMonitor()
            VpnStateHolder.setStatus(VpnStatus.DISCONNECTED)
            if (wasRunning) {
                VpnStateHolder.log("服务已关闭", LogLevel.INFO)
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        } else if (VpnStateHolder.status.value != VpnStatus.PAUSED_FOR_OTHER_VPN) {
            VpnStateHolder.setStatus(VpnStatus.DISCONNECTED)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onRevoke() {
        val shouldYield = userWantsConnected && configRepository.config.value.autoYieldVpn
        if (shouldYield) {
            pauseForOtherVpn()
        } else {
            VpnStateHolder.log("其他应用接管了 VPN，服务已停止", LogLevel.WARN)
            userWantsConnected = false
            stopVpn(userInitiated = true)
        }
        super.onRevoke()
    }

    private fun pauseForOtherVpn() {
        isPausingForOtherVpn = true
        teardownTunnelOnly()
        VpnStateHolder.setStatus(VpnStatus.PAUSED_FOR_OTHER_VPN)
        VpnStateHolder.log("检测到其他 VPN 接管，已自动避让（对方关闭后自动恢复）", LogLevel.WARN)

        startForegroundCompat(
            buildNotification(
                title = getString(R.string.vpn_notification_title),
                text = "已避让其他 VPN，对方关闭后将自动恢复",
                autoStartOnTap = false
            )
        )
        startOtherVpnMonitor()
    }

    private fun startOtherVpnMonitor() {
        stopOtherVpnMonitor()
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onLost(network: Network) {
                scheduleAutoResumeCheck()
            }
        }
        vpnMonitorCallback = callback

        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching { cm.registerNetworkCallback(request, callback) }

        // Fallback periodic check in case a ROM suppresses VPN onLost callbacks
        resumeCheckJob = monitorScope?.launch {
            delay(3_000L)
            while (isActive && isPausingForOtherVpn && userWantsConnected) {
                if (!hasOtherActiveVpn(cm)) {
                    attemptAutoResume()
                    if (!isPausingForOtherVpn) break
                }
                delay(4_000L)
            }
        }
    }

    private fun scheduleAutoResumeCheck() {
        monitorScope?.launch {
            // Brief debounce so switching nodes inside another VPN app doesn't cause oscillation
            delay(1_800L)
            if (!isPausingForOtherVpn || !userWantsConnected) return@launch
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return@launch
            if (!hasOtherActiveVpn(cm)) {
                attemptAutoResume()
            }
        }
    }

    @Synchronized
    private fun attemptAutoResume() {
        if (!isPausingForOtherVpn || !userWantsConnected) return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (cm != null && hasOtherActiveVpn(cm)) return

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent == null) {
            isPausingForOtherVpn = false
            stopOtherVpnMonitor()
            VpnStateHolder.log("其他 VPN 已关闭，正在自动恢复服务...", LogLevel.SUCCESS)
            startVpn()
        } else {
            // Some Android ROMs revoke persistent VPN consent when another VPN takes over.
            // Update notification so a single tap re-authorizes and starts immediately.
            updateNotification(
                buildNotification(
                    title = getString(R.string.vpn_notification_title),
                    text = "其他 VPN 已关闭，点击此处一键恢复",
                    autoStartOnTap = true
                )
            )
        }
    }

    private fun hasOtherActiveVpn(cm: ConnectivityManager): Boolean {
        return runCatching {
            cm.allNetworks.any { net ->
                val caps = cm.getNetworkCapabilities(net)
                caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            }
        }.getOrDefault(false)
    }

    private fun stopOtherVpnMonitor() {
        resumeCheckJob?.cancel()
        resumeCheckJob = null
        val cb = vpnMonitorCallback
        vpnMonitorCallback = null
        if (cb != null) {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
    }

    override fun onDestroy() {
        userWantsConnected = false
        isPausingForOtherVpn = false
        stopOtherVpnMonitor()
        teardownTunnelOnly()
        monitorScope?.cancel()
        monitorScope = null
        VpnStateHolder.setStatus(VpnStatus.DISCONNECTED)
        super.onDestroy()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(notification: Notification) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        manager?.notify(NOTIFICATION_ID, notification)
    }

    private fun buildNotification(
        title: String,
        text: String,
        autoStartOnTap: Boolean
    ): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            if (autoStartOnTap) {
                putExtra(MainActivity.EXTRA_AUTO_RESUME_VPN, true)
            }
        }
        val openAppIntent = PendingIntent.getActivity(
            this,
            if (autoStartOnTap) 2 else 0,
            openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, DohFragVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openAppIntent)
            .addAction(0, getString(R.string.vpn_notification_stop), stopIntent)
            .build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            )
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    companion object {
        const val ACTION_START = "com.dohfrag.app.ACTION_START"
        const val ACTION_STOP = "com.dohfrag.app.ACTION_STOP"
        private const val CHANNEL_ID = "dohfrag_vpn_channel"
        private const val NOTIFICATION_ID = 1001
    }
}
