package com.dohfrag.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.dohfrag.app.data.ConfigRepository
import com.dohfrag.app.data.LogLevel
import com.dohfrag.app.data.VpnStateHolder
import com.dohfrag.app.data.VpnStatus
import com.dohfrag.app.ui.MainScreen
import com.dohfrag.app.ui.theme.DohFragTheme
import com.dohfrag.app.vpn.DohFragVpnService
import com.dohfrag.app.vpn.DohResolver
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    private lateinit var configRepository: ConfigRepository

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                startVpnService()
            } else {
                VpnStateHolder.log("用户取消了 VPN 授权", LogLevel.WARN)
            }
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {
            // Proceed regardless; VPN still works even if user declines notification
            requestVpnAndStart()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        configRepository = ConfigRepository.getInstance(this)
        handleAutoResumeIntent(intent)

        setContent {
            DohFragTheme {
                val config by configRepository.config.collectAsStateWithLifecycle()
                val status by VpnStateHolder.status.collectAsStateWithLifecycle()
                val stats by VpnStateHolder.stats.collectAsStateWithLifecycle()
                val logs by VpnStateHolder.logs.collectAsStateWithLifecycle()

                val scope = rememberCoroutineScope()
                var dohTestMessage by remember { mutableStateOf<String?>(null) }
                var isTestingDoh by remember { mutableStateOf(false) }

                MainScreen(
                    config = config,
                    status = status,
                    stats = stats,
                    logs = logs,
                    dohTestMessage = dohTestMessage,
                    isTestingDoh = isTestingDoh,
                    onToggleVpn = {
                        if (status == VpnStatus.DISCONNECTED) {
                            ensureNotificationAndStartVpn()
                        } else {
                            stopVpnService()
                        }
                    },
                    onUpdateConfig = { transform ->
                        configRepository.update(transform)
                    },
                    onUpdateCategory = { categoryId, transform ->
                        configRepository.updateCategory(categoryId, transform)
                    },
                    onTestDoh = {
                        if (isTestingDoh) return@MainScreen
                        isTestingDoh = true
                        dohTestMessage = null
                        val targetUrl = config.activeDohUrl
                        scope.launch {
                            val resolver = DohResolver(dohUrlProvider = { targetUrl })
                            val result = resolver.testConnectivity(targetUrl)
                            dohTestMessage = result.fold(
                                onSuccess = { ms ->
                                    VpnStateHolder.log("DoH 测试成功: $targetUrl (${ms}ms)", LogLevel.SUCCESS)
                                    "连通正常 (${ms}ms)"
                                },
                                onFailure = { err ->
                                    VpnStateHolder.log("DoH 测试失败: ${err.message}", LogLevel.ERROR)
                                    "失败: ${err.message}"
                                }
                            )
                            isTestingDoh = false
                        }
                    },
                    onClearLogs = { VpnStateHolder.clearLogs() }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleAutoResumeIntent(intent)
    }

    private fun handleAutoResumeIntent(intent: Intent?) {
        if (intent?.getBooleanExtra(EXTRA_AUTO_RESUME_VPN, false) == true) {
            intent.removeExtra(EXTRA_AUTO_RESUME_VPN)
            ensureNotificationAndStartVpn()
        }
    }

    private fun ensureNotificationAndStartVpn() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            requestVpnAndStart()
        }
    }

    private fun requestVpnAndStart() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, DohFragVpnService::class.java).apply {
            action = DohFragVpnService.ACTION_START
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, DohFragVpnService::class.java).apply {
            action = DohFragVpnService.ACTION_STOP
        }
        startService(intent)
    }

    companion object {
        const val EXTRA_AUTO_RESUME_VPN = "extra_auto_resume_vpn"
    }
}
