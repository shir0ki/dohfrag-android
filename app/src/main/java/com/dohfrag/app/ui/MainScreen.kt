package com.dohfrag.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.dohfrag.app.data.AppConfig
import com.dohfrag.app.data.DohPreset
import com.dohfrag.app.data.DomainCategoryRule
import com.dohfrag.app.data.FragmentRoutingMode
import com.dohfrag.app.data.LogEntry
import com.dohfrag.app.data.LogLevel
import com.dohfrag.app.data.RuntimeStats
import com.dohfrag.app.data.VpnStatus
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    config: AppConfig,
    status: VpnStatus,
    stats: RuntimeStats,
    logs: List<LogEntry>,
    dohTestMessage: String?,
    isTestingDoh: Boolean,
    onToggleVpn: () -> Unit,
    onUpdateConfig: ((AppConfig) -> AppConfig) -> Unit,
    onUpdateCategory: (String, (DomainCategoryRule) -> DomainCategoryRule) -> Unit,
    onTestDoh: () -> Unit,
    onClearLogs: () -> Unit
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "DohFrag",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Rust 双栈 DoH 与 SNI 分片代理",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            StatusHeroCard(
                status = status,
                stats = stats,
                onToggleVpn = onToggleVpn
            )

            DohConfigCard(
                config = config,
                dohTestMessage = dohTestMessage,
                isTestingDoh = isTestingDoh,
                onUpdateConfig = onUpdateConfig,
                onTestDoh = onTestDoh
            )

            FragmentConfigCard(
                config = config,
                onUpdateConfig = onUpdateConfig,
                onUpdateCategory = onUpdateCategory
            )

            LiveLogCard(
                logs = logs,
                onClearLogs = onClearLogs
            )

            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

@Composable
private fun StatusHeroCard(
    status: VpnStatus,
    stats: RuntimeStats,
    onToggleVpn: () -> Unit
) {
    val isConnected = status == VpnStatus.CONNECTED
    val isConnecting = status == VpnStatus.CONNECTING

    val buttonColor by animateColorAsState(
        targetValue = when (status) {
            VpnStatus.CONNECTED -> Color(0xFF1B8A5A)
            VpnStatus.CONNECTING -> Color(0xFFD9822B)
            VpnStatus.PAUSED_FOR_OTHER_VPN -> Color(0xFF8E6B23)
            VpnStatus.DISCONNECTED -> MaterialTheme.colorScheme.primary
        },
        label = "vpnButtonColor"
    )

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Button(
                onClick = onToggleVpn,
                enabled = !isConnecting,
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(containerColor = buttonColor),
                modifier = Modifier.size(92.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.PowerSettingsNew,
                    contentDescription = "开关 VPN",
                    modifier = Modifier.size(40.dp)
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            Text(
                text = when (status) {
                    VpnStatus.CONNECTED -> "已连接"
                    VpnStatus.CONNECTING -> "正在连接..."
                    VpnStatus.PAUSED_FOR_OTHER_VPN -> "已避让其他 VPN（待自动恢复）"
                    VpnStatus.DISCONNECTED -> "未连接（点击启动）"
                },
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = when (status) {
                    VpnStatus.CONNECTED -> Color(0xFF1B8A5A)
                    VpnStatus.PAUSED_FOR_OTHER_VPN -> Color(0xFFD9822B)
                    else -> MaterialTheme.colorScheme.onSurface
                }
            )

            Spacer(modifier = Modifier.height(16.dp))
            HorizontalDivider()
            Spacer(modifier = Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceEvenly
            ) {
                StatItem(label = "DoH 解析", value = stats.dohQueries.toString())
                StatItem(label = "分片连接", value = stats.fragmentedConnections.toString())
                StatItem(label = "活跃 TCP", value = stats.activeTcpSessions.toString())
            }
        }
    }
}

@Composable
private fun StatItem(label: String, value: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = value,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.primary
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DohConfigCard(
    config: AppConfig,
    dohTestMessage: String?,
    isTestingDoh: Boolean,
    onUpdateConfig: ((AppConfig) -> AppConfig) -> Unit,
    onTestDoh: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.Dns,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "DoH (DNS over HTTPS)",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                DohPreset.entries.forEach { preset ->
                    FilterChip(
                        selected = config.dohPreset == preset,
                        onClick = {
                            onUpdateConfig { current ->
                                current.copy(
                                    dohPreset = preset,
                                    customDohUrl = if (preset != DohPreset.CUSTOM) preset.url else current.customDohUrl
                                )
                            }
                        },
                        label = { Text(preset.label) }
                    )
                }
            }

            OutlinedTextField(
                value = if (config.dohPreset == DohPreset.CUSTOM) config.customDohUrl else config.activeDohUrl,
                onValueChange = { value ->
                    onUpdateConfig {
                        it.copy(dohPreset = DohPreset.CUSTOM, customDohUrl = value)
                    }
                },
                label = { Text("DoH 服务器 URL（所有 DNS 统一走此 DoH）") },
                placeholder = { Text("https://cloudflare-dns.com/dns-query") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                OutlinedButton(
                    onClick = onTestDoh,
                    enabled = !isTestingDoh
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Speed,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(if (isTestingDoh) "测试中..." else "测试 DoH")
                }

                if (!dohTestMessage.isNullOrBlank()) {
                    Text(
                        text = dohTestMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FragmentConfigCard(
    config: AppConfig,
    onUpdateConfig: ((AppConfig) -> AppConfig) -> Unit,
    onUpdateCategory: (String, (DomainCategoryRule) -> DomainCategoryRule) -> Unit
) {
    var expandedCategoryId by remember { mutableStateOf<String?>(null) }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Tune,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "域名分类与特调分片",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                Switch(
                    checked = config.fragmentEnabled,
                    onCheckedChange = { enabled ->
                        onUpdateConfig { it.copy(fragmentEnabled = enabled) }
                    }
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                FragmentRoutingMode.entries.forEach { mode ->
                    FilterChip(
                        selected = config.routingMode == mode,
                        enabled = config.fragmentEnabled,
                        onClick = {
                            onUpdateConfig { it.copy(routingMode = mode) }
                        },
                        label = { Text(mode.label) }
                    )
                }
            }

            Text(
                text = if (config.routingMode == FragmentRoutingMode.MATCHED_ONLY) {
                    "仅对下方已启用的半墙/特调分类与自定义域名分片，国内正常网站零延迟直连。"
                } else {
                    "命中分类时优先使用特调参数，其余 HTTPS 连接使用下方默认参数分片。"
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            // Domain Categories List
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                config.categories.forEach { category ->
                    CategoryRuleItem(
                        category = category,
                        parentEnabled = config.fragmentEnabled,
                        expanded = expandedCategoryId == category.id,
                        onToggleExpand = {
                            expandedCategoryId = if (expandedCategoryId == category.id) null else category.id
                        },
                        onUpdate = { transform ->
                            onUpdateCategory(category.id, transform)
                        }
                    )
                }
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

            OutlinedTextField(
                value = config.customDomains,
                onValueChange = { value ->
                    onUpdateConfig { it.copy(customDomains = value) }
                },
                label = { Text("自定义域名（逗号或换行分隔）") },
                placeholder = { Text("例如: github.blog, huggingface.co, example.org") },
                minLines = 1,
                maxLines = 3,
                enabled = config.fragmentEnabled,
                modifier = Modifier.fillMaxWidth()
            )

            // Default / Custom domain profile sliders
            Column {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("默认/自定义分片大小", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "${config.fragmentSize} B · ${config.fragmentDelayMs} ms",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                Slider(
                    value = config.fragmentSize.toFloat(),
                    onValueChange = { value ->
                        onUpdateConfig { it.copy(fragmentSize = value.roundToInt().coerceIn(2, 64)) }
                    },
                    valueRange = 2f..64f,
                    enabled = config.fragmentEnabled
                )
                Slider(
                    value = config.fragmentDelayMs.toFloat(),
                    onValueChange = { value ->
                        onUpdateConfig { it.copy(fragmentDelayMs = value.roundToInt().toLong().coerceIn(0L, 40L)) }
                    },
                    valueRange = 0f..40f,
                    enabled = config.fragmentEnabled
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("自动避让其他 VPN", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "其他软件接管 VPN 时自动暂停，对方关闭后自动恢复",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = config.autoYieldVpn,
                    onCheckedChange = { checked ->
                        onUpdateConfig { it.copy(autoYieldVpn = checked) }
                    }
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("屏蔽 QUIC (UDP 443)", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "使用支持 ECH / HTTP/3 的 DoH 时建议关闭；仅需强制浏览器走 TCP 分片时开启",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = config.blockQuic,
                    onCheckedChange = { checked ->
                        onUpdateConfig { it.copy(blockQuic = checked) }
                    }
                )
            }
        }
    }
}

@Composable
private fun CategoryRuleItem(
    category: DomainCategoryRule,
    parentEnabled: Boolean,
    expanded: Boolean,
    onToggleExpand: () -> Unit,
    onUpdate: ((DomainCategoryRule) -> DomainCategoryRule) -> Unit
) {
    val active = parentEnabled && category.enabled
    val modeLabel = if (category.profile.useTlsRecordSplit) "TLS Record" else "TCP"
    val sniLabel = if (category.profile.splitAtSni) "SNI切割" else "全包"

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onToggleExpand),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = category.name,
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = if (active) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = category.subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1
                    )
                    Text(
                        text = "特调: $modeLabel · ${category.profile.fragmentSize}B / ${category.profile.fragmentDelayMs}ms · $sniLabel",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                IconButton(onClick = onToggleExpand) {
                    Icon(
                        imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = "展开特调参数"
                    )
                }

                Switch(
                    checked = category.enabled,
                    enabled = parentEnabled,
                    onCheckedChange = { checked ->
                        onUpdate { it.copy(enabled = checked) }
                    }
                )
            }

            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    HorizontalDivider()
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("分片大小", style = MaterialTheme.typography.bodySmall)
                        Text(
                            "${category.profile.fragmentSize} Bytes",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Slider(
                        value = category.profile.fragmentSize.toFloat(),
                        onValueChange = { v ->
                            onUpdate {
                                it.copy(profile = it.profile.copy(fragmentSize = v.roundToInt().coerceIn(2, 64)))
                            }
                        },
                        valueRange = 2f..64f,
                        enabled = active
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("分片间隔延迟", style = MaterialTheme.typography.bodySmall)
                        Text(
                            "${category.profile.fragmentDelayMs} ms",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Slider(
                        value = category.profile.fragmentDelayMs.toFloat(),
                        onValueChange = { v ->
                            onUpdate {
                                it.copy(profile = it.profile.copy(fragmentDelayMs = v.roundToInt().toLong().coerceIn(0L, 40L)))
                            }
                        },
                        valueRange = 0f..40f,
                        enabled = active
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("TLS Record 层分片（推荐）", style = MaterialTheme.typography.bodySmall)
                        Switch(
                            checked = category.profile.useTlsRecordSplit,
                            enabled = active,
                            onCheckedChange = { checked ->
                                onUpdate {
                                    it.copy(profile = it.profile.copy(useTlsRecordSplit = checked))
                                }
                            }
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("SNI 精准切割", style = MaterialTheme.typography.bodySmall)
                        Switch(
                            checked = category.profile.splitAtSni,
                            enabled = active,
                            onCheckedChange = { checked ->
                                onUpdate {
                                    it.copy(profile = it.profile.copy(splitAtSni = checked))
                                }
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun LiveLogCard(
    logs: List<LogEntry>,
    onClearLogs: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Terminal,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "实时日志",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                IconButton(onClick = onClearLogs) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteOutline,
                        contentDescription = "清空日志"
                    )
                }
            }

            Spacer(modifier = Modifier.height(6.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 120.dp, max = 240.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(MaterialTheme.colorScheme.surfaceContainerHighest)
                    .padding(10.dp)
                    .verticalScroll(rememberScrollState())
            ) {
                if (logs.isEmpty()) {
                    Text(
                        text = "暂无日志，点击上方按钮启动服务...",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontFamily = FontFamily.Monospace
                    )
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        logs.asReversed().forEach { entry ->
                            val color = when (entry.level) {
                                LogLevel.SUCCESS -> Color(0xFF1B8A5A)
                                LogLevel.WARN -> Color(0xFFD9822B)
                                LogLevel.ERROR -> MaterialTheme.colorScheme.error
                                LogLevel.INFO -> MaterialTheme.colorScheme.onSurface
                            }
                            Text(
                                text = "[${entry.timestamp}] ${entry.message}",
                                fontSize = 11.sp,
                                lineHeight = 15.sp,
                                color = color,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
            }
        }
    }
}
