package com.dohfrag.app.data

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class ConfigRepository(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _config = MutableStateFlow(loadConfig())
    val config: StateFlow<AppConfig> = _config.asStateFlow()

    private fun loadConfig(): AppConfig {
        val presetName = prefs.getString(KEY_DOH_PRESET, DohPreset.CLOUDFLARE.name)
        val preset = DohPreset.entries.firstOrNull { it.name == presetName } ?: DohPreset.CLOUDFLARE

        val modeName = prefs.getString(KEY_ROUTING_MODE, FragmentRoutingMode.MATCHED_ONLY.name)
        val routingMode = FragmentRoutingMode.entries.firstOrNull { it.name == modeName }
            ?: FragmentRoutingMode.MATCHED_ONLY

        val categories = BuiltinDomainCategories.defaults().map { def ->
            val prefix = "cat_${def.id}_"
            def.copy(
                enabled = prefs.getBoolean("${prefix}enabled", def.enabled),
                profile = def.profile.copy(
                    fragmentSize = prefs.getInt("${prefix}size", def.profile.fragmentSize).coerceIn(1, 128),
                    fragmentDelayMs = prefs.getLong("${prefix}delay", def.profile.fragmentDelayMs).coerceIn(0L, 100L),
                    useTlsRecordSplit = prefs.getBoolean("${prefix}tls_rec_v2", def.profile.useTlsRecordSplit),
                    splitAtSni = prefs.getBoolean("${prefix}split_sni", def.profile.splitAtSni)
                )
            )
        }

        return AppConfig(
            dohPreset = preset,
            customDohUrl = prefs.getString(KEY_CUSTOM_DOH_URL, DohPreset.CLOUDFLARE.url)
                ?: DohPreset.CLOUDFLARE.url,
            splitChinaDoh = prefs.getBoolean(KEY_SPLIT_CHINA_DOH, true),
            fragmentEnabled = prefs.getBoolean(KEY_FRAGMENT_ENABLED, true),
            routingMode = routingMode,
            categories = categories,
            customDomains = prefs.getString(KEY_CUSTOM_DOMAINS, "") ?: "",
            fragmentSize = prefs.getInt(KEY_FRAGMENT_SIZE, 8).coerceIn(1, 128),
            fragmentDelayMs = prefs.getLong(KEY_FRAGMENT_DELAY_MS, 5L).coerceIn(0L, 100L),
            useTlsRecordSplit = prefs.getBoolean(KEY_USE_TLS_RECORD_SPLIT, true),
            fragmentTlsOnly = prefs.getBoolean(KEY_FRAGMENT_TLS_ONLY, true),
            blockQuic = prefs.getBoolean(KEY_BLOCK_QUIC, false),
            autoYieldVpn = prefs.getBoolean(KEY_AUTO_YIELD_VPN, true),
            targetPorts = prefs.getString(KEY_TARGET_PORTS, "443") ?: "443"
        )
    }

    fun update(transform: (AppConfig) -> AppConfig) {
        val updated = transform(_config.value)
        _config.value = updated
        val editor = prefs.edit()
            .putString(KEY_DOH_PRESET, updated.dohPreset.name)
            .putString(KEY_CUSTOM_DOH_URL, updated.customDohUrl)
            .putBoolean(KEY_SPLIT_CHINA_DOH, updated.splitChinaDoh)
            .putBoolean(KEY_FRAGMENT_ENABLED, updated.fragmentEnabled)
            .putString(KEY_ROUTING_MODE, updated.routingMode.name)
            .putString(KEY_CUSTOM_DOMAINS, updated.customDomains)
            .putInt(KEY_FRAGMENT_SIZE, updated.fragmentSize)
            .putLong(KEY_FRAGMENT_DELAY_MS, updated.fragmentDelayMs)
            .putBoolean(KEY_USE_TLS_RECORD_SPLIT, updated.useTlsRecordSplit)
            .putBoolean(KEY_FRAGMENT_TLS_ONLY, updated.fragmentTlsOnly)
            .putBoolean(KEY_BLOCK_QUIC, updated.blockQuic)
            .putBoolean(KEY_AUTO_YIELD_VPN, updated.autoYieldVpn)
            .putString(KEY_TARGET_PORTS, updated.targetPorts)

        updated.categories.forEach { cat ->
            val prefix = "cat_${cat.id}_"
            editor.putBoolean("${prefix}enabled", cat.enabled)
                .putInt("${prefix}size", cat.profile.fragmentSize)
                .putLong("${prefix}delay", cat.profile.fragmentDelayMs)
                .putBoolean("${prefix}tls_rec_v2", cat.profile.useTlsRecordSplit)
                .putBoolean("${prefix}split_sni", cat.profile.splitAtSni)
        }
        editor.apply()
    }

    fun updateCategory(categoryId: String, transform: (DomainCategoryRule) -> DomainCategoryRule) {
        update { cfg ->
            cfg.copy(
                categories = cfg.categories.map { cat ->
                    if (cat.id == categoryId) transform(cat) else cat
                }
            )
        }
    }

    companion object {
        private const val PREFS_NAME = "dohfrag_config"
        private const val KEY_DOH_PRESET = "doh_preset"
        private const val KEY_CUSTOM_DOH_URL = "custom_doh_url"
        private const val KEY_SPLIT_CHINA_DOH = "split_china_doh"
        private const val KEY_FRAGMENT_ENABLED = "fragment_enabled"
        private const val KEY_ROUTING_MODE = "routing_mode"
        private const val KEY_CUSTOM_DOMAINS = "custom_domains"
        private const val KEY_FRAGMENT_SIZE = "fragment_size"
        private const val KEY_FRAGMENT_DELAY_MS = "fragment_delay_ms"
        private const val KEY_USE_TLS_RECORD_SPLIT = "use_tls_record_split"
        private const val KEY_FRAGMENT_TLS_ONLY = "fragment_tls_only"
        private const val KEY_BLOCK_QUIC = "block_quic"
        private const val KEY_AUTO_YIELD_VPN = "auto_yield_vpn"
        private const val KEY_TARGET_PORTS = "target_ports"

        @Volatile
        private var instance: ConfigRepository? = null

        fun getInstance(context: Context): ConfigRepository {
            return instance ?: synchronized(this) {
                instance ?: ConfigRepository(context.applicationContext).also { instance = it }
            }
        }
    }
}
