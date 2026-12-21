package com.dohfrag.app.vpn

import com.dohfrag.app.data.AppConfig
import com.dohfrag.app.data.BuiltinDomainCategories
import com.dohfrag.app.data.FragmentRoutingMode
import com.dohfrag.app.data.LogLevel
import com.dohfrag.app.data.VpnStateHolder
import org.json.JSONArray
import org.json.JSONObject

object NativeCore {

    @Volatile
    var isLoaded: Boolean = false
        private set

    init {
        isLoaded = try {
            System.loadLibrary("dohfrag_core")
            true
        } catch (e: UnsatisfiedLinkError) {
            VpnStateHolder.log("原生 Rust 内核加载失败: ${e.message}", LogLevel.ERROR)
            false
        }
    }

    @JvmStatic external fun nativeStart(tunFd: Int, configJson: String): Boolean
    @JvmStatic external fun nativeUpdateConfig(configJson: String)
    @JvmStatic external fun nativeStop()

    @JvmStatic
    fun onNativeLog(level: Int, msg: String) {
        val mapped = when (level) {
            1 -> LogLevel.SUCCESS
            2 -> LogLevel.WARN
            3 -> LogLevel.ERROR
            else -> LogLevel.INFO
        }
        VpnStateHolder.log(msg, mapped)
    }

    @JvmStatic
    fun onNativeDohQuery() {
        VpnStateHolder.incrementDohQueries()
    }

    @JvmStatic
    fun onNativeFragment() {
        VpnStateHolder.incrementFragmentedConnections()
    }

    @JvmStatic
    fun onNativeActiveTcp(count: Int) {
        VpnStateHolder.setActiveTcpSessions(count)
    }

    fun serializeConfig(config: AppConfig): String {
        val root = JSONObject()
        root.put("dohUrl", config.activeDohUrl)
        root.put("fragmentEnabled", config.fragmentEnabled)
        root.put("globalMode", config.routingMode == FragmentRoutingMode.GLOBAL_WITH_OVERRIDES)
        root.put("fragmentTlsOnly", config.fragmentTlsOnly)
        root.put("blockQuic", config.blockQuic)

        val ports = JSONArray()
        config.parsedTargetPorts().forEach { ports.put(it) }
        root.put("targetPorts", ports)

        val customDomains = JSONArray()
        config.parsedCustomDomains().forEach { customDomains.put(it) }
        root.put("customDomains", customDomains)

        val bypassDomains = JSONArray()
        BuiltinDomainCategories.directBypassDomains.forEach { bypassDomains.put(it) }
        root.put("directBypassDomains", bypassDomains)

        val defaultProfile = JSONObject().apply {
            put("fragmentSize", config.defaultProfile.fragmentSize)
            put("fragmentDelayMs", config.defaultProfile.fragmentDelayMs)
            put("useTlsRecordSplit", config.defaultProfile.useTlsRecordSplit)
            put("splitAtSni", config.defaultProfile.splitAtSni)
        }
        root.put("defaultProfile", defaultProfile)

        val categories = JSONArray()
        config.categories.forEach { cat ->
            val catObj = JSONObject().apply {
                put("id", cat.id)
                put("name", cat.name)
                put("enabled", cat.enabled)
                val domArr = JSONArray()
                cat.domains.forEach { domArr.put(it) }
                put("domains", domArr)
                put(
                    "profile",
                    JSONObject().apply {
                        put("fragmentSize", cat.profile.fragmentSize)
                        put("fragmentDelayMs", cat.profile.fragmentDelayMs)
                        put("useTlsRecordSplit", cat.profile.useTlsRecordSplit)
                        put("splitAtSni", cat.profile.splitAtSni)
                    }
                )
            }
            categories.put(catObj)
        }
        root.put("categories", categories)

        return root.toString()
    }
}
