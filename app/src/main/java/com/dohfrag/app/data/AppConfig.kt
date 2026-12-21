package com.dohfrag.app.data

enum class DohPreset(val label: String, val url: String) {
    CLOUDFLARE("Cloudflare", "https://cloudflare-dns.com/dns-query"),
    GOOGLE("Google", "https://dns.google/dns-query"),
    QUAD9("Quad9", "https://dns.quad9.net/dns-query"),
    ALIDNS("AliDNS", "https://dns.alidns.com/dns-query"),
    DNSPOD("DNSPod", "https://doh.pub/dns-query"),
    CUSTOM("自定义", "")
}

data class MatchedFragmentRule(
    val categoryName: String,
    val profile: FragmentProfile
)

data class AppConfig(
    val dohPreset: DohPreset = DohPreset.CLOUDFLARE,
    val customDohUrl: String = "https://cloudflare-dns.com/dns-query",
    val splitChinaDoh: Boolean = true,
    val fragmentEnabled: Boolean = true,
    val routingMode: FragmentRoutingMode = FragmentRoutingMode.MATCHED_ONLY,
    val categories: List<DomainCategoryRule> = BuiltinDomainCategories.defaults(),
    val customDomains: String = "",
    val fragmentSize: Int = 8,
    val fragmentDelayMs: Long = 5L,
    val useTlsRecordSplit: Boolean = false,
    val fragmentTlsOnly: Boolean = true,
    val blockQuic: Boolean = false,
    val autoYieldVpn: Boolean = true,
    val targetPorts: String = "443"
) {
    val activeDohUrl: String
        get() = if (dohPreset == DohPreset.CUSTOM) {
            customDohUrl.trim().ifEmpty { DohPreset.CLOUDFLARE.url }
        } else {
            dohPreset.url
        }

    val defaultProfile: FragmentProfile
        get() = FragmentProfile(
            fragmentSize = fragmentSize,
            fragmentDelayMs = fragmentDelayMs,
            useTlsRecordSplit = useTlsRecordSplit,
            splitAtSni = true
        )

    fun parsedTargetPorts(): Set<Int> {
        return targetPorts.split(",", " ", ";")
            .mapNotNull { it.trim().toIntOrNull() }
            .filter { it in 1..65535 }
            .toSet()
            .ifEmpty { setOf(443) }
    }

    fun parsedCustomDomains(): List<String> {
        return customDomains.split(",", "\n", ";", " ")
            .map { it.trim().lowercase().trimStart('.').trimEnd('.') }
            .filter { it.contains('.') && it.length >= 3 }
            .distinct()
    }

    fun matchFragmentRule(sni: String?): MatchedFragmentRule? {
        if (!sni.isNullOrBlank()) {
            // Never fragment China/Steam/Apple download CDNs or domestic sites
            if (DomainMatcher.matchesAny(sni, BuiltinDomainCategories.directBypassDomains)) {
                return null
            }

            val matchedCategory = categories.firstOrNull { it.enabled && it.matches(sni) }
            if (matchedCategory != null) {
                return MatchedFragmentRule(matchedCategory.name, matchedCategory.profile)
            }

            val host = sni.lowercase().trimEnd('.')
            val customMatch = parsedCustomDomains().any { suffix ->
                host == suffix || host.endsWith(".$suffix")
            }
            if (customMatch) {
                return MatchedFragmentRule("自定义域名", defaultProfile)
            }
        }

        if (routingMode == FragmentRoutingMode.GLOBAL_WITH_OVERRIDES) {
            return MatchedFragmentRule("全局默认", defaultProfile)
        }
        return null
    }
}
