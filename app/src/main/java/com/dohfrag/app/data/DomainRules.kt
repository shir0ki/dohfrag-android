package com.dohfrag.app.data

enum class FragmentRoutingMode(val label: String) {
    MATCHED_ONLY("仅匹配分类域名"),
    GLOBAL_WITH_OVERRIDES("全局分片(分类特调)")
}

data class FragmentProfile(
    val fragmentSize: Int = 8,
    val fragmentDelayMs: Long = 5L,
    val useTlsRecordSplit: Boolean = false,
    val splitAtSni: Boolean = true
)

data class DomainCategoryRule(
    val id: String,
    val name: String,
    val subtitle: String,
    val domains: List<String>,
    val enabled: Boolean = true,
    val profile: FragmentProfile
) {
    fun matches(sni: String): Boolean = DomainMatcher.matchesAny(sni, domains)
}

object DomainMatcher {
    fun matchesAny(host: String, suffixes: List<String>): Boolean {
        val normalized = host.lowercase().trimEnd('.')
        return suffixes.any { suffix ->
            normalized == suffix || normalized.endsWith(".$suffix")
        }
    }
}

object BuiltinDomainCategories {

    /**
     * Never fragment these domains (even in Global mode):
     * Steam/Windows/Apple download CDNs, domestic high-traffic sites, and direct connectivity endpoints.
     */
    val directBypassDomains: List<String> = listOf(
        // Steam / Microsoft download CDNs (do NOT fragment so downloads stay full speed)
        "steamcontent.com", "steamserver.net",
        "windowsupdate.com", "delivery.mp.microsoft.com",
        "update.microsoft.com", "download.microsoft.com",
        "assets1.xboxlive.com", "assets2.xboxlive.com",
        "xvcf1.xboxlive.com", "xvcf2.xboxlive.com",
        // Apple CN CDN & iCloud
        "apple.com", "apple.com.cn", "aaplimg.com", "mzstatic.com",
        "itunes.com", "appstore.com", "cdn-apple.com", "apple-dns.net",
        "apple-dns.cn", "icloud.com.cn", "akadns.net", "akadns6.net",
        // Google CN direct / Android connectivity check
        "connectivitycheck.gstatic.com", "clients3.google.com",
        "dl.google.com", "gvt1.com", "gvt2.com", "gvt3.com",
        // Domestic high-traffic domains
        "cn", "qq.com", "weixin.com", "wechat.com", "gtimg.com", "myqcloud.com",
        "bilibili.com", "hdslb.com", "bilivideo.com",
        "douyin.com", "douyincdn.com", "bytedance.com", "byteimg.com", "toutiao.com",
        "taobao.com", "tmall.com", "alicdn.com", "alipay.com", "jd.com", "baidu.com",
        "pinduoduo.com", "mi.com", "xiaomi.com", "163.com", "netease.com", "kuaishou.com"
    )

    /**
     * Domains routed directly to domestic DoH (AliDNS / DNSPod) when China DoH split is enabled,
     * preventing overseas CDN resolution or REFUSED responses for Apple/domestic CDNs.
     */
    val chinaDohDomains: List<String> = directBypassDomains + listOf(
        "ks-cdn.com", "ksyuncdn.com", "alikunlun.com", "alikunlun.net",
        "kunlunca.com", "cdngslb.com", "wscdns.com", "lxdns.com", "alibabadns.com",
        "autonavi.com", "bdydns.com", "cdnhwc1.com", "cdnhwc2.com"
    )

    fun defaults(): List<DomainCategoryRule> = listOf(
        DomainCategoryRule(
            id = "github",
            name = "GitHub & 开发者",
            subtitle = "github.com, huggingface.co, hf.co, pypi.org, docker.io...",
            domains = listOf(
                "github.com",
                "github.io",
                "githubusercontent.com",
                "githubassets.com",
                "githubapp.com",
                "ghcr.io",
                "huggingface.co",
                "hf.co",
                "pypi.org",
                "pythonhosted.org",
                "npmjs.org",
                "docker.io",
                "docker.com",
                "claude.ai",
                "stackoverflow.com"
            ),
            enabled = true,
            profile = FragmentProfile(
                fragmentSize = 4,
                fragmentDelayMs = 5L,
                useTlsRecordSplit = false,
                splitAtSni = true
            )
        ),
        DomainCategoryRule(
            id = "steam",
            name = "Steam & 游戏（排除下载CDN）",
            subtitle = "steamcommunity.com, steampowered.com, steamstatic.com...",
            domains = listOf(
                "steamcommunity.com",
                "steampowered.com",
                "steamstatic.com",
                "steamgames.com",
                "steam-chat.com",
                "epicgames.com",
                "ea.com",
                "ubisoft.com"
            ),
            enabled = true,
            profile = FragmentProfile(
                fragmentSize = 3,
                fragmentDelayMs = 8L,
                useTlsRecordSplit = false,
                splitAtSni = true
            )
        ),
        DomainCategoryRule(
            id = "wiki",
            name = "维基百科全系（12域）",
            subtitle = "wikipedia.org, wikimedia.org, wiktionary.org, wikidata.org...",
            domains = listOf(
                "wikipedia.org",
                "wikimedia.org",
                "wiktionary.org",
                "wikibooks.org",
                "wikisource.org",
                "wikinews.org",
                "wikiquote.org",
                "wikiversity.org",
                "wikivoyage.org",
                "wikidata.org",
                "wikimediafoundation.org",
                "mediawiki.org"
            ),
            enabled = true,
            profile = FragmentProfile(
                fragmentSize = 4,
                fragmentDelayMs = 6L,
                useTlsRecordSplit = false,
                splitAtSni = true
            )
        ),
        DomainCategoryRule(
            id = "mixed_cdn",
            name = "非 CF 补盲 & 社区",
            subtitle = "reddit.com, twitch.tv, s.exhentai.org, status.discord.com...",
            domains = listOf(
                "reddit.com",
                "redd.it",
                "redditmedia.com",
                "redditstatic.com",
                "twitch.tv",
                "ttvnw.net",
                "s.exhentai.org",
                "ehgt.org",
                "hath.network",
                "status.discord.com",
                "support.discord.com",
                "blog.discord.com",
                "help.medium.com",
                "telegram.org",
                "archive.org"
            ),
            enabled = true,
            profile = FragmentProfile(
                fragmentSize = 4,
                fragmentDelayMs = 6L,
                useTlsRecordSplit = false,
                splitAtSni = true
            )
        ),
        DomainCategoryRule(
            id = "cf_community",
            name = "CF / 创意社区（无 ECH 回退）",
            subtitle = "pixiv.net, pximg.net, v2ex.com, linux.do, nodeseek.com...",
            domains = listOf(
                "pixiv.net",
                "pximg.net",
                "fanbox.cc",
                "v2ex.com",
                "linux.do",
                "nodeseek.com",
                "medium.com",
                "civitai.com",
                "rutracker.org",
                "ehwiki.org",
                "imgur.com",
                "vimeo.com",
                "patreon.com"
            ),
            enabled = true,
            profile = FragmentProfile(
                fragmentSize = 4,
                fragmentDelayMs = 8L,
                useTlsRecordSplit = false,
                splitAtSni = true
            )
        )
    )
}
