package com.dohfrag.app.vpn

import com.dohfrag.app.data.BuiltinDomainCategories
import com.dohfrag.app.data.DomainMatcher
import com.dohfrag.app.data.LogLevel
import com.dohfrag.app.data.VpnStateHolder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

class DohResolver(
    private val dohUrlProvider: () -> String,
    private val splitChinaDohProvider: () -> Boolean = { false }
) {
    private data class CacheEntry(
        val responseBytes: ByteArray,
        val expiresAtMs: Long
    )

    private val cache = ConcurrentHashMap<String, CacheEntry>()

    /**
     * Built-in bootstrap IPs for popular DoH endpoints so resolving the DoH server's own domain
     * works reliably even if system DNS is intercepted.
     */
    private val bootstrapDns = object : Dns {
        private val knownHosts = mapOf(
            "cloudflare-dns.com" to listOf("1.1.1.1", "1.0.0.1"),
            "one.one.one.one" to listOf("1.1.1.1", "1.0.0.1"),
            "dns.google" to listOf("8.8.8.8", "8.8.4.4"),
            "dns.quad9.net" to listOf("9.9.9.9", "149.112.112.112"),
            "dns.alidns.com" to listOf("223.5.5.5", "223.6.6.6"),
            "doh.pub" to listOf("1.12.12.12", "120.53.53.53")
        )

        override fun lookup(hostname: String): List<InetAddress> {
            val ips = knownHosts[hostname.lowercase()]
            if (ips != null) {
                return ips.map { InetAddress.getByName(it) }
            }
            return Dns.SYSTEM.lookup(hostname)
        }
    }

    private val client: OkHttpClient = OkHttpClient.Builder()
        .dns(bootstrapDns)
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(6, TimeUnit.SECONDS)
        .writeTimeout(6, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        .build()

    private val dnsMediaType = "application/dns-message".toMediaType()

    suspend fun resolve(dnsQuery: ByteArray, recordStats: Boolean = true): ByteArray? =
        withContext(Dispatchers.IO) {
            if (dnsQuery.size < 12) return@withContext null

            val domain = DnsMessageParser.extractQueryDomain(dnsQuery) ?: "unknown"
            val cacheKey = DnsMessageParser.extractCacheKey(dnsQuery)
            val now = System.currentTimeMillis()

            if (cacheKey != null) {
                val cached = cache[cacheKey]
                if (cached != null && cached.expiresAtMs > now) {
                    val patched = cached.responseBytes.copyOf()
                    // Copy incoming transaction ID
                    patched[0] = dnsQuery[0]
                    patched[1] = dnsQuery[1]
                    if (recordStats) {
                        VpnStateHolder.incrementDohQueries()
                    }
                    return@withContext patched
                }
            }

            val useChinaDoh = splitChinaDohProvider() &&
                domain != "unknown" &&
                DomainMatcher.matchesAny(domain, BuiltinDomainCategories.chinaDohDomains)

            val primaryUrl = if (useChinaDoh) CHINA_DOH_PRIMARY else dohUrlProvider()
            val startMs = System.currentTimeMillis()
            val body = executeDohPost(primaryUrl, dnsQuery)
                ?: if (useChinaDoh) executeDohPost(CHINA_DOH_FALLBACK, dnsQuery) else null

            if (body == null) {
                VpnStateHolder.log("DoH 解析失败: $domain", LogLevel.WARN)
                return@withContext null
            }

            val elapsed = System.currentTimeMillis() - startMs
            if (cacheKey != null && body.size >= 12) {
                if (cache.size > 500) cache.clear()
                cache[cacheKey] = CacheEntry(body.copyOf(), now + 60_000L)
            }
            if (recordStats) {
                VpnStateHolder.incrementDohQueries()
                val tag = if (useChinaDoh) "DoH-CN" else "DoH"
                VpnStateHolder.log("$tag $domain (${elapsed}ms)", LogLevel.INFO)
            }
            body
        }

    private fun executeDohPost(url: String, dnsQuery: ByteArray): ByteArray? {
        return try {
            val request = Request.Builder()
                .url(url.trim())
                .header("Accept", "application/dns-message")
                .post(dnsQuery.toRequestBody(dnsMediaType))
                .build()
            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return null
                response.body?.bytes()
            }
        } catch (_: Exception) {
            null
        }
    }

    suspend fun testConnectivity(url: String): Result<Long> = withContext(Dispatchers.IO) {
        val startMs = System.currentTimeMillis()
        val query = DnsMessageParser.buildTestQuery("example.com")
        try {
            val request = Request.Builder()
                .url(url.trim())
                .header("Accept", "application/dns-message")
                .post(query.toRequestBody(dnsMediaType))
                .build()
            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    return@withContext Result.failure(IOException("HTTP ${response.code}"))
                }
                val bytes = response.body?.bytes()
                if (bytes == null || bytes.size < 12) {
                    return@withContext Result.failure(IOException("响应为空或格式无效"))
                }
                Result.success(System.currentTimeMillis() - startMs)
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun clearCache() {
        cache.clear()
    }

    companion object {
        private const val CHINA_DOH_PRIMARY = "https://dns.alidns.com/dns-query"
        private const val CHINA_DOH_FALLBACK = "https://doh.pub/dns-query"
    }
}
