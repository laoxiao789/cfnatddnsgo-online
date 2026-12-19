package com.example.data.network

import android.content.Context
import com.example.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

enum class IpSource(val key: String, val label: String) {
    COMMUNITY("COMMUNITY", "社区内置"),
    OFFICIAL("OFFICIAL", "官方"),
    BGP_ALL("BGP_ALL", "BGP"),
    MERGED("MERGED", "合并");

    companion object {
        fun fromKey(key: String): IpSource {
            return entries.firstOrNull { it.key.equals(key, ignoreCase = true) } ?: MERGED
        }
    }
}

data class IpFetchResult(
    val cidrs: List<String>,
    val sourceLabel: String,
    val fromCache: Boolean
)

object CloudflareCidrs {

    private const val OFFICIAL_IPV4_URL = "https://www.cloudflare.com/ips-v4"
    private const val OFFICIAL_IPV6_URL = "https://www.cloudflare.com/ips-v6"
    private const val RIPESTAT_AS13335_URL =
        "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335"
    private const val CACHE_TTL_MS = 24L * 60L * 60L * 1000L

    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .build()

    val DEFAULT_IPV6_CIDRS = listOf(
        "2400:cb00:2048::/48",
        "2400:cb00:2049::/48",
        "2400:cb00:445::/48",
        "2400:cb00:497::/48",
        "2400:cb00:618::/48",
        "2400:cb00:bbd0::/48",
        "2606:4700:4700::/48",
        "2803:f800:50::/48",
        "2a06:98c1:3100::/48",
        "2a06:98c1:50::/48"
    )

    suspend fun fetchLocalIps(
        context: Context,
        isIpv6: Boolean,
        ipSourceKey: String = IpSource.MERGED.key,
        forceRefresh: Boolean = false
    ): List<String> = fetchIpsWithMeta(context, isIpv6, ipSourceKey, forceRefresh).cidrs

    suspend fun fetchIpsWithMeta(
        context: Context,
        isIpv6: Boolean,
        ipSourceKey: String = IpSource.MERGED.key,
        forceRefresh: Boolean = false
    ): IpFetchResult = withContext(Dispatchers.IO) {
        val source = IpSource.fromKey(ipSourceKey)
        val bundled = readBundledRawIps(context, isIpv6)

        if (source == IpSource.COMMUNITY) {
            val list = if (bundled.isNotEmpty()) bundled else fallbackDefaults(isIpv6)
            return@withContext IpFetchResult(list, source.label, fromCache = true)
        }

        val ver = if (isIpv6) "v6" else "v4"
        val cacheFile = File(context.filesDir, "online_${source.key.lowercase()}_$ver.txt")

        if (!forceRefresh && cacheFile.exists() &&
            (System.currentTimeMillis() - cacheFile.lastModified() < CACHE_TTL_MS)
        ) {
            val cached = readLinesFromFile(cacheFile, isIpv6)
            if (cached.isNotEmpty()) {
                return@withContext IpFetchResult(cached, source.label, fromCache = true)
            }
        }

        val fetched = when (source) {
            IpSource.OFFICIAL -> fetchOfficialOnly(isIpv6)
            IpSource.BGP_ALL -> fetchOfficialAndBgp(isIpv6)
            IpSource.MERGED -> {
                val merged = linkedSetOf<String>()
                merged.addAll(bundled)
                merged.addAll(fetchOfficialAndBgp(isIpv6))
                merged.toList()
            }
            IpSource.COMMUNITY -> bundled
        }

        if (fetched.isNotEmpty()) {
            try {
                cacheFile.writeText(fetched.joinToString("\n"))
            } catch (_: Exception) {
            }
            return@withContext IpFetchResult(fetched, source.label, fromCache = false)
        }

        if (cacheFile.exists()) {
            val stale = readLinesFromFile(cacheFile, isIpv6)
            if (stale.isNotEmpty()) {
                return@withContext IpFetchResult(stale, "${source.label}(旧缓存)", fromCache = true)
            }
        }

        if (bundled.isNotEmpty()) {
            return@withContext IpFetchResult(bundled, "社区内置(兜底)", fromCache = true)
        }

        return@withContext IpFetchResult(fallbackDefaults(isIpv6), "默认兜底", fromCache = true)
    }

    private fun fetchOfficialOnly(isIpv6: Boolean): List<String> {
        val result = linkedSetOf<String>()
        try {
            val url = if (isIpv6) OFFICIAL_IPV6_URL else OFFICIAL_IPV4_URL
            val request = Request.Builder()
                .url(url)
                .header("User-Agent", "cfnatddnsgo/1.0")
                .build()
            httpClient.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    response.body?.string().orEmpty().lineSequence().forEach { line ->
                        normalizeCidr(line, isIpv6)?.let { result.add(it) }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return result.toList()
    }

    private fun fetchOfficialAndBgp(isIpv6: Boolean): List<String> {
        val merged = linkedSetOf<String>()
        merged.addAll(fetchOfficialOnly(isIpv6))
        try {
            val request = Request.Builder()
                .url(RIPESTAT_AS13335_URL)
                .header("User-Agent", "cfnatddnsgo/1.0")
                .build()
            httpClient.newCall(request).execute().use { response ->
                if (response.isSuccessful) {
                    val body = response.body?.string().orEmpty()
                    val prefixes = JSONObject(body)
                        .optJSONObject("data")
                        ?.optJSONArray("prefixes")
                    if (prefixes != null) {
                        for (i in 0 until prefixes.length()) {
                            val prefix = prefixes.optJSONObject(i)?.optString("prefix").orEmpty()
                            normalizeCidr(prefix, isIpv6)?.let { merged.add(it) }
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return merged.toList()
    }

    private fun readLinesFromFile(file: File, isIpv6: Boolean): List<String> {
        return try {
            file.readLines().mapNotNull { normalizeCidr(it, isIpv6) }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun readBundledRawIps(context: Context, isIpv6: Boolean): List<String> {
        val ipList = mutableListOf<String>()
        val resourceId = if (isIpv6) R.raw.ips_v6 else R.raw.ips_v4
        try {
            context.resources.openRawResource(resourceId).use { inputStream ->
                BufferedReader(InputStreamReader(inputStream)).use { reader ->
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        normalizeCidr(line.orEmpty(), isIpv6)?.let { ipList.add(it) }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return ipList
    }

    private fun normalizeCidr(rawLine: String, isIpv6: Boolean): String? {
        val trimmed = rawLine.trim()
        if (trimmed.isEmpty() || trimmed.startsWith("#")) return null
        val matchesFamily = if (isIpv6) trimmed.contains(":") else (trimmed.contains(".") && !trimmed.contains(":"))
        if (!matchesFamily) return null
        return if (trimmed.contains("/")) trimmed else "$trimmed${if (isIpv6) "/48" else "/24"}"
    }

    private fun fallbackDefaults(isIpv6: Boolean): List<String> {
        return if (isIpv6) DEFAULT_IPV6_CIDRS else listOf("1.0.0.0/24")
    }
}
