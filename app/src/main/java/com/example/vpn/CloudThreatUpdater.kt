package com.example.vpn

import android.content.Context
import com.example.data.local.DnsBlocklistDao
import com.example.data.local.DnsBlocklistEntity
import com.example.data.model.AvCloudSyncResult
import com.example.data.model.BlocklistCategory
import com.example.data.model.CloudFeedStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import kotlin.coroutines.coroutineContext

/**
 * Functional Zero-Google Multi-Provider Cloud Threat Database Sync Engine.
 *
 * Replaces dead/retired URLhaus keyless exports with live, verified, zero-key open feeds:
 * 1. HaGeZi Threat Intelligence Feeds (jsDelivr CDN + GitHub mirror) — Malware/C2/Ransomware domains
 * 2. Phishing.Database (GitHub Active Domains) — Live verified phishing infrastructure
 * 3. OpenPhish Community Feed — Extracts hostnames directly from active phishing URLs
 * 4. Abuse.ch MalwareBazaar Recent SHA-256 Hashes — Real file hashes for APK & binary scanning
 */
object CloudThreatUpdater {

    private data class DomainFeedSpec(
        val name: String,
        val feedType: String,
        val urls: List<String>,
        val maxEntries: Int
    )

    private val DOMAIN_FEEDS = listOf(
        DomainFeedSpec(
            name = "HaGeZi TIF",
            feedType = "Malware & C2 Domains",
            urls = listOf(
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/tif.txt",
                "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.medium.txt"
            ),
            maxEntries = 2200
        ),
        DomainFeedSpec(
            name = "Phishing.Database",
            feedType = "Active Phishing Hosts",
            urls = listOf(
                "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"
            ),
            maxEntries = 1500
        ),
        DomainFeedSpec(
            name = "OpenPhish Community",
            feedType = "Live Phishing URLs",
            urls = listOf(
                "https://openphish.com/feed.txt"
            ),
            maxEntries = 600
        ),
        DomainFeedSpec(
            name = "StevenBlack Hosts",
            feedType = "Unified Malware/Adware",
            urls = listOf(
                "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
            ),
            maxEntries = 1200
        )
    )

    private const val MALWARE_BAZAAR_SHA256_URL = "https://bazaar.abuse.ch/export/txt/sha256/recent/"
    private const val SHA256_CACHE_FILENAME = "malwarebazaar_sha256_cache.txt"
    private const val MAX_RESPONSE_BYTES = 2 * 1024 * 1024
    private const val MAX_DOMAINS_PER_SYNC = 5000
    private const val MAX_HASHES_PER_SYNC = 2500

    private val hostRegex = Regex("""^(?!-)[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$""")
    private val sha256Regex = Regex("""^[a-f0-9]{64}$""")

    private val httpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(12, TimeUnit.SECONDS)
            .readTimeout(18, TimeUnit.SECONDS)
            .followRedirects(true)
            .followSslRedirects(true)
            .build()
    }

    suspend fun syncDailyThreatFeed(
        context: Context,
        blocklistDao: DnsBlocklistDao
    ): AvCloudSyncResult = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val parsedDomains = LinkedHashSet<String>(MAX_DOMAINS_PER_SYNC)
        val feedStatuses = mutableListOf<CloudFeedStatus>()
        var successfulFeeds = 0

        for (spec in DOMAIN_FEEDS) {
            if (parsedDomains.size >= MAX_DOMAINS_PER_SYNC) break
            var loadedForProvider = false
            var lastStatusNote = "Offline / Unreachable"

            for (url in spec.urls) {
                val (raw, statusDesc) = fetchFeedBounded(url)
                lastStatusNote = statusDesc
                if (raw != null) {
                    val budget = minOf(spec.maxEntries, MAX_DOMAINS_PER_SYNC - parsedDomains.size)
                    val extracted = parseHostFeedLines(raw, budget)
                    parsedDomains.addAll(extracted)
                    feedStatuses.add(
                        CloudFeedStatus(
                            providerName = spec.name,
                            feedType = spec.feedType,
                            ok = extracted.isNotEmpty(),
                            entriesLoaded = extracted.size,
                            detail = "$statusDesc · ${extracted.size} domains"
                        )
                    )
                    if (extracted.isNotEmpty()) {
                        successfulFeeds++
                        loadedForProvider = true
                    }
                    break
                }
            }
            if (!loadedForProvider) {
                feedStatuses.add(
                    CloudFeedStatus(
                        providerName = spec.name,
                        feedType = spec.feedType,
                        ok = false,
                        entriesLoaded = 0,
                        detail = lastStatusNote
                    )
                )
            }
        }

        // Abuse.ch MalwareBazaar export now requires an Auth-Key for many clients; skip cleanly on 401/403
        val (rawHashes, hashStatus) = fetchFeedBounded(MALWARE_BAZAAR_SHA256_URL)
        val parsedHashes = if (rawHashes != null) {
            parseSha256FeedLines(rawHashes, MAX_HASHES_PER_SYNC)
        } else {
            emptyList()
        }
        val hashAuthRequired = hashStatus == "HTTP 401" || hashStatus == "HTTP 403"
        val totalAttemptedFeeds = if (hashAuthRequired) DOMAIN_FEEDS.size else DOMAIN_FEEDS.size + 1
        if (parsedHashes.isNotEmpty()) {
            saveCachedSha256Set(context, parsedHashes)
            successfulFeeds++
            feedStatuses.add(
                CloudFeedStatus(
                    providerName = "Abuse.ch MalwareBazaar",
                    feedType = "Recent Malware SHA-256",
                    ok = true,
                    entriesLoaded = parsedHashes.size,
                    detail = "$hashStatus · ${parsedHashes.size} hashes"
                )
            )
        } else {
            feedStatuses.add(
                CloudFeedStatus(
                    providerName = "Abuse.ch MalwareBazaar",
                    feedType = "Recent Malware SHA-256",
                    ok = false,
                    entriesLoaded = 0,
                    detail = if (hashAuthRequired) {
                        "$hashStatus · Auth-Key required (skipped; keyless feeds active)"
                    } else {
                        hashStatus
                    }
                )
            )
        }

        val cachedHashCount = loadCachedSha256Set(context).size

        if (successfulFeeds == 0) {
            val existingDomains = runCatching { blocklistDao.countEnabledByCategory(BlocklistCategory.MALWARE.name) }
                .getOrDefault(0)
            val totalSigs = existingDomains + cachedHashCount
            return@withContext AvCloudSyncResult(
                syncedAtMs = now,
                addedDomains = 0,
                addedHashes = 0,
                totalCloudSignatures = totalSigs,
                success = false,
                summary = "All cloud feeds unreachable (device offline or blocked) — $totalSigs local signatures active.",
                feedStatuses = feedStatuses
            )
        }

        val entities = parsedDomains.map { domain ->
            DnsBlocklistEntity(
                domain = domain,
                category = BlocklistCategory.MALWARE.name,
                isEnabled = true
            )
        }
        entities.chunked(500).forEach { chunk ->
            blocklistDao.insertAll(chunk)
        }

        val totalMalwareDomains = runCatching { blocklistDao.countEnabledByCategory(BlocklistCategory.MALWARE.name) }
            .getOrDefault(entities.size)
        val totalSignatures = totalMalwareDomains + cachedHashCount

        AvCloudSyncResult(
            syncedAtMs = now,
            addedDomains = entities.size,
            addedHashes = parsedHashes.size,
            totalCloudSignatures = totalSignatures,
            success = true,
            summary = "Synced $successfulFeeds/$totalAttemptedFeeds keyless feeds: ${entities.size} malware domains + ${parsedHashes.size} SHA-256 hashes ($totalSignatures total).",
            feedStatuses = feedStatuses
        )
    }

    private suspend fun fetchFeedBounded(url: String): Pair<String?, String> {
        val req = Request.Builder()
            .url(url)
            .header("User-Agent", "NetFVPSuper/1.0")
            .get()
            .build()
        val call = httpClient.newCall(req)
        val completionHandle = coroutineContext[Job]?.invokeOnCompletion { call.cancel() }
        return try {
            runCatching {
                call.execute().use { resp ->
                    val code = resp.code
                    if (!resp.isSuccessful) return@use null to "HTTP $code"
                    val body = resp.body ?: return@use null to "Empty body"
                    val text = body.source().use { source ->
                        source.request(MAX_RESPONSE_BYTES.toLong())
                        val buf = source.buffer
                        val bytesToRead = minOf(buf.size, MAX_RESPONSE_BYTES.toLong())
                        buf.readUtf8(bytesToRead)
                    }
                    text to "HTTP $code OK"
                }
            }.getOrElse { err ->
                null to (err.javaClass.simpleName ?: "Network error")
            }
        } finally {
            completionHandle?.dispose()
        }
    }

    internal fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    internal fun isAuthRequiredStatus(status: String): Boolean =
        status == "HTTP 401" || status == "HTTP 403"

    /**
     * Parses hosts entries (`0.0.0.0 d`, `127.0.0.1 d`), Adblock rules (`||d^`), plain domain lists,
     * AND full URLs (`https://bad.site/payload.apk`) while stripping schemes/ports safely.
     */
    internal fun parseHostFeedLines(rawText: String, maxCount: Int = 5000): List<String> {
        if (rawText.isBlank() || maxCount <= 0) return emptyList()
        val results = ArrayList<String>(minOf(maxCount, 1024))
        val seen = HashSet<String>()
        rawText.lineSequence().forEach { rawLine ->
            if (results.size >= maxCount) return@forEach
            val line = rawLine.substringBefore('#').trim().lowercase()
            if (line.isBlank() || line.startsWith("!") || line.startsWith("[")) return@forEach

            var candidate = line
            if (candidate.startsWith("0.0.0.0 ") || candidate.startsWith("127.0.0.1 ") || candidate.startsWith("::1 ")) {
                candidate = candidate.substringAfter(' ').trim()
            } else if (candidate.startsWith("||") && candidate.contains('^')) {
                candidate = candidate.removePrefix("||").substringBefore('^').trim()
            }
            if (candidate.startsWith("https://")) {
                candidate = candidate.removePrefix("https://")
            } else if (candidate.startsWith("http://")) {
                candidate = candidate.removePrefix("http://")
            }
            candidate = candidate
                .substringBefore('/')
                .substringBefore('?')
                .substringBefore(':')
                .substringBefore(' ')
                .trimEnd('.')

            if (candidate.length in 4..128 &&
                candidate != "localhost" &&
                candidate != "localhost.localdomain" &&
                !candidate.endsWith(".local") &&
                hostRegex.matches(candidate) &&
                seen.add(candidate)
            ) {
                results.add(candidate)
            }
        }
        return results
    }

    /**
     * Parses 64-char SHA-256 lowercase malware digests (Abuse.ch MalwareBazaar text format).
     */
    internal fun parseSha256FeedLines(rawText: String, maxCount: Int = 2500): List<String> {
        if (rawText.isBlank() || maxCount <= 0) return emptyList()
        val hashes = ArrayList<String>(minOf(maxCount, 512))
        val seen = HashSet<String>()
        rawText.lineSequence().forEach { rawLine ->
            if (hashes.size >= maxCount) return@forEach
            val clean = rawLine.substringBefore('#').trim().lowercase()
            if (clean.length == 64 && sha256Regex.matches(clean) && seen.add(clean)) {
                hashes.add(clean)
            }
        }
        return hashes
    }

    private fun saveCachedSha256Set(context: Context, hashes: List<String>) {
        runCatching {
            val file = File(context.filesDir, SHA256_CACHE_FILENAME)
            val existing = if (file.exists()) file.readLines() else emptyList()
            val merged = LinkedHashSet<String>(hashes.size + existing.size)
            merged.addAll(hashes)
            merged.addAll(existing)
            file.writeText(merged.take(MAX_HASHES_PER_SYNC * 2).joinToString("\n"))
        }
    }

    fun loadCachedSha256Set(context: Context): Set<String> = runCatching {
        val file = File(context.filesDir, SHA256_CACHE_FILENAME)
        if (!file.exists()) return emptySet()
        file.readLines()
            .asSequence()
            .map { it.trim().lowercase() }
            .filter { sha256Regex.matches(it) }
            .toSet()
    }.getOrDefault(emptySet())
}
