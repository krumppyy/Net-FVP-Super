package com.example.isolation

import android.content.Context
import android.content.Intent
import android.os.Build
import com.example.data.model.IsolatedWebTab
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.security.MessageDigest
import java.util.UUID

data class IsolationSessionState(
    val isRunning: Boolean = false,
    val activePackages: Set<String> = emptySet(),
    val sessionStartedAtMs: Long = 0L,
    val lastLaunchedPackage: String = "",
    val leaksBlockedInSession: Long = 0L,
    val webTabs: List<IsolatedWebTab> = listOf(
        IsolatedWebTab(
            id = "default_ddg",
            title = "DuckDuckGo (Isolated)",
            url = "https://duckduckgo.com/"
        )
    ),
    val activeWebTabId: String = "default_ddg",
    val totalWebTrackersBlocked: Long = 0L
)

/**
 * Persistent in-memory + foreground-service anchored runtime for the App Isolation Box.
 * Switching apps, pressing Home, or locking the screen NEVER turns off or resets this session;
 * isolation remains continuously enforced until the user explicitly taps "Turn OFF & Clear Data".
 */
object IsolationBoxRuntime {

    private val _state = MutableStateFlow(IsolationSessionState())
    val state: StateFlow<IsolationSessionState> = _state.asStateFlow()

    fun isPackageActivelyIsolated(packageName: String): Boolean {
        val current = _state.value
        return current.isRunning && packageName in current.activePackages
    }

    /**
     * Authoritative check used across VPN routing and RuleEvaluator so isolated apps
     * NEVER slip outside the tunnel across restarts, rule reloads, or toggles.
     */
    fun isEffectivelyIsolated(
        packageName: String,
        isolatedPackages: Set<String>,
        sessionActive: Boolean
    ): Boolean {
        if (isPackageActivelyIsolated(packageName)) return true
        return packageName in isolatedPackages && (_state.value.isRunning || sessionActive)
    }

    /**
     * Real SHA-256 integrity fingerprint of the active Isolation Box policy snapshot.
     * Note: SHA-256 verifies rule/session integrity; live network encryption uses HTTPS/TLS (AES-256-GCM/ChaCha20) + DoH.
     */
    fun computePolicyIntegritySha256(
        isolatedPackages: Set<String>,
        blockBgAndLan: Boolean,
        stripAds: Boolean,
        blockCleartextQuicStun: Boolean,
        blockIpLocation: Boolean,
        airGap: Boolean,
        forceProxy: Boolean,
        wipeClipboard: Boolean
    ): String {
        val canonical = buildString {
            append(isolatedPackages.sorted().joinToString(","))
            append("|bg=").append(blockBgAndLan)
            append("|ads=").append(stripAds)
            append("|tls=").append(blockCleartextQuicStun)
            append("|ip=").append(blockIpLocation)
            append("|air=").append(airGap)
            append("|px=").append(forceProxy)
            append("|clip=").append(wipeClipboard)
        }
        return runCatching {
            MessageDigest.getInstance("SHA-256")
                .digest(canonical.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
                .uppercase()
        }.getOrDefault("")
    }

    private val TRACKING_QUERY_PARAMS = setOf(
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
        "utm_id", "fbclid", "gclid", "dclid", "yclid", "mc_eid", "msclkid",
        "_hsenc", "_hsmi", "igshid", "si", "ref_src", "mkt_tok"
    )

    private val BLOCKED_DOWNLOAD_EXTENSIONS = listOf(
        ".apk", ".xapk", ".apks", ".dex", ".so", ".jar", ".exe", ".msi", ".bat", ".sh"
    )

    fun upgradeHttpToHttps(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        if (!trimmed.startsWith("http://", ignoreCase = true)) return trimmed
        val afterScheme = trimmed.substring(7)
        val hostPart = afterScheme.substringBefore('/').substringBefore('?').substringBefore(':').lowercase()
        if (hostPart == "localhost" || hostPart.startsWith("127.") || hostPart.startsWith("10.") || hostPart.startsWith("192.168.")) {
            return trimmed
        }
        return "https://$afterScheme"
    }

    fun stripTrackingParams(rawUrl: String): String {
        val hashSplit = rawUrl.split('#', limit = 2)
        val baseAndQuery = hashSplit[0]
        val fragment = if (hashSplit.size > 1) "#${hashSplit[1]}" else ""
        val qIdx = baseAndQuery.indexOf('?')
        if (qIdx < 0) return rawUrl
        val base = baseAndQuery.substring(0, qIdx)
        val query = baseAndQuery.substring(qIdx + 1)
        val kept = query.split('&').filter { pair ->
            val key = pair.substringBefore('=').lowercase()
            key.isNotBlank() && key !in TRACKING_QUERY_PARAMS
        }
        return if (kept.isEmpty()) base + fragment else "$base?${kept.joinToString("&")}$fragment"
    }

    fun isBlockedDownloadUrl(rawUrl: String): Boolean {
        val pathOnly = rawUrl.substringBefore('?').substringBefore('#').lowercase()
        return BLOCKED_DOWNLOAD_EXTENSIONS.any { pathOnly.endsWith(it) }
    }

    internal fun setSessionForTesting(isRunning: Boolean, packages: Set<String>) {
        _state.update {
            it.copy(
                isRunning = isRunning,
                activePackages = packages
            )
        }
    }

    fun startOrUpdatePersistentSession(context: Context, packages: Set<String>) {
        val now = System.currentTimeMillis()
        _state.update { current ->
            current.copy(
                isRunning = true,
                activePackages = packages,
                sessionStartedAtMs = if (current.isRunning && current.sessionStartedAtMs > 0L) {
                    current.sessionStartedAtMs
                } else {
                    now
                }
            )
        }
        val intent = Intent(context, IsolationBoxService::class.java).apply {
            action = IsolationBoxService.ACTION_START_OR_UPDATE
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
    }

    internal fun markSessionStoppedLocally() {
        _state.update { current ->
            current.copy(
                isRunning = false,
                sessionStartedAtMs = 0L,
                lastLaunchedPackage = "",
                leaksBlockedInSession = 0L
            )
        }
    }

    fun stopAndSealSession(context: Context) {
        markSessionStoppedLocally()
        runCatching {
            context.stopService(Intent(context, IsolationBoxService::class.java))
        }
        runCatching {
            val nm = context.applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as? android.app.NotificationManager
            nm?.cancel(4108)
        }
    }

    fun syncStoredPackagesOnly(packages: Set<String>) {
        _state.update { it.copy(activePackages = packages) }
    }

    fun syncIsolatedPackages(context: Context, packages: Set<String>) {
        _state.update { it.copy(activePackages = packages) }
        if (_state.value.isRunning) {
            IsolationBoxService.refreshActiveNotificationThrottled(context, force = true)
        }
    }

    fun recordIsolatedLeakBlocked(context: Context? = null) {
        _state.update { it.copy(leaksBlockedInSession = it.leaksBlockedInSession + 1L) }
        if (context != null && _state.value.isRunning) {
            IsolationBoxService.refreshActiveNotificationThrottled(context, force = false)
        }
    }

    fun launchIsolatedNativeApp(context: Context, packageName: String, allIsolatedPackages: Set<String>): Boolean {
        val merged = allIsolatedPackages + packageName
        startOrUpdatePersistentSession(context, merged)
        _state.update { it.copy(lastLaunchedPackage = packageName) }
        val launchIntent = context.packageManager.getLaunchIntentForPackage(packageName) ?: return false
        launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_REORDER_TO_FRONT)
        return runCatching {
            context.startActivity(launchIntent)
            true
        }.getOrDefault(false)
    }

    // Persistent multi-tab Isolated Web Sandbox management (never cleared on app switch)
    fun openOrSelectWebTab(url: String, title: String = url) {
        val cleanUrl = normalizeUrl(url)
        val newTab = IsolatedWebTab(
            id = UUID.randomUUID().toString().take(8),
            title = title.ifBlank { cleanUrl },
            url = cleanUrl
        )
        _state.update { current ->
            current.copy(
                webTabs = (current.webTabs + newTab).takeLast(8),
                activeWebTabId = newTab.id
            )
        }
    }

    fun selectWebTab(tabId: String) {
        _state.update { current ->
            if (current.webTabs.any { it.id == tabId }) {
                current.copy(activeWebTabId = tabId)
            } else current
        }
    }

    fun updateWebTabMeta(tabId: String, url: String, title: String) {
        _state.update { current ->
            current.copy(
                webTabs = current.webTabs.map { tab ->
                    if (tab.id == tabId) {
                        tab.copy(
                            url = url,
                            title = title.ifBlank { url.removePrefix("https://").removePrefix("http://").take(26) }
                        )
                    } else tab
                }
            )
        }
    }

    fun recordWebTrackerBlocked(tabId: String) {
        _state.update { current ->
            current.copy(
                totalWebTrackersBlocked = current.totalWebTrackersBlocked + 1L,
                webTabs = current.webTabs.map { tab ->
                    if (tab.id == tabId) tab.copy(blockedTrackers = tab.blockedTrackers + 1) else tab
                }
            )
        }
    }

    fun closeWebTab(tabId: String) {
        _state.update { current ->
            val remaining = current.webTabs.filterNot { it.id == tabId }
            if (remaining.isEmpty()) {
                val fallback = IsolatedWebTab(
                    id = "default_ddg",
                    title = "DuckDuckGo (Isolated)",
                    url = "https://duckduckgo.com/"
                )
                current.copy(webTabs = listOf(fallback), activeWebTabId = fallback.id)
            } else {
                val nextActive = if (current.activeWebTabId == tabId) remaining.last().id else current.activeWebTabId
                current.copy(webTabs = remaining, activeWebTabId = nextActive)
            }
        }
    }

    fun resetWebSandboxTabs() {
        val fresh = IsolatedWebTab(
            id = "default_ddg",
            title = "DuckDuckGo (Isolated)",
            url = "https://duckduckgo.com/"
        )
        _state.update {
            it.copy(
                webTabs = listOf(fresh),
                activeWebTabId = fresh.id,
                totalWebTrackersBlocked = 0L
            )
        }
    }

    fun normalizeUrl(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isBlank()) return "https://duckduckgo.com/"
        val resolved = when {
            trimmed.startsWith("https://", ignoreCase = true) -> trimmed
            trimmed.startsWith("http://", ignoreCase = true) -> upgradeHttpToHttps(trimmed)
            trimmed.contains(".") && !trimmed.contains(" ") -> "https://$trimmed"
            else -> "https://duckduckgo.com/?q=${android.net.Uri.encode(trimmed)}"
        }
        return stripTrackingParams(resolved)
    }
}
