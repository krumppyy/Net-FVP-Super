package com.example.isolation

import android.content.Context
import android.content.Intent
import android.os.Build
import com.example.data.model.IsolatedWebTab
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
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
 * isolation remains continuously enforced until the user explicitly taps "Stop & Seal Isolation".
 */
object IsolationBoxRuntime {

    private val _state = MutableStateFlow(IsolationSessionState())
    val state: StateFlow<IsolationSessionState> = _state.asStateFlow()

    fun isPackageActivelyIsolated(packageName: String): Boolean {
        val current = _state.value
        return current.isRunning && packageName in current.activePackages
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
        return when {
            trimmed.startsWith("https://", ignoreCase = true) ||
                trimmed.startsWith("http://", ignoreCase = true) -> trimmed
            trimmed.contains(".") && !trimmed.contains(" ") -> "https://$trimmed"
            else -> "https://duckduckgo.com/?q=${android.net.Uri.encode(trimmed)}"
        }
    }
}
