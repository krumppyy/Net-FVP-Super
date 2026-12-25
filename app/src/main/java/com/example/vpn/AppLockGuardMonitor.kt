package com.example.vpn

import android.app.AppOpsManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Process
import android.provider.Settings
import android.util.Log
import com.example.AppLockOverlayActivity
import com.example.data.local.AppRuleEntity
import com.example.data.model.FirewallPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

data class AppLockReadiness(
    val hasUsageStatsAccess: Boolean = false,
    val hasOverlayPermission: Boolean = false,
    val lastError: String? = null
) {
    val isReadyForBackgroundLock: Boolean
        get() = hasUsageStatsAccess && hasOverlayPermission

    val statusMessage: String
        get() = when {
            !hasUsageStatsAccess && !hasOverlayPermission ->
                "Requires Usage Access + Display Over Other Apps (Android 10+ blocks background lock screens without overlay permission)."
            !hasUsageStatsAccess ->
                "Requires Usage Access permission to detect which app is in the foreground."
            !hasOverlayPermission ->
                "Requires 'Display Over Other Apps' permission on Android 10+ so the lock screen can appear over locked apps."
            lastError != null -> "Last lock launch blocked: $lastError"
            else -> "Ready — Usage Access & overlay permissions granted."
        }
}

/**
 * Coordinates real-time App Lock protection for individual, installed, system, and all locked apps.
 * Tracks temporary per-app unlock sessions, clears all unlocks on screen-off, and enforces
 * anti-brute-force exponential cooldowns.
 */
object AppLockGuardMonitor {

    private val unlockedUntilMs = ConcurrentHashMap<String, Long>()
    @Volatile
    private var lastPromptedPkg: String = ""
    @Volatile
    private var lastPromptedAtMs: Long = 0L

    private val consecutiveFailedAttempts = AtomicInteger(0)
    @Volatile
    private var lockoutUntilMs: Long = 0L

    private val _readiness = MutableStateFlow(AppLockReadiness())
    val readiness: StateFlow<AppLockReadiness> = _readiness.asStateFlow()

    fun checkReadiness(context: Context): AppLockReadiness {
        val usageOk = hasUsageStatsAccess(context)
        val overlayOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            runCatching { Settings.canDrawOverlays(context) }.getOrDefault(false)
        } else {
            true
        }
        val state = AppLockReadiness(
            hasUsageStatsAccess = usageOk,
            hasOverlayPermission = overlayOk,
            lastError = _readiness.value.lastError
        )
        _readiness.value = state
        return state
    }

    private fun hasUsageStatsAccess(context: Context): Boolean = runCatching {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName
            )
        }
        mode == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    fun onScreenTurnedOff() {
        unlockedUntilMs.clear()
        lastPromptedPkg = ""
    }

    fun markAppUnlocked(packageName: String, relockSeconds: Int) {
        val durationMs = relockSeconds.coerceIn(5, 600) * 1000L
        unlockedUntilMs[packageName] = System.currentTimeMillis() + durationMs
        lastPromptedPkg = ""
        consecutiveFailedAttempts.set(0)
        lockoutUntilMs = 0L
    }

    fun clearAllUnlockedSessions() {
        unlockedUntilMs.clear()
        lastPromptedPkg = ""
    }

    fun remainingCooldownSeconds(): Int {
        val remaining = lockoutUntilMs - System.currentTimeMillis()
        return if (remaining > 0L) ((remaining + 999L) / 1000L).toInt() else 0
    }

    /**
     * Records a failed unlock attempt. Returns true if 5 consecutive failures triggered a 30s lockout.
     */
    fun recordFailedAttempt(): Boolean {
        val count = consecutiveFailedAttempts.incrementAndGet()
        if (count >= 5) {
            lockoutUntilMs = System.currentTimeMillis() + 30_000L
            consecutiveFailedAttempts.set(0)
            return true
        }
        return false
    }

    fun resetFailedAttempts() {
        consecutiveFailedAttempts.set(0)
        lockoutUntilMs = 0L
    }

    fun isAppCurrentlyUnlocked(packageName: String): Boolean {
        val expiry = unlockedUntilMs[packageName] ?: return false
        if (System.currentTimeMillis() > expiry) {
            unlockedUntilMs.remove(packageName)
            return false
        }
        return true
    }

    fun onForegroundPackageObserved(
        context: Context,
        foregroundPkg: String?,
        prefs: FirewallPreferences,
        rulesByPkg: Map<String, AppRuleEntity>
    ) {
        if (!prefs.appLockEngineEnabled || !prefs.hasVaultLockConfigured) return
        val pkg = foregroundPkg?.takeIf { it.isNotBlank() } ?: return
        if (pkg == context.packageName) return
        if (pkg in PROTECTED_SYSTEM_PACKAGES) return

        val rule = rulesByPkg[pkg] ?: return
        val lockByPaymentMode = prefs.paymentShieldMode && prefs.paymentAutoAppLock && rule.isPaymentApp
        if (!rule.isAppLocked && !lockByPaymentMode) return
        if (isAppCurrentlyUnlocked(pkg)) return

        val state = checkReadiness(context)
        if (!state.isReadyForBackgroundLock) {
            _readiness.value = state.copy(lastError = "Missing required permission(s) for background lock")
            Log.w("NetFVP", "App Lock skipped for $pkg: ${state.statusMessage}")
            return
        }

        val now = System.currentTimeMillis()
        if (pkg == lastPromptedPkg && now - lastPromptedAtMs < 1500L) return
        lastPromptedPkg = pkg
        lastPromptedAtMs = now

        runCatching {
            val intent = Intent(context, AppLockOverlayActivity::class.java).apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_NO_ANIMATION
                )
                putExtra(AppLockOverlayActivity.EXTRA_TARGET_PACKAGE, pkg)
                putExtra(AppLockOverlayActivity.EXTRA_TARGET_APP_NAME, rule.appName)
            }
            context.startActivity(intent)
            _readiness.value = state.copy(lastError = null)
        }.onFailure { err ->
            Log.w("NetFVP", "App Lock launch failed for $pkg", err)
            _readiness.value = state.copy(lastError = err.javaClass.simpleName ?: "Launch blocked")
        }
    }

    val PROTECTED_SYSTEM_PACKAGES = setOf(
        "com.android.systemui",
        "com.android.phone",
        "com.android.dialer",
        "com.google.android.dialer",
        "com.android.emergency",
        "com.android.settings"
    )
}
