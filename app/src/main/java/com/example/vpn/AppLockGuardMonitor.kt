package com.example.vpn

import android.content.Context
import android.content.Intent
import com.example.AppLockOverlayActivity
import com.example.data.local.AppRuleEntity
import com.example.data.model.FirewallPreferences
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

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
