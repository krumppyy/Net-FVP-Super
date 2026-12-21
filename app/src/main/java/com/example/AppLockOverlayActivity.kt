package com.example

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.addCallback
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.example.data.local.ThreatEventEntity
import com.example.data.model.FirewallPreferences
import com.example.data.model.ThreatSeverity
import com.example.ui.components.MultiModalVaultGate
import com.example.ui.theme.NetFvpSuperTheme
import com.example.vpn.AppLockGuardMonitor
import kotlinx.coroutines.launch

/**
 * Full-screen native lock guard launched whenever a locked app comes to foreground.
 * Hardened with FLAG_SECURE, filterTouchesWhenObscured, HIDE_OVERLAY_WINDOWS (API 31+),
 * and obscured touch rejection to prevent screenshots and overlay tapjacking.
 */
class AppLockOverlayActivity : ComponentActivity() {

    private var lastObscuredNoticeMs: Long = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Always prevent screenshots, recording, and non-system overlay hijacking on lock screen
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.decorView.filterTouchesWhenObscured = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { window.setHideOverlayWindows(true) }
        }

        val app = application as NetFvpApp
        val targetPkg = intent.getStringExtra(EXTRA_TARGET_PACKAGE).orEmpty()
        val targetAppName = intent.getStringExtra(EXTRA_TARGET_APP_NAME).orEmpty().ifBlank { targetPkg }

        // Pressing Back returns to Home screen so locked app cannot be bypassed
        onBackPressedDispatcher.addCallback(this) {
            val homeIntent = Intent(Intent.ACTION_MAIN).apply {
                addCategory(Intent.CATEGORY_HOME)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            runCatching { startActivity(homeIntent) }
            finish()
        }

        setContent {
            val prefs by app.preferencesRepository.preferencesFlow.collectAsStateWithLifecycle(
                initialValue = FirewallPreferences()
            )
            NetFvpSuperTheme(
                themeOption = prefs.theme,
                dynamicMaterialYou = prefs.dynamicMaterialYou
            ) {
                MultiModalVaultGate(
                    title = "APP LOCKED",
                    subtitle = "Unlock $targetAppName to continue",
                    prefs = prefs,
                    onVerifyPin = { pin ->
                        val ok = app.preferencesRepository.verifyPin(prefs, pin)
                        handleVerification(app, ok, targetPkg, targetAppName, prefs.vaultAutoRelockSeconds)
                        ok
                    },
                    onVerifyPattern = { pattern ->
                        val ok = app.preferencesRepository.verifyPattern(prefs, pattern)
                        handleVerification(app, ok, targetPkg, targetAppName, prefs.vaultAutoRelockSeconds)
                        ok
                    },
                    onBiometricSuccess = {
                        handleVerification(app, true, targetPkg, targetAppName, prefs.vaultAutoRelockSeconds)
                    }
                )
            }
        }
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        val fullyObscured = (ev.flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0
        val partiallyObscured = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            (ev.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
        if (fullyObscured || partiallyObscured) {
            val now = System.currentTimeMillis()
            if (now - lastObscuredNoticeMs > 3000L) {
                lastObscuredNoticeMs = now
                Toast.makeText(
                    this,
                    "Blocked suspicious overlay touch over App Lock",
                    Toast.LENGTH_SHORT
                ).show()
            }
            return false
        }
        return super.dispatchTouchEvent(ev)
    }

    private fun handleVerification(
        app: NetFvpApp,
        verified: Boolean,
        targetPkg: String,
        targetAppName: String,
        relockSeconds: Int
    ) {
        if (verified) {
            if (targetPkg.isNotBlank()) {
                AppLockGuardMonitor.markAppUnlocked(targetPkg, relockSeconds)
            }
            finish()
        } else {
            val triggeredLockout = AppLockGuardMonitor.recordFailedAttempt()
            if (triggeredLockout) {
                lifecycleScope.launch {
                    app.firewallRepository.recordThreat(
                        ThreatEventEntity(
                            title = "App Lock Intrusion Cooldown Triggered",
                            description = "5 consecutive failed unlock attempts on $targetAppName ($targetPkg). 30s lockout enforced.",
                            sourceInfo = targetPkg.ifBlank { packageName },
                            category = "VAULT_INTRUSION",
                            severity = ThreatSeverity.HIGH.name,
                            actionTaken = "30s Lockout Enforced"
                        )
                    )
                }
            }
        }
    }

    companion object {
        const val EXTRA_TARGET_PACKAGE = "extra_target_package"
        const val EXTRA_TARGET_APP_NAME = "extra_target_app_name"
    }
}
