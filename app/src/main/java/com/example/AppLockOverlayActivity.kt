package com.example

import android.content.Intent
import android.os.Bundle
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
 * Supports Fingerprint/Biometric, 3x3 Pattern, and PIN unlock with anti-brute-force logging.
 */
class AppLockOverlayActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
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
