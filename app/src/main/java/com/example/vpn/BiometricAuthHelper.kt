package com.example.vpn

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import androidx.core.content.ContextCompat

/**
 * Native Android framework Biometric / Fingerprint authentication helper (API 28+).
 * Zero Google Play Services or external dependencies required.
 */
object BiometricAuthHelper {

    fun isBiometricAvailable(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return false
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching {
                val bm = context.getSystemService(BiometricManager::class.java)
                val status = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    bm?.canAuthenticate(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG or
                            BiometricManager.Authenticators.BIOMETRIC_WEAK
                    )
                } else {
                    @Suppress("DEPRECATION")
                    bm?.canAuthenticate()
                }
                status == BiometricManager.BIOMETRIC_SUCCESS
            }.getOrDefault(false)
        } else {
            runCatching {
                context.packageManager.hasSystemFeature("android.hardware.fingerprint")
            }.getOrDefault(false)
        }
    }

    fun authenticate(
        context: Context,
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onFailureOrCancel: (String) -> Unit
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            onFailureOrCancel("Biometric authentication requires Android 9+")
            return
        }
        runCatching {
            val executor = ContextCompat.getMainExecutor(context)
            val cancellationSignal = CancellationSignal()
            val promptBuilder = BiometricPrompt.Builder(context)
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButton(
                    "Use PIN / Pattern",
                    executor
                ) { _, _ -> onFailureOrCancel("Switched to PIN / Pattern") }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                promptBuilder.setConfirmationRequired(false)
            }

            val prompt = promptBuilder.build()
            prompt.authenticate(
                cancellationSignal,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                        onSuccess()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        onFailureOrCancel(errString?.toString().orEmpty().ifBlank { "Authentication canceled" })
                    }

                    override fun onAuthenticationFailed() {
                        onFailureOrCancel("Fingerprint not recognized. Try again.")
                    }
                }
            )
        }.onFailure { err ->
            onFailureOrCancel(err.message ?: "Biometric prompt unavailable")
        }
    }
}
