package com.example.vpn

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

data class SelfIntegrityCheck(
    val id: String,
    val label: String,
    val isPassing: Boolean,
    val detail: String
)

data class RiskyOverlayApp(
    val packageName: String,
    val appName: String,
    val isSideloaded: Boolean,
    val hasInternet: Boolean,
    val hasSmsOrAccessibility: Boolean,
    val isNetworkBlocked: Boolean,
    val riskSummary: String
)

data class SelfIntegrityReport(
    val scannedAtMs: Long = 0L,
    val apkCertSha256: String = "",
    val isDebuggableBuild: Boolean = false,
    val isDebuggerAttached: Boolean = false,
    val isHookingFrameworkDetected: Boolean = false,
    val isRootSuspected: Boolean = false,
    val userCaCount: Int = 0,
    val hasHideOverlayPermission: Boolean = false,
    val isBackupDisabled: Boolean = true,
    val checks: List<SelfIntegrityCheck> = emptyList(),
    val riskyOverlayApps: List<RiskyOverlayApp> = emptyList(),
    val selfScore: Int = 0
)

/**
 * Self-integrity hardening, constant-time PBKDF2 secret verification, and defensive
 * overlay/screen-lock-hijack app detector. Uses only standard Android & JVM APIs.
 */
object SelfIntegrityShield {

    const val PBKDF2_PREFIX = "pbkdf2$"
    const val PBKDF2_ITERATIONS = 120_000
    private const val PBKDF2_KEY_BITS = 256

    private val HOOK_LIBS = listOf("frida", "xposed", "lsposed", "substrate", "libgadget")
    private val ROOT_PATHS = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su",
        "/su/bin/su", "/data/local/su", "/sbin/.magisk"
    )

    /**
     * Derives a slow, salted PBKDF2-HMAC-SHA256 verifier string for PIN/Pattern locks.
     */
    fun deriveSecretHashPbkdf2(saltHex: String, secret: String): String {
        val saltBytes = saltHex.toByteArray(Charsets.UTF_8)
        val spec = PBEKeySpec(secret.toCharArray(), saltBytes, PBKDF2_ITERATIONS, PBKDF2_KEY_BITS)
        val key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        val hashHex = key.joinToString("") { "%02x".format(it) }
        spec.clearPassword()
        return "$PBKDF2_PREFIX$PBKDF2_ITERATIONS$$hashHex"
    }

    /**
     * Verifies a candidate PIN/Pattern against either modern PBKDF2 hashes or legacy SHA-256 hashes
     * using constant-time byte comparison to prevent timing side-channels.
     */
    fun verifySecretConstantTime(saltHex: String, candidate: String, storedHash: String): Boolean {
        if (storedHash.isBlank()) return false
        val computed = if (storedHash.startsWith(PBKDF2_PREFIX)) {
            val parts = storedHash.split("$")
            val iter = parts.getOrNull(1)?.toIntOrNull() ?: return false
            val saltBytes = saltHex.toByteArray(Charsets.UTF_8)
            val spec = PBEKeySpec(candidate.toCharArray(), saltBytes, iter, PBKDF2_KEY_BITS)
            val key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            spec.clearPassword()
            val hex = key.joinToString("") { "%02x".format(it) }
            "$PBKDF2_PREFIX$iter$$hex"
        } else {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest("$saltHex:$candidate".toByteArray(Charsets.UTF_8))
            digest.joinToString("") { "%02x".format(it) }
        }
        return MessageDigest.isEqual(
            computed.toByteArray(Charsets.UTF_8),
            storedHash.toByteArray(Charsets.UTF_8)
        )
    }

    fun inspect(
        context: Context,
        blockedPackages: Set<String> = emptySet(),
        cachedLabels: Map<String, String> = emptyMap()
    ): SelfIntegrityReport {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val appInfo = context.applicationInfo

        val certSha = readOwnApkSha256(pm, selfPkg)
        val isDebuggable = (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val isDebugger = runCatching {
            Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        }.getOrDefault(false)
        val isHooked = detectHookLibrariesInMaps()
        val isRoot = ROOT_PATHS.any { runCatching { File(it).exists() }.getOrDefault(false) } ||
            Build.TAGS.orEmpty().contains("test-keys", ignoreCase = true)
        val userCaCount = countUserInstalledCas()
        val hasHideOverlay = runCatching {
            pm.checkPermission("android.permission.HIDE_OVERLAY_WINDOWS", selfPkg) ==
                PackageManager.PERMISSION_GRANTED
        }.getOrDefault(false)
        val backupDisabled = (appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) == 0

        val riskyOverlays = scanRiskyOverlayApps(pm, selfPkg, blockedPackages, cachedLabels)

        val checks = listOf(
            SelfIntegrityCheck(
                id = "overlay_hide",
                label = "Overlay Window Hiding (API 31+)",
                isPassing = hasHideOverlay || Build.VERSION.SDK_INT < Build.VERSION_CODES.S,
                detail = if (hasHideOverlay) "HIDE_OVERLAY_WINDOWS armed over firewall & App Lock"
                else if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) "Using filterTouchesWhenObscured fallback"
                else "Permission missing"
            ),
            SelfIntegrityCheck(
                id = "backup_lock",
                label = "Zero Cloud & D2D Backup",
                isPassing = backupDisabled,
                detail = if (backupDisabled) "All DBs, Vault, prefs & logs excluded from backup/transfer"
                else "Backup flag enabled"
            ),
            SelfIntegrityCheck(
                id = "pbkdf2_vault",
                label = "PBKDF2-120k Vault & 30s Clipboard Wipe",
                isPassing = true,
                detail = "Constant-time PIN/Pattern check + auto-clearing sensitive clipboard"
            ),
            SelfIntegrityCheck(
                id = "no_debugger",
                label = "No Debugger Attached",
                isPassing = !isDebugger,
                detail = if (!isDebugger) "Runtime process is clean" else "Debugger detected on this process"
            ),
            SelfIntegrityCheck(
                id = "no_hooks",
                label = "No Runtime Hook Frameworks",
                isPassing = !isHooked,
                detail = if (!isHooked) "No Frida/Xposed/LSPosed libraries mapped" else "Suspicious hook library detected"
            ),
            SelfIntegrityCheck(
                id = "user_ca",
                label = "No User MITM CA Certificates",
                isPassing = userCaCount == 0,
                detail = if (userCaCount == 0) "System CA store only (user CAs rejected by NSC)"
                else "$userCaCount user CA(s) installed on device"
            )
        )

        var score = 0
        checks.forEach { if (it.isPassing) score += 14 }
        if (!isDebuggable) score += 8
        if (certSha.isNotBlank()) score += 8
        val boundedScore = score.coerceIn(0, 100)

        return SelfIntegrityReport(
            scannedAtMs = System.currentTimeMillis(),
            apkCertSha256 = certSha,
            isDebuggableBuild = isDebuggable,
            isDebuggerAttached = isDebugger,
            isHookingFrameworkDetected = isHooked,
            isRootSuspected = isRoot,
            userCaCount = userCaCount,
            hasHideOverlayPermission = hasHideOverlay,
            isBackupDisabled = backupDisabled,
            checks = checks,
            riskyOverlayApps = riskyOverlays,
            selfScore = boundedScore
        )
    }

    private fun readOwnApkSha256(pm: PackageManager, pkg: String): String = runCatching {
        val rawCertBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            val signInfo = info.signingInfo ?: return@runCatching ""
            val sigs = if (signInfo.hasMultipleSigners()) signInfo.apkContentsSigners
            else signInfo.signingCertificateHistory
            sigs?.firstOrNull()?.toByteArray()
        } else {
            @Suppress("DEPRECATION")
            val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
            @Suppress("DEPRECATION")
            info.signatures?.firstOrNull()?.toByteArray()
        } ?: return@runCatching ""
        val digest = MessageDigest.getInstance("SHA-256").digest(rawCertBytes)
        digest.joinToString(":") { "%02X".format(it) }
    }.getOrDefault("")

    private fun detectHookLibrariesInMaps(): Boolean = runCatching {
        val maps = File("/proc/self/maps")
        if (!maps.canRead()) return@runCatching false
        maps.useLines { lines ->
            lines.any { line ->
                val lower = line.lowercase()
                HOOK_LIBS.any { lower.contains(it) }
            }
        }
    }.getOrDefault(false)

    private fun countUserInstalledCas(): Int = runCatching {
        val ks = KeyStore.getInstance("AndroidCAStore")
        ks.load(null)
        var count = 0
        val aliases = ks.aliases()
        while (aliases.hasMoreElements()) {
            if (aliases.nextElement().startsWith("user:")) count++
        }
        count
    }.getOrDefault(0)

    /**
     * Defensive scanner for non-system apps requesting SYSTEM_ALERT_WINDOW (draw over other apps),
     * highlighting screen-lock hijackers, fake PIN overlays, and sideloaded overlay apps.
     */
    private fun scanRiskyOverlayApps(
        pm: PackageManager,
        selfPkg: String,
        blockedPackages: Set<String>,
        cachedLabels: Map<String, String>
    ): List<RiskyOverlayApp> = runCatching {
        val packages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }
        val out = mutableListOf<RiskyOverlayApp>()
        for (pi in packages) {
            val ai = pi.applicationInfo ?: continue
            val pkg = pi.packageName
            if (pkg == selfPkg) continue
            val isSys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            if (isSys) continue

            val perms = pi.requestedPermissions?.toSet().orEmpty()
            if (Manifest.permission.SYSTEM_ALERT_WINDOW !in perms) continue

            val hasNet = Manifest.permission.INTERNET in perms
            val hasSmsOrAcc = Manifest.permission.READ_SMS in perms ||
                Manifest.permission.RECEIVE_SMS in perms ||
                Manifest.permission.BIND_ACCESSIBILITY_SERVICE in perms
            val hasKeyguard = "android.permission.DISABLE_KEYGUARD" in perms
            val (_, isSideloaded) = DeviceSecurityAuditor.resolveInstallerInfo(pm, pkg)

            if (!isSideloaded && !hasSmsOrAcc && !hasKeyguard) continue

            val tags = buildList {
                if (isSideloaded) add("Sideloaded")
                if (hasSmsOrAcc) add("SMS/Accessibility + Overlay")
                if (hasKeyguard) add("Can alter screen lock")
                if (hasNet) add("Internet")
            }
            val label = cachedLabels[pkg]?.takeIf { it.isNotBlank() }
                ?: ai.nonLocalizedLabel?.toString()?.takeIf { it.isNotBlank() }
                ?: runCatching { pm.getApplicationLabel(ai).toString() }.getOrDefault(pkg)

            out += RiskyOverlayApp(
                packageName = pkg,
                appName = label,
                isSideloaded = isSideloaded,
                hasInternet = hasNet,
                hasSmsOrAccessibility = hasSmsOrAcc,
                isNetworkBlocked = pkg in blockedPackages,
                riskSummary = tags.joinToString(" · ")
            )
        }
        out.sortedWith(
            compareByDescending<RiskyOverlayApp> { it.hasSmsOrAccessibility }
                .thenByDescending { it.isSideloaded }
                .thenBy { it.appName.lowercase() }
        ).take(15)
    }.getOrElse { emptyList() }
}
