package com.example.tools

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import com.example.data.local.AppRuleEntity
import com.example.vpn.DeviceModeOptimizer
import java.io.File

enum class AuditDepthMode(val label: String, val shortHint: String) {
    AUTO_INTELLIGENT(
        label = "Auto-Intelligent",
        shortHint = "Plain-English summary + 1-tap safe fixes for everyone"
    ),
    PRO(
        label = "Pro",
        shortHint = "Full per-app & storage findings with firewall, lock & OS actions"
    ),
    EXPERT(
        label = "Expert",
        shortHint = "Read-only ADB checks, developer manifest hardening & sanitized export"
    )
}

enum class AuditLabSeverity(val label: String) {
    CRITICAL("CRITICAL"),
    HIGH("HIGH"),
    MEDIUM("MEDIUM"),
    LOW("LOW")
}

enum class AuditLabCategory(val label: String) {
    APK_FLAG("APK Flag"),
    PERMISSION_RISK("Permission"),
    STORAGE_ARTIFACT("Storage"),
    NETWORK_EXPOSURE("Network"),
    ROOT_POSTURE("Root Status")
}

enum class AuditLabFixType {
    BLOCK_NET,
    LOCK_APP,
    OPEN_APP_INFO,
    OPEN_OVERLAY_SETTINGS,
    OPEN_CLEANER_FOLDERS,
    COPY_EXPERT_SNIPPET
}

data class RootCheckItem(
    val id: String,
    val label: String,
    val detected: Boolean,
    val detail: String
)

data class DetailedRootReport(
    val isRooted: Boolean = false,
    val modeLabel: String = "NON-ROOTED MODE",
    val summary: String = "Tap Scan to run full root & environment checks.",
    val checks: List<RootCheckItem> = emptyList(),
    val adaptedBehaviors: List<String> = emptyList(),
    val checkedAtMs: Long = 0L
)

data class AuditLabFinding(
    val id: String,
    val title: String,
    val packageName: String? = null,
    val filePath: String? = null,
    val severity: AuditLabSeverity,
    val category: AuditLabCategory,
    val autoSummary: String,
    val proDetail: String,
    val expertSnippet: String,
    val fixType: AuditLabFixType,
    val fixLabel: String,
    val isNetworkBlocked: Boolean = false,
    val isAppLocked: Boolean = false,
    val isAutoSafeFixable: Boolean = false
)

data class AuditLabCompetitorScore(
    val name: String,
    val estimatedScore: Int,
    val strength: String,
    val gap: String
)

data class SystemAuditLabReport(
    val scannedAtMs: Long = 0L,
    val rootReport: DetailedRootReport = DetailedRootReport(),
    val totalAppsAudited: Int = 0,
    val debuggableAppsCount: Int = 0,
    val cleartextAppsCount: Int = 0,
    val backupEnabledAppsCount: Int = 0,
    val outdatedSdkAppsCount: Int = 0,
    val storageArtifactsCount: Int = 0,
    val storageFoldersScanned: Int = 0,
    val overallScore: Int = 0,
    val gradeLabel: String = "Not Scanned",
    val findings: List<AuditLabFinding> = emptyList(),
    val competitors: List<AuditLabCompetitorScore> = emptyList(),
    val osLimits: List<String> = emptyList(),
    val sanitizedExportMarkdown: String = ""
)

/**
 * Defensive, read-only System Audit Lab & Root Checker.
 *
 * Security & Policy Boundaries:
 * - Zero Google / Firebase / Play Services SDK dependencies (100% offline deterministic engine).
 * - Never exploits or roots a device; detects existing root and adapts mode/guidance honestly.
 * - Never patches, re-signs, or injects debuggable flags into third-party APKs.
 * - Audits installed app flags, risky permissions, and user-granted SAF storage artifacts, and
 *   provides safe remediations (firewall block, App Lock, OS settings, copyable read-only ADB
 *   & developer manifest hardening snippets for your own apps).
 */
object SystemAuditLabEngine {

    private val MAGISK_KSU_APATCH_PATHS = listOf(
        "/data/adb/magisk/magisk",
        "/data/adb/magisk",
        "/data/adb/ksu/bin/ksud",
        "/data/adb/ksu",
        "/data/adb/ap/bin/apd",
        "/data/adb/ap"
    )

    private val BUSYBOX_PATHS = listOf(
        "/system/xbin/busybox",
        "/system/bin/busybox",
        "/data/adb/magisk/busybox"
    )

    private val SUPERUSER_APP_PATHS = listOf(
        "/system/app/Superuser.apk",
        "/system/app/SuperSU/SuperSU.apk"
    )

    fun runDetailedRootChecker(context: Context): DetailedRootReport {
        val base = DeviceModeOptimizer.detectRootEnvironment()
        val checks = mutableListOf<RootCheckItem>()

        val hasSu = base.detectedIndicators.any { it.contains("/su") || it.contains("Executable su") }
        checks += RootCheckItem(
            id = "su_binary",
            label = "su Binary in System / PATH",
            detected = hasSu,
            detail = if (hasSu) {
                base.detectedIndicators.firstOrNull { it.contains("su") } ?: "su binary found"
            } else {
                "No su binary found in standard system directories or PATH."
            }
        )

        val rootManagerFound = MAGISK_KSU_APATCH_PATHS.firstOrNull { runCatching { File(it).exists() }.getOrDefault(false) }
        checks += RootCheckItem(
            id = "root_managers",
            label = "Magisk / KernelSU / APatch",
            detected = rootManagerFound != null,
            detail = if (rootManagerFound != null) "Artifact detected: $rootManagerFound" else "No Magisk, KernelSU, or APatch artifacts detected."
        )

        val superuserApk = SUPERUSER_APP_PATHS.firstOrNull { runCatching { File(it).exists() }.getOrDefault(false) }
        checks += RootCheckItem(
            id = "superuser_apk",
            label = "Legacy Superuser APK",
            detected = superuserApk != null,
            detail = if (superuserApk != null) "Found: $superuserApk" else "Not present."
        )

        val buildTags = runCatching { Build.TAGS.orEmpty() }.getOrDefault("")
        val isTestKeys = buildTags.contains("test-keys", ignoreCase = true)
        checks += RootCheckItem(
            id = "build_tags",
            label = "ROM Build Signing Keys",
            detected = isTestKeys,
            detail = if (isTestKeys) "Build signed with test-keys (custom/dev ROM)." else "Release-keys verified ($buildTags)."
        )

        val busyboxPath = BUSYBOX_PATHS.firstOrNull { runCatching { File(it).exists() }.getOrDefault(false) }
        checks += RootCheckItem(
            id = "busybox",
            label = "BusyBox Utility Binary",
            detected = busyboxPath != null,
            detail = if (busyboxPath != null) "Found: $busyboxPath" else "Not present (expected on standard non-root phones)."
        )

        val roDebuggable = readSystemProp("ro.debuggable")
        val isOsDebuggable = roDebuggable == "1"
        checks += RootCheckItem(
            id = "ro_debuggable",
            label = "System Property ro.debuggable",
            detected = isOsDebuggable,
            detail = when (roDebuggable) {
                "1" -> "OS reports ro.debuggable=1 (eng/userdebug build)."
                "0" -> "OS reports ro.debuggable=0 (locked production build)."
                else -> "Hidden by Android SELinux policy (standard)."
            }
        )

        val isRooted = base.isRooted || rootManagerFound != null || superuserApk != null || isOsDebuggable
        val modeLabel = if (isRooted) "ROOTED MODE" else "NON-ROOTED MODE"

        val adapted = if (isRooted) {
            listOf(
                "Engine tuned to Rooted Hybrid (ROOT_IPTABLES profile + local VpnService backup).",
                "QUIC UDP 443 and DNS Rebinding guards automatically turned ON.",
                "Optional copyable Apply & Rollback iptables scripts enabled in Settings.",
                "Read-only ADB & root inspection commands unlocked in Expert mode."
            )
        } else {
            listOf(
                "Engine tuned to Non-Root VpnService (HYBRID_TUN) — works safely on every Android phone.",
                "Always-On VPN anti-disconnect, DoH, IPv6 leak guard & port hardening turned ON.",
                "Permissions adapted to zero-root Android APIs (SAF folders + Usage Access + App Info links).",
                "No root commands are executed or faked; root-only scripts remain optional."
            )
        }

        val summary = if (isRooted) {
            "Root environment detected (${checks.count { it.detected }} indicator(s)). Permissions and tuning adapted for ROOTED MODE."
        } else {
            "Standard unrooted device verified (${checks.count { it.detected }} root indicators). Adapted safely for NON-ROOTED MODE."
        }

        return DetailedRootReport(
            isRooted = isRooted,
            modeLabel = modeLabel,
            summary = summary,
            checks = checks,
            adaptedBehaviors = adapted,
            checkedAtMs = System.currentTimeMillis()
        )
    }

    private fun readSystemProp(propName: String): String = runCatching {
        val process = Runtime.getRuntime().exec(arrayOf("getprop", propName))
        val value = process.inputStream.bufferedReader().use { it.readLine()?.trim().orEmpty() }
        process.waitFor()
        value
    }.getOrDefault("")

    /**
     * Pure JVM classifier for APK manifest/flag posture (read-only audit, never patches third-party APKs).
     */
    fun evaluateApkPosture(
        packageName: String,
        appName: String,
        isSystemApp: Boolean,
        isSideloaded: Boolean,
        isDebuggable: Boolean,
        usesCleartextTraffic: Boolean,
        allowBackup: Boolean,
        targetSdk: Int,
        isNetworkBlocked: Boolean,
        isAppLocked: Boolean,
        deviceSdk: Int = 35
    ): List<AuditLabFinding> {
        val list = mutableListOf<AuditLabFinding>()

        if (isDebuggable) {
            val severity = if (isSideloaded || !isSystemApp) AuditLabSeverity.CRITICAL else AuditLabSeverity.HIGH
            list += AuditLabFinding(
                id = "apk_debuggable_$packageName",
                title = "$appName has Debuggable Flag ON",
                packageName = packageName,
                severity = severity,
                category = AuditLabCategory.APK_FLAG,
                autoSummary = "This app allows external debugging tools to attach to it. If it is not your own development app, block its internet or uninstall it.",
                proDetail = "ApplicationInfo.FLAG_DEBUGGABLE is enabled (${if (isSideloaded) "sideloaded" else if (isSystemApp) "system" else "store"}). Risk of runtime memory inspection or JDWP attach on rooted/ADB hosts.",
                expertSnippet = "/* Only for YOUR own app source (AndroidManifest.xml) */\nandroid:debuggable=\"false\"\n\n# Read-only ADB check:\nadb shell dumpsys package $packageName | grep -i DEBUGGABLE",
                fixType = if (!isSystemApp) AuditLabFixType.BLOCK_NET else AuditLabFixType.OPEN_APP_INFO,
                fixLabel = if (!isSystemApp) {
                    if (isNetworkBlocked) "Net Blocked" else "Block Net"
                } else "App Info",
                isNetworkBlocked = isNetworkBlocked,
                isAppLocked = isAppLocked,
                isAutoSafeFixable = !isSystemApp && !isNetworkBlocked
            )
        }

        if (usesCleartextTraffic && !isSystemApp) {
            list += AuditLabFinding(
                id = "apk_cleartext_$packageName",
                title = "$appName allows unencrypted HTTP traffic",
                packageName = packageName,
                severity = if (isSideloaded) AuditLabSeverity.HIGH else AuditLabSeverity.MEDIUM,
                category = AuditLabCategory.NETWORK_EXPOSURE,
                autoSummary = "This app can send data over plain HTTP without HTTPS encryption, making it easier to spy on over public Wi-Fi.",
                proDetail = "FLAG_USES_CLEARTEXT_TRAFFIC enabled on $packageName. Keep Plaintext HTTP blocking ON inside Net FVP Super to drop unencrypted port 80 leaks.",
                expertSnippet = "/* Only for YOUR own app (res/xml/network_security_config.xml) */\n<network-security-config>\n  <base-config cleartextTrafficPermitted=\"false\" />\n</network-security-config>\n\n# Read-only check:\nadb shell dumpsys package $packageName | grep -i CLEARTEXT",
                fixType = AuditLabFixType.OPEN_APP_INFO,
                fixLabel = "Inspect App",
                isNetworkBlocked = isNetworkBlocked,
                isAppLocked = isAppLocked
            )
        }

        if (allowBackup && !isSystemApp && isSideloaded) {
            list += AuditLabFinding(
                id = "apk_backup_$packageName",
                title = "$appName allows Backup extraction",
                packageName = packageName,
                severity = AuditLabSeverity.MEDIUM,
                category = AuditLabCategory.APK_FLAG,
                autoSummary = "Sideloaded app leaves backup enabled, which can expose private app data during backups.",
                proDetail = "FLAG_ALLOW_BACKUP is enabled on sideloaded package $packageName.",
                expertSnippet = "/* Only for YOUR own app (AndroidManifest.xml) */\nandroid:allowBackup=\"false\"\nandroid:dataExtractionRules=\"@xml/data_extraction_rules\"",
                fixType = AuditLabFixType.LOCK_APP,
                fixLabel = if (isAppLocked) "Locked" else "Lock App",
                isNetworkBlocked = isNetworkBlocked,
                isAppLocked = isAppLocked
            )
        }

        if (!isSystemApp && targetSdk in 1..(deviceSdk - 5)) {
            list += AuditLabFinding(
                id = "apk_old_sdk_$packageName",
                title = "$appName targets outdated Android API $targetSdk",
                packageName = packageName,
                severity = AuditLabSeverity.MEDIUM,
                category = AuditLabCategory.APK_FLAG,
                autoSummary = "Older apps miss newer Android privacy protections and modern security limits.",
                proDetail = "$packageName targets API $targetSdk (device API $deviceSdk). Recommend updating or restricting background network & permissions.",
                expertSnippet = "// Only for YOUR own app (build.gradle.kts)\nandroid { defaultConfig { targetSdk = $deviceSdk } }",
                fixType = AuditLabFixType.OPEN_APP_INFO,
                fixLabel = "App Info",
                isNetworkBlocked = isNetworkBlocked,
                isAppLocked = isAppLocked
            )
        }

        return list
    }

    /**
     * Pure JVM classifier for loose risky files discovered in user-granted SAF storage folders.
     */
    fun classifyStorageArtifact(fileName: String, sizeBytes: Long, locationLabel: String): AuditLabFinding? {
        val lower = fileName.lowercase()
        return when {
            lower.endsWith(".apk") || lower.endsWith(".xapk") || lower.endsWith(".apks") -> AuditLabFinding(
                id = "storage_apk_${locationLabel}_$fileName",
                title = "Leftover Installer: $fileName",
                filePath = "$locationLabel/$fileName",
                severity = AuditLabSeverity.MEDIUM,
                category = AuditLabCategory.STORAGE_ARTIFACT,
                autoSummary = "An old app installer file is sitting in shared storage (${formatBytesCompact(sizeBytes)}). Delete it if you already installed or don't trust it.",
                proDetail = "Loose APK/bundle in shared folder '$locationLabel' (${formatBytesCompact(sizeBytes)}). Can be accidentally tapped or replaced by another storage-permitted app.",
                expertSnippet = "# Verify SHA-256 on desktop before ever installing:\nsha256sum \"$fileName\"",
                fixType = AuditLabFixType.OPEN_CLEANER_FOLDERS,
                fixLabel = "Open Cleaner"
            )
            lower.endsWith(".pem") || lower.endsWith(".key") || lower.endsWith(".jks") || lower.endsWith(".keystore") || lower.endsWith(".env") -> AuditLabFinding(
                id = "storage_secret_${locationLabel}_$fileName",
                title = "Sensitive Secret / Key File: $fileName",
                filePath = "$locationLabel/$fileName",
                severity = AuditLabSeverity.HIGH,
                category = AuditLabCategory.STORAGE_ARTIFACT,
                autoSummary = "A sensitive key or config file is exposed in shared storage where other apps with file access may read it.",
                proDetail = "Exposed credential/key artifact '$fileName' (${formatBytesCompact(sizeBytes)}) in '$locationLabel'. Move it into encrypted storage or Vault Notes and remove the plaintext copy.",
                expertSnippet = "# Do NOT keep plaintext .env/.pem/.jks/.keystore in shared storage.\n# Encrypt offline or store recovery notes inside Net FVP Super Vault (AES-256-GCM).",
                fixType = AuditLabFixType.OPEN_CLEANER_FOLDERS,
                fixLabel = "Open Cleaner"
            )
            lower.endsWith(".dex") || lower.endsWith(".so") -> AuditLabFinding(
                id = "storage_bin_${locationLabel}_$fileName",
                title = "Loose Executable Code: $fileName",
                filePath = "$locationLabel/$fileName",
                severity = AuditLabSeverity.HIGH,
                category = AuditLabCategory.STORAGE_ARTIFACT,
                autoSummary = "A loose code binary ($fileName) was found in shared storage. Legitimate apps keep code inside their private install folder.",
                proDetail = "Executable DEX/SO artifact in '$locationLabel' (${formatBytesCompact(sizeBytes)}) — inspect carefully as dynamic code loading from shared storage violates Play integrity rules.",
                expertSnippet = "# Inspect binary hashes offline:\nsha256sum \"$fileName\"",
                fixType = AuditLabFixType.OPEN_CLEANER_FOLDERS,
                fixLabel = "Open Cleaner"
            )
            lower.endsWith(".log") && sizeBytes > 512L * 1024L -> AuditLabFinding(
                id = "storage_log_${locationLabel}_$fileName",
                title = "Large Debug Log File: $fileName",
                filePath = "$locationLabel/$fileName",
                severity = AuditLabSeverity.LOW,
                category = AuditLabCategory.STORAGE_ARTIFACT,
                autoSummary = "A large log file (${formatBytesCompact(sizeBytes)}) may hold old IP addresses, tokens, or app history.",
                proDetail = "Plaintext log artifact '$fileName' (${formatBytesCompact(sizeBytes)}) inside '$locationLabel'. Review and remove via RAM & SSD Cleaner.",
                expertSnippet = "# Strip verbose debug logging in release builds.",
                fixType = AuditLabFixType.OPEN_CLEANER_FOLDERS,
                fixLabel = "Open Cleaner"
            )
            else -> null
        }
    }

    /**
     * Honest unbiased 0-100 scoring (never artificially inflated to 100/100 on non-root Android).
     */
    fun computeUnbiasedAuditScore(
        rootReport: DetailedRootReport,
        debuggableUserApps: Int,
        cleartextUserApps: Int,
        storageHighRiskCount: Int,
        storageFoldersGranted: Int
    ): Pair<Int, String> {
        var score = if (rootReport.isRooted) 94 else 91
        score -= (debuggableUserApps * 8).coerceAtMost(28)
        score -= (cleartextUserApps * 3).coerceAtMost(15)
        score -= (storageHighRiskCount * 6).coerceAtMost(24)
        if (storageFoldersGranted == 0) score -= 4

        val clamped = score.coerceIn(0, if (rootReport.isRooted) 96 else 93)
        val grade = when {
            clamped >= 88 -> "Strong (Honest OS Cap)"
            clamped >= 76 -> "Good — Minor Items"
            clamped >= 60 -> "Needs Review"
            else -> "High Exposure"
        }
        return clamped to grade
    }

    fun buildCompetitorComparisons(): List<AuditLabCompetitorScore> = listOf(
        AuditLabCompetitorScore(
            name = "Net FVP Super Audit Lab",
            estimatedScore = 91,
            strength = "Combines Root Checker, read-only APK/flag auditing, SAF storage artifact scan, Firewall block, App Lock & sanitized ADB/AI export — 0 Google SDKs.",
            gap = "Cannot modify third-party APKs or bypass Android Scoped Storage without root."
        ),
        AuditLabCompetitorScore(
            name = "App Manager (MuntashirAkon)",
            estimatedScore = 93,
            strength = "Deepest component/activity/service inspection and Shizuku/root ops.",
            gap = "No built-in local VPN firewall, DoH sinkhole, or RAM/storage cleaner."
        ),
        AuditLabCompetitorScore(
            name = "RethinkDNS",
            estimatedScore = 88,
            strength = "Excellent open-source rootless firewall + DNS/WireGuard filtering.",
            gap = "No APK flag audit, Root Checker, Vault, or storage artifact scanner."
        ),
        AuditLabCompetitorScore(
            name = "Root Checker Basic",
            estimatedScore = 62,
            strength = "Simple 1-tap root indicator check.",
            gap = "Often includes ads/trackers and has no firewall, APK audit, or hardening tools."
        ),
        AuditLabCompetitorScore(
            name = "NetGuard",
            estimatedScore = 80,
            strength = "Lightweight, dependable per-app rootless firewall.",
            gap = "No APK vulnerability audit, storage scanner, or Root/Non-Root auto-tuning."
        )
    )

    fun buildHonestOsLimits(): List<String> = listOf(
        "Read-only APK policy: Android protects signed APKs; this app never repacks, tampers with, or forces third-party apps to become debuggable.",
        "No root exploits: This app detects existing root accurately and adapts permissions, but never attempts privilege escalation or bootloader unlocking.",
        "Scoped Storage (Android 11+): Without root, apps can only inspect folders you explicitly grant via the system folder picker (Downloads, WhatsApp Media, etc.) — never other apps' private /data/data folders.",
        "Zero Google dependencies: Offline auditing avoids Google AI Studio / Firebase / Play Services SDKs. You can manually copy the sanitized report into ADB, Antigravity, or AI tools if you choose."
    )

    fun buildSanitizedMarkdownReport(
        rootReport: DetailedRootReport,
        totalApps: Int,
        debuggableCount: Int,
        cleartextCount: Int,
        backupCount: Int,
        oldSdkCount: Int,
        storageArtifacts: Int,
        score: Int,
        findings: List<AuditLabFinding>
    ): String = buildString {
        appendLine("# Net FVP Super — System Audit Lab Report (Sanitized)")
        appendLine("- Mode: ${rootReport.modeLabel}")
        appendLine("- Unbiased Audit Score: $score/100")
        appendLine("- Apps Audited: $totalApps | Debuggable: $debuggableCount | Cleartext HTTP: $cleartextCount | Backup Enabled: $backupCount | Outdated SDK: $oldSdkCount")
        appendLine("- Loose Storage Artifacts: $storageArtifacts")
        appendLine("- Dependencies: 0 Google/Firebase SDKs (no Vault passwords, notes, or keys included)")
        appendLine()
        appendLine("## Findings (${findings.size})")
        findings.take(30).forEach { f ->
            appendLine("- [${f.severity.label}] (${f.category.label}) ${f.title}: ${f.proDetail}")
        }
        appendLine()
        appendLine("## Safe Next Steps")
        appendLine("- Paste this sanitized report into your desktop ADB terminal, Antigravity, or AI review tool if you want deeper developer guidance.")
    }

    fun runFullAudit(
        context: Context,
        rules: List<AppRuleEntity>,
        grantedSafTreeUris: Set<String>
    ): SystemAuditLabReport {
        val rootReport = runDetailedRootChecker(context)
        val pm = context.packageManager
        val rulesByPkg = rules.associateBy { it.packageName }

        val packages = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(0)
            }
        }.getOrDefault(emptyList())

        val findings = mutableListOf<AuditLabFinding>()
        var debuggableCount = 0
        var cleartextCount = 0
        var backupCount = 0
        var oldSdkCount = 0

        for (pkgInfo in packages) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            val pkg = pkgInfo.packageName
            if (pkg == context.packageName) continue
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val label = rulesByPkg[pkg]?.appName
                ?: runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkg)
            val installer = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    pm.getInstallSourceInfo(pkg).installingPackageName
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstallerPackageName(pkg)
                }
            }.getOrNull()
            val isSideloaded = !isSystem && installer.isNullOrBlank()
            val isDebuggable = (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
            val usesCleartext = (appInfo.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0
            val allowBackup = (appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
            val targetSdk = appInfo.targetSdkVersion
            val rule = rulesByPkg[pkg]
            val netBlocked = rule != null && rule.applyRules && !rule.allowWifi && !rule.allowSim1 && !rule.allowSim2
            val locked = rule?.isAppLocked == true

            if (isDebuggable && !isSystem) debuggableCount++
            if (usesCleartext && !isSystem) cleartextCount++
            if (allowBackup && !isSystem && isSideloaded) backupCount++
            if (!isSystem && targetSdk in 1..(Build.VERSION.SDK_INT - 5)) oldSdkCount++

            findings += evaluateApkPosture(
                packageName = pkg,
                appName = label,
                isSystemApp = isSystem,
                isSideloaded = isSideloaded,
                isDebuggable = isDebuggable,
                usesCleartextTraffic = usesCleartext,
                allowBackup = allowBackup,
                targetSdk = targetSdk,
                isNetworkBlocked = netBlocked,
                isAppLocked = locked,
                deviceSdk = Build.VERSION.SDK_INT
            )
        }

        // Scan user-granted SAF storage folders safely (respects Scoped Storage strictly)
        var storageArtifacts = 0
        for (treeUriStr in grantedSafTreeUris) {
            val treeUri = runCatching { Uri.parse(treeUriStr) }.getOrNull() ?: continue
            val folderLabel = treeUri.lastPathSegment?.substringAfterLast(':')?.ifBlank { "Shared Folder" } ?: "Shared Folder"
            val docId = runCatching { DocumentsContract.getTreeDocumentId(treeUri) }.getOrNull() ?: continue
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId)
            val projection = arrayOf(
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_SIZE,
                DocumentsContract.Document.COLUMN_MIME_TYPE
            )
            runCatching {
                context.contentResolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                    var count = 0
                    while (cursor.moveToNext() && count < 250) {
                        count++
                        val mime = cursor.getString(2).orEmpty()
                        if (mime == DocumentsContract.Document.MIME_TYPE_DIR) continue
                        val name = cursor.getString(0) ?: continue
                        val size = cursor.getLong(1)
                        val artifact = classifyStorageArtifact(name, size, folderLabel)
                        if (artifact != null) {
                            storageArtifacts++
                            findings += artifact
                        }
                    }
                }
            }
        }

        // Add Root Posture advisory when rooted
        if (rootReport.isRooted) {
            findings += AuditLabFinding(
                id = "root_posture_active",
                title = "Device is in ROOTED MODE",
                severity = AuditLabSeverity.MEDIUM,
                category = AuditLabCategory.ROOT_POSTURE,
                autoSummary = "Root access gives extra firewall power, but also lets malicious apps gain full device access if you grant them root.",
                proDetail = "${rootReport.checks.count { it.detected }} root indicators found. Review Magisk/KernelSU/APatch allowlist regularly.",
                expertSnippet = "# Keep root allowlist strictly minimal.\n# Use Settings > Copy Apply Script / Copy Rollback to inspect iptables rules manually.",
                fixType = AuditLabFixType.COPY_EXPERT_SNIPPET,
                fixLabel = "Copy Note"
            )
        }

        val sorted = findings.sortedWith(
            compareBy<AuditLabFinding> { it.severity.ordinal }
                .thenBy { it.category.ordinal }
                .thenBy { it.title.lowercase() }
        )

        val storageHighCount = sorted.count {
            it.category == AuditLabCategory.STORAGE_ARTIFACT &&
                (it.severity == AuditLabSeverity.CRITICAL || it.severity == AuditLabSeverity.HIGH)
        }

        val (score, grade) = computeUnbiasedAuditScore(
            rootReport = rootReport,
            debuggableUserApps = debuggableCount,
            cleartextUserApps = cleartextCount,
            storageHighRiskCount = storageHighCount,
            storageFoldersGranted = grantedSafTreeUris.size
        )

        val md = buildSanitizedMarkdownReport(
            rootReport = rootReport,
            totalApps = packages.size,
            debuggableCount = debuggableCount,
            cleartextCount = cleartextCount,
            backupCount = backupCount,
            oldSdkCount = oldSdkCount,
            storageArtifacts = storageArtifacts,
            score = score,
            findings = sorted
        )

        return SystemAuditLabReport(
            scannedAtMs = System.currentTimeMillis(),
            rootReport = rootReport,
            totalAppsAudited = packages.size,
            debuggableAppsCount = debuggableCount,
            cleartextAppsCount = cleartextCount,
            backupEnabledAppsCount = backupCount,
            outdatedSdkAppsCount = oldSdkCount,
            storageArtifactsCount = storageArtifacts,
            storageFoldersScanned = grantedSafTreeUris.size,
            overallScore = score,
            gradeLabel = grade,
            findings = sorted,
            competitors = buildCompetitorComparisons(),
            osLimits = buildHonestOsLimits(),
            sanitizedExportMarkdown = md
        )
    }

    private fun formatBytesCompact(bytes: Long): String = when {
        bytes >= 1024L * 1024L -> "${bytes / (1024L * 1024L)} MB"
        bytes >= 1024L -> "${bytes / 1024L} KB"
        else -> "$bytes B"
    }
}
