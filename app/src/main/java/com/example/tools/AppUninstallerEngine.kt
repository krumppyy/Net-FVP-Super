package com.example.tools

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.example.data.local.AppRuleEntity
import com.example.data.model.AppRiskLevel
import com.example.data.model.UninstallAppInfo
import com.example.vpn.DeviceSecurityAuditor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Separates Installed (User) Apps from System / Pre-Installed Apps with safety classification,
 * sideload/risk indicators, and safe native Android uninstall / system-disable intents.
 */
object AppUninstallerEngine {

    private val CRITICAL_CORE_PREFIXES = listOf(
        "android",
        "com.android.systemui",
        "com.android.phone",
        "com.android.settings",
        "com.android.providers.",
        "com.android.inputmethod",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.android.keychain",
        "com.android.server.",
        "com.android.bluetooth",
        "com.android.nfc",
        "com.android.wifi",
        "com.android.networkstack",
        "com.android.shell",
        "com.android.emergency"
    )

    suspend fun loadAppsForUninstaller(
        context: Context,
        rulesByPkg: Map<String, AppRuleEntity>
    ): List<UninstallAppInfo> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val packages = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(0)
            }
        }.getOrElse { emptyList() }

        val list = mutableListOf<UninstallAppInfo>()
        for (pkgInfo in packages) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            val pkg = pkgInfo.packageName
            if (pkg == selfPkg) continue
            if ((appInfo.flags and ApplicationInfo.FLAG_HAS_CODE) == 0 && pkg.contains("overlay", true)) continue

            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isUpdatedSystem = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val isCriticalCore = isSystem && CRITICAL_CORE_PREFIXES.any { pkg == it || pkg.startsWith(it) }
            val rule = rulesByPkg[pkg]
            val label = rule?.appName?.takeIf { it.isNotBlank() }
                ?: appInfo.nonLocalizedLabel?.toString()?.takeIf { it.isNotBlank() }
                ?: if (!isSystem) {
                    runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkg)
                } else {
                    pkg.substringAfterLast('.').replace('_', ' ').replaceFirstChar { it.uppercase() }
                }
            val apkSize = runCatching { File(appInfo.sourceDir).length() }.getOrDefault(0L)
            val (installerLabel, isSideloaded) = if (isSystem || isUpdatedSystem) {
                "Pre-Installed System" to false
            } else {
                DeviceSecurityAuditor.resolveInstallerInfo(pm, pkg)
            }
            val riskLevel = when {
                isCriticalCore -> AppRiskLevel.LOW
                isSideloaded -> AppRiskLevel.MEDIUM
                else -> AppRiskLevel.LOW
            }
            val riskSummary = when {
                isCriticalCore -> "Critical OS component — Do NOT disable"
                isSystem || isUpdatedSystem -> "OEM / System package — Can safely Disable or Firewall-Freeze"
                isSideloaded -> "Sideloaded outside official store — Review carefully"
                else -> "Standard user app · $installerLabel"
            }

            list.add(
                UninstallAppInfo(
                    packageName = pkg,
                    appName = label,
                    isSystemApp = isSystem || isUpdatedSystem,
                    isUpdatedSystemApp = isUpdatedSystem,
                    isCriticalCoreSystem = isCriticalCore,
                    versionName = pkgInfo.versionName.orEmpty().ifBlank { "1.0" },
                    apkSizeBytes = apkSize,
                    installerLabel = installerLabel,
                    isSideloaded = isSideloaded,
                    riskLevel = riskLevel,
                    riskSummary = riskSummary,
                    isNetworkBlocked = rule?.isAnyNetworkBlocked == true,
                    isAppLocked = rule?.isAppLocked == true
                )
            )
        }
        list.sortedWith(
            compareBy<UninstallAppInfo> { it.isSystemApp }
                .thenByDescending { it.isSideloaded }
                .thenBy { it.appName.lowercase() }
        )
    }

    fun launchUserUninstall(context: Context, packageName: String): Boolean = runCatching {
        val intent = Intent(Intent.ACTION_DELETE, Uri.parse("package:$packageName")).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
        true
    }.getOrDefault(false)

    fun openSystemAppDetails(context: Context, packageName: String): Boolean = runCatching {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:$packageName")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
        true
    }.getOrDefault(false)
}
