package com.example.vpn

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Debug
import android.view.accessibility.AccessibilityManager
import com.example.data.model.AccessibilityAuditEntry
import com.example.data.model.AppRiskLevel
import com.example.data.model.DeviceSecurityAuditReport
import com.example.data.model.SideloadRiskApp
import java.io.File
import java.security.KeyStore
import java.security.cert.X509Certificate

/**
 * Performs real on-device security hardening, spyware/stalkerware, and sideloaded APK integrity checks
 * using standard Android APIs with zero Google dependencies and zero extra permissions.
 */
object DeviceSecurityAuditor {

    private val TRUSTED_INSTALLERS = mapOf(
        "com.android.vending" to "Google Play Store",
        "com.sec.android.app.samsungapps" to "Galaxy Store",
        "com.amazon.venezia" to "Amazon Appstore",
        "org.fdroid.fdroid" to "F-Droid",
        "org.fdroid.fdroid.privileged" to "F-Droid",
        "com.aurora.store" to "Aurora Store",
        "com.huawei.appmarket" to "AppGallery",
        "com.xiaomi.mipicks" to "GetApps"
    )

    private val ROOT_BINARY_PATHS = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/system/app/Superuser.apk",
        "/sbin/.magisk"
    )

    private val FRIDA_ARTIFACT_PATHS = listOf(
        "/data/local/tmp/frida-server",
        "/data/local/tmp/re.frida.server",
        "/system/lib/libfrida-gadget.so",
        "/system/lib64/libfrida-gadget.so"
    )

    fun runFullAudit(
        context: Context,
        cachedLabels: Map<String, String> = emptyMap()
    ): DeviceSecurityAuditReport {
        val (privateDnsActive, privateDnsServer, httpProxy) = inspectNetworkIntegrity(context)
        val userCas = inspectUserInstalledCaCertificates()
        val accessibility = inspectAccessibilityServices(context, cachedLabels)
        val admins = inspectDeviceAdmins(context)
        val sideloadAndRisk = inspectSideloadAndStalkerwareApps(context, cachedLabels)
        val rootIndicators = inspectRootIndicators()
        val debugger = runCatching {
            Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        }.getOrDefault(false)
        val fridaSuspected = inspectFridaIndicators()

        return DeviceSecurityAuditReport(
            scannedAtMs = System.currentTimeMillis(),
            isPrivateDnsActive = privateDnsActive,
            privateDnsServerName = privateDnsServer,
            activeHttpProxy = httpProxy,
            userCaCertificates = userCas,
            accessibilityServices = accessibility,
            activeDeviceAdmins = admins,
            sideloadAndRiskApps = sideloadAndRisk,
            isRootSuspected = rootIndicators.isNotEmpty(),
            rootIndicators = rootIndicators,
            isDebuggerAttached = debugger,
            isFridaSuspected = fridaSuspected
        )
    }

    fun resolveInstallerInfo(pm: PackageManager, packageName: String): Pair<String, Boolean> {
        val installerPkg = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        }.getOrNull().orEmpty()

        val trusted = TRUSTED_INSTALLERS[installerPkg]
        return when {
            trusted != null -> trusted to false
            installerPkg.isBlank() || installerPkg == "com.google.android.packageinstaller" ||
                installerPkg == "com.android.packageinstaller" -> "Sideloaded / Unknown Source" to true
            else -> "Installer: $installerPkg" to true
        }
    }

    private fun inspectSideloadAndStalkerwareApps(
        context: Context,
        cachedLabels: Map<String, String>
    ): List<SideloadRiskApp> = runCatching {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val packages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }

        val findings = mutableListOf<SideloadRiskApp>()
        for (pkgInfo in packages) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            val pkg = pkgInfo.packageName
            if (pkg == selfPkg) continue
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            if (isSystem) continue

            val (installerLabel, isSideloaded) = resolveInstallerInfo(pm, pkg)
            val requested = pkgInfo.requestedPermissions ?: emptyArray()
            val flags = pkgInfo.requestedPermissionsFlags ?: IntArray(0)
            val granted = mutableSetOf<String>()
            for (i in requested.indices) {
                if (i < flags.size && (flags[i] and android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                    granted.add(requested[i])
                }
            }
            val declared = requested.toSet()

            val hasInternet = Manifest.permission.INTERNET in declared
            val hasOverlay = Manifest.permission.SYSTEM_ALERT_WINDOW in declared
            val hasSms = Manifest.permission.READ_SMS in granted || Manifest.permission.RECEIVE_SMS in granted
            val hasMic = Manifest.permission.RECORD_AUDIO in granted
            val hasCam = Manifest.permission.CAMERA in granted
            val hasBgLoc = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                Manifest.permission.ACCESS_BACKGROUND_LOCATION in granted
            val hasContactsOrCall = Manifest.permission.READ_CONTACTS in granted ||
                Manifest.permission.READ_CALL_LOG in granted

            val reasons = mutableListOf<String>()
            if (isSideloaded) reasons.add("Sideloaded outside official app store")
            if (hasOverlay && hasSms && hasInternet) reasons.add("Banking trojan triad: Overlay + SMS + Internet")
            if (hasBgLoc && (hasMic || hasCam) && hasInternet) reasons.add("Stalkerware triad: Background Location + Mic/Cam + Net")
            if (isSideloaded && hasOverlay && hasInternet) reasons.add("Sideloaded app can draw screen overlays")
            if (isSideloaded && hasContactsOrCall && hasInternet) reasons.add("Sideloaded app holds Contacts/Call Log + Net")

            if (reasons.isNotEmpty()) {
                val riskLevel = when {
                    (hasOverlay && hasSms && hasInternet) ||
                        (hasBgLoc && (hasMic || hasCam) && hasInternet) ||
                        (isSideloaded && (hasSms || hasBgLoc || hasOverlay)) -> AppRiskLevel.HIGH
                    isSideloaded -> AppRiskLevel.MEDIUM
                    else -> AppRiskLevel.LOW
                }
                val label = cachedLabels[pkg]?.takeIf { it.isNotBlank() }
                    ?: appInfo.nonLocalizedLabel?.toString()?.takeIf { it.isNotBlank() }
                    ?: runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkg)
                findings.add(
                    SideloadRiskApp(
                        packageName = pkg,
                        appName = label,
                        installerLabel = installerLabel,
                        isSideloaded = isSideloaded,
                        riskLevel = riskLevel,
                        riskReasons = reasons
                    )
                )
            }
        }
        findings.sortedWith(
            compareByDescending<SideloadRiskApp> { it.riskLevel.ordinal }
                .thenByDescending { it.isSideloaded }
                .thenBy { it.appName.lowercase() }
        ).take(30)
    }.getOrElse { emptyList() }

    private fun inspectNetworkIntegrity(context: Context): Triple<Boolean, String, String> {
        var privateDnsActive = false
        var privateDnsServer = ""
        var httpProxy = ""

        runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val activeNet = cm?.let { NetworkAndAppMonitor.findUnderlyingPhysicalNetwork(it) }
            val lp = activeNet?.let { cm.getLinkProperties(it) }
            if (lp != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    privateDnsActive = lp.isPrivateDnsActive
                    privateDnsServer = lp.privateDnsServerName.orEmpty()
                }
                val proxy = lp.httpProxy
                if (proxy != null && !proxy.host.isNullOrBlank()) {
                    httpProxy = "${proxy.host}:${proxy.port}"
                }
            }
            if (httpProxy.isBlank()) {
                val sysHost = System.getProperty("http.proxyHost").orEmpty()
                val sysPort = System.getProperty("http.proxyPort").orEmpty()
                if (sysHost.isNotBlank()) {
                    httpProxy = if (sysPort.isNotBlank()) "$sysHost:$sysPort" else sysHost
                }
            }
        }
        return Triple(privateDnsActive, privateDnsServer, httpProxy)
    }

    private fun inspectUserInstalledCaCertificates(): List<String> = runCatching {
        val ks = KeyStore.getInstance("AndroidCAStore")
        ks.load(null)
        val found = mutableListOf<String>()
        val aliases = ks.aliases()
        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            if (alias.startsWith("user:")) {
                val cert = ks.getCertificate(alias) as? X509Certificate
                val subject = cert?.subjectX500Principal?.name
                    ?.substringAfter("CN=", missingDelimiterValue = alias)
                    ?.substringBefore(",")
                    ?.trim()
                    .orEmpty()
                    .ifBlank { alias }
                found.add(subject)
            }
        }
        found
    }.getOrElse { emptyList() }

    private fun inspectAccessibilityServices(
        context: Context,
        cachedLabels: Map<String, String> = emptyMap()
    ): List<AccessibilityAuditEntry> = runCatching {
        val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            ?: return emptyList()
        val pm = context.packageManager
        val enabled = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
        enabled.mapNotNull { info ->
            val svcInfo = info.resolveInfo?.serviceInfo ?: return@mapNotNull null
            val pkg = svcInfo.packageName ?: return@mapNotNull null
            val appInfo = svcInfo.applicationInfo
            val isSystem = appInfo != null && (
                (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                    (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
                )
            val label = cachedLabels[pkg]?.takeIf { it.isNotBlank() }
                ?: appInfo?.nonLocalizedLabel?.toString()?.takeIf { it.isNotBlank() }
                ?: appInfo?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() }
                    ?.takeIf { it.isNotBlank() }
                ?: pkg
            val caps = info.capabilities
            val canReadScreen = (caps and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0
            val canFilterKeys = (caps and AccessibilityServiceInfo.CAPABILITY_CAN_REQUEST_FILTER_KEY_EVENTS) != 0
            AccessibilityAuditEntry(
                packageName = pkg,
                appName = label,
                serviceName = svcInfo.name.substringAfterLast('.'),
                canReadScreen = canReadScreen,
                canFilterKeys = canFilterKeys,
                isSystemApp = isSystem
            )
        }.sortedWith(
            compareBy<AccessibilityAuditEntry> { it.isSystemApp }
                .thenByDescending { it.canReadScreen || it.canFilterKeys }
        )
    }.getOrElse { emptyList() }

    private fun inspectDeviceAdmins(context: Context): List<String> = runCatching {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            ?: return emptyList()
        dpm.activeAdmins?.map { it.packageName }?.distinct().orEmpty()
    }.getOrElse { emptyList() }

    private fun inspectRootIndicators(): List<String> {
        val findings = mutableListOf<String>()
        val tags = Build.TAGS.orEmpty()
        if (tags.contains("test-keys", ignoreCase = true)) {
            findings.add("Build signed with test-keys")
        }
        for (path in ROOT_BINARY_PATHS) {
            if (runCatching { File(path).exists() }.getOrDefault(false)) {
                findings.add("Binary found: $path")
            }
        }
        return findings
    }

    private fun inspectFridaIndicators(): Boolean {
        for (path in FRIDA_ARTIFACT_PATHS) {
            if (runCatching { File(path).exists() }.getOrDefault(false)) return true
        }
        return runCatching {
            val maps = File("/proc/self/maps")
            if (!maps.canRead()) return@runCatching false
            maps.useLines { lines ->
                lines.any { line ->
                    line.contains("frida", ignoreCase = true) ||
                        line.contains("xposed", ignoreCase = true) ||
                        line.contains("lsposed", ignoreCase = true)
                }
            }
        }.getOrDefault(false)
    }
}
