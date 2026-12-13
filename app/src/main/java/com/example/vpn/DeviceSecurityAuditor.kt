package com.example.vpn

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.os.Build
import android.os.Debug
import android.view.accessibility.AccessibilityManager
import com.example.data.model.AccessibilityAuditEntry
import com.example.data.model.DeviceSecurityAuditReport
import java.io.File
import java.security.KeyStore
import java.security.cert.X509Certificate

/**
 * Performs real on-device security hardening & spyware integrity checks using standard Android APIs
 * with zero Google dependencies and zero extra permissions.
 */
object DeviceSecurityAuditor {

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

    fun runFullAudit(context: Context): DeviceSecurityAuditReport {
        val (privateDnsActive, privateDnsServer, httpProxy) = inspectNetworkIntegrity(context)
        val userCas = inspectUserInstalledCaCertificates()
        val accessibility = inspectAccessibilityServices(context)
        val admins = inspectDeviceAdmins(context)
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
            isRootSuspected = rootIndicators.isNotEmpty(),
            rootIndicators = rootIndicators,
            isDebuggerAttached = debugger,
            isFridaSuspected = fridaSuspected
        )
    }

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

    private fun inspectAccessibilityServices(context: Context): List<AccessibilityAuditEntry> = runCatching {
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
            val label = appInfo?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() }
                ?.takeIf { it.isNotBlank() } ?: pkg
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
