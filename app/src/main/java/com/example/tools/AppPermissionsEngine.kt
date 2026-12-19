package com.example.tools

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.example.data.local.AppPermissionPolicyEntity
import com.example.data.local.AppRuleEntity
import com.example.data.model.AppPermissionEntry
import com.example.data.model.AppPermissionProfile
import com.example.data.model.PermissionDomain
import com.example.vpn.DeviceSecurityAuditor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Deep App Permission Inspector, Policy Manager & One-Click Exfiltration Cutoff Engine.
 *
 * Separates Installed User Apps cleanly from System Apps, classifies runtime & special privileges
 * across 8 privacy domains, detects OS grant vs user-cutoff drift, and generates verified
 * ADB/Shizuku batch revoke commands alongside immediate Net FVP firewall containment.
 */
object AppPermissionsEngine {

    private data class PermMeta(
        val shortLabel: String,
        val description: String,
        val domain: PermissionDomain,
        val isDangerousOrSpecial: Boolean,
        val isSpecialAppOp: Boolean = false,
        val riskWeight: Int = 10
    )

    private val KNOWN_PERMS: Map<String, PermMeta> = mapOf(
        Manifest.permission.CAMERA to PermMeta("Camera", "Capture photos & video anytime app runs", PermissionDomain.CAMERA_MIC, true, riskWeight = 18),
        Manifest.permission.RECORD_AUDIO to PermMeta("Microphone", "Record audio & speech streams", PermissionDomain.CAMERA_MIC, true, riskWeight = 18),

        Manifest.permission.ACCESS_FINE_LOCATION to PermMeta("Precise Location", "Exact GPS coordinates within meters", PermissionDomain.LOCATION, true, riskWeight = 16),
        Manifest.permission.ACCESS_COARSE_LOCATION to PermMeta("Approx Location", "City/neighborhood location via Wi-Fi & cell towers", PermissionDomain.LOCATION, true, riskWeight = 10),
        "android.permission.ACCESS_BACKGROUND_LOCATION" to PermMeta("Always BG Location", "Track GPS continuously even when closed", PermissionDomain.LOCATION, true, riskWeight = 22),

        Manifest.permission.READ_SMS to PermMeta("Read SMS / OTP", "Read incoming OTP codes & text messages", PermissionDomain.SMS_CALL_LOG, true, riskWeight = 22),
        Manifest.permission.RECEIVE_SMS to PermMeta("Intercept SMS", "Receive incoming SMS in real time", PermissionDomain.SMS_CALL_LOG, true, riskWeight = 18),
        Manifest.permission.SEND_SMS to PermMeta("Send SMS", "Send paid or phishing SMS messages", PermissionDomain.SMS_CALL_LOG, true, riskWeight = 18),
        Manifest.permission.READ_CALL_LOG to PermMeta("Read Call Log", "Read incoming & outgoing call history", PermissionDomain.SMS_CALL_LOG, true, riskWeight = 15),
        Manifest.permission.WRITE_CALL_LOG to PermMeta("Modify Call Log", "Alter or delete call history entries", PermissionDomain.SMS_CALL_LOG, true, riskWeight = 12),

        Manifest.permission.READ_CONTACTS to PermMeta("Read Contacts", "Access entire address book & phone numbers", PermissionDomain.CONTACTS_PHONE, true, riskWeight = 14),
        Manifest.permission.WRITE_CONTACTS to PermMeta("Modify Contacts", "Edit or add address book entries", PermissionDomain.CONTACTS_PHONE, true, riskWeight = 10),
        Manifest.permission.READ_PHONE_STATE to PermMeta("Phone & SIM Identity", "Read phone state, carrier & call activity", PermissionDomain.CONTACTS_PHONE, true, riskWeight = 10),
        "android.permission.READ_PHONE_NUMBERS" to PermMeta("Phone Numbers", "Read SIM phone numbers directly", PermissionDomain.CONTACTS_PHONE, true, riskWeight = 12),
        Manifest.permission.CALL_PHONE to PermMeta("Direct Calls", "Initiate phone calls without dialer", PermissionDomain.CONTACTS_PHONE, true, riskWeight = 14),

        "android.permission.READ_MEDIA_IMAGES" to PermMeta("Read Photos", "Inspect gallery photos on storage", PermissionDomain.STORAGE_MEDIA, true, riskWeight = 12),
        "android.permission.READ_MEDIA_VIDEO" to PermMeta("Read Videos", "Inspect gallery videos on storage", PermissionDomain.STORAGE_MEDIA, true, riskWeight = 12),
        "android.permission.READ_MEDIA_AUDIO" to PermMeta("Read Audio", "Inspect audio & voice recordings", PermissionDomain.STORAGE_MEDIA, true, riskWeight = 10),
        Manifest.permission.READ_EXTERNAL_STORAGE to PermMeta("Read Storage", "Read shared device files & media", PermissionDomain.STORAGE_MEDIA, true, riskWeight = 12),
        Manifest.permission.WRITE_EXTERNAL_STORAGE to PermMeta("Write Storage", "Modify or delete files on storage", PermissionDomain.STORAGE_MEDIA, true, riskWeight = 12),
        "android.permission.MANAGE_EXTERNAL_STORAGE" to PermMeta("All Files Access", "Full unrestricted read/write across storage", PermissionDomain.SPECIAL_ELEVATED, true, isSpecialAppOp = true, riskWeight = 22),
        Manifest.permission.READ_CALENDAR to PermMeta("Read Calendar", "View schedule, events & attendees", PermissionDomain.CONTACTS_PHONE, true, riskWeight = 9),
        Manifest.permission.WRITE_CALENDAR to PermMeta("Edit Calendar", "Create or modify calendar events", PermissionDomain.CONTACTS_PHONE, true, riskWeight = 8),

        "android.permission.BLUETOOTH_SCAN" to PermMeta("Bluetooth Scan", "Discover nearby BLE beacons & trackers", PermissionDomain.SENSORS_NEARBY, true, riskWeight = 12),
        "android.permission.BLUETOOTH_CONNECT" to PermMeta("Bluetooth Connect", "Connect to paired Bluetooth devices", PermissionDomain.SENSORS_NEARBY, true, riskWeight = 8),
        "android.permission.NEARBY_WIFI_DEVICES" to PermMeta("Nearby Wi-Fi Scan", "Discover local Wi-Fi peers & routers", PermissionDomain.SENSORS_NEARBY, true, riskWeight = 12),
        Manifest.permission.BODY_SENSORS to PermMeta("Body Sensors", "Read heart-rate & biometric sensors", PermissionDomain.SENSORS_NEARBY, true, riskWeight = 12),
        "android.permission.ACTIVITY_RECOGNITION" to PermMeta("Motion / Activity", "Detect walking, driving & physical state", PermissionDomain.SENSORS_NEARBY, true, riskWeight = 9),

        Manifest.permission.SYSTEM_ALERT_WINDOW to PermMeta("Draw Over Apps", "Render floating overlays (tapjacking risk)", PermissionDomain.SPECIAL_ELEVATED, true, isSpecialAppOp = true, riskWeight = 20),
        "android.permission.REQUEST_INSTALL_PACKAGES" to PermMeta("Install APKs", "Prompt installation of sideloaded APKs", PermissionDomain.SPECIAL_ELEVATED, true, isSpecialAppOp = true, riskWeight = 18),
        Manifest.permission.WRITE_SETTINGS to PermMeta("Modify System Settings", "Change global system configuration", PermissionDomain.SPECIAL_ELEVATED, true, isSpecialAppOp = true, riskWeight = 14),
        Manifest.permission.PACKAGE_USAGE_STATS to PermMeta("App Usage Access", "See which other apps you use & when", PermissionDomain.SPECIAL_ELEVATED, true, isSpecialAppOp = true, riskWeight = 16),
        "android.permission.POST_NOTIFICATIONS" to PermMeta("Post Notifications", "Display alerts & foreground notifications", PermissionDomain.SPECIAL_ELEVATED, true, riskWeight = 4),
        "android.permission.QUERY_ALL_PACKAGES" to PermMeta("List All Installed Apps", "Enumerate every app installed on device", PermissionDomain.SPECIAL_ELEVATED, true, riskWeight = 10),

        Manifest.permission.INTERNET to PermMeta("Full Internet", "Open outbound TCP/UDP/HTTP sockets", PermissionDomain.NETWORK_IDENTITY, false, riskWeight = 6),
        Manifest.permission.ACCESS_NETWORK_STATE to PermMeta("Network State", "Inspect active Wi-Fi/Cellular connectivity", PermissionDomain.NETWORK_IDENTITY, false, riskWeight = 2),
        Manifest.permission.ACCESS_WIFI_STATE to PermMeta("Wi-Fi SSID / Info", "Read Wi-Fi router & link metadata", PermissionDomain.NETWORK_IDENTITY, false, riskWeight = 4)
    )

    private val VPN_ENFORCEABLE_PERMS: Set<String> = setOf(
        Manifest.permission.INTERNET,
        Manifest.permission.ACCESS_NETWORK_STATE,
        Manifest.permission.ACCESS_WIFI_STATE,
        Manifest.permission.ACCESS_FINE_LOCATION,
        Manifest.permission.ACCESS_COARSE_LOCATION,
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.NEARBY_WIFI_DEVICES",
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.POST_NOTIFICATIONS",
        Manifest.permission.SYSTEM_ALERT_WINDOW
    )

    private val CRITICAL_CORE_OS_PREFIXES = listOf(
        "com.android.systemui",
        "com.android.phone",
        "com.android.settings",
        "com.android.providers.telephony",
        "com.android.providers.settings",
        "com.android.keychain",
        "com.android.networkstack"
    )

    suspend fun loadPermissionProfiles(
        context: Context,
        rulesByPkg: Map<String, AppRuleEntity>,
        policies: List<AppPermissionPolicyEntity>
    ): List<AppPermissionProfile> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val policyMap = policies.associateBy { "${it.packageName}|${it.permissionName}" }

        val packages = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            }
        }.getOrElse { emptyList() }

        packages.mapNotNull { pkgInfo ->
            val pkg = pkgInfo.packageName
            if (pkg == selfPkg) return@mapNotNull null
            val appInfo = pkgInfo.applicationInfo ?: return@mapNotNull null
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val isCriticalCore = pkg == "android" || CRITICAL_CORE_OS_PREFIXES.any { pkg.startsWith(it) }

            val rule = rulesByPkg[pkg]
            val appName = rule?.appName?.takeIf { it.isNotBlank() }
                ?: runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkg)

            val requested = pkgInfo.requestedPermissions ?: emptyArray()
            val reqFlags = pkgInfo.requestedPermissionsFlags ?: IntArray(0)
            val entries = ArrayList<AppPermissionEntry>()

            for (i in requested.indices) {
                val permName = requested[i]
                val grantedByFlag = i < reqFlags.size && (reqFlags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                val known = KNOWN_PERMS[permName]

                val meta = known ?: resolveFallbackMeta(pm, permName)
                val savedPolicy = policyMap["$pkg|$permName"]
                val userAllowed = savedPolicy?.userAllowed ?: grantedByFlag

                entries.add(
                    AppPermissionEntry(
                        permissionName = permName,
                        shortLabel = meta.shortLabel,
                        description = meta.description,
                        domain = meta.domain,
                        isOsGranted = grantedByFlag,
                        userAllowed = userAllowed,
                        isDangerousOrSpecial = meta.isDangerousOrSpecial,
                        isSpecialAppOp = meta.isSpecialAppOp,
                        isVpnEnforceable = permName in VPN_ENFORCEABLE_PERMS
                    )
                )
            }

            if (entries.isEmpty()) return@mapNotNull null

            val sortedEntries = entries.sortedWith(
                compareByDescending<AppPermissionEntry> { it.isDangerousOrSpecial }
                    .thenByDescending { it.hasOsDrift }
                    .thenByDescending { it.isOsGranted }
                    .thenBy { it.domain.ordinal }
                    .thenBy { it.shortLabel }
            )

            val (installerLabel, isSideloaded) = if (!isSystem) {
                DeviceSecurityAuditor.resolveInstallerInfo(pm, pkg)
            } else {
                "OEM / System Image" to false
            }

            val riskScore = computePrivacyRiskScore(sortedEntries, isSideloaded, rule?.isAnyNetworkBlocked == true)

            AppPermissionProfile(
                packageName = pkg,
                appName = appName,
                isSystemApp = isSystem,
                isCriticalCoreOs = isCriticalCore,
                installerLabel = installerLabel,
                isSideloaded = isSideloaded,
                isNetworkBlocked = rule?.isAnyNetworkBlocked == true,
                isAppLocked = rule?.isAppLocked == true,
                privacyRiskScore = riskScore,
                entries = sortedEntries
            )
        }.sortedWith(
            compareBy<AppPermissionProfile> { it.isSystemApp }
                .thenByDescending { it.driftExposedCount }
                .thenByDescending { it.privacyRiskScore }
                .thenBy { it.appName.lowercase() }
        )
    }

    internal fun computePrivacyRiskScore(
        entries: List<AppPermissionEntry>,
        isSideloaded: Boolean,
        isNetworkBlocked: Boolean
    ): Int {
        var score = 0
        for (entry in entries) {
            if (entry.isOsGranted) {
                score += KNOWN_PERMS[entry.permissionName]?.riskWeight ?: if (entry.isDangerousOrSpecial) 10 else 0
            }
        }
        if (isSideloaded && entries.any { it.isOsGranted && it.isDangerousOrSpecial }) {
            score += 14
        }
        if (isNetworkBlocked) {
            score = (score * 0.65).toInt()
        }
        return score.coerceIn(0, 100)
    }

    private fun resolveFallbackMeta(pm: PackageManager, permName: String): PermMeta {
        val info = runCatching { pm.getPermissionInfo(permName, 0) }.getOrNull()
        val prot = if (info != null) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.protection
            } else {
                @Suppress("DEPRECATION")
                info.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE
            }
        } else {
            PermissionInfo.PROTECTION_NORMAL
        }
        val isDangerous = prot == PermissionInfo.PROTECTION_DANGEROUS
        val cleanName = permName.substringAfterLast('.')
            .lowercase()
            .split('_')
            .filter { it.isNotBlank() }
            .joinToString(" ") { part -> part.replaceFirstChar { it.uppercase() } }
            .ifBlank { permName }
        return PermMeta(
            shortLabel = cleanName,
            description = if (isDangerous) "Runtime permission ($permName)" else "Declared permission ($permName)",
            domain = if (isDangerous) PermissionDomain.SPECIAL_ELEVATED else PermissionDomain.NETWORK_IDENTITY,
            isDangerousOrSpecial = isDangerous,
            riskWeight = if (isDangerous) 10 else 0
        )
    }

    fun hasOverlayPermissionGranted(context: Context, packageName: String): Boolean = runCatching {
        val pm = context.packageManager
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
        }
        val req = info.requestedPermissions ?: return@runCatching false
        val flags = info.requestedPermissionsFlags ?: return@runCatching false
        val idx = req.indexOf(Manifest.permission.SYSTEM_ALERT_WINDOW)
        idx >= 0 && idx < flags.size && (flags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
    }.getOrDefault(false)

    fun openAppPermissionSettings(context: Context, packageName: String, forOverlay: Boolean = false): Boolean {
        val intent = if (forOverlay && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName"))
        } else {
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))
        }.apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching {
            context.startActivity(intent)
            true
        }.getOrElse {
            runCatching {
                context.startActivity(
                    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))
                        .apply { addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }
                )
                true
            }.getOrDefault(false)
        }
    }

    fun hasWriteSettingsGranted(context: Context, packageName: String): Boolean = runCatching {
        if (packageName == context.packageName && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            return@runCatching Settings.System.canWrite(context)
        }
        val pm = context.packageManager
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
        }
        val req = info.requestedPermissions ?: return@runCatching false
        val flags = info.requestedPermissionsFlags ?: return@runCatching false
        val idx = req.indexOf(Manifest.permission.WRITE_SETTINGS)
        idx >= 0 && idx < flags.size && (flags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
    }.getOrDefault(false)

    fun openWriteSettingsPage(context: Context, packageName: String): Boolean {
        val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Intent(Settings.ACTION_MANAGE_WRITE_SETTINGS, Uri.parse("package:$packageName"))
        } else {
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))
        }.apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching {
            context.startActivity(intent)
            true
        }.getOrElse {
            openAppPermissionSettings(context, packageName, forOverlay = false)
        }
    }

    /**
     * Generates verified ADB / Shizuku shell revoke commands for every permission unchecked by user
     * that Android OS still marks as granted. Non-root Android requires ADB/Shizuku or Settings tap
     * to revoke external apps' OS-level grants.
     */
    fun buildAdbRevokeScript(profiles: List<AppPermissionProfile>): List<String> {
        val cmds = mutableListOf<String>()
        for (app in profiles) {
            if (app.isCriticalCoreOs) continue
            for (entry in app.entries) {
                if (entry.hasOsDrift && entry.permissionName != Manifest.permission.INTERNET) {
                    if (entry.isSpecialAppOp) {
                        val opName = when (entry.permissionName) {
                            Manifest.permission.SYSTEM_ALERT_WINDOW -> "SYSTEM_ALERT_WINDOW"
                            "android.permission.REQUEST_INSTALL_PACKAGES" -> "REQUEST_INSTALL_PACKAGES"
                            Manifest.permission.WRITE_SETTINGS -> "WRITE_SETTINGS"
                            Manifest.permission.PACKAGE_USAGE_STATS -> "GET_USAGE_STATS"
                            "android.permission.MANAGE_EXTERNAL_STORAGE" -> "MANAGE_EXTERNAL_STORAGE"
                            else -> null
                        }
                        if (opName != null) {
                            cmds.add("adb shell appops set ${app.packageName} $opName deny")
                        }
                    } else if (entry.isDangerousOrSpecial) {
                        cmds.add("adb shell pm revoke ${app.packageName} ${entry.permissionName}")
                        if (entry.permissionName == "android.permission.POST_NOTIFICATIONS") {
                            cmds.add("adb shell appops set ${app.packageName} POST_NOTIFICATION ignore")
                        }
                    }
                }
            }
        }
        return cmds.distinct()
    }
}
