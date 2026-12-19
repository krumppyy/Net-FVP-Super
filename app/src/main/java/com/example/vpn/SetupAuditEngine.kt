package com.example.vpn

import com.example.data.local.AppRuleEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.AppPermissionProfile
import com.example.data.model.DeviceSecurityAuditReport
import com.example.data.model.DohProvider
import com.example.data.model.FirewallPreferences
import com.example.data.model.PermissionDomain
import com.example.data.model.SetupFixAction
import com.example.data.model.SetupFlawCategory
import com.example.data.model.SetupFlawItem
import com.example.data.model.SetupFlawSeverity
import com.example.data.model.AutoIntelligentMode
import com.example.data.model.KeyloggerRiskApp
import com.example.data.model.SetupSecurityScore
import com.example.ui.PermissionReadinessState

/**
 * Intelligent Setup Flaws Analyzer.
 * Inspects the user's real live firewall setup, VPN privacy posture, livestream conflicts,
 * Isolation Box settings, IP/Location leak exposure, OS permission drift, and anti-kill health,
 * producing plain-English flaws with 1-tap fixes or direct Android Settings deep-links.
 */
object SetupAuditEngine {

    fun analyze(
        isVpnRunning: Boolean,
        prefs: FirewallPreferences,
        net: ActiveNetworkState,
        audit: DeviceSecurityAuditReport,
        readiness: PermissionReadinessState,
        appRules: List<AppRuleEntity>,
        permissionProfiles: List<AppPermissionProfile>,
        antiDisconnectKillers: List<Pair<String, String>>,
        nowMs: Long = System.currentTimeMillis(),
        pendingSinkholeCount: Int = 0,
        keyloggerRisks: List<KeyloggerRiskApp> = emptyList()
    ): List<SetupFlawItem> {
        val flaws = mutableListOf<SetupFlawItem>()

        // 1. Core Shield Not Armed
        if (!isVpnRunning) {
            flaws.add(
                SetupFlawItem(
                    id = "vpn_not_running",
                    title = "Firewall Shield is paused",
                    severity = SetupFlawSeverity.CRITICAL,
                    category = SetupFlawCategory.PROTECTION,
                    explanation = "Your app rules, ad blocker, IP-sharing shield, and discovery scanner only inspect traffic while the local VPN Shield is running.",
                    howToFix = "Tap below to start the local VPN shield immediately.",
                    fixLabel = "Start Shield",
                    action = SetupFixAction.START_VPN,
                    isAutoFixable = false
                )
            )
        }

        // 2. Private DNS bypass conflict
        if (net.isPrivateDnsActive || audit.isPrivateDnsActive) {
            flaws.add(
                SetupFlawItem(
                    id = "private_dns_bypass",
                    title = "Android Private DNS may bypass filtering",
                    severity = SetupFlawSeverity.CRITICAL,
                    category = SetupFlawCategory.LEAK_GUARD,
                    explanation = "System Private DNS (${net.privateDnsServerName.ifBlank { audit.privateDnsServerName.ifBlank { "Active" } }}) encrypts queries straight to the OS resolver, skipping Net FVP's domain blocker.",
                    howToFix = "Open Network settings and switch Private DNS to Off while using Net FVP's encrypted DoH.",
                    fixLabel = "Open DNS Settings",
                    action = SetupFixAction.OPEN_PRIVATE_DNS_SETTINGS,
                    isAutoFixable = false
                )
            )
        }

        // 3. VPN Protocol Logging / Non-Zero-Log DoH
        if (!prefs.vpnStrictZeroLogMode) {
            flaws.add(
                SetupFlawItem(
                    id = "vpn_logging_enabled",
                    title = "Local connection packet logging is ON",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.PRIVACY_LOGS,
                    explanation = "Connection logs (destination IPs, domains, timestamps) are saved on device storage for live traffic inspection.",
                    howToFix = "Turn on Strict Zero-Log Mode to stop saving packet logs to disk and enforce zero-log DNS failover.",
                    fixLabel = "Enable Zero-Log",
                    action = SetupFixAction.ENABLE_ZERO_LOG_VPN,
                    isAutoFixable = true
                )
            )
        }

        if (prefs.dohEnabled && !prefs.dohProvider.isStrictZeroLog) {
            flaws.add(
                SetupFlawItem(
                    id = "non_zero_log_doh",
                    title = "Current DNS provider is not strict zero-log",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.PRIVACY_LOGS,
                    explanation = "${prefs.dohProvider.displayName}: ${prefs.dohProvider.privacyNote}.",
                    howToFix = "Switch to Mullvad AdBlock DNS (audited zero-log + ad/tracker filter).",
                    fixLabel = "Use Mullvad Zero-Log",
                    action = SetupFixAction.SWITCH_ZERO_LOG_DOH,
                    isAutoFixable = true
                )
            )
        }

        if (prefs.allowPlaintextDnsFallback) {
            flaws.add(
                SetupFlawItem(
                    id = "plaintext_dns_fallback",
                    title = "Plaintext UDP port 53 DNS fallback is allowed",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.PRIVACY_LOGS,
                    explanation = "If encrypted DoH blips, queries can fall back to unencrypted port 53 visible to your ISP or Wi-Fi owner.",
                    howToFix = "Disable plaintext fallback so DNS only uses encrypted zero-log DoH.",
                    fixLabel = "Block Fallback",
                    action = SetupFixAction.DISABLE_PLAINTEXT_DNS,
                    isAutoFixable = true
                )
            )
        }

        if (!prefs.disableSystemPtrLookups) {
            flaws.add(
                SetupFlawItem(
                    id = "system_ptr_lookup_leak",
                    title = "System reverse-DNS (PTR) lookups bypass DoH",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.PRIVACY_LOGS,
                    explanation = "Automatic reverse-DNS calls use Android's default resolver outside encrypted DoH, exposing visited IPs.",
                    howToFix = "Turn off automatic OS PTR lookups to keep metadata inside your chosen DoH provider.",
                    fixLabel = "Stop PTR Leaks",
                    action = SetupFixAction.DISABLE_SYSTEM_PTR,
                    isAutoFixable = true
                )
            )
        }

        // 4. IP Sharing & Live/Precise Location Exposure
        if (!prefs.blockIpSharingGlobal) {
            flaws.add(
                SetupFlawItem(
                    id = "ip_sharing_open",
                    title = "IP-sharing endpoints are not globally blocked",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.LEAK_GUARD,
                    explanation = "WebRTC/STUN/TURN probes and IP-lookup services (ipify, ipinfo, ip-api) can discover and share your real public IP.",
                    howToFix = "Enable global IP-Sharing Shield to block STUN/TURN and IP-lookup endpoints.",
                    fixLabel = "Block IP Sharing",
                    action = SetupFixAction.ENABLE_IP_SHARING_BLOCK,
                    isAutoFixable = true
                )
            )
        }

        if (!prefs.blockLocationEndpointsGlobal) {
            flaws.add(
                SetupFlawItem(
                    id = "location_endpoints_open",
                    title = "Live / Geo-IP location endpoints are allowed",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.LEAK_GUARD,
                    explanation = "Apps can estimate your live or precise location using A-GPS, cell-tower, and Geo-IP lookup servers even without GPS.",
                    howToFix = "Enable global Location Endpoint Shield and review Android Location permissions.",
                    fixLabel = "Block Location APIs",
                    action = SetupFixAction.ENABLE_LOCATION_BLOCK,
                    isAutoFixable = true
                )
            )
        }

        val liveLocApps = permissionProfiles.count { profile ->
            !profile.isCriticalCoreOs && profile.entries.any {
                it.domain == PermissionDomain.LOCATION && it.isOsGranted
            }
        }
        if (liveLocApps > 0) {
            flaws.add(
                SetupFlawItem(
                    id = "os_location_granted_apps",
                    title = "$liveLocApps app(s) hold OS Location access",
                    severity = SetupFlawSeverity.TIP,
                    category = SetupFlawCategory.PERMISSIONS,
                    explanation = "Android grants GPS/precise/background location to $liveLocApps app(s). Non-root firewalls cannot revoke OS location switches automatically.",
                    howToFix = "Open Permissions Manager or Android Location Settings to turn off unnecessary apps.",
                    fixLabel = "Review Locations",
                    action = SetupFixAction.OPEN_LOCATION_SETTINGS,
                    isAutoFixable = false
                )
            )
        }

        // 5. IPv6 / QUIC / STUN leak guards
        if (!prefs.ipv6LeakProtection || !prefs.blockQuicUdp443 || !prefs.blockStunWebRtcLeaks) {
            flaws.add(
                SetupFlawItem(
                    id = "leak_guards_incomplete",
                    title = "IPv6 / QUIC / STUN leak guards incomplete",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.LEAK_GUARD,
                    explanation = "Disabled IPv6 leak seal, QUIC (UDP 443) blocking, or STUN blocking allows apps to route around domain inspection.",
                    howToFix = "Enable all three transport leak guards with one tap.",
                    fixLabel = "Seal Leaks",
                    action = SetupFixAction.ENABLE_IPV6_QUIC_STUN_GUARD,
                    isAutoFixable = true
                )
            )
        }

        // 6. Livestream vs Kill-Switch Conflicts
        val streamAppsWithoutHold = appRules.filter { it.isLivestreamSafe && !it.streamHoldEnabled && !it.streamMediaOnlyMode }
        if (streamAppsWithoutHold.isNotEmpty()) {
            flaws.add(
                SetupFlawItem(
                    id = "stream_apps_no_hold",
                    title = "${streamAppsWithoutHold.size} livestream app(s) lack Stream Hold",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.LIVESTREAM,
                    explanation = "Apps like ${streamAppsWithoutHold.take(2).joinToString { it.appName }} may disconnect when toggling Kill-Switch or Secure Mode unless Stream Hold is enabled.",
                    howToFix = "Enable Stream Hold on livestream apps to preserve media connections while blocking SDK telemetry/push trackers.",
                    fixLabel = "Enable Stream Hold",
                    action = SetupFixAction.ENABLE_STREAM_HOLD,
                    isAutoFixable = true
                )
            )
        }

        if (prefs.isLockdownMode && !prefs.streamHoldPreserveMediaOnKillSwitch && appRules.any { it.isLivestreamSafe }) {
            flaws.add(
                SetupFlawItem(
                    id = "lockdown_cuts_streams",
                    title = "Kill-Switch cuts active livestream apps",
                    severity = SetupFlawSeverity.CRITICAL,
                    category = SetupFlawCategory.LIVESTREAM,
                    explanation = "Lockdown Kill-Switch is ON while Stream Hold media preservation is OFF, causing live rooms to drop.",
                    howToFix = "Enable Stream Hold preservation so live rooms stay connected while trackers stay blocked.",
                    fixLabel = "Preserve Streams",
                    action = SetupFixAction.FIX_STREAM_LOCKDOWN_CONFLICT,
                    isAutoFixable = true
                )
            )
        }

        // 6b. Push Messaging & Livestream Overlay Permission Exposure
        if (!prefs.blockPushGlobal) {
            flaws.add(
                SetupFlawItem(
                    id = "push_messaging_open",
                    title = "Global push messaging blocker is OFF",
                    severity = SetupFlawSeverity.TIP,
                    category = SetupFlawCategory.PROTECTION,
                    explanation = "Apps can receive background push/MQTT notifications and in-app popup triggers (FCM, OneSignal, MiPush, JPush, Braze) unless blocked per-app or globally.",
                    howToFix = "Enable Global Push Blocker or set per-app FG/BG/In-App push blocks in App Matrix.",
                    fixLabel = "Block Push Globally",
                    action = SetupFixAction.ENABLE_GLOBAL_PUSH_BLOCK,
                    isAutoFixable = true
                )
            )
        }

        val streamPackages = appRules.filter { it.isLivestreamSafe || it.streamHoldEnabled || it.streamMediaOnlyMode }
            .mapTo(HashSet()) { it.packageName }
        val streamOverlayProfile = permissionProfiles.firstOrNull { profile ->
            profile.packageName in streamPackages && profile.entries.any {
                it.permissionName == android.Manifest.permission.SYSTEM_ALERT_WINDOW && it.isOsGranted
            }
        }
        if (streamOverlayProfile != null) {
            flaws.add(
                SetupFlawItem(
                    id = "livestream_overlay_active",
                    title = "${streamOverlayProfile.appName} holds Draw Over Apps permission",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.LIVESTREAM,
                    explanation = "Overlay permission lets a livestream app render floating popups/lock screens over other content. Non-root Android cannot strip this automatically.",
                    howToFix = "Open Android's Overlay Settings for ${streamOverlayProfile.appName} and toggle 'Allow display over other apps' OFF.",
                    fixLabel = "Disable Overlay",
                    action = SetupFixAction.DISABLE_STREAM_OVERLAY_PERM,
                    isAutoFixable = false,
                    targetPackage = streamOverlayProfile.packageName
                )
            )
        }

        // 7. Isolation Box Flaws
        if (prefs.isolatedPackages.isNotEmpty() && !prefs.isolationSessionActive) {
            flaws.add(
                SetupFlawItem(
                    id = "isolation_unarmed",
                    title = "${prefs.isolatedPackages.size} isolated app(s) are not armed",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.ISOLATION,
                    explanation = "You added apps to the Isolation Box list, but the persistent isolation session is stopped.",
                    howToFix = "Arm the Isolation Box session so background, LAN, ad, and IP leaks stay sealed.",
                    fixLabel = "Arm Box",
                    action = SetupFixAction.ARM_ISOLATION_BOX,
                    isAutoFixable = true
                )
            )
        }
        if (prefs.isolatedPackages.isNotEmpty() && !prefs.isolationStripAdsTrackers) {
            flaws.add(
                SetupFlawItem(
                    id = "isolation_ads_open",
                    title = "Isolation Box ad/tracker stripping is OFF",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.ISOLATION,
                    explanation = "Apps inside your Isolation Box can still contact ad and tracker domains.",
                    howToFix = "Enable forced ad & tracker stripping inside the Isolation Box.",
                    fixLabel = "Strip Trackers",
                    action = SetupFixAction.ENABLE_ISOLATION_STRIP_ADS,
                    isAutoFixable = true
                )
            )
        }
        if (prefs.isolatedPackages.isNotEmpty() && !prefs.isolationBlockIpAndLocation) {
            flaws.add(
                SetupFlawItem(
                    id = "isolation_ip_loc_open",
                    title = "Isolation Box IP & location blocking is OFF",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.ISOLATION,
                    explanation = "Sandboxed apps may still probe STUN/WebRTC or Geo-IP endpoints.",
                    howToFix = "Turn on Isolation Box IP-Sharing & Location blocking.",
                    fixLabel = "Seal Box IP/Loc",
                    action = SetupFixAction.ENABLE_ISOLATION_IP_LOC_BLOCK,
                    isAutoFixable = true
                )
            )
        }

        // 8. Bypassed App Rules
        val bypassedApps = appRules.filter { !it.applyRules }
        if (bypassedApps.isNotEmpty()) {
            flaws.add(
                SetupFlawItem(
                    id = "bypassed_app_rules",
                    title = "${bypassedApps.size} app(s) bypass all firewall rules",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.PROTECTION,
                    explanation = "Apply Rules is turned OFF on: ${bypassedApps.take(3).joinToString { it.appName }}${if (bypassedApps.size > 3) "..." else ""}.",
                    howToFix = "Re-enable Apply Rules on bypassed apps (or review them in App Matrix).",
                    fixLabel = "Re-apply Rules",
                    action = SetupFixAction.APPLY_RULES_TO_BYPASSED_APPS,
                    isAutoFixable = true
                )
            )
        }

        // 9. Discovery Scanner Disabled
        if (!prefs.backgroundDiscoveryScanEnabled) {
            flaws.add(
                SetupFlawItem(
                    id = "discovery_disabled",
                    title = "Background tracker discovery scanner is OFF",
                    severity = SetupFlawSeverity.TIP,
                    category = SetupFlawCategory.PROTECTION,
                    explanation = "New trackers, push/control hosts, and permission changes won't be flagged for manual blocking.",
                    howToFix = "Turn on the Discovery Scanner to track new endpoints across Open, Secure, and Lockdown modes.",
                    fixLabel = "Enable Scanner",
                    action = SetupFixAction.ENABLE_DISCOVERY_SCANNER,
                    isAutoFixable = true
                )
            )
        }

        // 10. Anti-Disconnect & Battery / Always-On VPN
        if (!readiness.isBatteryUnrestricted) {
            flaws.add(
                SetupFlawItem(
                    id = "battery_restricted",
                    title = "Battery optimization can kill the firewall",
                    severity = SetupFlawSeverity.CRITICAL,
                    category = SetupFlawCategory.ANTI_KILL,
                    explanation = "Android may terminate the VPN service in Doze mode, causing silent disconnects and IP/tracker leaks.",
                    howToFix = "Set Net FVP Super to Unrestricted battery usage.",
                    fixLabel = "Fix Battery",
                    action = SetupFixAction.OPEN_BATTERY_OPTIMIZATION,
                    isAutoFixable = false
                )
            )
        }

        if (!prefs.preventAutoDisconnect || !prefs.autoReconnectOnRevoke) {
            flaws.add(
                SetupFlawItem(
                    id = "anti_disconnect_off",
                    title = "Anti-auto-disconnect watchdog is weak",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.ANTI_KILL,
                    explanation = "System cleaners or competing apps could stop the VPN shield without automatic recovery.",
                    howToFix = "Turn on Anti-Auto-Disconnect & Auto-Reconnect watchdog.",
                    fixLabel = "Arm Watchdog",
                    action = SetupFixAction.ENABLE_ANTI_DISCONNECT,
                    isAutoFixable = true
                )
            )
        }

        if (antiDisconnectKillers.isNotEmpty()) {
            flaws.add(
                SetupFlawItem(
                    id = "competing_killers_found",
                    title = "${antiDisconnectKillers.size} competing cleaner/VPN app(s) detected",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.ANTI_KILL,
                    explanation = "Installed apps (${antiDisconnectKillers.take(2).joinToString { it.second }}) can revoke Android's single VPN slot or stop background shields.",
                    howToFix = "Lock Net FVP Super with Android Always-On VPN (and optionally Block connections without VPN).",
                    fixLabel = "Open VPN Settings",
                    action = SetupFixAction.OPEN_ALWAYS_ON_VPN,
                    isAutoFixable = false
                )
            )
        }

        if (!readiness.hasUsageAccess) {
            flaws.add(
                SetupFlawItem(
                    id = "usage_access_missing",
                    title = "Foreground/Background detection needs Usage Access",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.PROTECTION,
                    explanation = "Without Usage Access, Net FVP cannot reliably tell which app is open on screen vs hidden in the background.",
                    howToFix = "Grant Usage Access to enable accurate FG/BG rules, Essential-Only Lockdown, and App Lock.",
                    fixLabel = "Grant Usage Access",
                    action = SetupFixAction.OPEN_USAGE_ACCESS,
                    isAutoFixable = false
                )
            )
        }

        // 11. Permission Drift
        val driftCount = permissionProfiles.sumOf { it.driftExposedCount }
        if (driftCount > 0) {
            flaws.add(
                SetupFlawItem(
                    id = "permission_drift",
                    title = "$driftCount cut-off permission(s) still granted by OS",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.PERMISSIONS,
                    explanation = "Non-root Android keeps OS toggles ON even after Net FVP marks them cut off (network leaks are sealed, but sensor/local access remains).",
                    howToFix = "Open Permissions Manager to review drifted apps and revoke them in Android Settings or via ADB script.",
                    fixLabel = "Open Permissions",
                    action = SetupFixAction.OPEN_PERMISSIONS_MANAGER,
                    isAutoFixable = false
                )
            )
        }

        // 12. Antivirus Cloud Database Freshness
        val threeDaysMs = 3L * 24L * 60L * 60L * 1000L
        if (!prefs.avCloudAutoUpdateDaily && !prefs.vpnStrictZeroLogMode) {
            flaws.add(
                SetupFlawItem(
                    id = "av_cloud_auto_off",
                    title = "Daily free AV cloud feed updates are OFF",
                    severity = SetupFlawSeverity.TIP,
                    category = SetupFlawCategory.MALWARE_DB,
                    explanation = "Malware, phishing, and MalwareBazaar SHA-256 hash signatures won't refresh daily automatically.",
                    howToFix = "Turn on daily free keyless AV feed sync (or keep OFF if you prefer strictly offline Zero-Log).",
                    fixLabel = "Enable Daily Sync",
                    action = SetupFixAction.ENABLE_CLOUD_AV_AUTO,
                    isAutoFixable = true
                )
            )
        } else if (!prefs.vpnStrictZeroLogMode && (prefs.lastAvCloudSyncMs == 0L || nowMs - prefs.lastAvCloudSyncMs > threeDaysMs)) {
            flaws.add(
                SetupFlawItem(
                    id = "av_cloud_stale",
                    title = "Antivirus signature database is outdated",
                    severity = SetupFlawSeverity.TIP,
                    category = SetupFlawCategory.MALWARE_DB,
                    explanation = if (prefs.lastAvCloudSyncMs == 0L) "No cloud threat feed sync has completed yet."
                    else "Last threat database update was over 3 days ago.",
                    howToFix = "Sync the free keyless feeds (HaGeZi, Phishing.Database, OpenPhish, StevenBlack, MalwareBazaar) now.",
                    fixLabel = "Sync Now",
                    action = SetupFixAction.SYNC_AV_CLOUD_NOW,
                    isAutoFixable = true
                )
            )
        }

        // 13. Vault Lock Tip
        if (!prefs.hasVaultLockConfigured) {
            flaws.add(
                SetupFlawItem(
                    id = "vault_unconfigured",
                    title = "PIN / Pattern Vault Lock is not configured",
                    severity = SetupFlawSeverity.TIP,
                    category = SetupFlawCategory.PROTECTION,
                    explanation = "Without a PIN or 3x3 Pattern, anyone holding your unlocked phone can disable firewall rules or view your Password Manager.",
                    howToFix = "Set a PIN or Pattern in Settings & Themes.",
                    fixLabel = "Configure Vault",
                    action = SetupFixAction.OPEN_SETTINGS_VAULT,
                    isAutoFixable = false
                )
            )
        }

        // 14. Newly Found Sinkhole Seal (works while VPN/Kill-Switch ON or OFF)
        if (pendingSinkholeCount > 0) {
            flaws.add(
                SetupFlawItem(
                    id = "unsealed_sinkhole_items",
                    title = "$pendingSinkholeCount newly found domain(s) waiting to be sinkholed",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.LEAK_GUARD,
                    explanation = "Background Discovery found new tracker, push, log-sharing, or control endpoints that aren't sealed into your local sinkhole blocklist yet.",
                    howToFix = "Seal all newly discovered hosts into your DNS sinkhole with one tap.",
                    fixLabel = "Seal Sinkholes",
                    action = SetupFixAction.SEAL_ALL_SINKHOLES,
                    isAutoFixable = true
                )
            )
        }

        // 15. Global Log / Crash Sharing Blocker
        if (!prefs.blockLogSharingGlobal) {
            flaws.add(
                SetupFlawItem(
                    id = "log_sharing_open",
                    title = "App crash & log-sharing uploads are allowed",
                    severity = SetupFlawSeverity.TIP,
                    category = SetupFlawCategory.PRIVACY_LOGS,
                    explanation = "Apps (including system apps) can upload diagnostic logs, crash dumps, and device telemetry to Crashlytics, Sentry, Bugsnag, and OEM servers.",
                    howToFix = "Block log sharing across all installed and system apps in one tap.",
                    fixLabel = "Block Log Sharing",
                    action = SetupFixAction.ENABLE_LOG_SHARING_BLOCK_ALL,
                    isAutoFixable = true
                )
            )
        }

        // 16. Anti-DDoS, Anti-Tapjack & Anti-Keylogger Quick Scan Checks
        if (!prefs.ddosProtectionEnabled) {
            flaws.add(
                SetupFlawItem(
                    id = "anti_ddos_off",
                    title = "Anti-DDoS flood rate limiter is OFF",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.PROTECTION,
                    explanation = "High-rate packet bursts or abusive background retry loops won't be throttled.",
                    howToFix = "Turn on Anti-DDoS packet-flood protection.",
                    fixLabel = "Enable Anti-DDoS",
                    action = SetupFixAction.ENABLE_ANTI_DDOS,
                    isAutoFixable = true
                )
            )
        }

        if (!prefs.antiTapjackingEnabled) {
            flaws.add(
                SetupFlawItem(
                    id = "anti_tapjack_off",
                    title = "Anti-Tapjacking overlay shield is OFF",
                    severity = SetupFlawSeverity.CRITICAL,
                    category = SetupFlawCategory.PROTECTION,
                    explanation = "Floating overlays could trick you into tapping hidden buttons inside Net FVP Super.",
                    howToFix = "Enable Anti-Tapjacking Shield to drop obscured/overlay touch events immediately.",
                    fixLabel = "Enable Anti-Tapjack",
                    action = SetupFixAction.ENABLE_ANTI_TAPJACK,
                    isAutoFixable = true
                )
            )
        }

        if (!prefs.antiKeyloggerEnabled) {
            flaws.add(
                SetupFlawItem(
                    id = "anti_keylogger_off",
                    title = "Anti-Keylogger monitoring is OFF",
                    severity = SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.PROTECTION,
                    explanation = "Third-party keyboards or Accessibility Services with key-capture power won't be flagged.",
                    howToFix = "Enable Anti-Keylogger monitoring.",
                    fixLabel = "Enable Anti-Keylog",
                    action = SetupFixAction.ENABLE_ANTI_KEYLOGGER,
                    isAutoFixable = true
                )
            )
        } else if (keyloggerRisks.isNotEmpty()) {
            val topRisk = keyloggerRisks.first()
            flaws.add(
                SetupFlawItem(
                    id = "keylogger_risk_detected",
                    title = "${keyloggerRisks.size} potential keylogger / input-capture app(s) found",
                    severity = if (topRisk.isAccessibilityService) SetupFlawSeverity.CRITICAL else SetupFlawSeverity.WARNING,
                    category = SetupFlawCategory.PERMISSIONS,
                    explanation = "${topRisk.appName}: ${topRisk.reason}",
                    howToFix = if (topRisk.isAccessibilityService) "Review Accessibility Services in Android Settings."
                    else "Review enabled third-party Keyboards in Android Settings.",
                    fixLabel = if (topRisk.isAccessibilityService) "Open Accessibility" else "Open Keyboards",
                    action = if (topRisk.isAccessibilityService) SetupFixAction.OPEN_ACCESSIBILITY_SETTINGS
                    else SetupFixAction.OPEN_INPUT_METHOD_SETTINGS,
                    isAutoFixable = false,
                    targetPackage = topRisk.packageName
                )
            )
        }

        // 17. Auto Intelligent Mode Tip
        if (prefs.autoIntelligentMode == AutoIntelligentMode.MANUAL) {
            flaws.add(
                SetupFlawItem(
                    id = "auto_mode_manual",
                    title = "Auto Intelligent Mode is set to Manual",
                    severity = SetupFlawSeverity.TIP,
                    category = SetupFlawCategory.PROTECTION,
                    explanation = "Enabling Auto Adapt automatically balances Payment Shield, Stream Hold, Anti-Keylogger, Sinkhole Auto-Seal, and Anti-Kill.",
                    howToFix = "Switch to Auto Adapt mode based on your needs.",
                    fixLabel = "Enable Auto Adapt",
                    action = SetupFixAction.ENABLE_AUTO_INTELLIGENT_MODE,
                    isAutoFixable = true
                )
            )
        }

        return flaws.sortedWith(compareBy<SetupFlawItem> { it.severity.rank }.thenBy { it.category.ordinal })
    }

    fun computeSecurityScore(flaws: List<SetupFlawItem>): SetupSecurityScore {
        val critical = flaws.count { it.severity == SetupFlawSeverity.CRITICAL }
        val warning = flaws.count { it.severity == SetupFlawSeverity.WARNING }
        val tip = flaws.count { it.severity == SetupFlawSeverity.TIP }
        val penalty = (critical * 12) + (warning * 5) + (tip * 2)
        val rawScore = (100 - penalty).coerceIn(0, 100)
        val grade = when {
            rawScore >= 95 -> "A+"
            rawScore >= 85 -> "A"
            rawScore >= 72 -> "B"
            rawScore >= 55 -> "C"
            else -> "D"
        }
        return SetupSecurityScore(
            score = rawScore,
            maxScore = 100,
            criticalCount = critical,
            warningCount = warning,
            tipCount = tip,
            gradeLabel = grade
        )
    }

    fun recommendedZeroLogDoh(): DohProvider = DohProvider.MULLVAD_ADBLOCK
}
