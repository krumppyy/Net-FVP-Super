package com.example.vpn

import com.example.data.local.AppRuleEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.FirewallPreferences
import com.example.data.model.NetworkOnlyMode
import com.example.ui.PermissionReadinessState

enum class TotalScanCategory(val label: String) {
    FIREWALL("Firewall"),
    APPS("Apps"),
    PRIVACY("Privacy"),
    WIFI("Wi-Fi"),
    PERMISSIONS("OS"),
    VPN_CONTROL("VPN Control")
}

enum class TotalScanSeverity(val label: String, val penalty: Int) {
    CRITICAL("Critical", 18),
    HIGH("High", 12),
    MEDIUM("Medium", 7),
    INFO("Tip", 3)
}

enum class TotalScanFixAction {
    NONE_MANUAL,
    ENABLE_ADBLOCKER,
    ENABLE_BG_TRACKERS,
    ENABLE_DOH,
    ENABLE_IPV6_GUARD,
    ENABLE_NEARBY_LAN_BLOCK,
    ENABLE_PLAINTEXT_HTTP_BLOCK,
    ENABLE_QUIC_BLOCK,
    ENABLE_DOH_CANARY_BLOCK,
    ENABLE_STUN_WEBRTC_BLOCK,
    ENABLE_DNS_REBINDING_GUARD,
    ENABLE_EXPLOIT_INSPECTION,
    ENABLE_DDOS_AND_PORTSCAN,
    ENABLE_WIFI_EVIL_TWIN,
    ENABLE_CLOUD_C2_AND_HOMOGRAPH,
    ENABLE_PUSH_GLOBAL_BLOCK,
    ENABLE_ANTI_TAPJACKING,
    ENABLE_HUMAN_ONLY_VPN_LOCK,
    ENABLE_QUARANTINE_NEW_APPS,
    ENABLE_NO_LOG_GLOBAL,
    ENABLE_LOG_SHARE_BLOCK,
    HARDEN_ISOLATION_BOX_RULES,
    ENFORCE_APPLY_RULES_ON_ALL_APPS,
    ENFORCE_LOCKDOWN_ESSENTIAL_ONLY,
    CLEAR_ADS_OVERRIDES
}

data class TotalScanFlaw(
    val id: String,
    val title: String,
    val description: String,
    val category: TotalScanCategory,
    val severity: TotalScanSeverity,
    val canAutoFix: Boolean,
    val fixAction: TotalScanFixAction,
    val manualHint: String = ""
)

data class TotalScanReport(
    val scannedAtMs: Long,
    val score: Int,
    val flaws: List<TotalScanFlaw>,
    val passedCount: Int,
    val totalChecks: Int,
    val summary: String
) {
    val autoFixableCount: Int
        get() = flaws.count { it.canAutoFix }

    val manualCount: Int
        get() = flaws.count { !it.canAutoFix }
}

data class TotalScanAutoFixResult(
    val updatedPrefs: FirewallPreferences,
    val updatedRules: List<AppRuleEntity>,
    val fixedCount: Int,
    val skippedManualCount: Int
)

/**
 * Unified, pure-Kotlin Total Scan Engine.
 * Audits firewall rules, per-app exposure, Isolation Box, privacy/leak shields, Wi-Fi safety,
 * OS permission readiness, and human-only VPN control rules — with honest Auto-Fix.
 * Strictly NEVER toggles VPN ON/OFF automatically (respects human-only slider rule).
 */
object TotalScanEngine {

    fun evaluateSnapshot(
        prefs: FirewallPreferences,
        appRules: List<AppRuleEntity>,
        isVpnRunning: Boolean,
        hasVpnConsent: Boolean,
        permissions: PermissionReadinessState,
        appLockReadiness: AppLockReadiness,
        activeNetwork: ActiveNetworkState,
        wifiReport: WifiSecurityReport? = null,
        competingVpnCount: Int = 0,
        nowMs: Long = System.currentTimeMillis()
    ): TotalScanReport {
        val flaws = mutableListOf<TotalScanFlaw>()
        var totalChecks = 0
        var passed = 0

        fun check(ok: Boolean, flaw: TotalScanFlaw) {
            totalChecks++
            if (ok) passed++ else flaws.add(flaw)
        }

        // 1. Human-Only VPN Control & Runtime Status (Auto-Fix NEVER toggles VPN ON/OFF!)
        check(
            prefs.humanOnlyVpnControl,
            TotalScanFlaw(
                id = "vpn_human_only_off",
                title = "Human-Only VPN Lock is OFF",
                description = "Background boot rules or watchdog jobs could restart the VPN automatically.",
                category = TotalScanCategory.VPN_CONTROL,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_HUMAN_ONLY_VPN_LOCK
            )
        )
        check(
            hasVpnConsent,
            TotalScanFlaw(
                id = "os_vpn_consent",
                title = "VPN Permission Not Granted",
                description = "Android has not granted local VPN firewall permission yet.",
                category = TotalScanCategory.PERMISSIONS,
                severity = TotalScanSeverity.CRITICAL,
                canAutoFix = false,
                fixAction = TotalScanFixAction.NONE_MANUAL,
                manualHint = "Slide the VPN switch right on Home to approve Android's VPN prompt."
            )
        )
        check(
            isVpnRunning,
            TotalScanFlaw(
                id = "vpn_runtime_off",
                title = "VPN Firewall is Currently OFF",
                description = "Your rules are saved, but traffic is not filtered until you turn the VPN ON.",
                category = TotalScanCategory.VPN_CONTROL,
                severity = TotalScanSeverity.CRITICAL,
                canAutoFix = false,
                fixAction = TotalScanFixAction.NONE_MANUAL,
                manualHint = "Human-only rule active — slide the VPN switch right on Home yourself."
            )
        )

        // 2. Core Firewall & Network Guards
        check(
            prefs.adBlockerGlobalEnabled && prefs.categoryAdsEnabled,
            TotalScanFlaw(
                id = "fw_adblocker_off",
                title = "Global AdBlocker is OFF",
                description = "Ad networks and tracking banners can load across apps.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_ADBLOCKER
            )
        )
        check(
            prefs.blockBackgroundTrackersGlobal,
            TotalScanFlaw(
                id = "fw_bg_trackers_off",
                title = "Background Tracker Blocker is OFF",
                description = "Apps may phone home to analytics servers while closed or screen is off.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.HIGH,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_BG_TRACKERS
            )
        )
        check(
            prefs.dohEnabled,
            TotalScanFlaw(
                id = "fw_doh_off",
                title = "Encrypted DNS (DoH) is OFF",
                description = "Wi-Fi routers and ISPs can see the websites and app domains you visit.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.HIGH,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_DOH
            )
        )
        check(
            prefs.ipv6LeakProtection,
            TotalScanFlaw(
                id = "fw_ipv6_off",
                title = "IPv6 Leak Protection is OFF",
                description = "Apps may bypass firewall and DNS rules over IPv6.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.HIGH,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_IPV6_GUARD
            )
        )
        check(
            prefs.blockNearbyLanGlobal,
            TotalScanFlaw(
                id = "fw_lan_scan_open",
                title = "Local Wi-Fi / LAN Discovery Allowed",
                description = "Apps can scan nearby devices via mDNS, SSDP, and NetBIOS.",
                category = TotalScanCategory.WIFI,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_NEARBY_LAN_BLOCK
            )
        )
        check(
            prefs.blockPlaintextHttp,
            TotalScanFlaw(
                id = "fw_http_open",
                title = "Unencrypted HTTP (Port 80) Allowed",
                description = "Unencrypted web traffic can be intercepted on public Wi-Fi.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_PLAINTEXT_HTTP_BLOCK
            )
        )
        check(
            prefs.blockQuicUdp443,
            TotalScanFlaw(
                id = "fw_quic_open",
                title = "QUIC / HTTP3 (UDP 443) Allowed",
                description = "Some browsers and apps use QUIC to bypass domain/SNI filtering.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_QUIC_BLOCK
            )
        )
        check(
            prefs.blockDohCanaryAndResolvers,
            TotalScanFlaw(
                id = "fw_doh_bypass_open",
                title = "Hardcoded 3rd-Party DNS Resolvers Open",
                description = "Apps can hardcode external DoH/DoT IPs to skip your DNS filter.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_DOH_CANARY_BLOCK
            )
        )
        check(
            prefs.blockStunWebRtcLeaks,
            TotalScanFlaw(
                id = "fw_stun_open",
                title = "STUN / WebRTC IP Leak Guard is OFF",
                description = "Real IP address probing over STUN/TURN ports is allowed.",
                category = TotalScanCategory.PRIVACY,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_STUN_WEBRTC_BLOCK
            )
        )
        check(
            prefs.dnsRebindingGuardEnabled,
            TotalScanFlaw(
                id = "fw_dns_rebinding_off",
                title = "DNS Rebinding / SSRF Guard is OFF",
                description = "Malicious sites could resolve to private LAN or metadata IPs.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.HIGH,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_DNS_REBINDING_GUARD
            )
        )
        check(
            prefs.exploitPayloadInspectionEnabled,
            TotalScanFlaw(
                id = "fw_exploit_off",
                title = "Exploit Payload Shield is OFF",
                description = "Cleartext LFI, JNDI, SQLi, and SSRF probes are not inspected.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_EXPLOIT_INSPECTION
            )
        )
        check(
            prefs.ddosProtectionEnabled && prefs.portScanDetectionEnabled,
            TotalScanFlaw(
                id = "fw_ddos_off",
                title = "Flood / Port-Scan Shield Incomplete",
                description = "DDoS burst control or port-scan detection is disabled.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_DDOS_AND_PORTSCAN
            )
        )
        check(
            prefs.blockCloudC2Abuse && prefs.blockHomographPhishingDns,
            TotalScanFlaw(
                id = "fw_c2_phish_off",
                title = "Cloud C2 / Phishing DNS Guard Incomplete",
                description = "Covert bot C2 channels or look-alike phishing domains are not fully blocked.",
                category = TotalScanCategory.FIREWALL,
                severity = TotalScanSeverity.HIGH,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_CLOUD_C2_AND_HOMOGRAPH
            )
        )
        check(
            prefs.blockPushGlobal && prefs.blockPushMqttPorts,
            TotalScanFlaw(
                id = "fw_push_open",
                title = "Global Push Messaging Blocker is OFF",
                description = "Background push pings and MQTT signaling sockets remain allowed.",
                category = TotalScanCategory.PRIVACY,
                severity = TotalScanSeverity.INFO,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_PUSH_GLOBAL_BLOCK
            )
        )
        check(
            prefs.antiTapjackingEnabled,
            TotalScanFlaw(
                id = "priv_tapjacking_off",
                title = "Anti-Tapjacking Overlay Shield is OFF",
                description = "Hidden overlays could intercept touches on sensitive controls.",
                category = TotalScanCategory.PRIVACY,
                severity = TotalScanSeverity.HIGH,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_ANTI_TAPJACKING
            )
        )
        check(
            prefs.quarantineNewInstalledApps,
            TotalScanFlaw(
                id = "apps_quarantine_off",
                title = "New App Auto-Quarantine is OFF",
                description = "Newly installed apps can access the internet before you review them.",
                category = TotalScanCategory.APPS,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_QUARANTINE_NEW_APPS
            )
        )
        check(
            prefs.isolationStripAdsTrackers && prefs.isolationBlockBgAndLan && prefs.isolationBlockCleartextQuicStun && prefs.isolationBlockIpAndLocation,
            TotalScanFlaw(
                id = "iso_rules_weak",
                title = "Isolation Box Hardening Incomplete",
                description = "Some Isolation Box protections (ads, background/LAN, cleartext/QUIC, IP/location) are disabled.",
                category = TotalScanCategory.PRIVACY,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = true,
                fixAction = TotalScanFixAction.HARDEN_ISOLATION_BOX_RULES
            )
        )
        check(
            prefs.blockLogSharingGlobal,
            TotalScanFlaw(
                id = "priv_log_share_open",
                title = "Crash / Log Sharing Allowed Globally",
                description = "Apps may send diagnostic and crash logs to third-party servers.",
                category = TotalScanCategory.PRIVACY,
                severity = TotalScanSeverity.INFO,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_LOG_SHARE_BLOCK
            )
        )
        check(
            prefs.noLogGlobalPolicy,
            TotalScanFlaw(
                id = "priv_nolog_off",
                title = "Global No-Log Policy is OFF",
                description = "Connection entries are logged locally for Activity inspection.",
                category = TotalScanCategory.PRIVACY,
                severity = TotalScanSeverity.INFO,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_NO_LOG_GLOBAL
            )
        )

        // 3. Per-App Rule Exposure
        val bypassedApps = appRules.count { !it.applyRules }
        check(
            bypassedApps == 0,
            TotalScanFlaw(
                id = "apps_bypassed_rules",
                title = "$bypassedApps App(s) Bypass Firewall Rules",
                description = "These apps have 'Apply Rules' turned OFF and skip firewall filters.",
                category = TotalScanCategory.APPS,
                severity = TotalScanSeverity.HIGH,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENFORCE_APPLY_RULES_ON_ALL_APPS
            )
        )

        val looseLockdownApps = appRules.count { it.bypassLockdown && !it.lockdownEssentialOnly }
        if (prefs.effectiveNetworkOnlyMode() == NetworkOnlyMode.LOCKDOWN || appRules.any { it.bypassLockdown }) {
            check(
                looseLockdownApps == 0,
                TotalScanFlaw(
                    id = "apps_loose_lockdown",
                    title = "$looseLockdownApps Lockdown App(s) Lack Essential-Only Mode",
                    description = "Allowed Lockdown apps can contact ads/trackers unless restricted to essential connections.",
                    category = TotalScanCategory.APPS,
                    severity = TotalScanSeverity.MEDIUM,
                    canAutoFix = true,
                    fixAction = TotalScanFixAction.ENFORCE_LOCKDOWN_ESSENTIAL_ONLY
                )
            )
        }

        val adsOverrides = appRules.count { it.allowAdsOverride }
        check(
            adsOverrides == 0,
            TotalScanFlaw(
                id = "apps_ads_override",
                title = "$adsOverrides App(s) Manually Allow Ads",
                description = "Per-app ad override allows ads even when the Global AdBlocker is ON.",
                category = TotalScanCategory.APPS,
                severity = TotalScanSeverity.INFO,
                canAutoFix = true,
                fixAction = TotalScanFixAction.CLEAR_ADS_OVERRIDES
            )
        )

        // 4. Wi-Fi Security
        check(
            prefs.wifiEvilTwinMonitorEnabled,
            TotalScanFlaw(
                id = "wifi_evil_twin_off",
                title = "Wi-Fi Evil-Twin Monitor is OFF",
                description = "Suspicious BSSID or Wi-Fi downgrade changes will not raise alerts.",
                category = TotalScanCategory.WIFI,
                severity = TotalScanSeverity.HIGH,
                canAutoFix = true,
                fixAction = TotalScanFixAction.ENABLE_WIFI_EVIL_TWIN
            )
        )
        if (wifiReport != null && wifiReport.isConnectedToWifi && wifiReport.vulnerabilities.isNotEmpty()) {
            val highWifiRisk = wifiReport.securityLevel == WifiSecurityLevel.CRITICAL ||
                wifiReport.securityLevel == WifiSecurityLevel.HIGH
            check(
                !highWifiRisk,
                TotalScanFlaw(
                    id = "wifi_network_weak",
                    title = "Weak Wi-Fi Detected (${wifiReport.securityLevel.label})",
                    description = wifiReport.vulnerabilities.firstOrNull()?.let { "${it.title}: ${it.explanation}" }
                        ?: "Current Wi-Fi network has security weaknesses.",
                    category = TotalScanCategory.WIFI,
                    severity = if (highWifiRisk) TotalScanSeverity.HIGH else TotalScanSeverity.MEDIUM,
                    canAutoFix = false,
                    fixAction = TotalScanFixAction.NONE_MANUAL,
                    manualHint = "Switch to WPA3/WPA2 Wi-Fi or mobile data when doing sensitive work."
                )
            )
        }

        // 5. OS Permission Readiness (manual only)
        check(
            permissions.hasUsageAccess,
            TotalScanFlaw(
                id = "os_usage_access",
                title = "Usage Access Missing",
                description = "Needed to tell foreground vs background apps apart and enforce App Lock.",
                category = TotalScanCategory.PERMISSIONS,
                severity = TotalScanSeverity.HIGH,
                canAutoFix = false,
                fixAction = TotalScanFixAction.NONE_MANUAL,
                manualHint = "Enable Net FVP Super in Android Usage Access settings."
            )
        )
        check(
            permissions.isBatteryUnrestricted,
            TotalScanFlaw(
                id = "os_battery_restricted",
                title = "Battery Optimization May Pause Firewall",
                description = "Android may suspend background filtering when the screen is off.",
                category = TotalScanCategory.PERMISSIONS,
                severity = TotalScanSeverity.MEDIUM,
                canAutoFix = false,
                fixAction = TotalScanFixAction.NONE_MANUAL,
                manualHint = "Set Net FVP Super to Unrestricted in Android Battery settings."
            )
        )
        if (prefs.appLockEngineEnabled && !appLockReadiness.isReadyForBackgroundLock) {
            check(
                false,
                TotalScanFlaw(
                    id = "os_applock_ready",
                    title = "App Lock Needs Overlay / Usage Access",
                    description = appLockReadiness.statusMessage,
                    category = TotalScanCategory.PERMISSIONS,
                    severity = TotalScanSeverity.HIGH,
                    canAutoFix = false,
                    fixAction = TotalScanFixAction.NONE_MANUAL,
                    manualHint = "Grant Usage Access and Display Over Other Apps in Android Settings."
                )
            )
        }
        if (competingVpnCount > 0) {
            check(
                false,
                TotalScanFlaw(
                    id = "os_competing_vpns",
                    title = "$competingVpnCount Other VPN App(s) Installed",
                    description = "Only one VPN can hold Android's slot at a time; another VPN could displace Net FVP Super.",
                    category = TotalScanCategory.VPN_CONTROL,
                    severity = TotalScanSeverity.INFO,
                    canAutoFix = false,
                    fixAction = TotalScanFixAction.NONE_MANUAL,
                    manualHint = "Review competing VPN apps in Rules / Pro Tools."
                )
            )
        }

        val totalPenalty = flaws.sumOf { it.severity.penalty }
        val score = (100 - totalPenalty).coerceIn(0, 100)
        val sortedFlaws = flaws.sortedBy { it.severity.ordinal }
        val autoCount = sortedFlaws.count { it.canAutoFix }
        val summary = when {
            sortedFlaws.isEmpty() -> "All $totalChecks checks passed — no flaws found."
            autoCount > 0 -> "Score $score/100 · ${sortedFlaws.size} flaw(s) found ($autoCount auto-fixable)."
            else -> "Score $score/100 · ${sortedFlaws.size} manual check(s) remaining."
        }

        return TotalScanReport(
            scannedAtMs = nowMs,
            score = score,
            flaws = sortedFlaws,
            passedCount = passed,
            totalChecks = totalChecks,
            summary = summary
        )
    }

    fun applyAutoFix(
        prefs: FirewallPreferences,
        appRules: List<AppRuleEntity>,
        flaw: TotalScanFlaw
    ): TotalScanAutoFixResult = applyAllAutoFixes(prefs, appRules, listOf(flaw))

    /**
     * Applies all safe rule/config fixes automatically.
     * STRICT GUARANTEE: NEVER modifies isFirewallEnabled or humanVpnTargetOn (human-only slider!).
     */
    fun applyAllAutoFixes(
        prefs: FirewallPreferences,
        appRules: List<AppRuleEntity>,
        flaws: List<TotalScanFlaw>
    ): TotalScanAutoFixResult {
        var nextPrefs = prefs
        val nextRules = appRules.toMutableList()
        var fixedCount = 0
        var skippedManual = 0

        for (flaw in flaws) {
            if (!flaw.canAutoFix || flaw.fixAction == TotalScanFixAction.NONE_MANUAL) {
                skippedManual++
                continue
            }
            when (flaw.fixAction) {
                TotalScanFixAction.ENABLE_ADBLOCKER -> {
                    nextPrefs = nextPrefs.copy(adBlockerGlobalEnabled = true, categoryAdsEnabled = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_BG_TRACKERS -> {
                    nextPrefs = nextPrefs.copy(blockBackgroundTrackersGlobal = true, categoryTrackersEnabled = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_DOH -> {
                    nextPrefs = nextPrefs.copy(dohEnabled = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_IPV6_GUARD -> {
                    nextPrefs = nextPrefs.copy(ipv6LeakProtection = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_NEARBY_LAN_BLOCK -> {
                    nextPrefs = nextPrefs.copy(
                        blockNearbyLanGlobal = true,
                        blockMdns = true,
                        blockSsdpUpnp = true,
                        blockNetbiosLlmnr = true
                    )
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_PLAINTEXT_HTTP_BLOCK -> {
                    nextPrefs = nextPrefs.copy(blockPlaintextHttp = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_QUIC_BLOCK -> {
                    nextPrefs = nextPrefs.copy(blockQuicUdp443 = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_DOH_CANARY_BLOCK -> {
                    nextPrefs = nextPrefs.copy(blockDohCanaryAndResolvers = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_STUN_WEBRTC_BLOCK -> {
                    nextPrefs = nextPrefs.copy(blockStunWebRtcLeaks = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_DNS_REBINDING_GUARD -> {
                    nextPrefs = nextPrefs.copy(dnsRebindingGuardEnabled = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_EXPLOIT_INSPECTION -> {
                    nextPrefs = nextPrefs.copy(exploitPayloadInspectionEnabled = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_DDOS_AND_PORTSCAN -> {
                    nextPrefs = nextPrefs.copy(ddosProtectionEnabled = true, portScanDetectionEnabled = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_WIFI_EVIL_TWIN -> {
                    nextPrefs = nextPrefs.copy(wifiEvilTwinMonitorEnabled = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_CLOUD_C2_AND_HOMOGRAPH -> {
                    nextPrefs = nextPrefs.copy(blockCloudC2Abuse = true, blockHomographPhishingDns = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_PUSH_GLOBAL_BLOCK -> {
                    nextPrefs = nextPrefs.copy(
                        blockPushGlobal = true,
                        blockPushMqttPorts = true,
                        blockOverlaySignalingGlobal = true
                    )
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_ANTI_TAPJACKING -> {
                    nextPrefs = nextPrefs.copy(antiTapjackingEnabled = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_HUMAN_ONLY_VPN_LOCK -> {
                    nextPrefs = nextPrefs.copy(humanOnlyVpnControl = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_QUARANTINE_NEW_APPS -> {
                    nextPrefs = nextPrefs.copy(quarantineNewInstalledApps = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_NO_LOG_GLOBAL -> {
                    nextPrefs = nextPrefs.copy(noLogGlobalPolicy = true)
                    fixedCount++
                }
                TotalScanFixAction.ENABLE_LOG_SHARE_BLOCK -> {
                    nextPrefs = nextPrefs.copy(blockLogSharingGlobal = true)
                    fixedCount++
                }
                TotalScanFixAction.HARDEN_ISOLATION_BOX_RULES -> {
                    nextPrefs = nextPrefs.copy(
                        isolationStripAdsTrackers = true,
                        isolationBlockBgAndLan = true,
                        isolationBlockCleartextQuicStun = true,
                        isolationBlockIpAndLocation = true,
                        isolationWipeClipboardOnSwitch = true
                    )
                    fixedCount++
                }
                TotalScanFixAction.ENFORCE_APPLY_RULES_ON_ALL_APPS -> {
                    for (i in nextRules.indices) {
                        if (!nextRules[i].applyRules) {
                            nextRules[i] = nextRules[i].copy(applyRules = true, isCustomConfigured = true)
                        }
                    }
                    fixedCount++
                }
                TotalScanFixAction.ENFORCE_LOCKDOWN_ESSENTIAL_ONLY -> {
                    for (i in nextRules.indices) {
                        if (nextRules[i].bypassLockdown && !nextRules[i].lockdownEssentialOnly) {
                            nextRules[i] = nextRules[i].copy(lockdownEssentialOnly = true, isCustomConfigured = true)
                        }
                    }
                    fixedCount++
                }
                TotalScanFixAction.CLEAR_ADS_OVERRIDES -> {
                    for (i in nextRules.indices) {
                        if (nextRules[i].allowAdsOverride) {
                            nextRules[i] = nextRules[i].copy(allowAdsOverride = false, isCustomConfigured = true)
                        }
                    }
                    fixedCount++
                }
                TotalScanFixAction.NONE_MANUAL -> skippedManual++
            }
        }

        // Belt-and-suspenders invariant: Auto-Fix can NEVER alter VPN running target state
        nextPrefs = nextPrefs.copy(
            isFirewallEnabled = prefs.isFirewallEnabled,
            humanVpnTargetOn = prefs.humanVpnTargetOn,
            lastHumanVpnToggleMs = prefs.lastHumanVpnToggleMs
        )

        return TotalScanAutoFixResult(
            updatedPrefs = nextPrefs,
            updatedRules = nextRules,
            fixedCount = fixedCount,
            skippedManualCount = skippedManual
        )
    }
}
