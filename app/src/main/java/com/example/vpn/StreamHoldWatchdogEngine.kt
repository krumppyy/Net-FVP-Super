package com.example.vpn

import com.example.data.local.AppRuleEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.ActiveTransport
import com.example.data.model.AutoIntelligentMode
import com.example.data.model.DohProvider
import com.example.data.model.FirewallPreferences

enum class StreamHoldCheckStatus(val label: String) {
    PASS("ON"),
    SEALED("SEALED"),
    NEEDS_USER("MANUAL")
}

data class StreamHoldCheckItem(
    val id: String,
    val title: String,
    val detail: String,
    val status: StreamHoldCheckStatus
)

data class StreamHoldWatchdogReport(
    val timestampMs: Long,
    val score: Int,
    val sealedCount: Int,
    val needsUserCount: Int,
    val networkDropped: Boolean,
    val assignedVpnProfile: String,
    val items: List<StreamHoldCheckItem>,
    val summary: String
)

data class StreamHoldSealResult(
    val updatedPrefs: FirewallPreferences,
    val updatedRules: List<AppRuleEntity>,
    val report: StreamHoldWatchdogReport
)

/**
 * Pure, testable 24x7 StreamHold Mode Watchdog Engine.
 * Continuously audits and auto-seals all 19 requested protections while strictly
 * preserving the human-only VPN ON/OFF slider state (isFirewallEnabled / humanVpnTargetOn).
 */
object StreamHoldWatchdogEngine {

    val RECOMMENDED_DOH_PROVIDER: DohProvider = DohProvider.MULLVAD_ADBLOCK

    const val ASSIGNED_VPN_PROFILE_LABEL =
        "Mullvad AdBlock Zero-Log DoH + DNS0/Quad9 Failover + IPv6 Leak Guard"

    /**
     * Auto-assigns the most secure StreamHold VPN/DoH/shield profile.
     * STRICT INVARIANT: Never modifies isFirewallEnabled, humanVpnTargetOn, or lastHumanVpnToggleMs.
     */
    fun applyHardenedStreamHoldProfile(prefs: FirewallPreferences): FirewallPreferences {
        val assignZeroLog = prefs.streamHoldSsdWriteGuardEnabled
        val assignSecureVpn = prefs.streamHoldAutoAssignSecureVpn
        return prefs.copy(
            streamHoldShieldModeEnabled = true,
            streamHoldWatchdogEnabled = true,
            streamHoldSsdWriteGuardEnabled = true,
            streamHoldInsecurePortBlock = true,
            streamHoldAntiMiningEnabled = true,
            streamHoldAntiFtpHackEnabled = true,
            streamHoldAntiPopupEnabled = true,
            streamHoldAntiApiDisconnectEnabled = true,
            streamHoldAntiNetworkDropEnabled = true,
            streamHoldAutoAssignSecureVpn = assignSecureVpn,
            // Most secure VPN/DoH profile (strictly preserves human-only VPN power slider!)
            dohEnabled = true,
            dohProvider = if (assignSecureVpn) RECOMMENDED_DOH_PROVIDER else prefs.dohProvider,
            allowPlaintextDnsFallback = false,
            ipv6LeakProtection = true,
            blockDohCanaryAndResolvers = true,
            dnsRebindingGuardEnabled = true,
            disableSystemPtrLookups = true,
            blockDnsBypassPorts = true,
            // Insecure port & connection blocking
            blockPlaintextHttp = true,
            blockDangerousPorts = true,
            blockStunWebRtcLeaks = true,
            blockCloudC2Abuse = true,
            blockHomographPhishingDns = true,
            exploitPayloadInspectionEnabled = true,
            // DDoS, attack & anti-keylogger/tapjacking
            ddosProtectionEnabled = true,
            portScanDetectionEnabled = true,
            wifiEvilTwinMonitorEnabled = true,
            antiTapjackingEnabled = true,
            antiKeyloggerEnabled = true,
            // Ads, popup, FG + BG trackers, push & messaging
            adBlockerGlobalEnabled = true,
            categoryAdsEnabled = true,
            categoryTrackersEnabled = true,
            categoryTelemetryEnabled = true,
            categoryMalwareEnabled = true,
            categoryCryptoEnabled = true,
            blockForegroundTrackersGlobal = true,
            blockBackgroundTrackersGlobal = true,
            blockPushGlobal = true,
            blockPushMqttPorts = true,
            blockOverlaySignalingGlobal = true,
            // Stream anti-cut, anti-API-disconnect & SSD zero-log write guard
            livestreamAntiCutEnabled = true,
            streamHoldPreserveMediaOnKillSwitch = true,
            streamBlockPushAndTelemetry = true,
            autoIntelligentMode = AutoIntelligentMode.APEX_ZERO_TRUST_STREAM,
            vpnStrictZeroLogMode = if (assignZeroLog) true else prefs.vpnStrictZeroLogMode,
            blockNearbyLanGlobal = true,
            block2gDowngradeGlobal = true,
            quarantineNewInstalledApps = true,
            // STRICT HUMAN-ONLY PRESERVATION:
            isFirewallEnabled = prefs.isFirewallEnabled,
            humanVpnTargetOn = prefs.humanVpnTargetOn,
            lastHumanVpnToggleMs = prefs.lastHumanVpnToggleMs
        )
    }

    /**
     * Audits every StreamHold defense, auto-seals any drifted setting or livestream app rule,
     * and produces a structured report for live UI display and ThreatEvent logging.
     */
    fun auditAndSeal(
        prefs: FirewallPreferences,
        appRules: List<AppRuleEntity>,
        isVpnRunning: Boolean,
        activeNetwork: ActiveNetworkState,
        nowMs: Long = System.currentTimeMillis()
    ): StreamHoldSealResult {
        var sealed = 0
        var needsUser = 0
        val items = mutableListOf<StreamHoldCheckItem>()
        var p = prefs

        fun checkAndSeal(
            id: String,
            title: String,
            isOk: Boolean,
            okDetail: String,
            sealedDetail: String,
            sealTransform: (FirewallPreferences) -> FirewallPreferences
        ) {
            if (isOk) {
                items.add(StreamHoldCheckItem(id, title, okDetail, StreamHoldCheckStatus.PASS))
            } else {
                p = sealTransform(p)
                sealed++
                items.add(StreamHoldCheckItem(id, title, sealedDetail, StreamHoldCheckStatus.SEALED))
            }
        }

        // 1. Most Secure VPN / DoH Profile Assignment (respects human-only slider)
        val secureVpnOk = p.dohEnabled &&
            (!p.streamHoldAutoAssignSecureVpn || p.dohProvider == RECOMMENDED_DOH_PROVIDER) &&
            !p.allowPlaintextDnsFallback &&
            p.ipv6LeakProtection &&
            p.blockDohCanaryAndResolvers &&
            p.dnsRebindingGuardEnabled &&
            p.disableSystemPtrLookups
        checkAndSeal(
            id = "vpn_profile",
            title = "Most Secure VPN / DoH Profile",
            isOk = secureVpnOk,
            okDetail = ASSIGNED_VPN_PROFILE_LABEL,
            sealedDetail = "Re-assigned Mullvad AdBlock Zero-Log DoH + IPv6 leak guard",
            sealTransform = {
                it.copy(
                    dohEnabled = true,
                    dohProvider = if (it.streamHoldAutoAssignSecureVpn) RECOMMENDED_DOH_PROVIDER else it.dohProvider,
                    allowPlaintextDnsFallback = false,
                    ipv6LeakProtection = true,
                    blockDohCanaryAndResolvers = true,
                    dnsRebindingGuardEnabled = true,
                    disableSystemPtrLookups = true
                )
            }
        )

        // 2. Human-only VPN slider runtime check (never auto-flipped ON!)
        if (isVpnRunning) {
            items.add(
                StreamHoldCheckItem(
                    id = "vpn_tunnel",
                    title = "Live VPN Tunnel",
                    detail = "Active and enforcing StreamHold packet guards",
                    status = StreamHoldCheckStatus.PASS
                )
            )
        } else {
            needsUser++
            items.add(
                StreamHoldCheckItem(
                    id = "vpn_tunnel",
                    title = "Live VPN Tunnel (Human Slider)",
                    detail = "Profile sealed. Slide VPN ON on Home to activate packet blocking.",
                    status = StreamHoldCheckStatus.NEEDS_USER
                )
            )
        }

        // 3. Popup Blocker
        checkAndSeal(
            id = "popup_blocker",
            title = "Popup & Overlay Blocker",
            isOk = p.streamHoldAntiPopupEnabled && p.blockOverlaySignalingGlobal,
            okDetail = "Interstitials, popunders & in-app prompts blocked",
            sealedDetail = "Re-sealed popup and overlay prompt blocker",
            sealTransform = { it.copy(streamHoldAntiPopupEnabled = true, blockOverlaySignalingGlobal = true) }
        )

        // 4. AdBlocker
        checkAndSeal(
            id = "ad_blocker",
            title = "AdBlocker Engine",
            isOk = p.adBlockerGlobalEnabled && p.categoryAdsEnabled,
            okDetail = "Ad domains sinkholed instantaneously",
            sealedDetail = "Re-enabled global AdBlocker & ads category",
            sealTransform = { it.copy(adBlockerGlobalEnabled = true, categoryAdsEnabled = true) }
        )

        // 5. FG + BG Tracker Blocker
        checkAndSeal(
            id = "fg_bg_trackers",
            title = "FG & BG Tracker Blocker",
            isOk = p.blockForegroundTrackersGlobal && p.blockBackgroundTrackersGlobal && p.categoryTrackersEnabled && p.categoryTelemetryEnabled,
            okDetail = "Trackers & telemetry blocked in both foreground and background",
            sealedDetail = "Re-sealed foreground & background tracker blocking",
            sealTransform = {
                it.copy(
                    blockForegroundTrackersGlobal = true,
                    blockBackgroundTrackersGlobal = true,
                    categoryTrackersEnabled = true,
                    categoryTelemetryEnabled = true
                )
            }
        )

        // 6. Anti API Disconnect & Anti-Cut Stream
        checkAndSeal(
            id = "anti_api_cut",
            title = "Anti-API-Disconnect & Anti-Cut Stream",
            isOk = p.streamHoldAntiApiDisconnectEnabled && p.livestreamAntiCutEnabled && p.streamHoldPreserveMediaOnKillSwitch && p.autoIntelligentMode == AutoIntelligentMode.APEX_ZERO_TRUST_STREAM,
            okDetail = "Live media sockets preserved; server-cut & pin-lock signals blocked",
            sealedDetail = "Re-armed Apex Zero-Trust StreamHold anti-cut protection",
            sealTransform = {
                it.copy(
                    streamHoldAntiApiDisconnectEnabled = true,
                    livestreamAntiCutEnabled = true,
                    streamHoldPreserveMediaOnKillSwitch = true,
                    autoIntelligentMode = AutoIntelligentMode.APEX_ZERO_TRUST_STREAM
                )
            }
        )

        // 7. Anti Push & Anti Messaging
        checkAndSeal(
            id = "anti_push",
            title = "Anti-Push & Anti-Messaging",
            isOk = p.blockPushGlobal && p.blockPushMqttPorts && p.streamBlockPushAndTelemetry,
            okDetail = "Push pings, FCM/APNs & MQTT ports (1883/8883/5228-5230) blocked",
            sealedDetail = "Re-sealed push messaging & MQTT signaling blocker",
            sealTransform = {
                it.copy(
                    blockPushGlobal = true,
                    blockPushMqttPorts = true,
                    streamBlockPushAndTelemetry = true
                )
            }
        )

        // 8. Anti Fingerprint
        checkAndSeal(
            id = "anti_fingerprint",
            title = "Anti-Fingerprinting Shield",
            isOk = p.streamHoldShieldModeEnabled && p.disableSystemPtrLookups,
            okDetail = "Replay & device-fingerprinting SDK hosts blocked globally",
            sealedDetail = "Re-armed global anti-fingerprinting & PTR suppression",
            sealTransform = { it.copy(streamHoldShieldModeEnabled = true, disableSystemPtrLookups = true) }
        )

        // 9. Insecure Port & Insecure Connection Block
        checkAndSeal(
            id = "insecure_ports",
            title = "Insecure Port & Connection Block",
            isOk = p.streamHoldInsecurePortBlock && p.blockPlaintextHttp && p.blockDangerousPorts && p.blockDnsBypassPorts,
            okDetail = "HTTP 80, DoT 853, Telnet, SMB, RDP, DB & cleartext ports blocked",
            sealedDetail = "Re-sealed insecure port & plaintext connection blocker",
            sealTransform = {
                it.copy(
                    streamHoldInsecurePortBlock = true,
                    blockPlaintextHttp = true,
                    blockDangerousPorts = true,
                    blockDnsBypassPorts = true
                )
            }
        )

        // 10. Anti Tapjacking
        checkAndSeal(
            id = "anti_tapjacking",
            title = "Anti-Tapjacking Overlay Guard",
            isOk = p.antiTapjackingEnabled,
            okDetail = "HIDE_OVERLAY_WINDOWS + obscured-touch rejection armed",
            sealedDetail = "Re-enabled anti-tapjacking overlay shield",
            sealTransform = { it.copy(antiTapjackingEnabled = true) }
        )

        // 11. Anti Mining
        checkAndSeal(
            id = "anti_mining",
            title = "Anti-Crypto-Mining",
            isOk = p.streamHoldAntiMiningEnabled && p.categoryCryptoEnabled,
            okDetail = "Mining pool domains & stratum ports (3333/4444/5555/7777/14444) blocked",
            sealedDetail = "Re-sealed cryptomining domain & port blocker",
            sealTransform = { it.copy(streamHoldAntiMiningEnabled = true, categoryCryptoEnabled = true) }
        )

        // 12. Anti Keylogger
        checkAndSeal(
            id = "anti_keylogger",
            title = "Anti-Keylogger",
            isOk = p.antiKeyloggerEnabled,
            okDetail = "Keylogger/stalkerware exfil channels blocked",
            sealedDetail = "Re-enabled anti-keylogger exfiltration shield",
            sealTransform = { it.copy(antiKeyloggerEnabled = true) }
        )

        // 13. Anti Phishing
        checkAndSeal(
            id = "anti_phishing",
            title = "Anti-Phishing & Homograph Guard",
            isOk = p.blockHomographPhishingDns && p.categoryMalwareEnabled,
            okDetail = "Punycode spoof, phishing lures & malware domains sinkholed",
            sealedDetail = "Re-enabled homograph phishing & malware DNS guard",
            sealTransform = { it.copy(blockHomographPhishingDns = true, categoryMalwareEnabled = true) }
        )

        // 14. Anti Attack & Anti DDoS
        checkAndSeal(
            id = "anti_ddos",
            title = "Anti-Attack & Anti-DDoS (Stream-Safe)",
            isOk = p.ddosProtectionEnabled && p.portScanDetectionEnabled && p.exploitPayloadInspectionEnabled && p.blockCloudC2Abuse,
            okDetail = "SSRF, exploits, port scans & floods blocked with high stream burst ceiling",
            sealedDetail = "Re-sealed DDoS, port-scan, SSRF & exploit payload inspection",
            sealTransform = {
                it.copy(
                    ddosProtectionEnabled = true,
                    portScanDetectionEnabled = true,
                    exploitPayloadInspectionEnabled = true,
                    blockCloudC2Abuse = true
                )
            }
        )

        // 15. Anti Page Load Lag
        checkAndSeal(
            id = "anti_lag",
            title = "Anti-Page-Load-Lag Fast Path",
            isOk = p.dohEnabled && p.streamHoldSsdWriteGuardEnabled,
            okDetail = "DNS caching, instant 0.0.0.0 sinkhole & zero disk-write stalls",
            sealedDetail = "Re-enabled fast-path DNS caching & zero-write stall mode",
            sealTransform = { it.copy(dohEnabled = true, streamHoldSsdWriteGuardEnabled = true) }
        )

        // 16. Anti FTP Hack
        checkAndSeal(
            id = "anti_ftp",
            title = "Anti-FTP Hack",
            isOk = p.streamHoldAntiFtpHackEnabled,
            okDetail = "Insecure FTP/TFTP ports (20/21/69) & ftp.* hosts blocked",
            sealedDetail = "Re-sealed insecure FTP/TFTP blocker",
            sealTransform = { it.copy(streamHoldAntiFtpHackEnabled = true) }
        )

        // 17. SSD Write Prevention (App Zero-Log Guard)
        checkAndSeal(
            id = "ssd_write_guard",
            title = "SSD Write Prevention (Zero-Log)",
            isOk = p.streamHoldSsdWriteGuardEnabled && p.vpnStrictZeroLogMode,
            okDetail = "App stops connection logs, PCAP buffer & PTR writes (non-root scope)",
            sealedDetail = "Re-enabled Strict Zero-Log SSD write prevention",
            sealTransform = { it.copy(streamHoldSsdWriteGuardEnabled = true, vpnStrictZeroLogMode = true) }
        )

        // 18. Anti Disconnect from Network
        val networkDropped = activeNetwork.transport == ActiveTransport.NONE
        if (!p.streamHoldAntiNetworkDropEnabled || !p.wifiEvilTwinMonitorEnabled) {
            p = p.copy(streamHoldAntiNetworkDropEnabled = true, wifiEvilTwinMonitorEnabled = true)
            sealed++
            items.add(
                StreamHoldCheckItem(
                    id = "anti_net_drop",
                    title = "Anti-Network-Disconnect Monitor",
                    detail = "Re-armed link drop & Evil-Twin Wi-Fi monitoring",
                    status = StreamHoldCheckStatus.SEALED
                )
            )
        } else if (networkDropped) {
            needsUser++
            items.add(
                StreamHoldCheckItem(
                    id = "anti_net_drop",
                    title = "Anti-Network-Disconnect Monitor",
                    detail = "Active link dropped! Check Wi-Fi/SIM to restore stream.",
                    status = StreamHoldCheckStatus.NEEDS_USER
                )
            )
        } else {
            items.add(
                StreamHoldCheckItem(
                    id = "anti_net_drop",
                    title = "Anti-Network-Disconnect Monitor",
                    detail = "Link healthy (${activeNetwork.badgeLabel}) · keep-alive & Evil-Twin guard ON",
                    status = StreamHoldCheckStatus.PASS
                )
            )
        }

        // 19. Auto-harden detected livestream app rules
        var updatedAppsCount = 0
        val updatedRules = appRules.map { rule ->
            val needsHardening = rule.isLivestreamSafe && (
                !rule.streamHoldEnabled ||
                    !rule.antiKickEnabled ||
                    !rule.antiBlockEnabled ||
                    !rule.blockTelemetryFingerprinting ||
                    !rule.blockPushForeground ||
                    !rule.blockPushBackground ||
                    !rule.blockPushInApp ||
                    !rule.blockOverlayTriggers
                )
            if (needsHardening) {
                updatedAppsCount++
                rule.copy(
                    streamHoldEnabled = true,
                    antiKickEnabled = true,
                    antiBlockEnabled = true,
                    blockTelemetryFingerprinting = true,
                    blockPushForeground = true,
                    blockPushBackground = true,
                    blockPushInApp = true,
                    blockOverlayTriggers = true
                )
            } else {
                rule
            }
        }
        if (updatedAppsCount > 0) {
            sealed += updatedAppsCount
            items.add(
                StreamHoldCheckItem(
                    id = "stream_apps",
                    title = "Livestream App Policies",
                    detail = "Auto-sealed $updatedAppsCount livestream app rule(s)",
                    status = StreamHoldCheckStatus.SEALED
                )
            )
        } else {
            items.add(
                StreamHoldCheckItem(
                    id = "stream_apps",
                    title = "Livestream App Policies",
                    detail = "All livestream app protections sealed",
                    status = StreamHoldCheckStatus.PASS
                )
            )
        }

        // Record watchdog timestamp & sealed count while strictly preserving human-only VPN state
        p = p.copy(
            streamHoldWatchdogEnabled = true,
            streamHoldLastWatchdogScanMs = nowMs,
            streamHoldLastSealedCount = sealed,
            isFirewallEnabled = prefs.isFirewallEnabled,
            humanVpnTargetOn = prefs.humanVpnTargetOn,
            lastHumanVpnToggleMs = prefs.lastHumanVpnToggleMs
        )

        val penalty = needsUser * 8
        val score = (100 - penalty).coerceIn(0, 100)
        val summary = buildString {
            append("Score ").append(score).append("/100")
            if (sealed > 0) append(" · Sealed ").append(sealed).append(" drift(s)")
            else append(" · All StreamHold guards sealed")
            if (networkDropped) append(" · Network link dropped!")
            else if (!isVpnRunning) append(" · Slide VPN ON to enforce")
        }

        return StreamHoldSealResult(
            updatedPrefs = p,
            updatedRules = updatedRules,
            report = StreamHoldWatchdogReport(
                timestampMs = nowMs,
                score = score,
                sealedCount = sealed,
                needsUserCount = needsUser,
                networkDropped = networkDropped,
                assignedVpnProfile = ASSIGNED_VPN_PROFILE_LABEL,
                items = items,
                summary = summary
            )
        )
    }
}
