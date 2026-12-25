package com.example.vpn

import com.example.data.local.AppRuleEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.ActiveTransport
import com.example.data.model.AppExecutionState
import com.example.data.model.BlocklistCategory
import com.example.data.model.CellularGen
import com.example.data.model.EndpointAction
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.data.model.PacketDecision
import com.example.data.model.SimSlot
import com.example.isolation.IsolationBoxRuntime
import java.util.Calendar
import java.util.concurrent.ConcurrentHashMap

data class EvaluationResult(
    val decision: PacketDecision,
    val reason: String,
    val executionState: AppExecutionState,
    val triggerInteractiveAlert: Boolean = false,
    val threatCategory: String? = null
)

class RuleEvaluator {

    private data class RateWindow(
        var windowStartMs: Long = System.currentTimeMillis(),
        var packetCount: Int = 0,
        val recentPorts: MutableSet<Int> = mutableSetOf(),
        var quarantineUntilMs: Long = 0L
    )

    private val rateTrackers = ConcurrentHashMap<Int, RateWindow>()

    fun isNightScheduleActive(prefs: FirewallPreferences, hourOfDay: Int = currentHour()): Boolean {
        if (!prefs.nightScheduleEnabled) return false
        val start = prefs.nightStartHour.coerceIn(0, 23)
        val end = prefs.nightEndHour.coerceIn(0, 23)
        return if (start <= end) {
            hourOfDay in start until end
        } else {
            hourOfDay >= start || hourOfDay < end
        }
    }

    fun evaluateAppBlockedForCurrentNetwork(
        rule: AppRuleEntity,
        prefs: FirewallPreferences,
        net: ActiveNetworkState,
        hourOfDay: Int = currentHour()
    ): Pair<Boolean, String> {
        val execState = resolveExecutionState(rule.packageName, net)

        val isStreamHoldActive = isStreamHoldActiveForRule(rule, prefs)

        // 1a. Persistent App Isolation Box Hardening (enforced FIRST across ALL modes including GLOBAL_OVERRIDE!)
        val isActivelyIsolated = IsolationBoxRuntime.isEffectivelyIsolated(
            packageName = rule.packageName,
            isolatedPackages = prefs.isolatedPackages,
            sessionActive = prefs.isolationSessionActive
        )
        if (isActivelyIsolated) {
            if (prefs.isolationAirGapOffline) {
                return true to "Isolation Box: Air-Gap Offline active"
            }
            if (prefs.isolationBlockBgAndLan && execState != AppExecutionState.FOREGROUND) {
                return true to "Isolation Box: Background blocked"
            }
        }

        val mode = prefs.effectiveNetworkOnlyMode()
        val enforceGlobalMode = when (prefs.globalRulePrecedence) {
            com.example.data.model.GlobalRulePrecedence.RESPECT_APP_RULES -> true
            com.example.data.model.GlobalRulePrecedence.GLOBAL_OVERRIDE -> true
            com.example.data.model.GlobalRulePrecedence.PER_APP_CHOICE -> rule.followGlobalMode
        }

        // 1. Explicit Global Network-Only / Lockdown Mode (supports all 3 precedence modes!)
        if (enforceGlobalMode && mode != com.example.data.model.NetworkOnlyMode.ALL_NETWORKS && !isStreamHoldActive) {
            val modeBlockReason = evaluateNetworkOnlyModeBlock(mode, rule, net, execState)
            if (modeBlockReason != null) {
                return true to modeBlockReason
            }
            if (prefs.globalRulePrecedence == com.example.data.model.GlobalRulePrecedence.GLOBAL_OVERRIDE) {
                // Global Override skips per-app network/FG/BG rules once Isolation Box & active mode pass
                return false to "Allowed by ${mode.shortLabel} (Global Override)"
            }
            // RESPECT_APP_RULES / PER_APP_CHOICE: fall through so app's own applied rules are enforced too!
        }

        // 2. NetGuard-style "Apply rules and conditions" master toggle
        if (!rule.applyRules && mode != com.example.data.model.NetworkOnlyMode.LOCKDOWN && !isActivelyIsolated) {
            return false to "Rules OFF (bypassing firewall)"
        }

        // 2b. Global Network Locks (Wi-Fi / Other / Multi-SIM / 2G Stingray Guard)
        if (enforceGlobalMode) {
            if (net.transport == ActiveTransport.WIFI && prefs.lockWifiGlobal) {
                return true to "Wi-Fi Locked Globally"
            }
            if ((net.transport == ActiveTransport.ETHERNET || net.transport == ActiveTransport.OTHER) && prefs.lockOtherNetworkGlobal) {
                return true to "Other / Ethernet Locked Globally"
            }
            if (net.transport == ActiveTransport.CELLULAR) {
                if (prefs.lockAllMobileData) {
                    return true to "All Mobile (SIM) Networks Locked"
                }
                if (net.simSlot == SimSlot.SIM_1 && prefs.lockSim1Global) {
                    return true to "SIM 1 Network Locked Globally"
                }
                if (net.simSlot == SimSlot.SIM_2 && prefs.lockSim2Global) {
                    return true to "SIM 2 / eSIM Locked Globally"
                }
                if (net.cellularGen == CellularGen.GEN_2G && prefs.block2gDowngradeGlobal) {
                    return true to "2G Downgrade / Stingray Guard active"
                }
            }
        }

        // 2c. Payment Shield Quick Mode (background leak seal for UPI / banking apps)
        if (prefs.paymentShieldMode && rule.isPaymentApp && execState != AppExecutionState.FOREGROUND && !rule.lockdownAllowBackground) {
            return true to "Payment Shield: Background sealed"
        }

        val isStreamSafe = prefs.livestreamAntiCutEnabled && rule.isLivestreamSafe

        // 3. Scheduled Night Lockdown (blocks background & screen-off unless whitelisted or livestream-safe)
        if (!isStreamSafe &&
            !isStreamHoldActive &&
            isNightScheduleActive(prefs, hourOfDay) &&
            !rule.bypassLockdown &&
            execState != AppExecutionState.FOREGROUND
        ) {
            return true to "Night Schedule Guard (${prefs.nightStartHour}:00-${prefs.nightEndHour}:00)"
        }

        // 4. Posture Zero-Trust for unconfigured apps
        // Never blindly block Stream-Hold/Livestream apps or essential Android networking stacks!
        if (prefs.posture == FirewallPosture.ZERO_TRUST &&
            !rule.isCustomConfigured &&
            !isStreamHoldActive &&
            !isStreamSafe &&
            !rule.bypassLockdown &&
            !isEssentialSystemNetPackage(rule.packageName)
        ) {
            return true to "Zero-Trust default block"
        }

        // 5. App Execution State (Screen-Off / Background / Foreground; Livestream-Safe/Hold keeps PiP/audio alive)
        val keepStreamAlive = isStreamSafe || isStreamHoldActive
        if (execState == AppExecutionState.SCREEN_OFF && !rule.allowScreenOff && !keepStreamAlive) {
            return true to "Blocked while Screen-Off"
        }
        if (execState == AppExecutionState.BACKGROUND && !rule.allowBackground && !keepStreamAlive) {
            return true to "Blocked in Background"
        }
        if (execState == AppExecutionState.FOREGROUND && !rule.allowForeground && !isStreamHoldActive) {
            return true to "Blocked in Foreground"
        }

        // 6. Transport, Dual-SIM, Roaming & Cellular Generation Matrix
        return when (net.transport) {
            ActiveTransport.WIFI -> {
                if (net.isCaptivePortal && prefs.captivePortalBypass) {
                    false to "Captive portal bypass"
                } else if (!rule.allowWifi) {
                    true to "Blocked on Wi-Fi"
                } else {
                    false to "Allowed on Wi-Fi"
                }
            }

            ActiveTransport.CELLULAR -> {
                if (net.isRoaming && !rule.allowRoaming) {
                    return true to "Blocked on Roaming"
                }
                if (net.simSlot == SimSlot.SIM_1 && !rule.allowSim1) {
                    return true to "Blocked on SIM 1"
                }
                if (net.simSlot == SimSlot.SIM_2 && !rule.allowSim2) {
                    return true to "Blocked on SIM 2 / eSIM"
                }
                when (net.cellularGen) {
                    CellularGen.GEN_2G -> if (!rule.allow2G) return true to "Blocked on 2G"
                    CellularGen.GEN_3G -> if (!rule.allow3G) return true to "Blocked on 3G"
                    CellularGen.GEN_4G -> if (!rule.allow4G) return true to "Blocked on 4G LTE"
                    CellularGen.GEN_5G -> if (!rule.allow5G) return true to "Blocked on 5G NR"
                    CellularGen.UNKNOWN -> {
                        if (!rule.allow2G && !rule.allow3G && !rule.allow4G && !rule.allow5G) {
                            return true to "Blocked on Mobile Data"
                        }
                    }
                }
                false to "Allowed on ${net.badgeLabel}"
            }

            ActiveTransport.ETHERNET, ActiveTransport.OTHER -> {
                if (!rule.allowOtherNetwork) {
                    true to "Blocked on Ethernet / Other Network"
                } else {
                    false to "Allowed on Other Network"
                }
            }

            ActiveTransport.NONE -> false to "Offline"
        }
    }

    fun evaluatePacket(
        uid: Int,
        rule: AppRuleEntity?,
        packet: ParsedPacket,
        prefs: FirewallPreferences,
        net: ActiveNetworkState,
        endpoints: List<EndpointRuleEntity>,
        dnsBlocklist: List<DnsBlocklistEntity>,
        reverseMappedDomain: String = "",
        reversePtrHost: String = "",
        nowMs: Long = System.currentTimeMillis(),
        hourOfDay: Int = currentHour(),
        isInbound: Boolean = false,
        selfPackage: String = "",
        isVpnTunnelActive: Boolean = true
    ): EvaluationResult {
        val pkgName = rule?.packageName ?: "uid.$uid"
        val isSelfApp = selfPackage.isNotBlank() && pkgName == selfPackage
        val execState = resolveExecutionState(pkgName, net)

        val inspectedDomain = packet.resolvedDomain.ifBlank { reverseMappedDomain }
        val isStreamSafe = prefs.livestreamAntiCutEnabled && rule?.isLivestreamSafe == true
        val isStreamMediaOnly = rule?.streamMediaOnlyMode == true
        val isStreamHoldActive = isStreamHoldActiveForRule(rule, prefs)
        val isStreamHoldShieldActive = prefs.streamHoldShieldModeEnabled
        val isEssentialOnlyInLockdown = prefs.effectiveNetworkOnlyMode() == com.example.data.model.NetworkOnlyMode.LOCKDOWN &&
            rule?.bypassLockdown == true &&
            rule.lockdownEssentialOnly

        // -1. Independent Per-App VPN Kill Switch (enforced WITH or WITHOUT global Kill Switch!)
        if (rule?.perAppKillSwitch == true && !isSelfApp) {
            if (!isVpnTunnelActive) {
                return EvaluationResult(
                    decision = PacketDecision.VPN_KILLSWITCH_BLOCKED,
                    reason = "Per-app VPN Kill Switch locked (${rule.appName} blocked because VPN is inactive)",
                    executionState = execState,
                    threatCategory = "VPN_KILLSWITCH_BLOCKED"
                )
            }
            val effectiveKillHost = inspectedDomain.ifBlank { reversePtrHost }
            val isDnsLike = packet.destPort == 53 || packet.dnsQueryDomain.isNotBlank()
            if (isOtherVpnEndpoint(effectiveKillHost, packet.destPort)) {
                return EvaluationResult(
                    decision = PacketDecision.OTHER_VPN_BLOCKED,
                    reason = "Per-app Kill Switch blocked competing VPN tunnel (${effectiveKillHost.ifBlank { "port ${packet.destPort}" }})",
                    executionState = execState,
                    threatCategory = "OTHER_VPN_BLOCKED"
                )
            }
            if (!isDnsLike && packet.protocolNumber == 6 && packet.destPort == 80 && !(net.isCaptivePortal && prefs.captivePortalBypass)) {
                return EvaluationResult(
                    decision = PacketDecision.VPN_KILLSWITCH_BLOCKED,
                    reason = "Per-app Kill Switch blocked unencrypted HTTP leak",
                    executionState = execState,
                    threatCategory = "VPN_KILLSWITCH_BLOCKED"
                )
            }
        }

        // 0. Per-app Incoming / Outgoing Data Share Direction Block
        if (rule != null && (rule.applyRules || rule.perAppKillSwitch)) {
            if (!isInbound && rule.blockOutgoingData) {
                return EvaluationResult(
                    decision = PacketDecision.DIRECTION_BLOCKED,
                    reason = "Outgoing data share blocked for ${rule.appName}",
                    executionState = execState,
                    threatCategory = "OUTGOING_BLOCKED"
                )
            }
            if (isInbound && rule.blockIncomingData) {
                return EvaluationResult(
                    decision = PacketDecision.DIRECTION_BLOCKED,
                    reason = "Incoming data share blocked for ${rule.appName}",
                    executionState = execState,
                    threatCategory = "INCOMING_BLOCKED"
                )
            }
        }

        // 0b. Other VPN Access Blocker (per app or global — ALWAYS exempts Net FVP Super itself!)
        val blockOtherVpnNow = !isSelfApp && (prefs.blockOtherVpnsGlobal || rule?.blockOtherVpnAccess == true)
        if (blockOtherVpnNow && isOtherVpnEndpoint(inspectedDomain.ifBlank { reversePtrHost }, packet.destPort)) {
            return EvaluationResult(
                decision = PacketDecision.OTHER_VPN_BLOCKED,
                reason = "Other VPN / tunnel blocked (${inspectedDomain.ifBlank { "port ${packet.destPort}" }})",
                executionState = execState,
                threatCategory = "OTHER_VPN_BLOCKED"
            )
        }

        // 0c. Google Play Services / GMS / GSF / Firebase Blocker (per app, works independently of global toggles)
        if (rule?.blockGooglePlayServices == true &&
            isGooglePlayServicesEndpoint(inspectedDomain.ifBlank { reversePtrHost }, packet.destPort)
        ) {
            return EvaluationResult(
                decision = PacketDecision.PLAY_SERVICES_BLOCKED,
                reason = "Google Play Services blocked (${inspectedDomain.ifBlank { "GMS:${packet.destPort}" }})",
                executionState = execState,
                threatCategory = "PLAY_SERVICES_BLOCKED"
            )
        }

        // 0d. Blur Screen / Scrim / Dim Overlay Signaling Blocker (per app)
        if (rule?.blockBlurScreenOverlay == true &&
            isBlurOrOverlayScrimHost(inspectedDomain.ifBlank { reversePtrHost })
        ) {
            return EvaluationResult(
                decision = PacketDecision.BLUR_OVERLAY_BLOCKED,
                reason = "Blur/scrim overlay trigger blocked (${inspectedDomain.ifBlank { reversePtrHost }})",
                executionState = execState,
                threatCategory = "BLUR_OVERLAY_BLOCKED"
            )
        }

        // 0e. Other App Access / Cross-App Local IPC Loopback Blocker (per app)
        if (rule?.blockOtherAppAccess == true &&
            isLocalIpcLoopback(inspectedDomain.ifBlank { reversePtrHost }, packet.destIp)
        ) {
            return EvaluationResult(
                decision = PacketDecision.CROSS_APP_BLOCKED,
                reason = "Other-app / local IPC loopback blocked (${inspectedDomain.ifBlank { packet.destIp }})",
                executionState = execState,
                threatCategory = "CROSS_APP_BLOCKED"
            )
        }

        // 0f. Direct Raw-IP Access Blocker (blocks literal IP connections with no DNS/SNI domain)
        val effectiveHost = inspectedDomain.ifBlank { reversePtrHost }
        val isDnsTraffic = packet.destPort == 53 || packet.dnsQueryDomain.isNotBlank()
        if (rule?.blockDirectRawIp == true &&
            !isSelfApp &&
            !isDnsTraffic &&
            effectiveHost.isBlank() &&
            packet.nearbyType == NearbyProtocolType.NONE &&
            !isStreamHoldActive
        ) {
            return EvaluationResult(
                decision = PacketDecision.RAW_IP_BLOCKED,
                reason = "Direct raw-IP access blocked (${packet.destIp}:${packet.destPort})",
                executionState = execState,
                threatCategory = "RAW_IP_BLOCKED"
            )
        }

        // 0g. Short Connection / Ephemeral Beacon Probe Blocker (per app)
        if (rule?.blockShortConnections == true &&
            !isSelfApp &&
            !isDnsTraffic &&
            !isStreamHoldActive &&
            isShortProbePacket(packet)
        ) {
            return EvaluationResult(
                decision = PacketDecision.SHORT_CONN_BLOCKED,
                reason = "Short/ephemeral connection blocked (${effectiveHost.ifBlank { "${packet.destIp}:${packet.destPort}" }} · ${packet.payloadLength}B)",
                executionState = execState,
                threatCategory = "SHORT_CONN_BLOCKED"
            )
        }

        // 0h. Per-App Force HTTPS (Block Cleartext HTTP 80) & Per-App QUIC UDP 443 Blocker
        if (rule?.blockCleartextHttpPerApp == true &&
            packet.protocolNumber == 6 &&
            packet.destPort == 80 &&
            !(net.isCaptivePortal && prefs.captivePortalBypass)
        ) {
            return EvaluationResult(
                decision = PacketDecision.PORT_HARDENING_BLOCKED,
                reason = "Per-app cleartext HTTP (port 80) blocked",
                executionState = execState,
                threatCategory = "PLAINTEXT_HTTP"
            )
        }
        if (rule?.blockQuicPerApp == true &&
            !isStreamSafe &&
            !isStreamHoldActive &&
            packet.protocolNumber == 17 &&
            packet.destPort == 443
        ) {
            return EvaluationResult(
                decision = PacketDecision.PORT_HARDENING_BLOCKED,
                reason = "Per-app QUIC/HTTP3 (UDP 443) blocked",
                executionState = execState,
                threatCategory = "QUIC_BYPASS"
            )
        }

        // 0i. v11 Additional User-Assignable Per-App Security Features
        if (rule?.blockTelemetryFingerprinting == true && !isSelfApp && isFingerprintingOrReplayHost(effectiveHost)) {
            return EvaluationResult(
                decision = PacketDecision.FINGERPRINT_BLOCKED,
                reason = "Anti-fingerprinting/replay SDK blocked ($effectiveHost)",
                executionState = execState,
                threatCategory = "FINGERPRINT_BLOCKED"
            )
        }
        if (rule?.blockAutoUpdateEndpoints == true && !isSelfApp && isAutoUpdateHost(effectiveHost)) {
            return EvaluationResult(
                decision = PacketDecision.AUTO_UPDATE_BLOCKED,
                reason = "Silent auto-update / OTA endpoint blocked ($effectiveHost)",
                executionState = execState,
                threatCategory = "AUTO_UPDATE_BLOCKED"
            )
        }
        if (rule?.blockWebRtcStunTurn == true && !isSelfApp && !isStreamSafe && !isStreamHoldActive && isWebRtcStunTurnEndpoint(effectiveHost, packet.destPort)) {
            return EvaluationResult(
                decision = PacketDecision.WEBRTC_BLOCKED,
                reason = "WebRTC / STUN / TURN blocked (${effectiveHost.ifBlank { "port ${packet.destPort}" }})",
                executionState = execState,
                threatCategory = "WEBRTC_BLOCKED"
            )
        }
        if (rule?.blockSmtpMailRelay == true && !isSelfApp && packet.destPort in SMTP_RELAY_PORTS) {
            return EvaluationResult(
                decision = PacketDecision.SMTP_BLOCKED,
                reason = "SMTP mail relay exfiltration blocked (port ${packet.destPort})",
                executionState = execState,
                threatCategory = "SMTP_BLOCKED"
            )
        }
        if (rule?.blockRemoteDesktopP2p == true && !isSelfApp && isRemoteDesktopOrP2pEndpoint(effectiveHost, packet.destPort)) {
            return EvaluationResult(
                decision = PacketDecision.REMOTE_P2P_BLOCKED,
                reason = "Remote-access / P2P / file-share blocked (${effectiveHost.ifBlank { "port ${packet.destPort}" }})",
                executionState = execState,
                threatCategory = "REMOTE_P2P_BLOCKED"
            )
        }
        if (rule?.blockCloudStorageExfil == true && !isSelfApp && isCloudExfilDropHost(effectiveHost)) {
            return EvaluationResult(
                decision = PacketDecision.CLOUD_EXFIL_BLOCKED,
                reason = "Cloud-drive / paste / bot exfil blocked ($effectiveHost)",
                executionState = execState,
                threatCategory = "CLOUD_EXFIL_BLOCKED"
            )
        }

        val activeMode = prefs.effectiveNetworkOnlyMode()
        val enforceGlobalMode = when (prefs.globalRulePrecedence) {
            com.example.data.model.GlobalRulePrecedence.RESPECT_APP_RULES -> true
            com.example.data.model.GlobalRulePrecedence.GLOBAL_OVERRIDE -> true
            com.example.data.model.GlobalRulePrecedence.PER_APP_CHOICE -> rule?.followGlobalMode ?: true
        }

        // 1-push. Per-App & Global Push Messaging / In-App Prompt / Overlay-Trigger Blocker (FG / BG / In-App)
        // Runs FIRST before Lockdown override or Stream Hold so push blocking ALWAYS fires!
        val checkDomainForPush = inspectedDomain.ifBlank { reversePtrHost }
        // Only fall back to cached push server IP when no clear non-push hostname/SNI is present
        // (avoids false positives on shared CDN / Anycast IPs serving both media and push endpoints).
        val isKnownPushIpHit = checkDomainForPush.isBlank() &&
            packet.destIp.isNotBlank() &&
            isKnownPushServerIp(packet.destIp)
        val isPushEndpoint = isPushControlHost(checkDomainForPush) ||
            isKnownPushIpHit ||
            (prefs.blockPushMqttPorts && packet.destPort in PUSH_SIGNALING_PORTS)
        val isInAppOverlayEndpoint = isInAppPromptHost(checkDomainForPush)
        val pushBlockedForState = prefs.blockPushGlobal ||
            isStreamHoldShieldActive ||
            (execState == AppExecutionState.FOREGROUND && rule?.blockPushForeground == true) ||
            (execState != AppExecutionState.FOREGROUND && rule?.blockPushBackground == true) ||
            (isStreamMediaOnly && prefs.streamBlockPushAndTelemetry)
        val inAppBlocked = prefs.blockOverlaySignalingGlobal ||
            (isStreamHoldShieldActive && prefs.streamHoldAntiPopupEnabled) ||
            rule?.blockPushInApp == true ||
            rule?.blockOverlayTriggers == true ||
            rule?.streamBlockOverlayEnabled == true ||
            isStreamMediaOnly

        if (isPushEndpoint && pushBlockedForState) {
            if (checkDomainForPush.isNotBlank() && isPushControlHost(checkDomainForPush) && packet.destIp.isNotBlank()) {
                recordPushServerIp(packet.destIp)
            }
            return EvaluationResult(
                decision = PacketDecision.PUSH_BLOCKED,
                reason = "Blocked Push (${execState.shortLabel}): ${checkDomainForPush.ifBlank { "${packet.destIp}:${packet.destPort}" }}",
                executionState = execState,
                threatCategory = "PUSH_BLOCKED"
            )
        }
        if (isInAppOverlayEndpoint && inAppBlocked) {
            return EvaluationResult(
                decision = PacketDecision.PUSH_BLOCKED,
                reason = "Blocked In-App Prompt: $checkDomainForPush",
                executionState = execState,
                threatCategory = "IN_APP_OVERLAY_BLOCKED"
            )
        }

        // 1. Explicit Global Network-Only / Lockdown Mode (Respect App Rules / Global Override / Per-App Choice)
        if (enforceGlobalMode && activeMode != com.example.data.model.NetworkOnlyMode.ALL_NETWORKS && !isStreamHoldActive) {
            val modeBlockReason = if (rule != null) {
                evaluateNetworkOnlyModeBlock(activeMode, rule, net, execState)
            } else {
                when (activeMode) {
                    com.example.data.model.NetworkOnlyMode.LOCKDOWN -> "Blocked: Lockdown active"
                    com.example.data.model.NetworkOnlyMode.WIFI_ONLY ->
                        if (net.transport != ActiveTransport.WIFI && net.transport != ActiveTransport.NONE) "Blocked: Wi-Fi Only mode" else null
                    com.example.data.model.NetworkOnlyMode.SIM1_ONLY ->
                        if (!(net.transport == ActiveTransport.CELLULAR && net.simSlot == SimSlot.SIM_1) && net.transport != ActiveTransport.NONE) "Blocked: SIM 1 Only mode" else null
                    com.example.data.model.NetworkOnlyMode.SIM2_ONLY ->
                        if (!(net.transport == ActiveTransport.CELLULAR && net.simSlot == SimSlot.SIM_2) && net.transport != ActiveTransport.NONE) "Blocked: SIM 2 Only mode" else null
                    com.example.data.model.NetworkOnlyMode.MOBILE_ONLY ->
                        if (net.transport != ActiveTransport.CELLULAR && net.transport != ActiveTransport.NONE) "Blocked: Mobile Only mode" else null
                    com.example.data.model.NetworkOnlyMode.OTHER_ONLY ->
                        if (net.transport != ActiveTransport.ETHERNET && net.transport != ActiveTransport.OTHER && net.transport != ActiveTransport.NONE) "Blocked: Other Only mode" else null
                    com.example.data.model.NetworkOnlyMode.ALL_NETWORKS -> null
                }
            }
            if (modeBlockReason != null) {
                return EvaluationResult(
                    decision = PacketDecision.LOCKDOWN_BLOCKED,
                    reason = modeBlockReason,
                    executionState = execState
                )
            }
            // GLOBAL_OVERRIDE skips only the per-app network/FG/BG matrix at step 8,
            // keeping Isolation Box, SSRF/Exploit, DDoS, AdBlocker, and Tracker shields active.
        }

        // 1-stream-pin-cut. Separate per-app Anti-Block & Anti-Kick (plus StreamHold Anti-API-Disconnect & Apex Zero-Trust)
        val apexEnforcesStreamSignals = prefs.autoIntelligentMode == com.example.data.model.AutoIntelligentMode.APEX_ZERO_TRUST_STREAM &&
            (isStreamSafe || isStreamHoldActive)
        val streamHoldAntiCut = isStreamHoldShieldActive && prefs.streamHoldAntiApiDisconnectEnabled
        val antiBlockActive = rule?.antiBlockEnabled == true || rule?.streamDisablePinLockTrigger == true || apexEnforcesStreamSignals || streamHoldAntiCut
        val antiKickActive = rule?.antiKickEnabled == true || rule?.streamBlockServerCutSignals == true || apexEnforcesStreamSignals || streamHoldAntiCut
        if (checkDomainForPush.isNotBlank()) {
            if (antiBlockActive && (isStreamPinLockHost(checkDomainForPush) || ((rule?.antiBlockEnabled == true || streamHoldAntiCut) && isInAppOverlayEndpoint))) {
                return EvaluationResult(
                    decision = PacketDecision.STREAM_CUT_BLOCKED,
                    reason = "Anti-Block blocked side-channel lock/overlay signal ($checkDomainForPush)",
                    executionState = execState,
                    threatCategory = "ANTI_BLOCK_TRIGGERED"
                )
            }
            if (antiKickActive && isStreamCutSignalHost(checkDomainForPush)) {
                return EvaluationResult(
                    decision = PacketDecision.STREAM_CUT_BLOCKED,
                    reason = "Anti-Kick / Anti-API-Disconnect blocked cut signal ($checkDomainForPush)",
                    executionState = execState,
                    threatCategory = "ANTI_KICK_BLOCKED"
                )
            }
        }

        // 1-streamhold-hardening. StreamHold Shield Mode nonstop defenses (mining, FTP, keylogger, fingerprint, popups, phishing)
        if (isStreamHoldShieldActive && !isSelfApp) {
            val hostToInspect = inspectedDomain.ifBlank { reversePtrHost }
            if (prefs.streamHoldAntiMiningEnabled && isCryptoMiningHostOrPort(hostToInspect, packet.destPort)) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "StreamHold Anti-Mining blocked ${hostToInspect.ifBlank { "port ${packet.destPort}" }}",
                    executionState = execState,
                    threatCategory = "CRYPTO_MINING_BLOCKED"
                )
            }
            if (prefs.streamHoldAntiFtpHackEnabled && isInsecureFtpHostOrPort(hostToInspect, packet.destPort)) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "StreamHold Anti-FTP Hack blocked insecure transfer (${hostToInspect.ifBlank { "port ${packet.destPort}" }})",
                    executionState = execState,
                    threatCategory = "FTP_HACK_BLOCKED"
                )
            }
            if (prefs.antiKeyloggerEnabled && hostToInspect.isNotBlank() && isKeyloggerOrSpywareHost(hostToInspect)) {
                return EvaluationResult(
                    decision = PacketDecision.KEYLOGGER_BLOCKED,
                    reason = "StreamHold Anti-Keylogger blocked exfil channel ($hostToInspect)",
                    executionState = execState,
                    threatCategory = "KEYLOGGER_BLOCKED"
                )
            }
            if (hostToInspect.isNotBlank() && isFingerprintingOrReplayHost(hostToInspect)) {
                return EvaluationResult(
                    decision = PacketDecision.FINGERPRINT_BLOCKED,
                    reason = "StreamHold Anti-Fingerprint blocked tracker/replay SDK ($hostToInspect)",
                    executionState = execState,
                    threatCategory = "FINGERPRINT_BLOCKED"
                )
            }
            if (prefs.streamHoldAntiPopupEnabled && hostToInspect.isNotBlank() && isPopupOrAdOverlayHost(hostToInspect)) {
                return EvaluationResult(
                    decision = PacketDecision.PUSH_BLOCKED,
                    reason = "StreamHold Popup Blocker stopped overlay/interstitial ($hostToInspect)",
                    executionState = execState,
                    threatCategory = "POPUP_BLOCKED"
                )
            }
            if (hostToInspect.isNotBlank() && isPhishingRiskHost(hostToInspect)) {
                return EvaluationResult(
                    decision = PacketDecision.SINKHOLED,
                    reason = "StreamHold Anti-Phishing blocked suspicious domain ($hostToInspect)",
                    executionState = execState,
                    threatCategory = "HOMOGRAPH_PHISHING"
                )
            }
        }

        // 1-log-share. Per-App & Global Log / Crash / Diagnostics Sharing Blocker
        if (checkDomainForPush.isNotBlank() &&
            (prefs.blockLogSharingGlobal || rule?.blockLogSharing == true) &&
            isLogSharingHost(checkDomainForPush)
        ) {
            return EvaluationResult(
                decision = PacketDecision.LOG_SHARE_BLOCKED,
                reason = "Log/diagnostic sharing blocked ($checkDomainForPush)",
                executionState = execState,
                threatCategory = "LOG_SHARE_BLOCKED"
            )
        }

        // 1-stream. Separate Livestream Telemetry / Analytics / Ad / Optional Push trackers BEFORE media pass-through!
        if ((isStreamHoldActive || isStreamHoldShieldActive) && inspectedDomain.isNotBlank()) {
            if (isLivestreamTelemetryHost(inspectedDomain)) {
                return EvaluationResult(
                    decision = PacketDecision.BG_TRACKER_BLOCKED,
                    reason = "Stream Hold: Blocked livestream telemetry/tracker ($inspectedDomain) while keeping stream alive",
                    executionState = execState,
                    threatCategory = "LIVESTREAM_TELEMETRY"
                )
            }
            if ((prefs.streamBlockPushAndTelemetry || isStreamMediaOnly || prefs.streamHoldShieldModeEnabled) && isPushControlHost(inspectedDomain)) {
                return EvaluationResult(
                    decision = PacketDecision.PUSH_BLOCKED,
                    reason = "Stream Hold: Blocked push/overlay telemetry ($inspectedDomain) to protect active room",
                    executionState = execState,
                    threatCategory = "STREAM_PUSH_CONTROL"
                )
            }
        }

        // 1a. Persistent App Isolation Box Hardening (Never turns off on app switch!)
        val isActivelyIsolated = IsolationBoxRuntime.isEffectivelyIsolated(
            packageName = pkgName,
            isolatedPackages = prefs.isolatedPackages,
            sessionActive = prefs.isolationSessionActive
        )
        if (isActivelyIsolated) {
            if (prefs.isolationAirGapOffline) {
                return EvaluationResult(
                    decision = PacketDecision.ISOLATION_BLOCKED,
                    reason = "Isolation Box: Offline Air-Gap active (all internet blocked)",
                    executionState = execState,
                    threatCategory = "ISOLATION_AIRGAP"
                )
            }
            if (prefs.isolationBlockBgAndLan && execState != AppExecutionState.FOREGROUND) {
                return EvaluationResult(
                    decision = PacketDecision.ISOLATION_BLOCKED,
                    reason = "Isolation Box: Background traffic blocked while app is closed",
                    executionState = execState,
                    threatCategory = "ISOLATION_BG"
                )
            }
            if (prefs.isolationBlockBgAndLan && packet.nearbyType != NearbyProtocolType.NONE) {
                return EvaluationResult(
                    decision = PacketDecision.ISOLATION_BLOCKED,
                    reason = "Isolation Box: Local Wi-Fi / LAN device scan blocked",
                    executionState = execState,
                    threatCategory = "ISOLATION_LAN"
                )
            }
            if (prefs.isolationBlockCleartextQuicStun) {
                val isCleartextHttp = packet.protocolNumber == 6 && packet.destPort == 80
                val isQuic = packet.protocolNumber == 17 && packet.destPort == 443
                val isExternalPlainDns = packet.destPort == 53 &&
                    packet.destIp != "10.215.173.2" &&
                    packet.destIp != "fd00:10:215:173::2"
                val isStunOrMdns = packet.destPort in STUN_WEBRTC_PORTS ||
                    packet.destPort == 5353 || packet.destPort == 5355 ||
                    packet.destPort == 21 || packet.destPort == 23
                if (isCleartextHttp || isQuic || isExternalPlainDns || isStunOrMdns) {
                    return EvaluationResult(
                        decision = PacketDecision.ISOLATION_BLOCKED,
                        reason = "Isolation Box: Unencrypted / leak connection blocked on port ${packet.destPort} (HTTPS/TLS + DoH enforced)",
                        executionState = execState,
                        threatCategory = "ISOLATION_PROTOCOL"
                    )
                }
            }
            if (prefs.isolationBlockIpAndLocation) {
                if (isIpSharingHostOrPort(inspectedDomain, packet.protocolNumber, packet.destPort)) {
                    return EvaluationResult(
                        decision = PacketDecision.IP_SHARING_BLOCKED,
                        reason = "Isolation Box: IP-sharing / STUN probe blocked (${inspectedDomain.ifBlank { "port ${packet.destPort}" }})",
                        executionState = execState,
                        threatCategory = "IP_SHARING"
                    )
                }
                if (isLocationEndpointHost(inspectedDomain)) {
                    return EvaluationResult(
                        decision = PacketDecision.LOCATION_BLOCKED,
                        reason = "Isolation Box: Location / Geo-IP endpoint blocked ($inspectedDomain)",
                        executionState = execState,
                        threatCategory = "LOCATION_BLOCK"
                    )
                }
            }
            if (prefs.isolationStripAdsTrackers) {
                val isoMatch = findMatchingBlocklistRule(
                    domain = inspectedDomain.ifBlank { reversePtrHost },
                    destIp = packet.destIp,
                    blocklist = dnsBlocklist,
                    prefs = prefs.copy(
                        adBlockerGlobalEnabled = true,
                        categoryAdsEnabled = true,
                        categoryTrackersEnabled = true,
                        categoryTelemetryEnabled = true,
                        categoryMalwareEnabled = true,
                        categoryCryptoEnabled = true
                    )
                )
                if (isoMatch != null && !isoMatch.isAllowException) {
                    return EvaluationResult(
                        decision = PacketDecision.ISOLATION_BLOCKED,
                        reason = "Isolation Box: Stripped ${isoMatch.category.lowercase()} (${inspectedDomain.ifBlank { packet.destIp }})",
                        executionState = execState,
                        threatCategory = "ISOLATION_TRACKER_AD"
                    )
                }
            }
        }

        // 1b. NetGuard-style Apply Rules OFF -> bypass all firewall conditions (unless Lockdown or Isolation is active)
        if (rule != null && !rule.applyRules && prefs.effectiveNetworkOnlyMode() != com.example.data.model.NetworkOnlyMode.LOCKDOWN && !isActivelyIsolated) {
            return EvaluationResult(
                decision = PacketDecision.ALLOWED,
                reason = "Apply Rules OFF (bypassing firewall)",
                executionState = execState
            )
        }

        // 1c. Global Network Locks (Wi-Fi / Other / Multi-SIM / 2G Stingray Downgrade Guard)
        if (enforceGlobalMode) {
            if (net.transport == ActiveTransport.WIFI && prefs.lockWifiGlobal) {
                return EvaluationResult(
                    decision = PacketDecision.BLOCKED,
                    reason = "Blocked: Wi-Fi Locked Globally",
                    executionState = execState
                )
            }
            if ((net.transport == ActiveTransport.ETHERNET || net.transport == ActiveTransport.OTHER) && prefs.lockOtherNetworkGlobal) {
                return EvaluationResult(
                    decision = PacketDecision.BLOCKED,
                    reason = "Blocked: Other / Ethernet Locked Globally",
                    executionState = execState
                )
            }
            if (net.transport == ActiveTransport.CELLULAR) {
                if (prefs.lockAllMobileData) {
                    return EvaluationResult(
                        decision = PacketDecision.BLOCKED,
                        reason = "Blocked: All Mobile (SIM) Locked",
                        executionState = execState
                    )
                }
                if (net.simSlot == SimSlot.SIM_1 && prefs.lockSim1Global) {
                    return EvaluationResult(
                        decision = PacketDecision.BLOCKED,
                        reason = "Blocked: SIM 1 Locked Globally",
                        executionState = execState
                    )
                }
                if (net.simSlot == SimSlot.SIM_2 && prefs.lockSim2Global) {
                    return EvaluationResult(
                        decision = PacketDecision.BLOCKED,
                        reason = "Blocked: SIM 2 / eSIM Locked Globally",
                        executionState = execState
                    )
                }
                if (net.cellularGen == CellularGen.GEN_2G && prefs.block2gDowngradeGlobal) {
                    return EvaluationResult(
                        decision = PacketDecision.PORT_HARDENING_BLOCKED,
                        reason = "2G Downgrade / IMSI-Catcher Guard active",
                        executionState = execState,
                        threatCategory = "STINGRAY_2G"
                    )
                }
            }
        }

        val isPaymentHardened = prefs.paymentShieldMode && rule?.isPaymentApp == true

        // 2. Scheduled Night Lockdown (Livestream-Safe keeps live audio/PiP stream alive)
        if (!isStreamSafe &&
            isNightScheduleActive(prefs, hourOfDay) &&
            rule?.bypassLockdown != true &&
            execState != AppExecutionState.FOREGROUND
        ) {
            return EvaluationResult(
                decision = PacketDecision.SCHEDULE_LOCKED,
                reason = "Night Guard active (${prefs.nightStartHour}:00-${prefs.nightEndHour}:00)",
                executionState = execState
            )
        }

        // 2b. Quick Payment Shield Mode Hardening (UPI / Banking / Checkout apps)
        if (isPaymentHardened) {
            if (execState != AppExecutionState.FOREGROUND && !rule!!.lockdownAllowBackground) {
                return EvaluationResult(
                    decision = PacketDecision.BLOCKED,
                    reason = "Payment Shield: Background leak blocked for ${rule.appName}",
                    executionState = execState
                )
            }
            if (packet.protocolNumber == 6 && packet.destPort == 80) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "Payment Shield: Cleartext HTTP blocked for financial app",
                    executionState = execState,
                    threatCategory = "PAYMENT_CLEARTEXT"
                )
            }
            if (packet.protocolNumber == 17 && packet.destPort == 443) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "Payment Shield: Uninspected QUIC blocked for financial app",
                    executionState = execState,
                    threatCategory = "PAYMENT_QUIC"
                )
            }
            if (packet.protocolNumber == 17 && packet.destPort in STUN_WEBRTC_PORTS) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "Payment Shield: WebRTC/STUN IP-leak blocked for financial app",
                    executionState = execState,
                    threatCategory = "PAYMENT_STUN"
                )
            }
        }

        // 3. DDoS Flood & Port-Scan Intrusion Shield (Livestream Anti-Cut / Stream-Hold uses high burst ceiling to prevent stream freezes!)
        val streamBurstExempt = isStreamSafe || isStreamHoldActive || prefs.streamHoldShieldModeEnabled
        if (prefs.ddosProtectionEnabled || prefs.portScanDetectionEnabled || isStreamHoldShieldActive || isStreamHoldActive) {
            val effectivePpsLimit = if (streamBurstExempt) {
                maxOf(prefs.ddosPpsThreshold * 10, 3200)
            } else {
                prefs.ddosPpsThreshold
            }
            val effectivePortScanLimit = if (streamBurstExempt) 48 else 18
            val window = rateTrackers.getOrPut(uid) { RateWindow(windowStartMs = nowMs) }
            synchronized(window) {
                if (!streamBurstExempt && nowMs < window.quarantineUntilMs) {
                    return EvaluationResult(
                        decision = PacketDecision.RATE_LIMITED,
                        reason = "Host/UID quarantined for DDoS burst",
                        executionState = execState,
                        threatCategory = "DDOS_QUARANTINE"
                    )
                }
                if (nowMs - window.windowStartMs > 1000L) {
                    window.windowStartMs = nowMs
                    window.packetCount = 0
                    if (window.recentPorts.size > 40) window.recentPorts.clear()
                }
                window.packetCount++
                if (packet.destPort > 0) window.recentPorts.add(packet.destPort)

                if (prefs.ddosProtectionEnabled && window.packetCount > effectivePpsLimit) {
                    window.quarantineUntilMs = nowMs + 15_000L
                    return EvaluationResult(
                        decision = PacketDecision.RATE_LIMITED,
                        reason = "DDoS PPS flood detected (${window.packetCount} pkt/s > $effectivePpsLimit)",
                        executionState = execState,
                        threatCategory = "DDOS_FLOOD"
                    )
                }
                if (prefs.portScanDetectionEnabled && window.recentPorts.size >= effectivePortScanLimit && packet.isTcpSynOnly) {
                    window.quarantineUntilMs = nowMs + 15_000L
                    return EvaluationResult(
                        decision = PacketDecision.RATE_LIMITED,
                        reason = "Sequential port-scan pattern (${window.recentPorts.size} ports)",
                        executionState = execState,
                        threatCategory = "PORT_SCAN"
                    )
                }
            }
        }

        // 3b. Cloud Metadata SSRF & Cleartext Exploit Payload Shield (IPv4/IPv6/PHP/.NET/LFI/JNDI)
        if (prefs.exploitPayloadInspectionEnabled || isStreamHoldShieldActive) {
            if (PacketInspector.isCloudMetadataIp(packet.destIp) ||
                inspectedDomain.lowercase() in CLOUD_METADATA_DOMAINS
            ) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "Cloud Metadata SSRF target blocked (${inspectedDomain.ifBlank { packet.destIp }})",
                    executionState = execState,
                    threatCategory = "METADATA_SSRF"
                )
            }
            if (packet.exploitSignature.isNotBlank()) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "Exploit payload blocked: ${packet.exploitSignature}",
                    executionState = execState,
                    threatCategory = "EXPLOIT_PAYLOAD"
                )
            }
        }

        // 4. Protocol Hardening Guards (Cleartext HTTP, DNS Bypass DoT/53, Insecure / Dangerous Ports)
        val streamHoldBlockInsecure = isStreamHoldShieldActive && prefs.streamHoldInsecurePortBlock
        if ((prefs.blockPlaintextHttp || isEssentialOnlyInLockdown || streamHoldBlockInsecure) &&
            packet.protocolNumber == 6 &&
            packet.destPort == 80 &&
            !(net.isCaptivePortal && prefs.captivePortalBypass)
        ) {
            return EvaluationResult(
                decision = if (isEssentialOnlyInLockdown) PacketDecision.ESSENTIAL_ONLY_BLOCKED else PacketDecision.PORT_HARDENING_BLOCKED,
                reason = when {
                    streamHoldBlockInsecure -> "StreamHold Insecure Connection Block: Cleartext HTTP (port 80) blocked"
                    isEssentialOnlyInLockdown -> "Lockdown Essential-Only: Cleartext HTTP blocked"
                    else -> "Cleartext HTTP (port 80) blocked"
                },
                executionState = execState,
                threatCategory = if (streamHoldBlockInsecure) "INSECURE_CONNECTION_BLOCKED" else "PLAINTEXT_HTTP"
            )
        }
        if ((prefs.blockDnsBypassPorts || isStreamHoldShieldActive) && packet.destPort == 853) {
            return EvaluationResult(
                decision = PacketDecision.PORT_HARDENING_BLOCKED,
                reason = "External DoT (port 853) DNS bypass blocked",
                executionState = execState
            )
        }
        if (streamHoldBlockInsecure && !isSelfApp && packet.destPort in INSECURE_STREAMHOLD_PORTS) {
            return EvaluationResult(
                decision = PacketDecision.PORT_HARDENING_BLOCKED,
                reason = "StreamHold blocked insecure port ${packet.destPort} (HTTPS/TLS required)",
                executionState = execState,
                threatCategory = "INSECURE_PORT_BLOCKED"
            )
        }
        if (prefs.blockDangerousPorts && packet.destPort in DANGEROUS_PORTS) {
            return EvaluationResult(
                decision = PacketDecision.PORT_HARDENING_BLOCKED,
                reason = "High-risk port ${packet.destPort} blocked (Telnet/SMB/RDP/RPC)",
                executionState = execState,
                threatCategory = "DANGEROUS_PORT"
            )
        }

        val explicitEndpointAllow = endpoints.any { ep ->
            ep.packageName == pkgName &&
                ep.action == EndpointAction.ALLOW.name &&
                (ep.port == 0 || ep.port == packet.destPort) &&
                (PacketInspector.matchesIpOrCidr(packet.destIp, ep.hostOrIp) ||
                    (inspectedDomain.isNotBlank() && (inspectedDomain == ep.hostOrIp || inspectedDomain.endsWith(".${ep.hostOrIp}"))) ||
                    (reversePtrHost.isNotBlank() && (reversePtrHost == ep.hostOrIp || reversePtrHost.endsWith(".${ep.hostOrIp}"))))
        }
        val explicitDnsAllow = dnsBlocklist.any { entry ->
            entry.isEnabled && entry.isAllowException &&
                targetMatches(inspectedDomain.ifBlank { reversePtrHost }, packet.destIp, entry.domain)
        }

        // 4b. QUIC / HTTP3 / DoH3 Anti-Bypass Guard (Livestream-Safe/Hold keeps low-latency UDP 443 media flowing!)
        if (prefs.blockQuicUdp443 && !isStreamSafe && !isStreamHoldActive && !explicitEndpointAllow && packet.protocolNumber == 17 && packet.destPort == 443) {
            return EvaluationResult(
                decision = PacketDecision.PORT_HARDENING_BLOCKED,
                reason = "QUIC/HTTP3 (UDP 443) blocked to prevent firewall/SNI bypass",
                executionState = execState,
                threatCategory = "QUIC_BYPASS"
            )
        }

        // 4c. Anti-DoH Canary Sinkhole & Hardcoded Third-Party Public DoH/DoT Resolver Bypass Guard
        if (prefs.blockDohCanaryAndResolvers && !explicitEndpointAllow && !explicitDnsAllow) {
            if (inspectedDomain.isNotBlank() &&
                DOH_CANARY_DOMAINS.any { inspectedDomain == it || inspectedDomain.endsWith(".$it") }
            ) {
                return EvaluationResult(
                    decision = PacketDecision.SINKHOLED,
                    reason = "DoH canary domain sinkholed ($inspectedDomain) to keep local firewall in control",
                    executionState = execState
                )
            }
            val isPublicDohResolverDomain = inspectedDomain.isNotBlank() &&
                PUBLIC_DOH_RESOLVER_DOMAINS.any { inspectedDomain == it || inspectedDomain.endsWith(".$it") }
            val isPublicDohResolverIp = (packet.destPort == 443 || packet.destPort == 853) &&
                PUBLIC_DOH_RESOLVER_IPS.any { PacketInspector.matchesIpOrCidr(packet.destIp, it) }
            if (isPublicDohResolverDomain || isPublicDohResolverIp) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "Third-party DoH/DoT resolver bypass blocked (${inspectedDomain.ifBlank { packet.destIp }})",
                    executionState = execState,
                    threatCategory = "DOH_BYPASS"
                )
            }
        }

        // 4d. IP Sharing & STUN / TURN / WebRTC IP-Leak Guard
        val blockIpSharingNow = prefs.blockIpSharingGlobal || rule?.blockIpSharing == true || isEssentialOnlyInLockdown
        if (blockIpSharingNow && !isStreamHoldActive && !explicitEndpointAllow && !explicitDnsAllow) {
            if (isIpSharingHostOrPort(inspectedDomain, packet.protocolNumber, packet.destPort)) {
                return EvaluationResult(
                    decision = PacketDecision.IP_SHARING_BLOCKED,
                    reason = "IP Sharing blocked (${inspectedDomain.ifBlank { "STUN/TURN:${packet.destPort}" }})",
                    executionState = execState,
                    threatCategory = "IP_SHARING"
                )
            }
        } else if (prefs.blockStunWebRtcLeaks && !isStreamSafe && !isStreamHoldActive && !explicitEndpointAllow && !explicitDnsAllow) {
            val isStunPort = packet.protocolNumber == 17 && packet.destPort in STUN_WEBRTC_PORTS
            val isStunDomain = inspectedDomain.startsWith("stun.") || inspectedDomain.startsWith("turn.") ||
                inspectedDomain.contains(".stun.") || inspectedDomain.contains("stunprotocol.org")
            if (isStunPort || isStunDomain) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "STUN/WebRTC IP-leak or UDP tunnel blocked (${inspectedDomain.ifBlank { "UDP:${packet.destPort}" }})",
                    executionState = execState,
                    threatCategory = "STUN_WEBRTC_LEAK"
                )
            }
        }

        // 4d-2. Live & Precise Location / Geo-IP / A-GPS Endpoint Blocking
        val blockLocationNow = prefs.blockLocationEndpointsGlobal || rule?.blockLocationSharing == true || isEssentialOnlyInLockdown
        if (blockLocationNow && !explicitEndpointAllow && !explicitDnsAllow && isLocationEndpointHost(inspectedDomain)) {
            return EvaluationResult(
                decision = PacketDecision.LOCATION_BLOCKED,
                reason = "Location / Geo-IP endpoint blocked ($inspectedDomain)",
                executionState = execState,
                threatCategory = "LOCATION_BLOCK"
            )
        }

        // 4e. Behavioral Living-off-the-Cloud (LotC) Spyware C2 Detection (Telegram Bot API / Discord Webhooks / Tunnel C2)
        if (prefs.blockCloudC2Abuse && !explicitEndpointAllow && !explicitDnsAllow && inspectedDomain.isNotBlank()) {
            val isTelegramBotApi = inspectedDomain == "api.telegram.org" || inspectedDomain.endsWith(".api.telegram.org")
            val isDiscordApi = inspectedDomain == "discord.com" || inspectedDomain.endsWith(".discord.com") ||
                inspectedDomain == "discordapp.com" || inspectedDomain.endsWith(".discordapp.com")
            val isCovertTunnelC2 = COVERT_TUNNEL_C2_DOMAINS.any {
                inspectedDomain == it || inspectedDomain.endsWith(".$it")
            }

            val effectivePkg = rule?.packageName ?: net.foregroundPackage.orEmpty()
            val isTrustedTelegram = effectivePkg in ALLOWED_TELEGRAM_PACKAGES || effectivePkg in BROWSER_PACKAGES
            val isTrustedDiscord = effectivePkg in ALLOWED_DISCORD_PACKAGES || effectivePkg in BROWSER_PACKAGES
            val unauthorizedTelegram = isTelegramBotApi && !isTrustedTelegram
            val unauthorizedDiscord = isDiscordApi && !isTrustedDiscord

            if (unauthorizedTelegram || unauthorizedDiscord || isCovertTunnelC2) {
                return EvaluationResult(
                    decision = PacketDecision.SINKHOLED,
                    reason = "Suspicious Cloud C2 / covert exfiltration channel blocked ($pkgName -> $inspectedDomain)",
                    executionState = execState,
                    threatCategory = "CLOUD_C2_EXFIL"
                )
            }
        }

        // 4f. IDN Homograph (xn-- Punycode) & Phishing TLD Impersonation Guard
        if (prefs.blockHomographPhishingDns && !explicitEndpointAllow && !explicitDnsAllow && inspectedDomain.isNotBlank()) {
            val lowerDom = inspectedDomain.lowercase()
            val hasPunycodeHomograph = lowerDom.split('.').any { it.startsWith("xn--") }
            val hasHighAbuseTld = HIGH_ABUSE_PHISHING_TLDS.any { lowerDom.endsWith(it) }
            val hasBrandKeyword = PHISHING_BRAND_KEYWORDS.any { lowerDom.contains(it) }
            if (hasPunycodeHomograph || (hasHighAbuseTld && hasBrandKeyword)) {
                return EvaluationResult(
                    decision = PacketDecision.SINKHOLED,
                    reason = if (hasPunycodeHomograph) "IDN Homograph spoofing domain blocked ($lowerDom)"
                    else "Suspicious phishing TLD impersonation blocked ($lowerDom)",
                    executionState = execState,
                    threatCategory = "HOMOGRAPH_PHISHING"
                )
            }
        }

        // 5. Nearby Services & Local LAN Discovery Guard
        if (packet.nearbyType != NearbyProtocolType.NONE) {
            val blockedByGlobalNearby = prefs.blockNearbyLanGlobal && when (packet.nearbyType) {
                NearbyProtocolType.MDNS -> prefs.blockMdns
                NearbyProtocolType.SSDP_UPNP -> prefs.blockSsdpUpnp
                NearbyProtocolType.NETBIOS_LLMNR -> prefs.blockNetbiosLlmnr
                NearbyProtocolType.CAST_AIRPLAY -> prefs.blockCastDiscovery
                NearbyProtocolType.PRIVATE_LAN -> prefs.blockPrivateLanSubnets
                NearbyProtocolType.MULTICAST -> prefs.blockMdns || prefs.blockSsdpUpnp
                NearbyProtocolType.NONE -> false
            }
            val blockedByAppNearby = rule != null && !rule.allowLanNearby
            if (blockedByGlobalNearby || blockedByAppNearby) {
                return EvaluationResult(
                    decision = PacketDecision.NEARBY_BLOCKED,
                    reason = "Nearby/LAN blocked: ${packet.nearbyType.label}",
                    executionState = execState,
                    threatCategory = "NEARBY_PROBE"
                )
            }
        }

        // 6. Per-App Endpoint Overrides (Solved Domain, Reverse PTR Host, exact IP, or CIDR range)
        // Prioritize exact-port matches over wildcard (port == 0), then most recently created rule
        val domain = packet.resolvedDomain.ifBlank { reverseMappedDomain }
        val matchingEndpoint = endpoints
            .filter { ep ->
                ep.packageName == pkgName &&
                    (ep.port == 0 || ep.port == packet.destPort) &&
                    (PacketInspector.matchesIpOrCidr(packet.destIp, ep.hostOrIp) ||
                        (domain.isNotBlank() && (domain == ep.hostOrIp || domain.endsWith(".${ep.hostOrIp}"))) ||
                        (reversePtrHost.isNotBlank() && (reversePtrHost == ep.hostOrIp || reversePtrHost.endsWith(".${ep.hostOrIp}"))))
            }
            .sortedWith(
                compareByDescending<EndpointRuleEntity> { it.port == packet.destPort && it.port > 0 }
                    .thenByDescending { it.createdAtMs }
                    .thenByDescending { it.id }
            )
            .firstOrNull()
        if (matchingEndpoint != null) {
            when (runCatching { EndpointAction.valueOf(matchingEndpoint.action) }.getOrNull()) {
                EndpointAction.ALLOW -> return EvaluationResult(
                    decision = PacketDecision.ALLOWED,
                    reason = "Explicit endpoint allowlist",
                    executionState = execState
                )
                EndpointAction.BLOCK -> return EvaluationResult(
                    decision = PacketDecision.BLOCKED,
                    reason = "Blocked by per-app endpoint/CIDR rule",
                    executionState = execState
                )
                EndpointAction.BLOCK_BACKGROUND_ONLY -> if (execState != AppExecutionState.FOREGROUND) {
                    return EvaluationResult(
                        decision = PacketDecision.BG_TRACKER_BLOCKED,
                        reason = "Endpoint blocked in ${execState.shortLabel}",
                        executionState = execState
                    )
                }
                null -> Unit
            }
        }

        // 7. Dedicated AdBlocker Engine (Global Auto-Block + Per-App Manual Override) & Tracker/DNS Sinkhole
        val appForcesBlockAds = rule?.blockAdsPerApp == true
        val effectiveBlockPrefs = if (isEssentialOnlyInLockdown || appForcesBlockAds || isStreamHoldShieldActive) {
            prefs.copy(
                adBlockerGlobalEnabled = true,
                categoryAdsEnabled = true,
                categoryTrackersEnabled = if (isEssentialOnlyInLockdown || isStreamHoldShieldActive) true else prefs.categoryTrackersEnabled,
                categoryTelemetryEnabled = if (isEssentialOnlyInLockdown || isStreamHoldShieldActive) true else prefs.categoryTelemetryEnabled,
                categoryMalwareEnabled = if (isEssentialOnlyInLockdown || isStreamHoldShieldActive) true else prefs.categoryMalwareEnabled,
                categoryCryptoEnabled = if (isEssentialOnlyInLockdown || isStreamHoldShieldActive) true else prefs.categoryCryptoEnabled
            )
        } else {
            prefs
        }
        val match = findMatchingBlocklistRule(
            domain = domain.ifBlank { reversePtrHost },
            destIp = packet.destIp,
            blocklist = dnsBlocklist,
            prefs = effectiveBlockPrefs
        )
        if (match != null && !match.isAllowException) {
            if (match.category == BlocklistCategory.ADS.name) {
                val appAllowsAds = rule?.allowAdsOverride == true && !isEssentialOnlyInLockdown && !appForcesBlockAds && !isStreamHoldShieldActive
                if ((prefs.adBlockerGlobalEnabled || isEssentialOnlyInLockdown || appForcesBlockAds || isStreamHoldShieldActive) && !appAllowsAds) {
                    val forcedByEssentialOnly = !prefs.adBlockerGlobalEnabled && isEssentialOnlyInLockdown && !appForcesBlockAds
                    return EvaluationResult(
                        decision = if (forcedByEssentialOnly) PacketDecision.ESSENTIAL_ONLY_BLOCKED else PacketDecision.AD_BLOCKED,
                        reason = when {
                            forcedByEssentialOnly -> "Lockdown Essential-Only: Ad stripped (${domain.ifBlank { packet.destIp }})"
                            appForcesBlockAds && !prefs.adBlockerGlobalEnabled -> "Per-app AdBlocker blocked: ${domain.ifBlank { packet.destIp }}"
                            isStreamHoldShieldActive && !prefs.adBlockerGlobalEnabled -> "StreamHold AdBlocker blocked: ${domain.ifBlank { packet.destIp }}"
                            else -> "AdBlocker blocked: ${domain.ifBlank { packet.destIp }}"
                        },
                        executionState = execState
                    )
                }
            } else {
                val isTrackerCategory = match.category == BlocklistCategory.TRACKERS.name ||
                    match.category == BlocklistCategory.TELEMETRY.name

                if (isTrackerCategory) {
                    val coupledStrictBg = prefs.autoBlockBgTrackersWithStrictMode && (
                        prefs.isStrictBlockModeActive() ||
                            (rule != null && (!rule.allowBackground || !rule.allowScreenOff || rule.isAnyNetworkBlocked))
                        )
                    val baseBlockBg = prefs.blockBackgroundTrackersGlobal ||
                        coupledStrictBg ||
                        isStreamHoldShieldActive ||
                        (rule?.blockBackgroundTrackers == true)
                    val baseBlockFg = prefs.blockForegroundTrackersGlobal ||
                        isStreamHoldShieldActive ||
                        (rule?.blockForegroundTrackers == true)
                    val blockBg = baseBlockBg || isEssentialOnlyInLockdown
                    val blockFg = baseBlockFg || isEssentialOnlyInLockdown
                    if (execState != AppExecutionState.FOREGROUND && blockBg) {
                        val forcedByEssentialOnly = !baseBlockBg && isEssentialOnlyInLockdown
                        return EvaluationResult(
                            decision = if (forcedByEssentialOnly) PacketDecision.ESSENTIAL_ONLY_BLOCKED else PacketDecision.BG_TRACKER_BLOCKED,
                            reason = if (forcedByEssentialOnly) "Lockdown Essential-Only: BG tracker blocked (${domain.ifBlank { packet.destIp }})" else "Background tracker sinkholed: ${domain.ifBlank { packet.destIp }}",
                            executionState = execState
                        )
                    }
                    if (execState == AppExecutionState.FOREGROUND && blockFg) {
                        val forcedByEssentialOnly = !baseBlockFg && isEssentialOnlyInLockdown
                        return EvaluationResult(
                            decision = if (forcedByEssentialOnly) PacketDecision.ESSENTIAL_ONLY_BLOCKED else PacketDecision.FG_TRACKER_BLOCKED,
                            reason = if (forcedByEssentialOnly) "Lockdown Essential-Only: FG tracker blocked (${domain.ifBlank { packet.destIp }})" else "Foreground tracker sinkholed: ${domain.ifBlank { packet.destIp }}",
                            executionState = execState
                        )
                    }
                } else {
                    return EvaluationResult(
                        decision = PacketDecision.SINKHOLED,
                        reason = "Sinkhole (${match.category}): ${domain.ifBlank { packet.destIp }}",
                        executionState = execState,
                        threatCategory = if (match.category == BlocklistCategory.MALWARE.name) "MALWARE_DNS" else null
                    )
                }
            }
        }

        // 7b. Shannon-Entropy DNS Tunneling / DGA Exfiltration Detector
        if (match?.isAllowException != true &&
            packet.dnsQueryDomain.isNotBlank() &&
            (prefs.ddosProtectionEnabled || prefs.posture == FirewallPosture.ZERO_TRUST) &&
            PacketInspector.isSuspiciousDnsTunnel(packet.dnsQueryDomain)
        ) {
            return EvaluationResult(
                decision = PacketDecision.SINKHOLED,
                reason = "High-entropy DNS tunnel / exfiltration blocked: ${packet.dnsQueryDomain}",
                executionState = execState,
                threatCategory = "DNS_TUNNEL"
            )
        }

        // 8. Per-App Multi-SIM / 2G-5G / Wi-Fi / Other / Screen-Off / BG Matrix
        if (rule != null) {
            val (isBlocked, reason) = evaluateAppBlockedForCurrentNetwork(rule, prefs, net, hourOfDay)
            if (isBlocked) {
                return EvaluationResult(
                    decision = PacketDecision.BLOCKED,
                    reason = reason,
                    executionState = execState
                )
            }
            if (prefs.posture == FirewallPosture.INTERACTIVE_ALERT && !rule.isCustomConfigured) {
                return EvaluationResult(
                    decision = PacketDecision.ALLOWED,
                    reason = "Interactive alert triggered for unconfigured app",
                    executionState = execState,
                    triggerInteractiveAlert = true
                )
            }
        }

        return EvaluationResult(
            decision = PacketDecision.ALLOWED,
            reason = "Permitted (${net.badgeLabel})",
            executionState = execState
        )
    }

    private fun isStreamHoldActiveForRule(rule: AppRuleEntity?, prefs: FirewallPreferences): Boolean {
        if (rule == null || !prefs.streamHoldPreserveMediaOnKillSwitch) return false
        val isStreamSafe = prefs.livestreamAntiCutEnabled && rule.isLivestreamSafe
        return rule.streamHoldEnabled ||
            rule.streamMediaOnlyMode ||
            isStreamSafe ||
            rule.streamBlockServerCutSignals ||
            rule.streamDisablePinLockTrigger ||
            rule.antiKickEnabled ||
            rule.antiBlockEnabled
    }

    private fun resolveExecutionState(packageName: String, net: ActiveNetworkState): AppExecutionState {
        if (!net.isScreenOn) return AppExecutionState.SCREEN_OFF
        val fg = net.foregroundPackage ?: return AppExecutionState.FOREGROUND
        return if (fg == packageName) AppExecutionState.FOREGROUND else AppExecutionState.BACKGROUND
    }

    private fun findMatchingBlocklistRule(
        domain: String,
        destIp: String,
        blocklist: List<DnsBlocklistEntity>,
        prefs: FirewallPreferences
    ): DnsBlocklistEntity? {
        val allowMatch = blocklist.firstOrNull { entry ->
            entry.isEnabled && entry.isAllowException && targetMatches(domain, destIp, entry.domain)
        }
        if (allowMatch != null) return allowMatch

        return blocklist.firstOrNull { entry ->
            if (!entry.isEnabled || entry.isAllowException) return@firstOrNull false
            val catEnabled = when (entry.category) {
                BlocklistCategory.TRACKERS.name -> prefs.categoryTrackersEnabled
                BlocklistCategory.TELEMETRY.name -> prefs.categoryTelemetryEnabled
                BlocklistCategory.ADS.name -> prefs.adBlockerGlobalEnabled && prefs.categoryAdsEnabled
                BlocklistCategory.MALWARE.name -> prefs.categoryMalwareEnabled
                BlocklistCategory.CRYPTO_MINERS.name -> prefs.categoryCryptoEnabled
                else -> true
            }
            catEnabled && targetMatches(domain, destIp, entry.domain)
        }
    }

    private fun targetMatches(domain: String, destIp: String, rule: String): Boolean {
        if (PacketInspector.matchesIpOrCidr(destIp, rule)) return true
        if (domain.isNotBlank() && (domain == rule || domain.endsWith(".$rule"))) return true
        return false
    }

    private fun currentHour(): Int = Calendar.getInstance().get(Calendar.HOUR_OF_DAY)

    companion object {
        private val DANGEROUS_PORTS = setOf(23, 135, 445, 3389, 5900)
        private val STUN_WEBRTC_PORTS = setOf(3478, 3479, 5349, 19302, 19303, 19304, 19305, 19306, 19307, 19308, 19309)

        val DOH_CANARY_DOMAINS = setOf(
            "use-application-dns.net",
            "_dns.resolver.arpa",
            "mask.icloud.com",
            "mask-h2.icloud.com"
        )

        val PUBLIC_DOH_RESOLVER_DOMAINS = setOf(
            "dns.google",
            "dns.google.com",
            "dns64.dns.google",
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "security.cloudflare-dns.com",
            "family.cloudflare-dns.com",
            "one.one.one.one",
            "dns.quad9.net",
            "doh.opendns.com",
            "dns.nextdns.io",
            "dns.adguard-dns.com",
            "dns.adguard.com",
            "doh.cleanbrowsing.org",
            "dns.mullvad.net"
        )

        val PUBLIC_DOH_RESOLVER_IPS = listOf(
            "8.8.8.8",
            "8.8.4.4",
            "1.1.1.1",
            "1.0.0.1",
            "9.9.9.9",
            "149.112.112.112",
            "94.140.14.14",
            "94.140.15.15",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
            "2620:fe::fe"
        )

        private val COVERT_TUNNEL_C2_DOMAINS = setOf(
            "ngrok.io",
            "ngrok-free.app",
            "trycloudflare.com",
            "oastify.com",
            "interact.sh",
            "burpcollaborator.net",
            "transfer.sh"
        )

        private val ALLOWED_TELEGRAM_PACKAGES = setOf(
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "org.telegram.plus",
            "org.thunderdog.challegram",
            "tw.nekomimi.nekogram"
        )

        private val ALLOWED_DISCORD_PACKAGES = setOf(
            "com.discord",
            "com.aliucord"
        )

        private val BROWSER_PACKAGES = setOf(
            "com.android.chrome",
            "org.mozilla.firefox",
            "org.mozilla.fenix",
            "com.brave.browser",
            "com.duckduckgo.mobile.android",
            "com.microsoft.emmx",
            "com.vivaldi.browser",
            "org.cromite.cromite",
            "app.vanadium.browser"
        )

        private val HIGH_ABUSE_PHISHING_TLDS = setOf(
            ".zip", ".mov", ".tk", ".ml", ".ga", ".cf", ".gq"
        )

        private val PHISHING_BRAND_KEYWORDS = setOf(
            "paypal", "bank", "login", "verify", "wallet", "secure",
            "apple", "google", "whatsapp", "upi", "paytm", "binance", "coinbase"
        )

        private val CLOUD_METADATA_DOMAINS = setOf(
            "metadata.google.internal",
            "metadata.aws.internal",
            "metadata.azure.internal",
            "instance-data"
        )

        val IP_SHARING_DOMAINS = setOf(
            "api.ipify.org",
            "ipify.org",
            "ipinfo.io",
            "ip-api.com",
            "icanhazip.com",
            "ifconfig.me",
            "ifconfig.co",
            "checkip.amazonaws.com",
            "ident.me",
            "ipecho.net",
            "myexternalip.com",
            "whoer.net",
            "ipleak.net",
            "browserleaks.com",
            "stunprotocol.org"
        )

        val LOCATION_ENDPOINT_DOMAINS = setOf(
            "ipapi.co",
            "ipgeolocation.io",
            "freegeoip.app",
            "ipwho.is",
            "geojs.io",
            "location.services.mozilla.com",
            "als.baidu.com",
            "loc.map.baidu.com",
            "gs-loc.apple.com",
            "supl.google.com",
            "supl.nokia.com",
            "izatcloud.net",
            "skyhookwireless.com",
            "unwiredlabs.com",
            "combain.com",
            "geocoding.googleapis.com",
            "geolocation.googleapis.com"
        )

        val LIVESTREAM_TELEMETRY_DOMAINS = setOf(
            "statscollector.sd-rtn.com",
            "rtm.statscollector.sd-rtn.com",
            "rtm.logservice.sd-rtn.com",
            "rest-argus-ad.agoralab.co",
            "intl-sdklog.trtc.tencent-cloud.com",
            "sdkdc.live.qcloud.com",
            "log.bigo.tv",
            "report.bigo.tv",
            "analytics.bigo.tv",
            "ad.bigo.tv",
            "data.bigo.sg",
            "log.papaya.live",
            "report.papaya.live",
            "analytics.papaya.live",
            "log.mangolive.tv",
            "report.mangolive.tv",
            "analytics.mangolive.tv",
            "log.mango.live",
            "report.mango.live",
            "log.happs.tv",
            "log.tango.me",
            "log.chamet.com",
            "log.poppo.live",
            "log.micous.com",
            "log.upliveapp.com",
            "log-api.zego.im",
            "weblogger.zego.im",
            "log-api.rongcloud.net",
            "log.netease.im"
        )

        val PUSH_SIGNALING_PORTS = setOf(1883, 8883, 5228, 5229, 5230)

        val PUSH_CONTROL_DOMAINS = setOf(
            "push.bigo.tv",
            "push.papaya.live",
            "push.mangolive.tv",
            "push.mango.live",
            "push.happs.tv",
            "push.tango.me",
            "push.chamet.com",
            "push.poppo.live",
            "push.micous.com",
            "push.upliveapp.com",
            "push.nimo.tv",
            "push.nonolive.com",
            "push.liveme.com",
            "fcm.googleapis.com",
            "firebaseinstallations.googleapis.com",
            "mtalk.google.com",
            "api.onesignal.com",
            "onesignal.com",
            "push.jpush.cn",
            "jpush.io",
            "api.push.apple.com",
            "sdk.pushy.me",
            "push.getui.com",
            "sdk.open.talk.igexin.com",
            "push-api.cloud.huawei.com",
            "api.xmpush.xiaomi.com",
            "register.xmpush.xiaomi.com",
            "push.heytapmobi.com",
            "push.vivo.com.cn",
            "adm.amazon.com",
            "device-messaging-na.amazon.com",
            "device-api.urbanairship.com",
            "combine.urbanairship.com",
            "sdk.iad-01.braze.com",
            "sdk.iad-03.braze.com",
            "braze.com",
            "api.clevertap.com",
            "in1.clevertap-prod.com",
            "api.moengage.com",
            "sdk-01.moengage.com",
            "api.leanplum.com",
            "ws.batch.com",
            "sockjs.pusher.com",
            "realtime.ably.io",
            "ps.pndsn.com"
        )

        val IN_APP_PROMPT_DOMAINS = setOf(
            "firebaseinappmessaging.googleapis.com",
            "inapp.onesignal.com",
            "popup.bigo.tv",
            "notice.bigo.tv",
            "event.bigo.tv",
            "popup.papaya.live",
            "notice.papaya.live",
            "popup.mangolive.tv",
            "notice.mangolive.tv",
            "popup.mango.live",
            "notice.mango.live",
            "popup.happs.tv",
            "popup.tango.me",
            "popup.chamet.com",
            "popup.poppo.live",
            "inapp.braze.com",
            "inapp.clevertap.com",
            "inapp.moengage.com",
            "api.appboy.com",
            "api.intercom.io",
            "widget.intercom.io",
            "api.iterable.com",
            "inapp.airship.com",
            "api.pendo.io",
            "sdk.userpilot.io",
            "api.walkme.com"
        )

        val LIVESTREAM_MEDIA_HOST_HINTS = listOf(
            "sd-rtn.com", "agora.io", "rtnsvc.com", "rtesvc.com",
            "trtc.tencent-cloud.com", "rtc-web.com", "rtc-web.io",
            "bigo.tv", "bigolive", "papaya", "mangolive", "mango.live", "happs",
            "tango.me", "chamet", "poppo", "micous", "uplive", "nimo.tv",
            "nonolive", "liveme", "likee", "sugarlive", "dreamlive", "kittylive",
            "hot51", "honeylive", "memelive", "zego.im", "zegocloud.com",
            "live-cdn", "hls.", "flv.", "rtmp.", "webrtc.", "ttvnw.net", "kick.com"
        )

        val ESSENTIAL_SYSTEM_NET_PACKAGES = setOf(
            "android",
            "com.android.systemui",
            "com.android.networkstack",
            "com.google.android.networkstack",
            "com.android.networkstack.tethering",
            "com.android.captiveportallogin",
            "com.google.android.captiveportallogin",
            "com.android.providers.settings",
            "com.android.server.telecom",
            "com.android.phone",
            "com.android.webview",
            "com.google.android.webview"
        )

        fun isEssentialSystemNetPackage(packageName: String): Boolean {
            val pkg = packageName.lowercase()
            return pkg in ESSENTIAL_SYSTEM_NET_PACKAGES ||
                pkg.endsWith(".networkstack") ||
                pkg.endsWith(".captiveportallogin")
        }

        fun isIpSharingHostOrPort(domain: String, protocolNumber: Int, destPort: Int): Boolean {
            if (protocolNumber == 17 && destPort in STUN_WEBRTC_PORTS) return true
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            if (d.startsWith("stun.") || d.startsWith("turn.") || d.contains(".stun.") || d.contains(".turn.")) return true
            return IP_SHARING_DOMAINS.any { d == it || d.endsWith(".$it") }
        }

        fun isLocationEndpointHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            if (d.startsWith("geoip.") || d.contains(".xtrapath") || d.contains("izatcloud.net")) return true
            return LOCATION_ENDPOINT_DOMAINS.any { d == it || d.endsWith(".$it") }
        }

        fun isLivestreamTelemetryHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            if (d.contains("statscollector") || d.contains("intl-sdklog") || d.contains("rest-argus-ad")) return true
            return LIVESTREAM_TELEMETRY_DOMAINS.any { d == it || d.endsWith(".$it") }
        }

        fun isPushControlHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            if (d.startsWith("push.") || d.contains(".push.") || d.contains("xmpush") || d.contains("fcm.")) return true
            return PUSH_CONTROL_DOMAINS.any { d == it || d.endsWith(".$it") }
        }

        fun isInAppPromptHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            if (d.startsWith("inapp.") || d.contains("inappmessaging") || d.contains(".popup.") || d.startsWith("popup.")) return true
            return IN_APP_PROMPT_DOMAINS.any { d == it || d.endsWith(".$it") }
        }

        fun isPushMessagingEndpoint(domain: String, destPort: Int): Boolean {
            return destPort in PUSH_SIGNALING_PORTS || isPushControlHost(domain) || isInAppPromptHost(domain)
        }

        fun isLivestreamMediaHostOrPort(domain: String, destPort: Int): Boolean {
            if (destPort == 1935 || destPort in 4700..5000 || destPort in 8000..8009 || destPort == 16285) return true
            val d = domain.lowercase()
            return d.isNotBlank() && !isLivestreamTelemetryHost(d) && !isPushControlHost(d) && !isInAppPromptHost(d) &&
                !isStreamPinLockHost(d) && !isStreamCutSignalHost(d) &&
                LIVESTREAM_MEDIA_HOST_HINTS.any { d.contains(it) }
        }

        private val LOG_SHARING_DOMAINS = setOf(
            "crashlyticsreports-pa.googleapis.com",
            "firebaselogging.googleapis.com",
            "firebaselogging-pa.googleapis.com",
            "sentry.io",
            "ingest.sentry.io",
            "bugsnag.com",
            "notify.bugsnag.com",
            "sessions.bugsnag.com",
            "in.appcenter.ms",
            "browser-intake-datadoghq.com",
            "mobile-http-intake.logs.datadoghq.com",
            "api.instabug.com",
            "mobile-collector.newrelic.com",
            "diagmon-sa.samsungdm.com",
            "diagmon.samsungdm.com",
            "telemetry.xiaomi.com",
            "tracking.miui.com",
            "metrics.oneplus.cn",
            "metrics.icloud.com",
            "vortex.data.microsoft.com",
            "mobile.events.data.microsoft.com",
            "log-va.tiktokv.com",
            "log.bigo.tv",
            "report.bigo.tv",
            "log-api.zego.im",
            "weblogger.zego.im",
            "intl-sdklog.trtc.tencent-cloud.com"
        )

        fun isLogSharingHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            if (d.startsWith("log.") || d.startsWith("logs.") || d.startsWith("crash.") ||
                d.startsWith("diag.") || d.startsWith("telemetry.") || d.startsWith("metrics.") ||
                d.contains(".crashlytics") || d.contains("sentry.io") || d.contains("bugsnag") ||
                d.contains("sdklog") || d.contains("logservice")
            ) return true
            return LOG_SHARING_DOMAINS.any { d == it || d.endsWith(".$it") }
        }

        fun isStreamPinLockHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return d.contains("pinlock") || d.contains("pin-lock") || d.contains("roomlock") ||
                d.contains("room-lock") || d.contains("lockroom") || d.contains("lock-room") ||
                d.contains("passcode.") || d.contains("verify-pin") || d.contains("verifypin") ||
                d.contains("room-pwd") || d.contains("roompwd") || d.contains("pwd-check") ||
                d.contains("password-lock") || d.contains("auth-room") ||
                d.contains("reauth-gate") || d.startsWith("lock.")
        }

        fun isStreamCutSignalHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return d.startsWith("kick.") || d.contains(".kick.") || d.contains("kickout") || d.contains("kick-out") ||
                d.contains("kick-user") || d.contains("user-kick") || d.contains("session-kick") ||
                d.contains("room-kick") || d.contains("ctrl-kick") || d.contains("kickmsg") ||
                d.contains("evict") || d.contains("force-exit") || d.contains("forceexit") ||
                d.contains("force-close") || d.contains("forceclose") ||
                d.contains("room-close") || d.contains("roomclose") || d.contains("close-room") ||
                d.contains("stream-cut") || d.contains("streamcut") || d.contains("live-cut") ||
                d.contains("live-end") || d.contains("end-live") || d.contains("drop-room") ||
                d.contains("host-logout") || d.contains("force-logout") || d.contains("forced-logout") ||
                d.contains("disconnect-ctrl") || d.contains("logout-push") ||
                d.contains("ban-room") || d.contains("room-ban") ||
                d.startsWith("kick-") || d.startsWith("ctrl-close")
        }

        val OTHER_VPN_PORTS = setOf(500, 1080, 1081, 1194, 1701, 1723, 3128, 4500, 8118, 9050, 9051, 10808, 51820)

        private val OTHER_VPN_DOMAIN_HINTS = listOf(
            "nordvpn", "expressvpn", "protonvpn", "mullvad", "surfshark", "cyberghost",
            "privateinternetaccess", "windscribe", "psiphon", "torproject", "tailscale",
            "zerotier", "cloudflareclient", "warp.plus", "opera-mini", "bravevpn",
            "googleone.com", "samsungvpn", "hide.me", "hotspotshield", "tunnelbear",
            "ipvanish", "vyprvpn", "wireguard.", "openvpn.", "vpn-api", "vpnapi"
        )

        fun isOtherVpnEndpoint(domain: String, destPort: Int): Boolean {
            if (destPort in OTHER_VPN_PORTS) return true
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            if (d.startsWith("vpn.") || d.contains(".vpn.") || d.startsWith("relay-vpn") || d.startsWith("wg.")) return true
            return OTHER_VPN_DOMAIN_HINTS.any { d.contains(it) }
        }

        private val GOOGLE_PLAY_SERVICES_DOMAINS = setOf(
            "googleapis.com",
            "google-analytics.com",
            "googletagmanager.com",
            "googlesyndication.com",
            "googleadservices.com",
            "gstatic.com",
            "gvt1.com",
            "gvt2.com",
            "gvt3.com",
            "app-measurement.com",
            "mtalk.google.com",
            "android.clients.google.com",
            "play.google.com",
            "firebaseio.com",
            "crashlytics.com"
        )

        fun isGooglePlayServicesEndpoint(domain: String, destPort: Int): Boolean {
            if (destPort in 5228..5230) return true
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return GOOGLE_PLAY_SERVICES_DOMAINS.any { d == it || d.endsWith(".$it") }
        }

        private val BLUR_OVERLAY_HINTS = listOf(
            "blur", "scrim", "curtain", "dim-overlay", "overlay", "popup", "floating",
            "lockscreen", "modal-ad", "interstitial", "inapp", "mask-ui"
        )

        fun isBlurOrOverlayScrimHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            if (isInAppPromptHost(d)) return true
            return BLUR_OVERLAY_HINTS.any { d.contains(it) }
        }

        fun isLocalIpcLoopback(domain: String, destIp: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d == "localhost" || d.endsWith(".localhost") || d.endsWith(".local")) return true
            val ip = destIp.lowercase().trim()
            return ip.startsWith("127.") || ip == "::1" || ip == "0:0:0:0:0:0:0:1" || ip == "10.0.2.2"
        }

        fun isShortProbePacket(packet: ParsedPacket): Boolean {
            if (packet.payloadLength in 1..96 && packet.destPort !in setOf(53, 853, 123)) return true
            return packet.isTcpSynOnly && packet.payloadLength == 0 && packet.destPort != 443 && packet.destPort != 80
        }

        private val FINGERPRINT_REPLAY_HINTS = listOf(
            "amplitude.com", "mixpanel.com", "appsflyer.com", "branch.io", "adjust.com",
            "fullstory.com", "hotjar.com", "kochava.com", "singular.net", "fpjs.io",
            "fingerprintjs", "segment.io", "segment.com", "braze.com", "clevertap.com",
            "moengage.com", "clarity.ms", "logrocket.com", "smartlook.com", "heap.io",
            "heapanalytics.com", "onesignal.com", "sensor.data", "telemetry."
        )

        fun isFingerprintingOrReplayHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return FINGERPRINT_REPLAY_HINTS.any { d == it || d.endsWith(".$it") || d.contains(it) }
        }

        val INSECURE_FTP_PORTS = setOf(20, 21, 69)
        val CRYPTO_MINING_PORTS = setOf(3333, 4444, 5555, 7777, 9999, 14444, 45560, 45700)
        val INSECURE_STREAMHOLD_PORTS = setOf(
            20, 21, 23, 25, 69, 110, 135, 137, 138, 139, 143, 389, 445,
            512, 513, 514, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 6379, 9200, 27017
        )

        private val CRYPTO_MINING_HINTS = listOf(
            "coinhive", "cryptoloot", "coinimp", "webmine", "minero.cc", "xmrig",
            "moneroocean", "supportxmr", "minexmr", "nanopool", "2miners", "nicehash",
            "f2pool", "ethermine", "stratum.", "pool.hashvault", "crypto-loot", "jsecoin",
            "authedmine", "mineralt"
        )

        fun isCryptoMiningHostOrPort(domain: String, destPort: Int): Boolean {
            if (destPort in CRYPTO_MINING_PORTS) return true
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return CRYPTO_MINING_HINTS.any { d.contains(it) }
        }

        fun isInsecureFtpHostOrPort(domain: String, destPort: Int): Boolean {
            if (destPort in INSECURE_FTP_PORTS) return true
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return d.startsWith("ftp.") || d.contains(".ftp.") || d.startsWith("tftp.")
        }

        private val POPUP_OVERLAY_HINTS = listOf(
            "popads.net", "popcash.net", "propellerads", "adcash.com", "exoclick.com",
            "taboola.com", "outbrain.com", "mgid.com", "pushcrew", "webpushs",
            "popunder", "interstitial", "clickunder", "adsterra", "hilltopads", "monetag"
        )

        fun isPopupOrAdOverlayHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return POPUP_OVERLAY_HINTS.any { d == it || d.endsWith(".$it") || d.contains(it) } ||
                isInAppPromptHost(d)
        }

        private val KEYLOGGER_SPYWARE_HINTS = listOf(
            "keylog", "spyware", "mspy", "flexispy", "cocospy", "hoverwatch",
            "stalkerware", "screenlog", "inputlog", "clipgrab", "spyzie", "kidguard",
            "thetruthspy", "xnspy", "spyic"
        )

        fun isKeyloggerOrSpywareHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return KEYLOGGER_SPYWARE_HINTS.any { d.contains(it) }
        }

        private val PHISHING_KEYWORD_HINTS = listOf(
            "verify-account", "login-secure", "wallet-claim", "claim-airdrop", "free-nitro",
            "signin-verify", "update-kyc", "account-suspend", "secure-bank-login", "otp-verify"
        )

        fun isPhishingRiskHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            if (d.startsWith("xn--") || d.contains(".xn--")) return true
            if (PHISHING_KEYWORD_HINTS.any { d.contains(it) }) return true
            return HIGH_ABUSE_PHISHING_TLDS.any { d.endsWith(it) } &&
                (d.contains("login") || d.contains("verify") || d.contains("bank") || d.contains("pay") || d.contains("wallet"))
        }

        private val AUTO_UPDATE_HINTS = listOf(
            "ota.", "update.", "updater.", "autoupdate", "app-update", "checkupdate",
            "apk-update", "hotfix", "patch-cdn", "selfupdate", "upgrade-api", "updatecheck"
        )

        fun isAutoUpdateHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return AUTO_UPDATE_HINTS.any { hint ->
                if (hint.endsWith('.')) {
                    d.startsWith(hint) || d.contains(".$hint")
                } else {
                    d.contains(hint)
                }
            }
        }

        private val WEBRTC_STUN_TURN_PORTS = setOf(3478, 3479, 5349, 5350) + (19302..19309).toSet()

        fun isWebRtcStunTurnEndpoint(domain: String, destPort: Int): Boolean {
            if (destPort in WEBRTC_STUN_TURN_PORTS) return true
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return d.startsWith("stun.") || d.startsWith("turn.") || d.contains(".stun.") ||
                d.contains(".turn.") || d.contains("stunprotocol") || d.contains("webrtc")
        }

        val SMTP_RELAY_PORTS = setOf(25, 465, 587, 2525)

        private val REMOTE_P2P_PORTS = setOf(22, 23, 445, 3389, 5555, 5900, 5901, 5902) + (6881..6889).toSet()
        private val REMOTE_P2P_HINTS = listOf(
            "teamviewer", "anydesk", "rustdesk", "parsec.", "splashtop", "logmein",
            "torrent", "tracker.opentrackr", "dht."
        )

        fun isRemoteDesktopOrP2pEndpoint(domain: String, destPort: Int): Boolean {
            if (destPort in REMOTE_P2P_PORTS) return true
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return REMOTE_P2P_HINTS.any { d.contains(it) }
        }

        private val CLOUD_EXFIL_HINTS = listOf(
            "api.telegram.org", "pastebin.com", "transfer.sh", "gofile.io", "anonfiles",
            "file.io", "webhook.site", "requestbin", "ngrok.io", "ngrok-free.app",
            "trycloudflare.com", "discord.com", "discordapp.com", "mega.nz", "paste.ee"
        )

        fun isCloudExfilDropHost(domain: String): Boolean {
            val d = domain.lowercase().trimEnd('.')
            if (d.isBlank()) return false
            return CLOUD_EXFIL_HINTS.any { hint ->
                if (hint.contains('.')) {
                    d == hint || d.endsWith(".$hint")
                } else {
                    d.contains(hint)
                }
            }
        }

        // Bounded dynamic cache of resolved push/in-app server IPs so HYBRID_TUN routes & drops cached push sockets
        private val knownPushIps: MutableSet<String> = java.util.Collections.synchronizedSet(LinkedHashSet())

        fun recordPushServerIp(ip: String) {
            val clean = ip.trim()
            if (clean.isBlank() || clean == "0.0.0.0" || clean == "::" || clean.startsWith("10.215.173.")) return
            synchronized(knownPushIps) {
                if (knownPushIps.size >= 256) {
                    val iter = knownPushIps.iterator()
                    if (iter.hasNext()) { iter.next(); iter.remove() }
                }
                knownPushIps.add(clean)
            }
        }

        fun isKnownPushServerIp(ip: String): Boolean = ip.trim() in knownPushIps

        fun getKnownPushIpsSnapshot(): Set<String> = synchronized(knownPushIps) { knownPushIps.toSet() }

        internal fun clearKnownPushIpsForTesting() = synchronized(knownPushIps) { knownPushIps.clear() }

        fun evaluateNetworkOnlyModeBlock(
            mode: com.example.data.model.NetworkOnlyMode,
            rule: AppRuleEntity,
            net: ActiveNetworkState,
            execState: AppExecutionState
        ): String? = when (mode) {
            com.example.data.model.NetworkOnlyMode.ALL_NETWORKS -> null
            com.example.data.model.NetworkOnlyMode.WIFI_ONLY ->
                if (net.transport != ActiveTransport.WIFI && net.transport != ActiveTransport.NONE) {
                    "Blocked: Wi-Fi Only mode (${net.badgeLabel})"
                } else null
            com.example.data.model.NetworkOnlyMode.SIM1_ONLY ->
                if (net.transport != ActiveTransport.NONE && !(net.transport == ActiveTransport.CELLULAR && net.simSlot == SimSlot.SIM_1)) {
                    "Blocked: SIM 1 Only mode (${net.badgeLabel})"
                } else null
            com.example.data.model.NetworkOnlyMode.SIM2_ONLY ->
                if (net.transport != ActiveTransport.NONE && !(net.transport == ActiveTransport.CELLULAR && net.simSlot == SimSlot.SIM_2)) {
                    "Blocked: SIM 2 Only mode (${net.badgeLabel})"
                } else null
            com.example.data.model.NetworkOnlyMode.MOBILE_ONLY ->
                if (net.transport != ActiveTransport.CELLULAR && net.transport != ActiveTransport.NONE) {
                    "Blocked: Mobile Only mode (${net.badgeLabel})"
                } else null
            com.example.data.model.NetworkOnlyMode.OTHER_ONLY ->
                if (net.transport != ActiveTransport.ETHERNET && net.transport != ActiveTransport.OTHER && net.transport != ActiveTransport.NONE) {
                    "Blocked: Other / Ethernet Only mode (${net.badgeLabel})"
                } else null
            com.example.data.model.NetworkOnlyMode.LOCKDOWN -> when {
                !rule.bypassLockdown -> "Blocked: Lockdown active (not allowed)"
                execState == AppExecutionState.FOREGROUND && !rule.lockdownAllowForeground ->
                    "Blocked: Lockdown (Foreground off)"
                execState != AppExecutionState.FOREGROUND && !rule.lockdownAllowBackground ->
                    "Blocked: Lockdown (Background off)"
                else -> null
            }
        }
    }
}

