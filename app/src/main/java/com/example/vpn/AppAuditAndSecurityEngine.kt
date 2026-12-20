package com.example.vpn

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.view.inputmethod.InputMethodManager
import com.example.data.local.AppRuleEntity
import com.example.data.local.ConnectionLogEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.model.AppAuditActionType
import com.example.data.model.AppAuditSuggestion
import com.example.data.model.AppPermissionProfile
import com.example.data.model.AutoIntelligentMode
import com.example.data.model.FirewallPreferences
import com.example.data.model.KeyloggerRiskApp
import com.example.data.model.PacketDecision
import com.example.data.model.PerAppAuditReport
import com.example.data.model.SetupFlawSeverity
import com.example.data.model.ThreatSeverity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Per-App Deep Audit, Online/Offline Log Analytics, Data-Sharing Breakdown,
 * Anti-Keylogger Scanner, and Auto Intelligent Mode recommendation engine.
 * Zero Google dependencies.
 */
object AppAuditAndSecurityEngine {

    private val KNOWN_SAFE_SYSTEM_IMES = setOf(
        "com.android.inputmethod.latin",
        "com.samsung.android.honeyboard",
        "com.google.android.inputmethod.latin",
        "com.swiftkey.swiftkeyconfigurator"
    )

    fun buildPerAppAudit(
        rule: AppRuleEntity,
        logs: List<ConnectionLogEntity>,
        permProfile: AppPermissionProfile?,
        endpoints: List<EndpointRuleEntity>,
        prefs: FirewallPreferences
    ): PerAppAuditReport {
        val onlineLogs = logs.count { it.isOnlineState && it.transportLabel != "No Active Link" }
        val offlineLogs = logs.size - onlineLogs
        val blockedCount = logs.count { it.decision != PacketDecision.ALLOWED.name }
        val bytesOut = logs.sumOf { it.bytesUp }.coerceAtLeast(rule.bytesTx)
        val bytesIn = logs.sumOf { it.bytesDown }.coerceAtLeast(rule.bytesRx)

        val sharingTags = linkedSetOf<String>()
        var sawIpSharing = false
        var sawLocation = false
        var sawLogSharing = false
        var sawPush = false
        var sawOverlay = false
        var sawAds = false
        var sawTrackers = false
        var sawNearby = false
        var sawStreamCutOrPin = false
        var sawPlayServices = false
        var sawOtherVpn = false
        var sawRawIp = false
        var sawShortProbe = false
        var sawWriteSettings = false
        var sawOtherAppAccess = false
        var sawFingerprint = false
        var sawAutoUpdate = false
        var sawWebRtc = false
        var sawSmtp = false
        var sawRemoteP2p = false
        var sawCloudExfil = false

        for (log in logs) {
            val host = log.resolvedDomain.ifBlank { log.reverseResolvedHost }.lowercase()
            val port = log.destPort
            when {
                log.decision == PacketDecision.OTHER_VPN_BLOCKED.name ||
                    RuleEvaluator.isOtherVpnEndpoint(host, port) -> {
                    sawOtherVpn = true
                    sharingTags.add("Other VPN / Tunnel")
                }
                log.decision == PacketDecision.PLAY_SERVICES_BLOCKED.name ||
                    RuleEvaluator.isGooglePlayServicesEndpoint(host, port) -> {
                    sawPlayServices = true
                    sharingTags.add("Play Services")
                }
                log.decision == PacketDecision.BLUR_OVERLAY_BLOCKED.name -> {
                    sawOverlay = true
                    sharingTags.add("Blur / Scrim")
                }
                log.decision == PacketDecision.CROSS_APP_BLOCKED.name ||
                    RuleEvaluator.isLocalIpcLoopback(host, log.destIp) -> {
                    sawOtherAppAccess = true
                    sharingTags.add("Local IPC / Apps")
                }
                log.decision == PacketDecision.RAW_IP_BLOCKED.name ||
                    (host.isBlank() && port != 53 && log.destIp.isNotBlank()) -> {
                    sawRawIp = true
                    sharingTags.add("Direct Raw IP")
                }
                log.decision == PacketDecision.SHORT_CONN_BLOCKED.name -> {
                    sawShortProbe = true
                    sharingTags.add("Short Probes")
                }
                log.decision == PacketDecision.FINGERPRINT_BLOCKED.name ||
                    RuleEvaluator.isFingerprintingOrReplayHost(host) -> {
                    sawFingerprint = true
                    sharingTags.add("Fingerprinting / Replay")
                }
                log.decision == PacketDecision.AUTO_UPDATE_BLOCKED.name ||
                    RuleEvaluator.isAutoUpdateHost(host) -> {
                    sawAutoUpdate = true
                    sharingTags.add("Auto-Update / OTA")
                }
                log.decision == PacketDecision.WEBRTC_BLOCKED.name ||
                    RuleEvaluator.isWebRtcStunTurnEndpoint(host, port) -> {
                    sawWebRtc = true
                    sharingTags.add("WebRTC / STUN")
                }
                log.decision == PacketDecision.SMTP_BLOCKED.name ||
                    port in RuleEvaluator.SMTP_RELAY_PORTS -> {
                    sawSmtp = true
                    sharingTags.add("SMTP Mail Relay")
                }
                log.decision == PacketDecision.REMOTE_P2P_BLOCKED.name ||
                    RuleEvaluator.isRemoteDesktopOrP2pEndpoint(host, port) -> {
                    sawRemoteP2p = true
                    sharingTags.add("Remote / P2P")
                }
                log.decision == PacketDecision.CLOUD_EXFIL_BLOCKED.name ||
                    RuleEvaluator.isCloudExfilDropHost(host) -> {
                    sawCloudExfil = true
                    sharingTags.add("Cloud / Bot Drop")
                }
                log.decision == PacketDecision.IP_SHARING_BLOCKED.name ||
                    RuleEvaluator.isIpSharingHostOrPort(host, if (log.protocol.equals("UDP", true)) 17 else 6, port) -> {
                    sawIpSharing = true
                    sharingTags.add("IP / STUN")
                }
                log.decision == PacketDecision.LOCATION_BLOCKED.name ||
                    RuleEvaluator.isLocationEndpointHost(host) -> {
                    sawLocation = true
                    sharingTags.add("Location / Geo")
                }
                log.decision == PacketDecision.LOG_SHARE_BLOCKED.name ||
                    RuleEvaluator.isLogSharingHost(host) -> {
                    sawLogSharing = true
                    sharingTags.add("Crash / Log Upload")
                }
                log.decision == PacketDecision.STREAM_CUT_BLOCKED.name ||
                    RuleEvaluator.isStreamPinLockHost(host) ||
                    RuleEvaluator.isStreamCutSignalHost(host) -> {
                    sawStreamCutOrPin = true
                    sharingTags.add("PIN / Cut Signal")
                }
                RuleEvaluator.isInAppPromptHost(host) -> {
                    sawOverlay = true
                    sharingTags.add("Overlay Trigger")
                }
                log.decision == PacketDecision.PUSH_BLOCKED.name ||
                    RuleEvaluator.isPushMessagingEndpoint(host, port) -> {
                    sawPush = true
                    sharingTags.add("Push / MQTT")
                }
                log.decision == PacketDecision.AD_BLOCKED.name -> {
                    sawAds = true
                    sharingTags.add("Ad SDKs")
                }
                log.decision == PacketDecision.BG_TRACKER_BLOCKED.name ||
                    log.decision == PacketDecision.FG_TRACKER_BLOCKED.name -> {
                    sawTrackers = true
                    sharingTags.add("Trackers")
                }
                log.decision == PacketDecision.NEARBY_BLOCKED.name -> {
                    sawNearby = true
                    sharingTags.add("LAN / Nearby")
                }
            }
        }

        val sensitivePerms = permProfile?.osGrantedSensitiveCount ?: 0
        if (permProfile != null) {
            if (permProfile.entries.any { it.permissionName == Manifest.permission.SYSTEM_ALERT_WINDOW && it.isOsGranted }) {
                sawOverlay = true
                sharingTags.add("Overlay / Blur Perm")
            }
            if (permProfile.entries.any { it.permissionName == Manifest.permission.WRITE_SETTINGS && it.isOsGranted }) {
                sawWriteSettings = true
                sharingTags.add("Write Settings Perm")
            }
            if (permProfile.entries.any {
                    (it.permissionName == "android.permission.QUERY_ALL_PACKAGES" ||
                        it.permissionName == Manifest.permission.PACKAGE_USAGE_STATS) && it.isOsGranted
                }
            ) {
                sawOtherAppAccess = true
                sharingTags.add("Other-App Access Perm")
            }
            if (permProfile.entries.any {
                    (it.permissionName == Manifest.permission.ACCESS_FINE_LOCATION ||
                        it.permissionName == "android.permission.ACCESS_BACKGROUND_LOCATION") && it.isOsGranted
                }
            ) {
                sawLocation = true
                sharingTags.add("GPS Perm")
            }
            if (permProfile.entries.any { it.permissionName == Manifest.permission.READ_CONTACTS && it.isOsGranted }) {
                sharingTags.add("Contacts Perm")
            }
            if (permProfile.entries.any { it.permissionName == Manifest.permission.READ_SMS && it.isOsGranted }) {
                sharingTags.add("SMS / OTP Perm")
            }
            if (permProfile.entries.any { it.permissionName == Manifest.permission.CAMERA && it.isOsGranted }) {
                sharingTags.add("Camera Perm")
            }
            if (permProfile.entries.any { it.permissionName == Manifest.permission.RECORD_AUDIO && it.isOsGranted }) {
                sharingTags.add("Mic Perm")
            }
        }

        val suggestions = mutableListOf<AppAuditSuggestion>()
        if (!rule.applyRules) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "bypass_${rule.packageName}",
                    title = "Firewall rules are bypassed",
                    reason = "Apply Rules is OFF, so this app skips all network blocks and tracking filters.",
                    actionLabel = "Disconnect / Apply",
                    actionType = AppAuditActionType.DISCONNECT_APP,
                    severity = SetupFlawSeverity.CRITICAL
                )
            )
        }
        if ((sawLogSharing || logs.size > 15) && !rule.blockLogSharing && !prefs.blockLogSharingGlobal) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "log_share_${rule.packageName}",
                    title = "Block crash & diagnostic log sharing",
                    reason = if (sawLogSharing) "App contacted crash/telemetry log-upload servers."
                    else "High connection volume detected; stopping log uploads reduces metadata exposure.",
                    actionLabel = "Block Log Share",
                    actionType = AppAuditActionType.BLOCK_LOG_SHARING,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (!rule.noLogPolicy && !prefs.noLogGlobalPolicy) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "nolog_${rule.packageName}",
                    title = "Enable No-Log Policy for this app",
                    reason = "Prevent Net FVP from saving this app's visited IPs and domains to device storage.",
                    actionLabel = "Set No-Log",
                    actionType = AppAuditActionType.ENABLE_NO_LOG,
                    severity = SetupFlawSeverity.TIP
                )
            )
        }
        if (sawIpSharing && !rule.blockIpSharing && !prefs.blockIpSharingGlobal) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "ip_share_${rule.packageName}",
                    title = "Stop IP sharing / STUN probes",
                    reason = "This app probed WebRTC/STUN or public IP-lookup servers.",
                    actionLabel = "Block IP Share",
                    actionType = AppAuditActionType.BLOCK_IP_SHARING,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (sawLocation && !rule.blockLocationSharing && !prefs.blockLocationEndpointsGlobal) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "loc_${rule.packageName}",
                    title = "Block live & Geo-IP location endpoints",
                    reason = "Location API calls or GPS permission were detected on this app.",
                    actionLabel = "Block Location",
                    actionType = AppAuditActionType.BLOCK_LOCATION,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (sawPush && !rule.blockPushBackground && !prefs.blockPushGlobal) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "push_${rule.packageName}",
                    title = "Block background push / MQTT wakeups",
                    reason = "Persistent push or MQTT signaling was observed for this app.",
                    actionLabel = "Block BG Push",
                    actionType = AppAuditActionType.BLOCK_PUSH_BG,
                    severity = SetupFlawSeverity.TIP
                )
            )
        }
        if (sawOverlay && !rule.blockOverlayTriggers && !rule.streamBlockOverlayEnabled) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "overlay_${rule.packageName}",
                    title = "Disable overlay & popup triggers",
                    reason = "App holds overlay permission or contacted popup/in-app prompt servers.",
                    actionLabel = "Block Overlays",
                    actionType = AppAuditActionType.BLOCK_OVERLAY_TRIGGERS,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if ((rule.isLivestreamSafe || sawStreamCutOrPin) &&
            (!rule.streamDisablePinLockTrigger || !rule.streamBlockServerCutSignals || !rule.streamBlockOverlayEnabled)
        ) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "stream_def_${rule.packageName}",
                    title = "Arm full livestream defense",
                    reason = "Enable PIN-lock trigger blocker, server-cut signal blocker, and overlay trigger block while preserving video.",
                    actionLabel = "Protect Stream",
                    actionType = AppAuditActionType.ENABLE_STREAM_DEFENSE,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (sensitivePerms >= 3 && permProfile?.isCriticalCoreOs == false) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "perms_${rule.packageName}",
                    title = "Review $sensitivePerms granted sensitive permissions",
                    reason = "Cut unnecessary permissions individually (or via ADB/Settings link) to stop sensor/local data leaks.",
                    actionLabel = "All Permissions",
                    actionType = AppAuditActionType.OPEN_PERMISSIONS,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (bytesOut > 5L * 1024L * 1024L && !rule.blockOutgoingData && !rule.isLivestreamSafe) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "out_share_${rule.packageName}",
                    title = "High outgoing upload volume",
                    reason = "Over 5 MB sent out. If this app shouldn't upload data, enable Outgoing Data Share Block.",
                    actionLabel = "Block Outgoing",
                    actionType = AppAuditActionType.BLOCK_OUTGOING,
                    severity = SetupFlawSeverity.TIP
                )
            )
        }
        if (sawOtherVpn && !rule.blockOtherVpnAccess && !prefs.blockOtherVpnsGlobal) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "other_vpn_${rule.packageName}",
                    title = "Block competing VPN / tunnel endpoints",
                    reason = "App contacted VPN, WireGuard, OpenVPN, SOCKS5, or relay endpoints.",
                    actionLabel = "Block Other VPN",
                    actionType = AppAuditActionType.BLOCK_OTHER_VPN,
                    severity = SetupFlawSeverity.CRITICAL
                )
            )
        }
        if (sawWriteSettings && !rule.blockWriteSettings) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "write_settings_${rule.packageName}",
                    title = "Guard Modify System Settings access",
                    reason = "App holds WRITE_SETTINGS privilege to alter system parameters.",
                    actionLabel = "Block WriteSet",
                    actionType = AppAuditActionType.BLOCK_WRITE_SETTINGS,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (sawOtherAppAccess && !rule.blockOtherAppAccess) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "other_app_access_${rule.packageName}",
                    title = "Restrict cross-app / IPC access",
                    reason = "App can enumerate other installed apps, read usage stats, or opened local loopback IPC.",
                    actionLabel = "Block App Access",
                    actionType = AppAuditActionType.BLOCK_OTHER_APP_ACCESS,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (sawRawIp && !rule.blockDirectRawIp) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "raw_ip_${rule.packageName}",
                    title = "Block direct raw-IP connections",
                    reason = "App bypassed domain resolution using direct IP-literal connections.",
                    actionLabel = "Block Raw IP",
                    actionType = AppAuditActionType.BLOCK_RAW_IP,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (sawPlayServices && !rule.blockGooglePlayServices) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "gms_${rule.packageName}",
                    title = "Optional: Block Play Services telemetry",
                    reason = "App contacted Google Play Services / Measurement / GMS endpoints.",
                    actionLabel = "Block GMS",
                    actionType = AppAuditActionType.BLOCK_PLAY_SERVICES,
                    severity = SetupFlawSeverity.TIP
                )
            )
        }
        if (sawAds && !rule.blockAdsPerApp && !prefs.adBlockerGlobalEnabled) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "ads_app_${rule.packageName}",
                    title = "Force-block ads for this app",
                    reason = "Global AdBlocker is OFF, but this app contacted advertising networks.",
                    actionLabel = "Block Ads",
                    actionType = AppAuditActionType.BLOCK_ADS_APP,
                    severity = SetupFlawSeverity.TIP
                )
            )
        }
        if (sawShortProbe && !rule.blockShortConnections) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "short_conn_${rule.packageName}",
                    title = "Block short probe connections",
                    reason = "Tiny ephemeral beacon/probe packets were detected.",
                    actionLabel = "Block Short",
                    actionType = AppAuditActionType.BLOCK_SHORT_CONNECTIONS,
                    severity = SetupFlawSeverity.TIP
                )
            )
        }
        if (sawOverlay && !rule.blockBlurScreenOverlay) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "blur_overlay_${rule.packageName}",
                    title = "Block blur / scrim overlay triggers",
                    reason = "Stop floating dim/blur/overlay prompt signaling on this app.",
                    actionLabel = "Block Blur",
                    actionType = AppAuditActionType.BLOCK_BLUR_OVERLAY,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (!rule.perAppKillSwitch && (rule.isPaymentApp || sensitivePerms >= 3 || sawCloudExfil || sawOtherVpn)) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "vpn_ks_${rule.packageName}",
                    title = "Enable Per-App VPN Kill Switch",
                    reason = "Locks this app inside Net FVP Super's VPN tunnel even if global Kill Switch is OFF.",
                    actionLabel = "VPN Lock",
                    actionType = AppAuditActionType.ENABLE_PER_APP_VPN_KILLSWITCH,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (sawFingerprint && !rule.blockTelemetryFingerprinting) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "fp_${rule.packageName}",
                    title = "Block fingerprinting & session replay",
                    reason = "App contacted behavioral analytics or session-replay SDK endpoints.",
                    actionLabel = "Anti-FP",
                    actionType = AppAuditActionType.BLOCK_FINGERPRINTING,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (sawAutoUpdate && !rule.blockAutoUpdateEndpoints) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "ota_${rule.packageName}",
                    title = "Optional: Block silent auto-updates",
                    reason = "App contacted OTA / self-update / hotfix endpoints.",
                    actionLabel = "No Update",
                    actionType = AppAuditActionType.BLOCK_AUTO_UPDATES,
                    severity = SetupFlawSeverity.TIP
                )
            )
        }
        if (sawWebRtc && !rule.blockWebRtcStunTurn) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "webrtc_${rule.packageName}",
                    title = "Block WebRTC / STUN / TURN IP leaks",
                    reason = "App opened WebRTC signaling ports or STUN/TURN lookup hosts.",
                    actionLabel = "Block WebRTC",
                    actionType = AppAuditActionType.BLOCK_WEBRTC_STUN,
                    severity = SetupFlawSeverity.WARNING
                )
            )
        }
        if (sawSmtp && !rule.blockSmtpMailRelay) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "smtp_${rule.packageName}",
                    title = "Block SMTP mail-relay exfiltration",
                    reason = "App used SMTP/SMTPS ports (25/465/587/2525).",
                    actionLabel = "Block SMTP",
                    actionType = AppAuditActionType.BLOCK_SMTP_RELAY,
                    severity = SetupFlawSeverity.CRITICAL
                )
            )
        }
        if (sawRemoteP2p && !rule.blockRemoteDesktopP2p) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "p2p_${rule.packageName}",
                    title = "Block remote-access / P2P ports",
                    reason = "App contacted remote-desktop, SSH/VNC/ADB, or P2P endpoints.",
                    actionLabel = "Block P2P",
                    actionType = AppAuditActionType.BLOCK_REMOTE_P2P,
                    severity = SetupFlawSeverity.CRITICAL
                )
            )
        }
        if (sawCloudExfil && !rule.blockCloudStorageExfil) {
            suggestions.add(
                AppAuditSuggestion(
                    id = "exfil_${rule.packageName}",
                    title = "Block cloud-drive / bot exfiltration",
                    reason = "App contacted Telegram Bot API, Discord webhook, paste, or file-drop hosts.",
                    actionLabel = "Block Exfil",
                    actionType = AppAuditActionType.BLOCK_CLOUD_EXFIL,
                    severity = SetupFlawSeverity.CRITICAL
                )
            )
        }

        val risk = computeAppRiskScore(
            rule = rule,
            sensitivePerms = sensitivePerms,
            sawIpSharing = sawIpSharing,
            sawLocation = sawLocation,
            sawLogSharing = sawLogSharing,
            sawOverlay = sawOverlay,
            sawAds = sawAds,
            sawTrackers = sawTrackers,
            sawNearby = sawNearby,
            endpointBlocks = endpoints.count { it.packageName == rule.packageName }
        )

        return PerAppAuditReport(
            packageName = rule.packageName,
            onlineLogsCount = onlineLogs,
            offlineLogsCount = offlineLogs,
            blockedCount = blockedCount,
            bytesOut = bytesOut,
            bytesIn = bytesIn,
            sharingTags = sharingTags.toList(),
            sensitivePermissionsCount = sensitivePerms,
            riskScore = risk,
            suggestions = suggestions.sortedBy { it.severity.rank }
        )
    }

    private fun computeAppRiskScore(
        rule: AppRuleEntity,
        sensitivePerms: Int,
        sawIpSharing: Boolean,
        sawLocation: Boolean,
        sawLogSharing: Boolean,
        sawOverlay: Boolean,
        sawAds: Boolean,
        sawTrackers: Boolean,
        sawNearby: Boolean,
        endpointBlocks: Int
    ): Int {
        var score = sensitivePerms * 9
        if (!rule.applyRules) score += 20
        if (sawIpSharing && !rule.blockIpSharing) score += 12
        if (sawLocation && !rule.blockLocationSharing) score += 12
        if (sawLogSharing && !rule.blockLogSharing) score += 10
        if (sawOverlay && !rule.blockOverlayTriggers) score += 14
        if (sawAds && rule.allowAdsOverride) score += 8
        if (sawTrackers && !rule.blockBackgroundTrackers) score += 10
        if (sawNearby && rule.allowLanNearby) score += 6
        if (rule.isAnyNetworkBlocked) score -= 18
        if (rule.noLogPolicy) score -= 5
        if (rule.blockOtherVpnAccess) score -= 4
        if (rule.blockDirectRawIp) score -= 3
        if (rule.blockGooglePlayServices) score -= 3
        if (rule.perAppKillSwitch) score -= 5
        if (rule.blockTelemetryFingerprinting) score -= 4
        if (rule.blockWebRtcStunTurn) score -= 3
        if (rule.blockSmtpMailRelay) score -= 3
        if (rule.blockRemoteDesktopP2p) score -= 3
        if (rule.blockCloudStorageExfil) score -= 4
        score -= (endpointBlocks * 2).coerceAtMost(12)
        return score.coerceIn(0, 100)
    }

    suspend fun scanAntiKeyloggers(context: Context): List<KeyloggerRiskApp> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val risks = mutableListOf<KeyloggerRiskApp>()

        // 1. Non-system Accessibility Services (can read every keystroke & screen field)
        runCatching {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? android.view.accessibility.AccessibilityManager
            val enabled = am?.getEnabledAccessibilityServiceList(android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .orEmpty()
            for (svc in enabled) {
                val ri = svc.resolveInfo?.serviceInfo ?: continue
                val pkg = ri.packageName
                if (pkg == selfPkg) continue
                val appInfo = ri.applicationInfo
                val isSystem = appInfo != null && ((appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0)
                val canFilterKeys = (svc.flags and android.accessibilityservice.AccessibilityServiceInfo.FLAG_REQUEST_FILTER_KEY_EVENTS) != 0
                val canReadScreen = svc.capabilities and android.accessibilityservice.AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT != 0
                if (!isSystem && (canFilterKeys || canReadScreen)) {
                    val label = appInfo?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() } ?: pkg
                    risks.add(
                        KeyloggerRiskApp(
                            packageName = pkg,
                            appName = label,
                            isSystemApp = false,
                            reason = buildString {
                                append("Enabled Accessibility service")
                                if (canFilterKeys) append(" + key-event capture")
                                if (canReadScreen) append(" + screen content reader")
                            },
                            severity = if (canFilterKeys) ThreatSeverity.CRITICAL else ThreatSeverity.HIGH,
                            isAccessibilityService = true
                        )
                    )
                }
            }
        }

        // 2. Third-party Custom Keyboards (IMEs) with INTERNET access (classic keylogger vector)
        runCatching {
            val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            val imes = imm?.enabledInputMethodList.orEmpty()
            for (ime in imes) {
                val pkg = ime.packageName
                if (pkg == selfPkg || pkg in KNOWN_SAFE_SYSTEM_IMES) continue
                val appInfo = runCatching { pm.getApplicationInfo(pkg, 0) }.getOrNull() ?: continue
                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                if (isSystem) continue
                val hasInternet = pm.checkPermission(Manifest.permission.INTERNET, pkg) == PackageManager.PERMISSION_GRANTED
                if (hasInternet) {
                    val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkg)
                    risks.add(
                        KeyloggerRiskApp(
                            packageName = pkg,
                            appName = label,
                            isSystemApp = false,
                            reason = "Third-party keyboard (IME) enabled with Internet permission — can transmit typed text/passwords.",
                            severity = ThreatSeverity.HIGH,
                            isCustomIme = true
                        )
                    )
                }
            }
        }

        risks.distinctBy { "${it.packageName}:${it.isAccessibilityService}:${it.isCustomIme}" }
            .sortedByDescending { it.severity.ordinal }
    }

    /**
     * Computes recommended global prefs when user picks an Auto Intelligent Mode profile.
     */
    fun applyIntelligentModePreset(
        prefs: FirewallPreferences,
        mode: AutoIntelligentMode
    ): FirewallPreferences {
        return when (mode) {
            AutoIntelligentMode.MANUAL -> prefs.copy(autoIntelligentMode = mode)
            AutoIntelligentMode.AUTO_ADAPT -> prefs.copy(
                autoIntelligentMode = mode,
                adBlockerGlobalEnabled = true,
                blockBackgroundTrackersGlobal = true,
                autoBlockBgTrackersWithStrictMode = true,
                antiTapjackingEnabled = true,
                antiKeyloggerEnabled = true,
                ddosProtectionEnabled = true,
                blockHomographPhishingDns = true,
                sinkholeAutoSealEnabled = true,
                livestreamAntiCutEnabled = true,
                streamHoldPreserveMediaOnKillSwitch = true,
                preventAutoDisconnect = true,
                autoReconnectOnRevoke = true
            )
            AutoIntelligentMode.PRIVACY_STRICT -> prefs.copy(
                autoIntelligentMode = mode,
                vpnStrictZeroLogMode = true,
                noLogGlobalPolicy = true,
                blockLogSharingGlobal = true,
                blockIpSharingGlobal = true,
                blockLocationEndpointsGlobal = true,
                blockPushGlobal = true,
                blockOverlaySignalingGlobal = true,
                disableSystemPtrLookups = true,
                allowPlaintextDnsFallback = false,
                sinkholeAutoSealEnabled = true,
                antiKeyloggerEnabled = true,
                antiTapjackingEnabled = true,
                adBlockerGlobalEnabled = true,
                blockBackgroundTrackersGlobal = true,
                blockForegroundTrackersGlobal = true
            )
            AutoIntelligentMode.LIVESTREAM_FORTRESS -> prefs.copy(
                autoIntelligentMode = mode,
                livestreamAntiCutEnabled = true,
                streamHoldPreserveMediaOnKillSwitch = true,
                streamBlockPushAndTelemetry = true,
                blockOverlaySignalingGlobal = true,
                blockLogSharingGlobal = true,
                blockQuicUdp443 = false,
                ddosProtectionEnabled = true,
                sinkholeAutoSealEnabled = true
            )
            AutoIntelligentMode.BANKING_SHIELD -> prefs.copy(
                autoIntelligentMode = mode,
                paymentShieldMode = true,
                paymentAutoAppLock = true,
                paymentClipboardGuard = true,
                antiTapjackingEnabled = true,
                antiKeyloggerEnabled = true,
                blockPlaintextHttp = true,
                blockHomographPhishingDns = true,
                exploitPayloadInspectionEnabled = true,
                dnsRebindingGuardEnabled = true,
                blockLogSharingGlobal = true
            )
            AutoIntelligentMode.GAMING_LOW_LATENCY -> prefs.copy(
                autoIntelligentMode = mode,
                ddosProtectionEnabled = true,
                ddosPpsThreshold = 450,
                adBlockerGlobalEnabled = true,
                blockBackgroundTrackersGlobal = true,
                blockLogSharingGlobal = true,
                blockQuicUdp443 = false
            )
            AutoIntelligentMode.BATTERY_SAVER -> prefs.copy(
                autoIntelligentMode = mode,
                blockBackgroundTrackersGlobal = true,
                blockPushGlobal = true,
                blockLogSharingGlobal = true,
                nightScheduleEnabled = true,
                adBlockerGlobalEnabled = true,
                sinkholeAutoSealEnabled = true
            )
            AutoIntelligentMode.ZERO_TRUST_MAX -> prefs.copy(
                autoIntelligentMode = mode,
                isLockdownMode = true,
                posture = com.example.data.model.FirewallPosture.ZERO_TRUST,
                engineMode = com.example.data.model.EngineMode.HYBRID_TUN,
                vpnStrictZeroLogMode = true,
                noLogGlobalPolicy = true,
                blockLogSharingGlobal = true,
                blockIpSharingGlobal = true,
                blockLocationEndpointsGlobal = true,
                blockPushGlobal = true,
                blockOverlaySignalingGlobal = true,
                blockPlaintextHttp = true,
                blockQuicUdp443 = true,
                blockStunWebRtcLeaks = true,
                ipv6LeakProtection = true,
                sinkholeAutoSealEnabled = true,
                antiKeyloggerEnabled = true,
                antiTapjackingEnabled = true,
                ddosProtectionEnabled = true,
                ddosPpsThreshold = 180,
                blockHomographPhishingDns = true,
                livestreamAntiCutEnabled = true,
                streamHoldPreserveMediaOnKillSwitch = true,
                preventAutoDisconnect = true,
                autoReconnectOnRevoke = true,
                backgroundDiscoveryScanEnabled = true
            )
            AutoIntelligentMode.APEX_ZERO_TRUST_STREAM -> prefs.copy(
                autoIntelligentMode = mode,
                // Keep user's isLockdownMode choice untouched — stays hardened whether Kill-Switch is ON or OFF!
                posture = com.example.data.model.FirewallPosture.ZERO_TRUST,
                engineMode = com.example.data.model.EngineMode.HYBRID_TUN,
                dohEnabled = true,
                dohProvider = if (prefs.dohProvider.isStrictZeroLog) prefs.dohProvider else com.example.data.model.DohProvider.MULLVAD_ADBLOCK,
                vpnStrictZeroLogMode = true,
                noLogGlobalPolicy = true,
                blockLogSharingGlobal = true,
                disableSystemPtrLookups = true,
                allowPlaintextDnsFallback = false,
                adBlockerGlobalEnabled = true,
                categoryAdsEnabled = true,
                categoryTrackersEnabled = true,
                categoryTelemetryEnabled = true,
                categoryMalwareEnabled = true,
                categoryCryptoEnabled = true,
                blockBackgroundTrackersGlobal = true,
                blockForegroundTrackersGlobal = true,
                autoBlockBgTrackersWithStrictMode = true,
                // Auto-disconnect OFF = keep VPN shield alive and auto-reconnect if revoked
                preventAutoDisconnect = true,
                autoReconnectOnRevoke = true,
                // Stream Hold ON across ALL livestream apps
                livestreamAntiCutEnabled = true,
                streamHoldPreserveMediaOnKillSwitch = true,
                streamBlockPushAndTelemetry = true,
                blockOverlaySignalingGlobal = true,
                // Hardened Zero-Panic protections without breaking live video streams
                blockIpSharingGlobal = true,
                blockLocationEndpointsGlobal = true,
                ipv6LeakProtection = true,
                blockStunWebRtcLeaks = true,
                blockQuicUdp443 = false,
                blockDnsBypassPorts = true,
                blockDangerousPorts = true,
                blockDohCanaryAndResolvers = true,
                blockCloudC2Abuse = true,
                blockHomographPhishingDns = true,
                blockOtherVpnsGlobal = true,
                exploitPayloadInspectionEnabled = true,
                dnsRebindingGuardEnabled = true,
                antiTapjackingEnabled = true,
                antiKeyloggerEnabled = true,
                ddosProtectionEnabled = true,
                ddosPpsThreshold = 180,
                portScanDetectionEnabled = true,
                wifiEvilTwinMonitorEnabled = true,
                // Always scan & list newly found trackers under Discovery > New Found instead of hiding them
                backgroundDiscoveryScanEnabled = true,
                sinkholeAutoSealEnabled = false
            )
        }
    }
}
