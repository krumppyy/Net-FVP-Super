package com.example.vpn

import com.example.data.local.AppRuleEntity
import com.example.data.local.DiscoveredTrackerEntity
import com.example.data.model.AppPermissionProfile
import com.example.data.model.DiscoveryCategory
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.data.model.PacketDecision

data class DiscoveryHit(
    val packageName: String,
    val appName: String,
    val hostOrIp: String,
    val category: DiscoveryCategory,
    val modeSeen: String,
    val reason: String
)

/**
 * Always-on tracker, telemetry, push/control, IP-sharing, location, and modification scanner.
 * Runs in Open Mode, Secure Mode, and Lockdown/Kill-Switch Mode without altering app APKs.
 */
object DiscoveryScannerEngine {

    private val TRACKER_HOST_TOKENS = listOf(
        "analytics", "telemetry", "tracker", "tracking", "metrics", "mixpanel",
        "amplitude", "segment.io", "appsflyer", "adjust.com", "branch.io",
        "flurry", "scorecardresearch", "hotjar", "app-measurement",
        "firebaselogging", "crashlytics", "appcenter.ms", "bugsnag", "sentry.io",
        "statscollector", "sdklog", "logservice", "report.", "log."
    )

    private val AD_HOST_TOKENS = listOf(
        "doubleclick", "googlesyndication", "googleadservices", "adservice.",
        "applovin", "unityads", "ironsrc", "vungle", "chartboost", "adcolony",
        "inmobi", "mopub", "taboola", "outbrain", "criteo", "pubmatic",
        "adnxs", "adsrvr", "pangolin-sdk", "pangle-global", "rest-argus-ad",
        "ad.bigo", "ads."
    )

    private val HIGH_RISK_PORTS = setOf(21, 22, 23, 135, 445, 3389, 4444, 5555, 5900, 6667, 8081)

    fun currentModeLabel(prefs: FirewallPreferences): String = when {
        prefs.autoIntelligentMode == com.example.data.model.AutoIntelligentMode.APEX_ZERO_TRUST_STREAM && prefs.isLockdownMode -> "APEX+LOCKDOWN"
        prefs.autoIntelligentMode == com.example.data.model.AutoIntelligentMode.APEX_ZERO_TRUST_STREAM -> "APEX_ZERO_TRUST"
        prefs.isLockdownMode -> "LOCKDOWN"
        prefs.posture == FirewallPosture.ZERO_TRUST || prefs.adBlockerGlobalEnabled -> "SECURE"
        else -> "OPEN"
    }

    fun classifyObservation(
        packageName: String,
        appName: String,
        domain: String,
        destIp: String,
        protocolNumber: Int,
        destPort: Int,
        decision: PacketDecision,
        modeSeen: String
    ): DiscoveryHit? {
        val cleanDomain = domain.lowercase().trimEnd('.')
        val hostOrIp = cleanDomain.ifBlank { destIp.trim() }
        if (hostOrIp.isBlank() || hostOrIp == "0.0.0.0" || hostOrIp == "127.0.0.1" || hostOrIp == "::1") {
            return null
        }

        if (cleanDomain.isNotBlank()) {
            if (RuleEvaluator.isLivestreamTelemetryHost(cleanDomain)) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.LIVESTREAM_TELEMETRY,
                    modeSeen = modeSeen,
                    reason = "Livestream SDK analytics/telemetry endpoint (safe to block without cutting media)"
                )
            }
            if (RuleEvaluator.isPushControlHost(cleanDomain) || RuleEvaluator.isInAppPromptHost(cleanDomain)) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.PUSH_CONTROL,
                    modeSeen = modeSeen,
                    reason = if (RuleEvaluator.isInAppPromptHost(cleanDomain)) {
                        "In-app popup / overlay prompt signaling endpoint"
                    } else {
                        "Push/control signaling endpoint (can deliver overlay prompts or room events)"
                    }
                )
            }
            if (RuleEvaluator.isLocationEndpointHost(cleanDomain)) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.LOCATION,
                    modeSeen = modeSeen,
                    reason = "Live/precise location, A-GPS, or Geo-IP lookup endpoint"
                )
            }
            if (RuleEvaluator.isStreamPinLockHost(cleanDomain) || RuleEvaluator.isStreamCutSignalHost(cleanDomain)) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.PUSH_CONTROL,
                    modeSeen = modeSeen,
                    reason = "Livestream PIN-lock or server-cut signaling endpoint detected (seal to sinkhole)"
                )
            }
            if (RuleEvaluator.isLogSharingHost(cleanDomain)) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.TRACKER,
                    modeSeen = modeSeen,
                    reason = "Crash/diagnostic log-sharing upload endpoint detected (seal to sinkhole)"
                )
            }
            if (RuleEvaluator.isIpSharingHostOrPort(cleanDomain, protocolNumber, destPort)) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.IP_SHARING,
                    modeSeen = modeSeen,
                    reason = "IP-sharing or STUN/TURN/WebRTC discovery endpoint"
                )
            }
            if (AD_HOST_TOKENS.any { cleanDomain.contains(it) }) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.AD,
                    modeSeen = modeSeen,
                    reason = "Advertising SDK / ad exchange domain detected"
                )
            }
            if (RuleEvaluator.isFingerprintingOrReplayHost(cleanDomain)) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.TRACKER,
                    modeSeen = modeSeen,
                    reason = "Session-replay / device-fingerprinting SDK detected"
                )
            }
            if (RuleEvaluator.isCloudExfilDropHost(cleanDomain)) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.SUSPICIOUS_PORT,
                    modeSeen = modeSeen,
                    reason = "Cloud-drive / webhook / bot exfiltration endpoint detected"
                )
            }
            if (RuleEvaluator.isAutoUpdateHost(cleanDomain)) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.MODIFICATION,
                    modeSeen = modeSeen,
                    reason = "Silent OTA / self-update endpoint detected"
                )
            }
            if (TRACKER_HOST_TOKENS.any { cleanDomain.contains(it) }) {
                return DiscoveryHit(
                    packageName = packageName,
                    appName = appName,
                    hostOrIp = cleanDomain,
                    category = DiscoveryCategory.TRACKER,
                    modeSeen = modeSeen,
                    reason = "Behavioral tracker or telemetry host detected"
                )
            }
        }

        if (destPort in RuleEvaluator.PUSH_SIGNALING_PORTS) {
            return DiscoveryHit(
                packageName = packageName,
                appName = appName,
                hostOrIp = "$hostOrIp:$destPort",
                category = DiscoveryCategory.PUSH_CONTROL,
                modeSeen = modeSeen,
                reason = "Persistent push/MQTT signaling port $destPort observed (FCM/MiPush/Broker)"
            )
        }

        if (RuleEvaluator.isIpSharingHostOrPort("", protocolNumber, destPort)) {
            return DiscoveryHit(
                packageName = packageName,
                appName = appName,
                hostOrIp = "$destIp:$destPort",
                category = DiscoveryCategory.IP_SHARING,
                modeSeen = modeSeen,
                reason = "STUN/TURN/WebRTC UDP port $destPort can expose your real IP"
            )
        }

        if (destPort in HIGH_RISK_PORTS || decision == PacketDecision.PORT_HARDENING_BLOCKED) {
            return DiscoveryHit(
                packageName = packageName,
                appName = appName,
                hostOrIp = "$hostOrIp:$destPort",
                category = DiscoveryCategory.SUSPICIOUS_PORT,
                modeSeen = modeSeen,
                reason = "Unusual/high-risk port $destPort connection observed"
            )
        }

        return null
    }

    /**
     * Scans installed rules and OS permission profiles for firewall bypasses and permission drift
     * (modifications made outside the app) so they appear in the same Discovered list.
     */
    fun scanForModifications(
        rules: List<AppRuleEntity>,
        permissionProfiles: List<AppPermissionProfile>,
        modeSeen: String,
        nowMs: Long = System.currentTimeMillis()
    ): List<DiscoveredTrackerEntity> {
        val findings = mutableListOf<DiscoveredTrackerEntity>()

        rules.filter { !it.applyRules }.forEach { rule ->
            findings.add(
                DiscoveredTrackerEntity(
                    packageName = rule.packageName,
                    appName = rule.appName,
                    hostOrIp = "rule:apply_rules_off",
                    category = DiscoveryCategory.MODIFICATION.name,
                    modeSeen = modeSeen,
                    reason = "Firewall rules are bypassed (Apply Rules OFF) for this app",
                    hitCount = 1,
                    firstSeenMs = nowMs,
                    lastSeenMs = nowMs,
                    status = "PENDING"
                )
            )
        }

        permissionProfiles.filter { it.driftExposedCount > 0 }.forEach { profile ->
            val drifted = profile.entries.filter { it.hasOsDrift }.take(3).joinToString(", ") { it.shortLabel }
            findings.add(
                DiscoveredTrackerEntity(
                    packageName = profile.packageName,
                    appName = profile.appName,
                    hostOrIp = "perm:os_drift_${profile.driftExposedCount}",
                    category = DiscoveryCategory.MODIFICATION.name,
                    modeSeen = modeSeen,
                    reason = "OS still grants ${profile.driftExposedCount} cut-off permission(s): $drifted",
                    hitCount = profile.driftExposedCount,
                    firstSeenMs = nowMs,
                    lastSeenMs = nowMs,
                    status = "PENDING"
                )
            )
        }

        return findings
    }
}
