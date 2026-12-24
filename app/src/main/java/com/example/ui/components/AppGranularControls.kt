package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.AppRuleEntity
import com.example.data.model.FirewallPreferences
import com.example.ui.theme.LocalTacticalColors

/**
 * Compact NetGuard-style color-coded toggle chip (Emerald = Allowed, Muted Crimson = Blocked).
 * Always guarantees a >= 48.dp interactive touch target for accessibility.
 */
@Composable
fun NetGuardIconToggle(
    label: String,
    icon: ImageVector,
    isAllowed: Boolean,
    contentDesc: String,
    testTag: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val tactical = LocalTacticalColors.current
    val accent = if (isAllowed) tactical.safe else tactical.threat
    val bgColor = accent.copy(alpha = if (tactical.isDark) 0.16f else 0.12f)
    val borderColor = accent.copy(alpha = 0.45f)

    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier
            .minimumInteractiveComponentSize()
            .semantics { contentDescription = contentDesc }
            .testTag(testTag)
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 2.dp, vertical = 4.dp)
    ) {
        Surface(
            shape = RoundedCornerShape(8.dp),
            color = bgColor,
            border = BorderStroke(1.dp, borderColor)
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
                modifier = Modifier.padding(horizontal = 7.dp, vertical = 5.dp)
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Medium,
                    color = accent,
                    maxLines = 1,
                    overflow = TextOverflow.Clip
                )
            }
        }
    }
}

/**
 * Shared compact pill toggle for granular rule & Lockdown permission switches.
 * Green = Allowed/Active protection as labeled; Red = Blocked/Cut.
 */
@Composable
fun RulePermissionPill(
    label: String,
    isAllowed: Boolean,
    activeLabel: String? = null,
    testTag: String,
    onClick: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val color = if (isAllowed) tactical.safe else tactical.threat
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = color.copy(alpha = if (tactical.isDark) 0.14f else 0.10f),
        border = BorderStroke(1.dp, color.copy(alpha = 0.42f)),
        modifier = Modifier
            .minimumInteractiveComponentSize()
            .clip(RoundedCornerShape(8.dp))
            .clickable(onClick = onClick)
            .testTag(testTag)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)
        ) {
            Icon(
                imageVector = if (isAllowed) Icons.Filled.Check else Icons.Filled.Block,
                contentDescription = null,
                tint = color,
                modifier = Modifier.size(14.dp)
            )
            Spacer(Modifier.width(5.dp))
            Text(
                text = if (activeLabel != null) "$label: $activeLabel" else label,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

/**
 * Plain-English 1-line summary of an app's applied rules during Lockdown or normal mode.
 */
fun summarizeAppliedLockdownRules(rule: AppRuleEntity, prefs: FirewallPreferences): String {
    val parts = mutableListOf<String>()
    val nets = buildList {
        if (rule.allowWifi) add("Wi-Fi")
        if (rule.allowSim1) add("SIM1")
        if (rule.allowSim2) add("SIM2")
        if (rule.allowOtherNetwork) add("Eth")
    }
    parts.add(if (nets.isEmpty()) "All nets BLK" else nets.joinToString("/"))
    if (rule.bypassLockdown) {
        parts.add(if (rule.lockdownAllowBackground) "FG+BG" else "FG only")
        if (rule.lockdownEssentialOnly) parts.add("Essential-Only")
    }
    val pushBlocked = rule.blockPushForeground || rule.blockPushBackground || rule.blockPushInApp || prefs.blockPushGlobal
    if (pushBlocked) parts.add("Push BLK")
    val adsBlocked = (prefs.adBlockerGlobalEnabled && !rule.allowAdsOverride) || rule.blockAdsPerApp
    if (adsBlocked) parts.add("Ads BLK")
    if (rule.blockOverlayTriggers || rule.blockBlurScreenOverlay) parts.add("Overlay BLK")
    if (rule.blockAutoUpdateEndpoints) parts.add("Updates BLK")
    if (rule.blockIpSharing || rule.blockLocationSharing || rule.blockTelemetryFingerprinting) parts.add("Anti-Detect ON")
    return parts.joinToString(" · ")
}

/**
 * Unified, plain-English drawer for ALL per-app rules, conditions & Lockdown permissions:
 * Networks, Activity, Trackers, Ads, Push, Push Notifications/GMS, Control, Overlays,
 * Install/Update Services, Cross-App IPC, Anti-Detect, Privacy Leaks, VPN Routing & OS Permissions.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AppGranularRuleDrawer(
    rule: AppRuleEntity,
    prefs: FirewallPreferences,
    onUpdateRule: (AppRuleEntity) -> Unit,
    onSetApplyRules: (String, Boolean) -> Unit,
    onSetLockdownBypass: (String, Boolean) -> Unit,
    onSetFollowGlobalMode: (String, Boolean) -> Unit,
    onResetApp: (String) -> Unit,
    onOpenOsPermissions: ((String) -> Unit)? = null
) {
    val pkg = rule.packageName
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f))
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        DrawerGroupHeader("Lockdown & Global Behavior")
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            RulePermissionPill(
                label = "Apply rules & conditions",
                isAllowed = rule.applyRules,
                activeLabel = if (rule.applyRules) "ON" else "OFF",
                testTag = "drawer_apply_rules_$pkg",
                onClick = { onSetApplyRules(pkg, !rule.applyRules) }
            )
            RulePermissionPill(
                label = "Allow in Lockdown",
                isAllowed = rule.bypassLockdown,
                activeLabel = if (rule.bypassLockdown) "YES" else "NO",
                testTag = "drawer_lockdown_bypass_$pkg",
                onClick = { onSetLockdownBypass(pkg, !rule.bypassLockdown) }
            )
            RulePermissionPill(
                label = "Follow Global Mode",
                isAllowed = rule.followGlobalMode,
                activeLabel = if (rule.followGlobalMode) "YES" else "OWN",
                testTag = "drawer_follow_global_$pkg",
                onClick = { onSetFollowGlobalMode(pkg, !rule.followGlobalMode) }
            )
            RulePermissionPill(
                label = "Essential-Only",
                isAllowed = !rule.lockdownEssentialOnly,
                activeLabel = if (rule.lockdownEssentialOnly) "STRICT" else "OPEN",
                testTag = "drawer_essential_only_$pkg",
                onClick = { onUpdateRule(rule.copy(lockdownEssentialOnly = !rule.lockdownEssentialOnly)) }
            )
            RulePermissionPill(
                label = "Lockdown FG",
                isAllowed = rule.lockdownAllowForeground,
                activeLabel = if (rule.lockdownAllowForeground) "ALLOW" else "BLK",
                testTag = "drawer_lockdown_fg_$pkg",
                onClick = { onUpdateRule(rule.copy(lockdownAllowForeground = !rule.lockdownAllowForeground)) }
            )
            RulePermissionPill(
                label = "Lockdown BG",
                isAllowed = rule.lockdownAllowBackground,
                activeLabel = if (rule.lockdownAllowBackground) "ALLOW" else "BLK",
                testTag = "drawer_lockdown_bg_$pkg",
                onClick = { onUpdateRule(rule.copy(lockdownAllowBackground = !rule.lockdownAllowBackground)) }
            )
        }

        DrawerGroupHeader("Networks & Cellular")
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            RulePermissionPill("Wi-Fi", rule.allowWifi, testTag = "drawer_wifi_$pkg", onClick = { onUpdateRule(rule.copy(allowWifi = !rule.allowWifi)) })
            RulePermissionPill("SIM 1", rule.allowSim1, testTag = "drawer_sim1_$pkg", onClick = { onUpdateRule(rule.copy(allowSim1 = !rule.allowSim1)) })
            RulePermissionPill("SIM 2", rule.allowSim2, testTag = "drawer_sim2_$pkg", onClick = { onUpdateRule(rule.copy(allowSim2 = !rule.allowSim2)) })
            RulePermissionPill("Other/Eth", rule.allowOtherNetwork, testTag = "drawer_other_$pkg", onClick = { onUpdateRule(rule.copy(allowOtherNetwork = !rule.allowOtherNetwork)) })
            RulePermissionPill("Roaming", rule.allowRoaming, testTag = "drawer_roaming_$pkg", onClick = { onUpdateRule(rule.copy(allowRoaming = !rule.allowRoaming)) })
            RulePermissionPill("2G", rule.allow2G, testTag = "drawer_2g_$pkg", onClick = { onUpdateRule(rule.copy(allow2G = !rule.allow2G)) })
            RulePermissionPill("3G", rule.allow3G, testTag = "drawer_3g_$pkg", onClick = { onUpdateRule(rule.copy(allow3G = !rule.allow3G)) })
            RulePermissionPill("4G", rule.allow4G, testTag = "drawer_4g_$pkg", onClick = { onUpdateRule(rule.copy(allow4G = !rule.allow4G)) })
            RulePermissionPill("5G", rule.allow5G, testTag = "drawer_5g_$pkg", onClick = { onUpdateRule(rule.copy(allow5G = !rule.allow5G)) })
            RulePermissionPill("LAN/Nearby", rule.allowLanNearby, testTag = "drawer_lan_$pkg", onClick = { onUpdateRule(rule.copy(allowLanNearby = !rule.allowLanNearby)) })
        }

        DrawerGroupHeader("App Activity & Data Direction")
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            RulePermissionPill("Foreground", rule.allowForeground, testTag = "drawer_fg_$pkg", onClick = { onUpdateRule(rule.copy(allowForeground = !rule.allowForeground)) })
            RulePermissionPill("Background", rule.allowBackground, testTag = "drawer_bg_$pkg", onClick = { onUpdateRule(rule.copy(allowBackground = !rule.allowBackground)) })
            RulePermissionPill("Screen-Off", rule.allowScreenOff, testTag = "drawer_screen_off_$pkg", onClick = { onUpdateRule(rule.copy(allowScreenOff = !rule.allowScreenOff)) })
            RulePermissionPill("Incoming", !rule.blockIncomingData, testTag = "drawer_incoming_$pkg", onClick = { onUpdateRule(rule.copy(blockIncomingData = !rule.blockIncomingData)) })
            RulePermissionPill("Outgoing", !rule.blockOutgoingData, testTag = "drawer_outgoing_$pkg", onClick = { onUpdateRule(rule.copy(blockOutgoingData = !rule.blockOutgoingData)) })
            RulePermissionPill("Short Probes", !rule.blockShortConnections, testTag = "drawer_probes_$pkg", onClick = { onUpdateRule(rule.copy(blockShortConnections = !rule.blockShortConnections)) })
        }

        DrawerGroupHeader("Trackers, Ads & Push Notifications")
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            val adsAllowedNow = rule.allowAdsOverride || (!prefs.adBlockerGlobalEnabled && !rule.blockAdsPerApp)
            RulePermissionPill(
                label = "Ads",
                isAllowed = adsAllowedNow,
                activeLabel = if (adsAllowedNow) "ALLOW" else "BLK",
                testTag = "drawer_ads_$pkg",
                onClick = {
                    if (adsAllowedNow) {
                        onUpdateRule(rule.copy(allowAdsOverride = false, blockAdsPerApp = true))
                    } else {
                        onUpdateRule(rule.copy(allowAdsOverride = true, blockAdsPerApp = false))
                    }
                }
            )
            RulePermissionPill("FG Trackers", !rule.blockForegroundTrackers, activeLabel = if (rule.blockForegroundTrackers) "BLK" else "ALLOW", testTag = "drawer_fg_trackers_$pkg", onClick = { onUpdateRule(rule.copy(blockForegroundTrackers = !rule.blockForegroundTrackers)) })
            RulePermissionPill("BG Trackers", !rule.blockBackgroundTrackers, activeLabel = if (rule.blockBackgroundTrackers) "BLK" else "ALLOW", testTag = "drawer_bg_trackers_$pkg", onClick = { onUpdateRule(rule.copy(blockBackgroundTrackers = !rule.blockBackgroundTrackers)) })
            RulePermissionPill("Push FG", !rule.blockPushForeground, activeLabel = if (rule.blockPushForeground) "BLK" else "ALLOW", testTag = "drawer_push_fg_$pkg", onClick = { onUpdateRule(rule.copy(blockPushForeground = !rule.blockPushForeground)) })
            RulePermissionPill("Push BG", !rule.blockPushBackground, activeLabel = if (rule.blockPushBackground) "BLK" else "ALLOW", testTag = "drawer_push_bg_$pkg", onClick = { onUpdateRule(rule.copy(blockPushBackground = !rule.blockPushBackground)) })
            RulePermissionPill("Push In-App", !rule.blockPushInApp, activeLabel = if (rule.blockPushInApp) "BLK" else "ALLOW", testTag = "drawer_push_inapp_$pkg", onClick = { onUpdateRule(rule.copy(blockPushInApp = !rule.blockPushInApp)) })
            RulePermissionPill("Play Services", !rule.blockGooglePlayServices, activeLabel = if (rule.blockGooglePlayServices) "BLK" else "ALLOW", testTag = "drawer_gms_$pkg", onClick = { onUpdateRule(rule.copy(blockGooglePlayServices = !rule.blockGooglePlayServices)) })
        }

        DrawerGroupHeader("Control, Overlays & Install Services")
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            RulePermissionPill("Overlays", !rule.blockOverlayTriggers, activeLabel = if (rule.blockOverlayTriggers) "BLK" else "ALLOW", testTag = "drawer_overlay_$pkg", onClick = { onUpdateRule(rule.copy(blockOverlayTriggers = !rule.blockOverlayTriggers)) })
            RulePermissionPill("Blur Scrim", !rule.blockBlurScreenOverlay, activeLabel = if (rule.blockBlurScreenOverlay) "BLK" else "ALLOW", testTag = "drawer_blur_$pkg", onClick = { onUpdateRule(rule.copy(blockBlurScreenOverlay = !rule.blockBlurScreenOverlay)) })
            RulePermissionPill("Install/Updates", !rule.blockAutoUpdateEndpoints, activeLabel = if (rule.blockAutoUpdateEndpoints) "BLK" else "ALLOW", testTag = "drawer_updates_$pkg", onClick = { onUpdateRule(rule.copy(blockAutoUpdateEndpoints = !rule.blockAutoUpdateEndpoints)) })
            RulePermissionPill("Write Settings", !rule.blockWriteSettings, activeLabel = if (rule.blockWriteSettings) "BLK" else "ALLOW", testTag = "drawer_write_settings_$pkg", onClick = { onUpdateRule(rule.copy(blockWriteSettings = !rule.blockWriteSettings)) })
            RulePermissionPill("Cross-App IPC", !rule.blockOtherAppAccess, activeLabel = if (rule.blockOtherAppAccess) "BLK" else "ALLOW", testTag = "drawer_ipc_$pkg", onClick = { onUpdateRule(rule.copy(blockOtherAppAccess = !rule.blockOtherAppAccess)) })
            RulePermissionPill("Other VPNs", !rule.blockOtherVpnAccess, activeLabel = if (rule.blockOtherVpnAccess) "BLK" else "ALLOW", testTag = "drawer_other_vpn_$pkg", onClick = { onUpdateRule(rule.copy(blockOtherVpnAccess = !rule.blockOtherVpnAccess)) })
            RulePermissionPill("Anti-Kick", rule.antiKickEnabled, activeLabel = if (rule.antiKickEnabled) "ON" else "OFF", testTag = "drawer_antikick_$pkg", onClick = { onUpdateRule(rule.copy(antiKickEnabled = !rule.antiKickEnabled)) })
            RulePermissionPill("Anti-Block", rule.antiBlockEnabled, activeLabel = if (rule.antiBlockEnabled) "ON" else "OFF", testTag = "drawer_antiblock_$pkg", onClick = { onUpdateRule(rule.copy(antiBlockEnabled = !rule.antiBlockEnabled)) })
        }

        DrawerGroupHeader("Anti-Detect & Privacy Leaks")
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            RulePermissionPill("IP/STUN", !rule.blockIpSharing, activeLabel = if (rule.blockIpSharing) "BLK" else "ALLOW", testTag = "drawer_ip_share_$pkg", onClick = { onUpdateRule(rule.copy(blockIpSharing = !rule.blockIpSharing)) })
            RulePermissionPill("Location/Geo", !rule.blockLocationSharing, activeLabel = if (rule.blockLocationSharing) "BLK" else "ALLOW", testTag = "drawer_loc_$pkg", onClick = { onUpdateRule(rule.copy(blockLocationSharing = !rule.blockLocationSharing)) })
            RulePermissionPill("Fingerprinting", !rule.blockTelemetryFingerprinting, activeLabel = if (rule.blockTelemetryFingerprinting) "BLK" else "ALLOW", testTag = "drawer_fingerprint_$pkg", onClick = { onUpdateRule(rule.copy(blockTelemetryFingerprinting = !rule.blockTelemetryFingerprinting)) })
            RulePermissionPill("WebRTC/STUN", !rule.blockWebRtcStunTurn, activeLabel = if (rule.blockWebRtcStunTurn) "BLK" else "ALLOW", testTag = "drawer_webrtc_$pkg", onClick = { onUpdateRule(rule.copy(blockWebRtcStunTurn = !rule.blockWebRtcStunTurn)) })
            RulePermissionPill("Raw-IP", !rule.blockDirectRawIp, activeLabel = if (rule.blockDirectRawIp) "BLK" else "ALLOW", testTag = "drawer_rawip_$pkg", onClick = { onUpdateRule(rule.copy(blockDirectRawIp = !rule.blockDirectRawIp)) })
            RulePermissionPill("HTTP (80)", !rule.blockCleartextHttpPerApp, activeLabel = if (rule.blockCleartextHttpPerApp) "BLK" else "ALLOW", testTag = "drawer_http_$pkg", onClick = { onUpdateRule(rule.copy(blockCleartextHttpPerApp = !rule.blockCleartextHttpPerApp)) })
            RulePermissionPill("QUIC (443)", !rule.blockQuicPerApp, activeLabel = if (rule.blockQuicPerApp) "BLK" else "ALLOW", testTag = "drawer_quic_$pkg", onClick = { onUpdateRule(rule.copy(blockQuicPerApp = !rule.blockQuicPerApp)) })
            RulePermissionPill("Log Sharing", !rule.blockLogSharing, activeLabel = if (rule.blockLogSharing) "BLK" else "ALLOW", testTag = "drawer_logshare_$pkg", onClick = { onUpdateRule(rule.copy(blockLogSharing = !rule.blockLogSharing)) })
            RulePermissionPill("Cloud Exfil", !rule.blockCloudStorageExfil, activeLabel = if (rule.blockCloudStorageExfil) "BLK" else "ALLOW", testTag = "drawer_cloudexfil_$pkg", onClick = { onUpdateRule(rule.copy(blockCloudStorageExfil = !rule.blockCloudStorageExfil)) })
            RulePermissionPill("SMTP Relay", !rule.blockSmtpMailRelay, activeLabel = if (rule.blockSmtpMailRelay) "BLK" else "ALLOW", testTag = "drawer_smtp_$pkg", onClick = { onUpdateRule(rule.copy(blockSmtpMailRelay = !rule.blockSmtpMailRelay)) })
            RulePermissionPill("Remote/P2P", !rule.blockRemoteDesktopP2p, activeLabel = if (rule.blockRemoteDesktopP2p) "BLK" else "ALLOW", testTag = "drawer_p2p_$pkg", onClick = { onUpdateRule(rule.copy(blockRemoteDesktopP2p = !rule.blockRemoteDesktopP2p)) })
            RulePermissionPill("No-Log", rule.noLogPolicy, activeLabel = if (rule.noLogPolicy) "ON" else "OFF", testTag = "drawer_nolog_$pkg", onClick = { onUpdateRule(rule.copy(noLogPolicy = !rule.noLogPolicy)) })
        }

        DrawerGroupHeader("VPN Routing & Actions")
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            RulePermissionPill("Route via VPN", rule.routeThroughVpn, activeLabel = if (rule.routeThroughVpn) "ON" else "DIRECT", testTag = "drawer_route_vpn_$pkg", onClick = { onUpdateRule(rule.copy(routeThroughVpn = !rule.routeThroughVpn)) })
            RulePermissionPill("Per-App Kill Switch", rule.perAppKillSwitch, activeLabel = if (rule.perAppKillSwitch) "ON" else "OFF", testTag = "drawer_killswitch_$pkg", onClick = { onUpdateRule(rule.copy(perAppKillSwitch = !rule.perAppKillSwitch)) })
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (onOpenOsPermissions != null) {
                OutlinedButton(
                    onClick = { onOpenOsPermissions(pkg) },
                    modifier = Modifier.heightIn(min = 48.dp).testTag("drawer_os_perms_$pkg")
                ) {
                    Icon(Icons.Filled.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("App Permissions", style = MaterialTheme.typography.labelMedium)
                }
            }
            OutlinedButton(
                onClick = { onResetApp(pkg) },
                modifier = Modifier.heightIn(min = 48.dp).testTag("drawer_reset_app_$pkg")
            ) {
                Icon(Icons.Filled.RestartAlt, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Reset App", style = MaterialTheme.typography.labelMedium)
            }
        }
    }
}

@Composable
private fun DrawerGroupHeader(title: String) {
    Text(
        text = title,
        style = MaterialTheme.typography.labelSmall,
        fontWeight = FontWeight.SemiBold,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}
