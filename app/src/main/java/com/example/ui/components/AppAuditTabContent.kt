package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.local.AppRuleEntity
import com.example.data.local.ConnectionLogEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.model.AppAuditActionType
import com.example.data.model.AppPermissionProfile
import com.example.data.model.FirewallPreferences
import com.example.data.model.SetupFlawSeverity
import com.example.ui.screens.TagBadge
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import com.example.vpn.AppAuditAndSecurityEngine

/**
 * Per-App Audit & Policy Tab:
 * - Online vs Offline log breakdown & byte telemetry
 * - What this app is sharing (IP, Location, Crash/Log uploads, Push, Overlays, Sensors)
 * - Intelligent per-app suggestions with 1-tap fixes
 * - One-tap Disconnect Network Now switch
 * - Incoming & Outgoing Data Share blocks
 * - Per-app No-Log Policy & Log/Crash Sharing blocker
 * - User-assignable Livestream PIN-Lock, Auto Server-Cut & Overlay trigger switches
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AppAuditAndPolicyTab(
    rule: AppRuleEntity,
    prefs: FirewallPreferences,
    recentAppLogs: List<ConnectionLogEntity>,
    endpoints: List<EndpointRuleEntity>,
    permissionProfile: AppPermissionProfile?,
    onDisconnectNow: (Boolean) -> Unit,
    onSetDataDirectionBlock: (String, Boolean, Boolean) -> Unit,
    onSetNoLogPolicy: (String, Boolean) -> Unit,
    onSetBlockLogSharing: (String, Boolean) -> Unit,
    onSetStreamDefenseControls: (String, Boolean, Boolean, Boolean) -> Unit,
    onApplyAuditSuggestion: (AppAuditActionType) -> Unit,
    onOpenAllPermissions: () -> Unit,
    onSetBlockShortConnections: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockWriteSettings: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockLocationSharing: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockOtherAppAccess: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockAdsPerApp: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockDirectRawIp: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockBlurScreenOverlay: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockGooglePlayServices: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockOtherVpnAccess: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockCleartextHttpPerApp: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockQuicPerApp: (String, Boolean) -> Unit = { _, _ -> },
    onOpenWriteSettings: () -> Unit = {},
    onOpenOverlaySettings: () -> Unit = {},
    onSetRouteThroughVpn: (String, Boolean) -> Unit = { _, _ -> },
    onSetPerAppKillSwitch: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockTelemetryFingerprinting: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockAutoUpdateEndpoints: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockWebRtcStunTurn: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockSmtpMailRelay: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockRemoteDesktopP2p: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockCloudStorageExfil: (String, Boolean) -> Unit = { _, _ -> },
    onSetAntiKick: (String, Boolean) -> Unit = { _, _ -> },
    onSetAntiBlock: (String, Boolean) -> Unit = { _, _ -> }
) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val isSelfApp = rule.packageName == context.packageName
    val tactical = LocalTacticalColors.current
    val audit = remember(rule, recentAppLogs, permissionProfile, endpoints, prefs) {
        AppAuditAndSecurityEngine.buildPerAppAudit(rule, recentAppLogs, permissionProfile, endpoints, prefs)
    }

    val isFullyDisconnected = rule.applyRules && !rule.allowWifi && !rule.allowSim1 && !rule.allowSim2 && !rule.allowOtherNetwork
    val riskColor = when {
        audit.riskScore >= 60 -> tactical.threat
        audit.riskScore >= 30 -> tactical.warning
        else -> tactical.safe
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("inspector_audit_policy_tab"),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // 1. Audit Summary: Online/Offline Logs, Outgoing/Incoming Bytes, Risk Score & Disconnect Now
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = riskColor.copy(alpha = 0.10f),
            border = BorderStroke(1.dp, riskColor.copy(alpha = 0.45f)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.Security, contentDescription = null, tint = riskColor, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "App Audit Risk: ${audit.riskScore}/100",
                            style = MaterialTheme.typography.titleSmall,
                            color = riskColor,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Online logs: ${audit.onlineLogsCount} · Offline logs: ${audit.offlineLogsCount} · Blocked: ${audit.blockedCount}",
                            style = MonoTelemetryStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    AuditMiniStat("OUTGOING", formatCompactBytes(audit.bytesOut), tactical.warning, Modifier.weight(1f))
                    AuditMiniStat("INCOMING", formatCompactBytes(audit.bytesIn), tactical.cyanAccent, Modifier.weight(1f))
                    AuditMiniStat("PERMS", "${audit.sensitivePermissionsCount} sens.", riskColor, Modifier.weight(1f))
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(
                        onClick = { onDisconnectNow(!isFullyDisconnected) },
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = if (isFullyDisconnected) tactical.safe.copy(alpha = 0.2f) else tactical.threat.copy(alpha = 0.2f)
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("app_audit_disconnect_button")
                    ) {
                        Text(
                            text = if (isFullyDisconnected) "Reconnect App" else "Disconnect Now",
                            style = MaterialTheme.typography.labelMedium,
                            color = if (isFullyDisconnected) tactical.safe else tactical.threat,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    OutlinedButton(
                        onClick = onOpenAllPermissions,
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("app_audit_all_permissions_button")
                    ) {
                        Icon(Icons.Filled.AdminPanelSettings, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("All Permissions", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
        }

        // 2. What This App Is Sharing
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
            border = BorderStroke(1.dp, tactical.cardBorder),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "WHAT THIS APP IS SHARING / HOLDING",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold
                )
                if (audit.sharingTags.isEmpty()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.CheckCircle, null, tint = tactical.safe, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = "No risky sharing signatures seen in current logs or permissions.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                } else {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        audit.sharingTags.forEach { tag ->
                            TagBadge(text = tag, color = tactical.warning)
                        }
                    }
                }
            }
        }

        // 3. Intelligent Per-App Suggestions
        if (audit.suggestions.isNotEmpty()) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
                border = BorderStroke(1.dp, tactical.cardBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.AutoFixHigh, null, tint = tactical.cyanAccent, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = "INTELLIGENT SUGGESTIONS (${audit.suggestions.size})",
                            style = MaterialTheme.typography.labelMedium,
                            color = tactical.cyanAccent,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    audit.suggestions.take(5).forEach { suggestion ->
                        val sColor = when (suggestion.severity) {
                            SetupFlawSeverity.CRITICAL -> tactical.threat
                            SetupFlawSeverity.WARNING -> tactical.warning
                            SetupFlawSeverity.TIP -> MaterialTheme.colorScheme.primary
                        }
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = sColor.copy(alpha = 0.09f),
                            border = BorderStroke(1.dp, sColor.copy(alpha = 0.35f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(Icons.Filled.Warning, null, tint = sColor, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(8.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(suggestion.title, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurface)
                                    Text(suggestion.reason, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Spacer(Modifier.width(6.dp))
                                FilledTonalButton(
                                    onClick = { onApplyAuditSuggestion(suggestion.actionType) },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                    modifier = Modifier.heightIn(min = 48.dp)
                                ) {
                                    Text(suggestion.actionLabel, style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. Incoming & Outgoing Data Share Blocks
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
            border = BorderStroke(1.dp, tactical.cardBorder),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "DATA SHARE DIRECTION & LOG PRIVACY",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold
                )
                TacticalSwitchRow(
                    title = "Block Outgoing Data Share",
                    subtitle = "Stops outbound packets/uploads from leaving this app",
                    isRightSelected = rule.blockOutgoingData,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCKED",
                    leftColor = tactical.safe,
                    rightColor = tactical.threat,
                    leftStatusHint = "Outgoing data OPEN · Tap to block",
                    rightStatusHint = "Outgoing data BLOCKED · Tap to allow",
                    onToggle = { onSetDataDirectionBlock(rule.packageName, rule.blockIncomingData, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Incoming Data Share",
                    subtitle = "Drops inbound DNS/control responses routed to this app",
                    isRightSelected = rule.blockIncomingData,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCKED",
                    leftColor = tactical.safe,
                    rightColor = tactical.threat,
                    leftStatusHint = "Incoming data OPEN · Tap to block",
                    rightStatusHint = "Incoming data BLOCKED · Tap to allow",
                    onToggle = { onSetDataDirectionBlock(rule.packageName, it, rule.blockOutgoingData) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "No-Log Policy (This App)",
                    subtitle = "Wipes & stops Net FVP from saving this app's traffic logs to disk",
                    isRightSelected = rule.noLogPolicy,
                    leftLabel = "LOG ON",
                    rightLabel = "NO-LOG",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Saving local logs · Tap for No-Log",
                    rightStatusHint = "No-Log active (zero disk logs)",
                    onToggle = { onSetNoLogPolicy(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Log & Crash Sharing",
                    subtitle = "Blocks Crashlytics, Sentry, Bugsnag, Datadog & diagnostic uploads",
                    isRightSelected = rule.blockLogSharing,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCKED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Log sharing allowed · Tap to block",
                    rightStatusHint = "Log & crash uploads BLOCKED",
                    onToggle = { onSetBlockLogSharing(rule.packageName, it) }
                )
            }
        }

        // 5. User-Assignable Livestream Controls (PIN Lock / Auto Server-Cut / Overlay)
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = tactical.cyanAccent.copy(alpha = 0.08f),
            border = BorderStroke(1.dp, tactical.cyanAccent.copy(alpha = 0.35f)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "LIVESTREAM USER-ASSIGNABLE CONTROLS",
                    style = MaterialTheme.typography.labelMedium,
                    color = tactical.cyanAccent,
                    fontWeight = FontWeight.Bold
                )
                TacticalSwitchRow(
                    title = "Anti-Kick (Separate Control)",
                    subtitle = "Blocks separate kick, force-evict, logout & server-cut signaling endpoints for this app",
                    isRightSelected = rule.antiKickEnabled,
                    leftLabel = "OPEN",
                    rightLabel = "PROTECTED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Kick side-channels open (less safe) · Tap PROTECTED",
                    rightStatusHint = "Side-channel kick signals blocked (safe)",
                    onToggle = { onSetAntiKick(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Anti-Block (Separate Control)",
                    subtitle = "Blocks separate room-lock, PIN-challenge & blocking overlay signaling endpoints for this app",
                    isRightSelected = rule.antiBlockEnabled,
                    leftLabel = "OPEN",
                    rightLabel = "PROTECTED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Lock/block side-channels open (less safe) · Tap PROTECTED",
                    rightStatusHint = "Side-channel lock & overlay triggers blocked (safe)",
                    onToggle = { onSetAntiBlock(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Disable PIN-Lock Triggers",
                    subtitle = "Blocks separate room-lock/PIN-challenge side-channel endpoints",
                    isRightSelected = rule.streamDisablePinLockTrigger,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "PIN-lock triggers allowed",
                    rightStatusHint = "Side-channel PIN-lock triggers blocked",
                    onToggle = {
                        onSetStreamDefenseControls(
                            rule.packageName,
                            it,
                            rule.streamBlockServerCutSignals,
                            rule.streamBlockOverlayEnabled
                        )
                    }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Auto Server-Cut Signals",
                    subtitle = "Blocks kick/force-close/logout push channels & keeps stream pinned",
                    isRightSelected = rule.streamBlockServerCutSignals,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Cut signaling allowed",
                    rightStatusHint = "Side-channel cut signals blocked",
                    onToggle = {
                        onSetStreamDefenseControls(
                            rule.packageName,
                            rule.streamDisablePinLockTrigger,
                            it,
                            rule.streamBlockOverlayEnabled
                        )
                    }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Livestream Overlays",
                    subtitle = "Blocks popup/in-app overlay signaling endpoints for this stream app",
                    isRightSelected = rule.streamBlockOverlayEnabled,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Overlay triggers allowed",
                    rightStatusHint = "Overlay triggers blocked",
                    onToggle = {
                        onSetStreamDefenseControls(
                            rule.packageName,
                            rule.streamDisablePinLockTrigger,
                            rule.streamBlockServerCutSignals,
                            it
                        )
                    }
                )
                Text(
                    text = "Honest non-root note: Side-channel lock/cut/overlay servers are blocked here, but if a remote host stops sending video or embeds an encrypted PIN lock inside the exact same TLS video stream, no Android VPN can override it.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // 6. System, Privacy & VPN Access Controls (v10)
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("app_audit_v10_controls_card")
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "SYSTEM, PRIVACY & VPN ACCESS CONTROLS",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold
                )
                TacticalSwitchRow(
                    title = "Block Short Connections / Probes",
                    subtitle = "Drops tiny non-DNS beacons (1–96 B) and idle SYN-only probes on non-web ports",
                    isRightSelected = rule.blockShortConnections,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Short probes allowed · Tap to block",
                    rightStatusHint = "Short connections/probes BLOCKED",
                    onToggle = { onSetBlockShortConnections(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Write Settings (System Prefs)",
                    subtitle = "Flags WRITE_SETTINGS risk & seals background telemetry; use OS link to revoke Android toggle",
                    isRightSelected = rule.blockWriteSettings,
                    leftLabel = "ALLOW",
                    rightLabel = "GUARD",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Write Settings guard OFF",
                    rightStatusHint = "Write Settings guard ON",
                    onToggle = { onSetBlockWriteSettings(rule.packageName, it) }
                )
                OutlinedButton(
                    onClick = onOpenWriteSettings,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("app_audit_open_write_settings")
                ) {
                    Text("Open Android Modify System Settings", style = MaterialTheme.typography.labelMedium)
                }
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Location Access (IP / Geo)",
                    subtitle = "Blocks Geo-IP & live location lookup endpoints (pair with OS runtime permission revoke)",
                    isRightSelected = rule.blockLocationSharing,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Location endpoints allowed",
                    rightStatusHint = "Location / Geo-IP endpoints BLOCKED",
                    onToggle = { onSetBlockLocationSharing(rule.packageName, it) }
                )
                OutlinedButton(
                    onClick = onOpenAllPermissions,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("app_audit_open_location_perms")
                ) {
                    Text("Review OS Runtime Permissions", style = MaterialTheme.typography.labelMedium)
                }
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Other App Access (IPC / Loopback)",
                    subtitle = "Drops local loopback IPC (127.0.0.1 / ::1 / localhost / 10.0.2.2) & flags cross-app query perms",
                    isRightSelected = rule.blockOtherAppAccess,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Local IPC allowed",
                    rightStatusHint = "Cross-app local IPC BLOCKED",
                    onToggle = { onSetBlockOtherAppAccess(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                val effectiveAdsBlocked = rule.blockAdsPerApp || (prefs.adBlockerGlobalEnabled && !rule.allowAdsOverride)
                TacticalSwitchRow(
                    title = "Block Advertising (Per-App Force)",
                    subtitle = if (rule.blockAdsPerApp) {
                        "Force-BLOCKED even if global AdBlocker is OFF"
                    } else if (effectiveAdsBlocked) {
                        "Blocked by global AdBlocker · Toggle ON to pin per-app"
                    } else {
                        "Ads currently ALLOWED · Toggle ON to block only this app"
                    },
                    isRightSelected = rule.blockAdsPerApp,
                    leftLabel = if (effectiveAdsBlocked) "GLOBAL" else "ALLOW",
                    rightLabel = "FORCE BLK",
                    leftColor = if (effectiveAdsBlocked) tactical.safe else tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = if (effectiveAdsBlocked) "Protected by global AdBlocker" else "Ads allowed on this app",
                    rightStatusHint = "Ads force-BLOCKED on this app",
                    onToggle = { onSetBlockAdsPerApp(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Direct Raw-IP Access",
                    subtitle = "Blocks connections directly to raw IP literals with no DNS/SNI hostname (anti-tracker bypass)",
                    isRightSelected = rule.blockDirectRawIp,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Direct IP literals allowed",
                    rightStatusHint = "Direct Raw-IP connections BLOCKED",
                    onToggle = { onSetBlockDirectRawIp(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Blur Screen / Overlay Scrims",
                    subtitle = "Blocks remote overlay/blur-scrim SDK triggers; use OS link to revoke Draw-Over-Other-Apps",
                    isRightSelected = rule.blockBlurScreenOverlay,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Blur/scrim triggers allowed",
                    rightStatusHint = "Blur/scrim overlay triggers BLOCKED",
                    onToggle = { onSetBlockBlurScreenOverlay(rule.packageName, it) }
                )
                OutlinedButton(
                    onClick = onOpenOverlaySettings,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("app_audit_open_overlay_settings")
                ) {
                    Text("Open Android Draw Over Other Apps", style = MaterialTheme.typography.labelMedium)
                }
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Google Play Services (GMS)",
                    subtitle = "Blocks GMS, GSF, Play Store, Firebase Measurement/Crashlytics & ports 5228–5230",
                    isRightSelected = rule.blockGooglePlayServices,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "GMS/Play Services allowed",
                    rightStatusHint = "Google Play Services network BLOCKED",
                    onToggle = { onSetBlockGooglePlayServices(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                if (isSelfApp) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = tactical.safe.copy(alpha = 0.12f),
                        border = BorderStroke(1.dp, tactical.safe.copy(alpha = 0.4f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(10.dp)) {
                            Text(
                                text = "Block Other VPN Access — Self Protected",
                                style = MaterialTheme.typography.labelLarge,
                                color = tactical.safe,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Net FVP Super always excludes itself so its own VPN tunnel and encrypted DNS keep running.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                } else {
                    TacticalSwitchRow(
                        title = "Block Other VPN Access",
                        subtitle = "Blocks competing VPN ports & tunnel hosts (WireGuard, OpenVPN, IPsec, Tor, SOCKS) for this app",
                        isRightSelected = rule.blockOtherVpnAccess,
                        leftLabel = "ALLOW",
                        rightLabel = "BLOCK",
                        leftColor = tactical.warning,
                        rightColor = tactical.threat,
                        leftStatusHint = "Other VPN tunnels allowed",
                        rightStatusHint = "Competing VPN tunnels BLOCKED",
                        onToggle = { onSetBlockOtherVpnAccess(rule.packageName, it) }
                    )
                }
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Cleartext HTTP (Port 80)",
                    subtitle = "Forces HTTPS encryption by dropping unencrypted HTTP requests from this app",
                    isRightSelected = rule.blockCleartextHttpPerApp,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "HTTP port 80 allowed",
                    rightStatusHint = "Cleartext HTTP port 80 BLOCKED",
                    onToggle = { onSetBlockCleartextHttpPerApp(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block QUIC / UDP 443",
                    subtitle = "Forces apps to fall back to inspectable TCP TLS 443 so SNI/DNS shields apply reliably",
                    isRightSelected = rule.blockQuicPerApp,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "QUIC UDP 443 allowed",
                    rightStatusHint = "QUIC UDP 443 BLOCKED",
                    onToggle = { onSetBlockQuicPerApp(rule.packageName, it) }
                )
                Text(
                    text = "Non-root Android limit: Network rules (GMS, Ads, Raw-IP, Short Probes, Loopback IPC, Other VPNs, HTTP/QUIC) are enforced in real time by Net FVP Super's VPN tunnel. Special OS permissions (Write Settings, Draw Over Other Apps, Runtime Location, Cross-App package queries) must be revoked directly via Android's OS Settings buttons above.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // 7. Individual Per-App VPN Routing & Kill Switch (v11)
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = tactical.cyanAccent.copy(alpha = 0.08f),
            border = BorderStroke(1.dp, tactical.cyanAccent.copy(alpha = 0.45f)),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("app_audit_vpn_routing_card")
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "INDIVIDUAL VPN ROUTING & KILL SWITCH",
                    style = MaterialTheme.typography.labelMedium,
                    color = tactical.cyanAccent,
                    fontWeight = FontWeight.Bold
                )
                if (isSelfApp) {
                    Text(
                        text = "Net FVP Super always exempts its own control sockets to prevent VPN loops.",
                        style = MaterialTheme.typography.bodySmall,
                        color = tactical.safe
                    )
                } else {
                    TacticalSwitchRow(
                        title = "Route This App Through VPN",
                        subtitle = if (rule.routeThroughVpn) {
                            "Active: Traffic routes inside Net FVP Super's encrypted VPN tunnel"
                        } else {
                            "Direct Split-Tunnel: App bypasses VPN & goes straight to network"
                        },
                        isRightSelected = rule.routeThroughVpn,
                        leftLabel = "DIRECT",
                        rightLabel = "VIA VPN",
                        leftColor = tactical.warning,
                        rightColor = tactical.safe,
                        leftStatusHint = "Bypassing VPN · Filters disabled for this app",
                        rightStatusHint = "Protected inside Net FVP Super VPN tunnel",
                        onToggle = { onSetRouteThroughVpn(rule.packageName, it) }
                    )
                    HorizontalDivider(color = tactical.cardBorder)
                    TacticalSwitchRow(
                        title = "Per-App VPN Kill Switch",
                        subtitle = "Works WITH or WITHOUT global Kill Switch! Forces app onto VPN tunnel & blocks plaintext/VPN leaks",
                        isRightSelected = rule.perAppKillSwitch,
                        leftLabel = "OFF",
                        rightLabel = "LOCKED",
                        leftColor = tactical.warning,
                        rightColor = tactical.threat,
                        leftStatusHint = "Follows normal routing / global Kill Switch",
                        rightStatusHint = "Strictly locked to VPN (even if global Kill Switch is OFF)",
                        onToggle = { onSetPerAppKillSwitch(rule.packageName, it) }
                    )
                    Text(
                        text = "Split-tunnel mode: ${if (prefs.vpnOnlySelectedAppsMode) "Allowlist ON — ONLY apps marked VIA VPN enter the tunnel." else "Standard — all apps enter the VPN except apps marked DIRECT."} Changes hot-swap the Android TUN immediately.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // 8. Additional Per-App Security Guards (v11)
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
            border = BorderStroke(1.dp, tactical.cardBorder),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("app_audit_v11_security_card")
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "EXTRA PER-APP SECURITY GUARDS",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold
                )
                TacticalSwitchRow(
                    title = "Anti-Fingerprinting & Session Replay",
                    subtitle = "Blocks Amplitude, Mixpanel, AppsFlyer, Branch, Adjust, FullStory, Hotjar, Clarity & FingerprintJS",
                    isRightSelected = rule.blockTelemetryFingerprinting,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Analytics/replay SDKs allowed",
                    rightStatusHint = "Fingerprinting & session replay BLOCKED",
                    onToggle = { onSetBlockTelemetryFingerprinting(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Silent Auto-Updates / OTA",
                    subtitle = "Blocks self-update, hotfix & dynamic patch CDNs so this app cannot silently change behavior",
                    isRightSelected = rule.blockAutoUpdateEndpoints,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Auto-update endpoints allowed",
                    rightStatusHint = "Silent auto-update / OTA BLOCKED",
                    onToggle = { onSetBlockAutoUpdateEndpoints(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block WebRTC / STUN / TURN (Per-App)",
                    subtitle = "Stops real-IP leaks over ports 3478/3479/5349/5350/19302–19309 just for this app",
                    isRightSelected = rule.blockWebRtcStunTurn,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "WebRTC/STUN allowed for this app",
                    rightStatusHint = "WebRTC / STUN / TURN BLOCKED",
                    onToggle = { onSetBlockWebRtcStunTurn(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block SMTP Mail-Relay Exfiltration",
                    subtitle = "Drops covert mail-relay ports (25, 465, 587, 2525) used by spyware to email stolen logs",
                    isRightSelected = rule.blockSmtpMailRelay,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "SMTP mail ports allowed",
                    rightStatusHint = "SMTP mail-relay exfil BLOCKED",
                    onToggle = { onSetBlockSmtpMailRelay(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Remote Access / P2P / Share",
                    subtitle = "Blocks RDP (3389), VNC (5900), ADB (5555), SSH (22), BitTorrent & TeamViewer/AnyDesk/RustDesk",
                    isRightSelected = rule.blockRemoteDesktopP2p,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Remote/P2P ports allowed",
                    rightStatusHint = "Remote-access / P2P BLOCKED",
                    onToggle = { onSetBlockRemoteDesktopP2p(rule.packageName, it) }
                )
                HorizontalDivider(color = tactical.cardBorder)
                TacticalSwitchRow(
                    title = "Block Cloud-Drive / Bot Exfiltration",
                    subtitle = "Blocks Telegram Bot API, Discord webhooks, Pastebin, ngrok, Mega & file-drop endpoints",
                    isRightSelected = rule.blockCloudStorageExfil,
                    leftLabel = "ALLOW",
                    rightLabel = "BLOCK",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Cloud/bot drop endpoints allowed",
                    rightStatusHint = "Cloud-drive / bot exfil BLOCKED",
                    onToggle = { onSetBlockCloudStorageExfil(rule.packageName, it) }
                )
            }
        }
    }
}

@Composable
private fun AuditMiniStat(
    label: String,
    value: String,
    color: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, color.copy(alpha = 0.35f)),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, style = MonoTelemetryStyle, color = color, fontWeight = FontWeight.Bold)
        }
    }
}

private fun formatCompactBytes(bytes: Long): String = when {
    bytes >= 1024L * 1024L * 1024L -> "%.1f GB".format(bytes / (1024.0 * 1024.0 * 1024.0))
    bytes >= 1024L * 1024L -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
    bytes >= 1024L -> "%.0f KB".format(bytes / 1024.0)
    else -> "$bytes B"
}
