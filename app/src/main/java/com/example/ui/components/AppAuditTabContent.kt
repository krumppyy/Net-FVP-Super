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
    onOpenAllPermissions: () -> Unit
) {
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
