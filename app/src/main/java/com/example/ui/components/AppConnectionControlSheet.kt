package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.AppRuleEntity
import com.example.data.local.ConnectionLogEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.model.EndpointAction
import com.example.data.model.HostResolutionReport
import com.example.data.model.PacketDecision
import com.example.ui.screens.AppIconBadge
import com.example.ui.screens.TagBadge
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class InspectorTab(val label: String) {
    RULES_MATRIX("Rules"),
    CONNECTIONS("Connections"),
    AUDIT_POLICY("Audit & Policy")
}

private enum class ConnFilter(val label: String) {
    ALL("All"),
    LOCKED("Blocked"),
    ALLOWED("Allowed"),
    IPV4("IPv4"),
    IPV6("IPv6"),
    DOMAINS("Domains")
}

private data class AggregatedAppConnection(
    val key: String,
    val destIp: String,
    val destPort: Int,
    val protocol: String,
    val solvedDomain: String,
    val reversePtrHost: String,
    val resolutionSource: String,
    val totalHits: Int,
    val blockedHits: Int,
    val lastTimestampMs: Long,
    val lastExecutionState: String,
    val lastDecision: String,
    val isIpv6: Boolean
)

/**
 * Full-featured Per-App Firewall & Connection Control Center:
 * - Tab 1: NetGuard-style "Apply rules & conditions" master switch, Lockdown Mode allow toggle,
 *          quick 1-tap actions (Block All / Allow All / FG Only / Reset), and 13-channel matrix.
 * - Tab 2: Live per-app connection log showing IPv4 & IPv6 endpoints, Solved Domain (DNS/SNI),
 *          Reverse-Resolved PTR hostname, live Re-Resolve (IPv4 + IPv6 + PTR), and 1-tap Lock /
 *          BG-Lock / Allow / Global Sinkhole controls on every single connection!
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AppFirewallInspectorSheet(
    rule: AppRuleEntity,
    activeNetworkBadge: String,
    isBlockedNow: Boolean,
    liveStatusReason: String,
    globalAdBlockEnabled: Boolean,
    endpoints: List<EndpointRuleEntity>,
    recentAppLogs: List<ConnectionLogEntity>,
    hostResolutionReports: Map<String, HostResolutionReport>,
    initialTabConnections: Boolean = false,
    onDismiss: () -> Unit,
    onUpdateRule: (AppRuleEntity) -> Unit,
    onSetApplyRules: (String, Boolean) -> Unit,
    onSetLockdownBypass: (String, Boolean) -> Unit,
    onSetLockdownFgBg: (String, Boolean, Boolean) -> Unit,
    onSetAllowAdsOverride: (String, Boolean) -> Unit,
    onSetAppLocked: (String, Boolean) -> Unit,
    onSetLivestreamSafe: (String, Boolean) -> Unit,
    onSetPaymentApp: (String, Boolean) -> Unit,
    onResetAppRules: (String) -> Unit,
    onManagePermissions: () -> Unit,
    onUninstallApp: () -> Unit,
    onAddEndpointRule: (String, String, Int, EndpointAction) -> Unit,
    onDeleteEndpointRule: (Long) -> Unit,
    onBlockDomainGlobally: (String) -> Unit,
    onReResolveConnection: (String, String) -> Unit,
    onClearAppLogs: (String) -> Unit,
    onAllowInLockdownEssential: (String) -> Unit = {},
    onSetLockdownEssentialOnly: (String, Boolean) -> Unit = { _, _ -> },
    onSetStreamHold: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockIpSharing: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockLocationSharing: (String, Boolean) -> Unit = { _, _ -> },
    onSetPushControls: (String, Boolean, Boolean, Boolean) -> Unit = { _, _, _, _ -> },
    onSetBlockOverlayTriggers: (String, Boolean) -> Unit = { _, _ -> },
    onSetStreamMediaOnlyMode: (String, Boolean) -> Unit = { _, _ -> },
    prefs: com.example.data.model.FirewallPreferences = com.example.data.model.FirewallPreferences(),
    permissionProfile: com.example.data.model.AppPermissionProfile? = null,
    onSetDataDirectionBlock: (String, Boolean, Boolean) -> Unit = { _, _, _ -> },
    onSetNoLogPolicy: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockLogSharing: (String, Boolean) -> Unit = { _, _ -> },
    onSetStreamDefenseControls: (String, Boolean, Boolean, Boolean) -> Unit = { _, _, _, _ -> },
    onApplyAuditSuggestion: (com.example.data.model.AppAuditActionType) -> Unit = {},
    onSetBlockShortConnections: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockWriteSettings: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockOtherAppAccess: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockAdsPerApp: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockDirectRawIp: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockBlurScreenOverlay: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockGooglePlayServices: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockOtherVpnAccess: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockCleartextHttpPerApp: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockQuicPerApp: (String, Boolean) -> Unit = { _, _ -> },
    onOpenWriteSettings: (String) -> Unit = {},
    onOpenOverlaySettings: (String) -> Unit = {},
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
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val tactical = LocalTacticalColors.current
    val timeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    var activeTab by remember {
        mutableStateOf(if (initialTabConnections) InspectorTab.CONNECTIONS else InspectorTab.RULES_MATRIX)
    }
    var connFilter by remember { mutableStateOf(ConnFilter.ALL) }
    var newEndpointHost by remember { mutableStateOf("") }
    var newEndpointPort by remember { mutableStateOf("") }
    var selectedAction by remember { mutableStateOf(EndpointAction.BLOCK) }
    var showAdvancedRadios by remember { mutableStateOf(false) }

    val aggregatedConnections = remember(recentAppLogs) {
        recentAppLogs
            .groupBy { log ->
                val target = log.resolvedDomain.ifBlank { log.destIp }
                "$target|${log.destIp}|${log.destPort}|${log.protocol}"
            }
            .map { (key, list) ->
                val latest = list.maxBy { it.timestampMs }
                val solved = list.firstOrNull { it.resolvedDomain.isNotBlank() }?.resolvedDomain.orEmpty()
                val ptr = list.firstOrNull { it.reverseResolvedHost.isNotBlank() }?.reverseResolvedHost.orEmpty()
                val src = list.firstOrNull { it.resolutionSource.isNotBlank() }?.resolutionSource.orEmpty()
                AggregatedAppConnection(
                    key = key,
                    destIp = latest.destIp,
                    destPort = latest.destPort,
                    protocol = latest.protocol,
                    solvedDomain = solved,
                    reversePtrHost = ptr,
                    resolutionSource = src,
                    totalHits = list.size,
                    blockedHits = list.count { it.decision != PacketDecision.ALLOWED.name },
                    lastTimestampMs = latest.timestampMs,
                    lastExecutionState = latest.executionState,
                    lastDecision = latest.decision,
                    isIpv6 = latest.destIp.contains(":")
                )
            }
            .sortedByDescending { it.lastTimestampMs }
    }

    val filteredConnections = remember(aggregatedConnections, connFilter) {
        aggregatedConnections.filter { conn ->
            when (connFilter) {
                ConnFilter.ALL -> true
                ConnFilter.LOCKED -> conn.blockedHits > 0
                ConnFilter.ALLOWED -> conn.blockedHits == 0
                ConnFilter.IPV4 -> !conn.isIpv6
                ConnFilter.IPV6 -> conn.isIpv6
                ConnFilter.DOMAINS -> conn.solvedDomain.isNotBlank() || conn.reversePtrHost.isNotBlank()
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // App Identity Header + Quick Uninstall/App Info
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIconBadge(packageName = rule.packageName, isSystem = rule.isSystemApp)
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = rule.appName,
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "${rule.packageName} · UID ${rule.uid}",
                        style = MonoTelemetryStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                IconButton(onClick = onManagePermissions) {
                    Icon(
                        Icons.Filled.AdminPanelSettings,
                        contentDescription = "Manage app permissions",
                        tint = MaterialTheme.colorScheme.primary
                    )
                }
                OutlinedButton(
                    onClick = onUninstallApp,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Icon(Icons.Filled.Delete, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(if (rule.isSystemApp) "App Info" else "Uninstall", style = MaterialTheme.typography.labelSmall)
                }
            }

            // Live Network Evaluation Banner
            val statusTint = if (isBlockedNow) tactical.threat else tactical.safe
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = statusTint.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, statusTint.copy(alpha = 0.45f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = if (isBlockedNow) Icons.Filled.Block else Icons.Filled.Check,
                        contentDescription = "Live app status",
                        tint = statusTint,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (isBlockedNow) "LIVE STATUS: BLOCKED" else "LIVE STATUS: ALLOWED",
                            style = MaterialTheme.typography.labelLarge,
                            color = statusTint,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "$activeNetworkBadge · $liveStatusReason",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }

            // 3-Tab Selector: Rules | Connections | Audit & Policy
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FilterChip(
                    selected = activeTab == InspectorTab.RULES_MATRIX,
                    onClick = { activeTab = InspectorTab.RULES_MATRIX },
                    label = { Text(InspectorTab.RULES_MATRIX.label, style = MaterialTheme.typography.labelMedium, maxLines = 1) },
                    modifier = Modifier
                        .weight(1f)
                        .testTag("inspector_tab_rules")
                )
                FilterChip(
                    selected = activeTab == InspectorTab.CONNECTIONS,
                    onClick = { activeTab = InspectorTab.CONNECTIONS },
                    label = {
                        Text(
                            text = "Links (${aggregatedConnections.size})",
                            style = MaterialTheme.typography.labelMedium,
                            maxLines = 1
                        )
                    },
                    modifier = Modifier
                        .weight(1f)
                        .testTag("inspector_tab_connections")
                )
                FilterChip(
                    selected = activeTab == InspectorTab.AUDIT_POLICY,
                    onClick = { activeTab = InspectorTab.AUDIT_POLICY },
                    label = { Text("Audit", style = MaterialTheme.typography.labelMedium, maxLines = 1) },
                    modifier = Modifier
                        .weight(1f)
                        .testTag("inspector_tab_audit_policy")
                )
            }

            HorizontalDivider(color = tactical.cardBorder)

            if (activeTab == InspectorTab.RULES_MATRIX) {
                // NetGuard-style Master Switches + Zero-Compromise Lockdown FG/BG + AdBlocker + App Lock
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                    border = BorderStroke(1.dp, tactical.cardBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        TacticalSwitchRow(
                            title = "Apply Firewall Rules & Conditions",
                            subtitle = "NetGuard master switch. Set to BYPASS to skip firewall rules.",
                            isRightSelected = rule.applyRules,
                            leftLabel = "BYPASS",
                            rightLabel = "SECURED",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Rules BYPASSED (Open) · Click to secure",
                            rightStatusHint = "Rules APPLIED (Secured) · Click to bypass",
                            onToggle = { onSetApplyRules(rule.packageName, it) }
                        )
                        HorizontalDivider(color = tactical.cardBorder)
                        TacticalSwitchRow(
                            title = "Lockdown Mode Whitelist (Zero-Compromise)",
                            subtitle = "Blocked by default in Lockdown. Even when OPEN, AdBlock, Malware, DNS & STUN shields stay enforced.",
                            isRightSelected = !rule.bypassLockdown,
                            leftLabel = "OPEN",
                            rightLabel = "BLOCKED",
                            leftColor = tactical.safe,
                            rightColor = tactical.threat,
                            leftStatusHint = "Whitelisted OPEN in Lockdown · Click to block",
                            rightStatusHint = "BLOCKED in Lockdown (Default) · Click to whitelist",
                            onToggle = { blockedInLockdown -> onSetLockdownBypass(rule.packageName, !blockedInLockdown) }
                        )
                        if (rule.bypassLockdown) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                TacticalChannelChip(
                                    label = "Lockdown FG",
                                    allowed = rule.lockdownAllowForeground
                                ) {
                                    onSetLockdownFgBg(rule.packageName, !rule.lockdownAllowForeground, rule.lockdownAllowBackground)
                                }
                                TacticalChannelChip(
                                    label = "Lockdown BG",
                                    allowed = rule.lockdownAllowBackground
                                ) {
                                    onSetLockdownFgBg(rule.packageName, rule.lockdownAllowForeground, !rule.lockdownAllowBackground)
                                }
                            }
                            TacticalSwitchRow(
                                title = "Essential-Only in Lockdown",
                                subtitle = "Allows core app traffic while strictly blocking ads, FG+BG trackers, cleartext HTTP, IP-sharing & location endpoints.",
                                isRightSelected = rule.lockdownEssentialOnly,
                                leftLabel = "STANDARD",
                                rightLabel = "ESSENTIAL",
                                leftColor = tactical.warning,
                                rightColor = tactical.safe,
                                leftStatusHint = "Standard Lockdown rules · Click for Essential-Only",
                                rightStatusHint = "Essential-Only active · Trackers/ads/IP/loc blocked",
                                onToggle = { essential -> onSetLockdownEssentialOnly(rule.packageName, essential) }
                            )
                        }
                        FilledTonalButton(
                            onClick = { onAllowInLockdownEssential(rule.packageName) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("inspector_allow_lockdown_essential_button")
                        ) {
                            Icon(Icons.Filled.Lock, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Allow in Lockdown (Essential-Only)")
                        }
                        HorizontalDivider(color = tactical.cardBorder)
                        TacticalSwitchRow(
                            title = "Per-App AdBlocker Control",
                            subtitle = if (globalAdBlockEnabled) "Global AdBlocker is ON. Switch to ALLOW ADS only if this app requires ads."
                            else "Global AdBlocker is currently OFF in Shield.",
                            isRightSelected = !rule.allowAdsOverride,
                            leftLabel = "ALLOW ADS",
                            rightLabel = "BLOCK ADS",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Ads ALLOWED for this app · Click to block",
                            rightStatusHint = "Ads BLOCKED (Secured) · Click to allow ads",
                            onToggle = { blockAds -> onSetAllowAdsOverride(rule.packageName, !blockAds) }
                        )
                        HorizontalDivider(color = tactical.cardBorder)
                        TacticalSwitchRow(
                            title = "App Lock (Biometric / Pattern / PIN)",
                            subtitle = "Require Vault verification every time someone opens ${rule.appName}.",
                            isRightSelected = rule.isAppLocked,
                            leftLabel = "OPEN",
                            rightLabel = "LOCKED",
                            leftColor = tactical.warning,
                            rightColor = tactical.threat,
                            leftStatusHint = "App is UNLOCKED · Click to lock with Vault",
                            rightStatusHint = "App is LOCKED (Secured) · Click to unlock",
                            onToggle = { locked -> onSetAppLocked(rule.packageName, locked) }
                        )
                        HorizontalDivider(color = tactical.cardBorder)
                        TacticalSwitchRow(
                            title = "Livestream Anti-Cut & Keep-Alive",
                            subtitle = "Prevents video streams from cutting out during high-bitrate UDP/QUIC bursts or Night Guard.",
                            isRightSelected = rule.isLivestreamSafe,
                            leftLabel = "STANDARD",
                            rightLabel = "STREAM SAFE",
                            leftColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            rightColor = tactical.cyanAccent,
                            leftStatusHint = "Standard firewall limits · Click for Livestream Anti-Cut",
                            rightStatusHint = "Stream Keep-Alive ARMED · Click for standard limits",
                            onToggle = { safe -> onSetLivestreamSafe(rule.packageName, safe) }
                        )
                        TacticalSwitchRow(
                            title = "Stream Hold (Survive Kill-Switch)",
                            subtitle = "Keeps live media sockets alive whether Kill-Switch is ON or OFF while blocking SDK telemetry & push/overlay trackers.",
                            isRightSelected = rule.streamHoldEnabled,
                            leftLabel = "OFF",
                            rightLabel = "HOLD LIVE",
                            leftColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            rightColor = tactical.cyanAccent,
                            leftStatusHint = "Kill-Switch cuts this app · Click to hold live media",
                            rightStatusHint = "Live media HELD across Kill-Switch · Trackers blocked",
                            onToggle = { hold -> onSetStreamHold(rule.packageName, hold) }
                        )
                        TacticalSwitchRow(
                            title = "Stream Media-Only Hold (Strict)",
                            subtitle = "Pins media/core stream sockets across Kill-Switch/Night Guard while sealing push, overlay triggers, and telemetry.",
                            isRightSelected = rule.streamMediaOnlyMode,
                            leftLabel = "STANDARD",
                            rightLabel = "MEDIA ONLY",
                            leftColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            rightColor = tactical.safe,
                            leftStatusHint = "Normal stream hold rules · Click for Media-Only mode",
                            rightStatusHint = "Media-Only PINNED · Push, overlays & telemetry sealed",
                            onToggle = { enabled -> onSetStreamMediaOnlyMode(rule.packageName, enabled) }
                        )
                        if (rule.streamHoldEnabled || rule.isLivestreamSafe || rule.streamMediaOnlyMode) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = "Non-root boundary: Net FVP blocks separate push, overlay-trigger, ad, and SDK telemetry channels without modifying the app APK. If the remote host/server closes the live room or sends an encrypted PIN/password lock inside the same TLS video socket, no Android VPN can keep receiving stopped video or bypass server auth.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(8.dp)
                                )
                            }
                        }
                        HorizontalDivider(color = tactical.cardBorder)
                        Text(
                            text = "PUSH MESSAGING & IN-APP OVERLAY BLOCKER",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary
                        )
                        TacticalSwitchRow(
                            title = "Block Push in Foreground (FG)",
                            subtitle = "Blocks FCM, OneSignal, MiPush, JPush & MQTT push ports (1883/8883/5228-5230) while ${rule.appName} is open.",
                            isRightSelected = rule.blockPushForeground,
                            leftLabel = "ALLOW",
                            rightLabel = "BLOCKED",
                            leftColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            rightColor = tactical.threat,
                            leftStatusHint = "FG push allowed · Click to block",
                            rightStatusHint = "FG push BLOCKED for this app",
                            onToggle = { blk ->
                                onSetPushControls(rule.packageName, blk, rule.blockPushBackground, rule.blockPushInApp)
                            }
                        )
                        TacticalSwitchRow(
                            title = "Block Push in Background (BG)",
                            subtitle = "Stops silent background wakeups, push pings & notification brokers when ${rule.appName} is minimized.",
                            isRightSelected = rule.blockPushBackground,
                            leftLabel = "ALLOW",
                            rightLabel = "BLOCKED",
                            leftColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            rightColor = tactical.threat,
                            leftStatusHint = "BG push allowed · Click to block",
                            rightStatusHint = "BG push BLOCKED for this app",
                            onToggle = { blk ->
                                onSetPushControls(rule.packageName, rule.blockPushForeground, blk, rule.blockPushInApp)
                            }
                        )
                        TacticalSwitchRow(
                            title = "Block In-App Push / Popups",
                            subtitle = "Blocks Firebase In-App Messaging, Braze, CleverTap, MoEngage, Intercom & popup notice domains.",
                            isRightSelected = rule.blockPushInApp,
                            leftLabel = "ALLOW",
                            rightLabel = "BLOCKED",
                            leftColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            rightColor = tactical.threat,
                            leftStatusHint = "In-app push prompts allowed",
                            rightStatusHint = "In-app push prompts BLOCKED",
                            onToggle = { blk ->
                                onSetPushControls(rule.packageName, rule.blockPushForeground, rule.blockPushBackground, blk)
                            }
                        )
                        TacticalSwitchRow(
                            title = "Block Overlay Trigger Domains",
                            subtitle = "Blocks known floating-popup, notice & remote overlay signaling endpoints for ${rule.appName}.",
                            isRightSelected = rule.blockOverlayTriggers,
                            leftLabel = "ALLOW",
                            rightLabel = "BLOCKED",
                            leftColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            rightColor = tactical.warning,
                            leftStatusHint = "Overlay trigger endpoints open",
                            rightStatusHint = "Overlay trigger endpoints BLOCKED",
                            onToggle = { blk -> onSetBlockOverlayTriggers(rule.packageName, blk) }
                        )
                        HorizontalDivider(color = tactical.cardBorder)
                        TacticalSwitchRow(
                            title = "Block IP Sharing (STUN / WebRTC / Geo-IP)",
                            subtitle = "Blocks STUN/TURN UDP ports and public IP lookup APIs for ${rule.appName}.",
                            isRightSelected = rule.blockIpSharing,
                            leftLabel = "OPEN",
                            rightLabel = "BLOCKED",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "IP-sharing endpoints open · Click to block",
                            rightStatusHint = "IP-sharing endpoints BLOCKED",
                            onToggle = { block -> onSetBlockIpSharing(rule.packageName, block) }
                        )
                        TacticalSwitchRow(
                            title = "Block Live / Precise Location Endpoints",
                            subtitle = "Blocks A-GPS, cell-tower, and Geo-IP location APIs for ${rule.appName}.",
                            isRightSelected = rule.blockLocationSharing,
                            leftLabel = "OPEN",
                            rightLabel = "BLOCKED",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Location endpoints open · Click to block",
                            rightStatusHint = "Location endpoints BLOCKED",
                            onToggle = { block -> onSetBlockLocationSharing(rule.packageName, block) }
                        )
                        HorizontalDivider(color = tactical.cardBorder)
                        TacticalSwitchRow(
                            title = "Payment & Banking Shield Tag",
                            subtitle = "Hardens ${rule.appName} when Payment Shield Quick Mode is ON (blocks HTTP/QUIC/STUN/BG leaks).",
                            isRightSelected = rule.isPaymentApp,
                            leftLabel = "STANDARD",
                            rightLabel = "PAYMENT",
                            leftColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            rightColor = tactical.safe,
                            leftStatusHint = "Standard app profile · Click to mark as Payment/Banking app",
                            rightStatusHint = "Payment App HARDENED when Pay Shield ON · Click to unmark",
                            onToggle = { pay -> onSetPaymentApp(rule.packageName, pay) }
                        )
                    }
                }

                // 1-Tap NetGuard Quick Action Bar
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            onUpdateRule(
                                rule.copy(
                                    applyRules = true,
                                    allowWifi = false,
                                    allowSim1 = false,
                                    allowSim2 = false,
                                    allowOtherNetwork = false,
                                    allow2G = false,
                                    allow3G = false,
                                    allow4G = false,
                                    allow5G = false,
                                    allowForeground = false,
                                    allowBackground = false,
                                    allowScreenOff = false,
                                    allowLanNearby = false
                                )
                            )
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Block All", style = MaterialTheme.typography.labelSmall)
                    }
                    OutlinedButton(
                        onClick = {
                            onUpdateRule(
                                rule.copy(
                                    applyRules = true,
                                    allowWifi = true,
                                    allowSim1 = true,
                                    allowSim2 = true,
                                    allowOtherNetwork = true,
                                    allow2G = true,
                                    allow3G = true,
                                    allow4G = true,
                                    allow5G = true,
                                    allowForeground = true,
                                    allowBackground = true,
                                    allowScreenOff = true,
                                    allowLanNearby = true
                                )
                            )
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Allow All", style = MaterialTheme.typography.labelSmall)
                    }
                    OutlinedButton(
                        onClick = {
                            onUpdateRule(
                                rule.copy(
                                    applyRules = true,
                                    allowForeground = true,
                                    allowBackground = false,
                                    allowScreenOff = false,
                                    blockBackgroundTrackers = true
                                )
                            )
                        },
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("FG Only", style = MaterialTheme.typography.labelSmall)
                    }
                    IconButton(onClick = { onResetAppRules(rule.packageName) }) {
                        Icon(Icons.Filled.RestartAlt, contentDescription = "Reset app rules to defaults")
                    }
                }

                // Section 1: Wireless, Multi-SIM & Other Networks
                Text(
                    text = "WI-FI, DUAL-SIM & OTHER NETWORKS (OPEN vs BLOCKED)",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    TacticalChannelChip("Wi-Fi", rule.allowWifi) { onUpdateRule(rule.copy(allowWifi = !rule.allowWifi)) }
                    TacticalChannelChip("SIM 1", rule.allowSim1) { onUpdateRule(rule.copy(allowSim1 = !rule.allowSim1)) }
                    TacticalChannelChip("SIM 2 / eSIM", rule.allowSim2) { onUpdateRule(rule.copy(allowSim2 = !rule.allowSim2)) }
                    TacticalChannelChip("Ethernet / Other", rule.allowOtherNetwork) {
                        onUpdateRule(rule.copy(allowOtherNetwork = !rule.allowOtherNetwork))
                    }
                    TacticalChannelChip("Roaming", rule.allowRoaming) { onUpdateRule(rule.copy(allowRoaming = !rule.allowRoaming)) }
                }

                // Collapsible Advanced Radio Guard (tucked out of main clutter per user request!)
                OutlinedButton(
                    onClick = { showAdvancedRadios = !showAdvancedRadios },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Text(
                        text = if (showAdvancedRadios) "Hide Advanced 2G / 3G / 4G / 5G Radio Override"
                        else "Advanced Cellular Radio Guard (2G / 3G / 4G / 5G)",
                        style = MaterialTheme.typography.labelSmall
                    )
                }
                if (showAdvancedRadios) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        TacticalChannelChip("2G", rule.allow2G) { onUpdateRule(rule.copy(allow2G = !rule.allow2G)) }
                        TacticalChannelChip("3G", rule.allow3G) { onUpdateRule(rule.copy(allow3G = !rule.allow3G)) }
                        TacticalChannelChip("4G LTE", rule.allow4G) { onUpdateRule(rule.copy(allow4G = !rule.allow4G)) }
                        TacticalChannelChip("5G NR", rule.allow5G) { onUpdateRule(rule.copy(allow5G = !rule.allow5G)) }
                    }
                }

                // Section 3: Foreground / Background Activity & Tracker Blocking
                Text(
                    text = "FOREGROUND, BACKGROUND & TRACKER CONTROL",
                    style = MaterialTheme.typography.labelMedium,
                    color = tactical.trackerAccent
                )
                TacticalSwitchRow(
                    title = "Foreground Network Access",
                    subtitle = "While this app is actively open on screen",
                    isRightSelected = !rule.allowForeground,
                    leftLabel = "OPEN",
                    rightLabel = "BLOCKED",
                    leftColor = tactical.safe,
                    rightColor = tactical.threat,
                    leftStatusHint = "Foreground is OPEN · Click to block",
                    rightStatusHint = "Foreground is BLOCKED (Secured) · Click to open",
                    onToggle = { blocked -> onUpdateRule(rule.copy(allowForeground = !blocked)) }
                )
                TacticalSwitchRow(
                    title = "Background Network Access",
                    subtitle = "Block to enforce Foreground-Only mode for this app",
                    isRightSelected = !rule.allowBackground,
                    leftLabel = "OPEN",
                    rightLabel = "BLOCKED",
                    leftColor = tactical.safe,
                    rightColor = tactical.threat,
                    leftStatusHint = "Background is OPEN · Click to block",
                    rightStatusHint = "Background is BLOCKED (Secured) · Click to open",
                    onToggle = { blocked -> onUpdateRule(rule.copy(allowBackground = !blocked)) }
                )
                TacticalSwitchRow(
                    title = "Screen-Off Network Access",
                    subtitle = "Cut this app's internet automatically when screen locks",
                    isRightSelected = !rule.allowScreenOff,
                    leftLabel = "OPEN",
                    rightLabel = "BLOCKED",
                    leftColor = tactical.safe,
                    rightColor = tactical.threat,
                    leftStatusHint = "Screen-Off is OPEN · Click to block",
                    rightStatusHint = "Screen-Off is BLOCKED (Secured) · Click to open",
                    onToggle = { blocked -> onUpdateRule(rule.copy(allowScreenOff = !blocked)) }
                )
                TacticalSwitchRow(
                    title = "Background Trackers Guard",
                    subtitle = "Sinkhole analytics/ads/telemetry when app is in background",
                    isRightSelected = rule.blockBackgroundTrackers,
                    leftLabel = "OPEN",
                    rightLabel = "BLOCKED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "BG Trackers OPEN · Click to block",
                    rightStatusHint = "BG Trackers BLOCKED (Secured) · Click to open",
                    onToggle = { block -> onUpdateRule(rule.copy(blockBackgroundTrackers = block)) }
                )
                TacticalSwitchRow(
                    title = "Foreground Trackers Guard",
                    subtitle = "Block trackers even while actively using this app",
                    isRightSelected = rule.blockForegroundTrackers,
                    leftLabel = "OPEN",
                    rightLabel = "BLOCKED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "FG Trackers OPEN · Click to block",
                    rightStatusHint = "FG Trackers BLOCKED (Secured) · Click to open",
                    onToggle = { block -> onUpdateRule(rule.copy(blockForegroundTrackers = block)) }
                )
                TacticalSwitchRow(
                    title = "LAN & Nearby Discovery",
                    subtitle = "mDNS, SSDP/UPnP, Cast, and local subnet peers",
                    isRightSelected = !rule.allowLanNearby,
                    leftLabel = "OPEN",
                    rightLabel = "BLOCKED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Nearby/LAN is OPEN · Click to block",
                    rightStatusHint = "Nearby/LAN is BLOCKED (Secured) · Click to open",
                    onToggle = { blocked -> onUpdateRule(rule.copy(allowLanNearby = !blocked)) }
                )
            } else if (activeTab == InspectorTab.AUDIT_POLICY) {
                AppAuditAndPolicyTab(
                    rule = rule,
                    prefs = prefs,
                    recentAppLogs = recentAppLogs,
                    endpoints = endpoints,
                    permissionProfile = permissionProfile,
                    onDisconnectNow = { disconnect ->
                        onUpdateRule(
                            rule.copy(
                                applyRules = true,
                                allowWifi = !disconnect,
                                allowSim1 = !disconnect,
                                allowSim2 = !disconnect,
                                allowOtherNetwork = !disconnect,
                                allowForeground = !disconnect,
                                allowBackground = !disconnect,
                                allowScreenOff = !disconnect,
                                isCustomConfigured = true
                            )
                        )
                    },
                    onSetDataDirectionBlock = onSetDataDirectionBlock,
                    onSetNoLogPolicy = onSetNoLogPolicy,
                    onSetBlockLogSharing = onSetBlockLogSharing,
                    onSetStreamDefenseControls = onSetStreamDefenseControls,
                    onApplyAuditSuggestion = onApplyAuditSuggestion,
                    onOpenAllPermissions = onManagePermissions,
                    onSetBlockShortConnections = onSetBlockShortConnections,
                    onSetBlockWriteSettings = onSetBlockWriteSettings,
                    onSetBlockLocationSharing = onSetBlockLocationSharing,
                    onSetBlockOtherAppAccess = onSetBlockOtherAppAccess,
                    onSetBlockAdsPerApp = onSetBlockAdsPerApp,
                    onSetBlockDirectRawIp = onSetBlockDirectRawIp,
                    onSetBlockBlurScreenOverlay = onSetBlockBlurScreenOverlay,
                    onSetBlockGooglePlayServices = onSetBlockGooglePlayServices,
                    onSetBlockOtherVpnAccess = onSetBlockOtherVpnAccess,
                    onSetBlockCleartextHttpPerApp = onSetBlockCleartextHttpPerApp,
                    onSetBlockQuicPerApp = onSetBlockQuicPerApp,
                    onOpenWriteSettings = { onOpenWriteSettings(rule.packageName) },
                    onOpenOverlaySettings = { onOpenOverlaySettings(rule.packageName) },
                    onSetRouteThroughVpn = onSetRouteThroughVpn,
                    onSetPerAppKillSwitch = onSetPerAppKillSwitch,
                    onSetBlockTelemetryFingerprinting = onSetBlockTelemetryFingerprinting,
                    onSetBlockAutoUpdateEndpoints = onSetBlockAutoUpdateEndpoints,
                    onSetBlockWebRtcStunTurn = onSetBlockWebRtcStunTurn,
                    onSetBlockSmtpMailRelay = onSetBlockSmtpMailRelay,
                    onSetBlockRemoteDesktopP2p = onSetBlockRemoteDesktopP2p,
                    onSetBlockCloudStorageExfil = onSetBlockCloudStorageExfil,
                    onSetAntiKick = onSetAntiKick,
                    onSetAntiBlock = onSetAntiBlock
                )
            } else {
                // TAB 2: PER-APP CONNECTIONS, SOLVED & REVERSE-RESOLVED DOMAINS, AND 1-TAP CONNECTION LOCKING
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "OBSERVED CONNECTIONS (${filteredConnections.size})",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                    if (recentAppLogs.isNotEmpty()) {
                        OutlinedButton(
                            onClick = { onClearAppLogs(rule.packageName) },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) {
                            Icon(Icons.Filled.DeleteSweep, contentDescription = null, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Clear Log", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }

                // Filter strip (All / Blocked / Allowed / IPv4 / IPv6 / Domains)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ConnFilter.entries.forEach { cf ->
                        FilterChip(
                            selected = connFilter == cf,
                            onClick = { connFilter = cf },
                            label = { Text(cf.label, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }

                if (filteredConnections.isEmpty()) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = "No matching connections recorded yet for ${rule.appName}.",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                text = "Arm the firewall and open ${rule.appName} to inspect every IPv4/IPv6 endpoint, solved DNS/SNI domain, and reverse PTR hostname — or add a manual lock rule below.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                } else {
                    filteredConnections.forEach { conn ->
                        val lockTarget = conn.solvedDomain.ifBlank { conn.destIp }
                        val matchingRules = endpoints.filter { ep ->
                            (ep.hostOrIp == lockTarget || ep.hostOrIp == conn.destIp ||
                                (conn.reversePtrHost.isNotBlank() && ep.hostOrIp == conn.reversePtrHost)) &&
                                (ep.port == 0 || ep.port == conn.destPort)
                        }
                        val primaryRule = matchingRules.firstOrNull { it.action == EndpointAction.BLOCK.name }
                            ?: matchingRules.firstOrNull { it.action == EndpointAction.BLOCK_BACKGROUND_ONLY.name }
                            ?: matchingRules.firstOrNull()
                        val liveReport = hostResolutionReports[lockTarget] ?: hostResolutionReports[conn.destIp]

                        AppConnectionLockCard(
                            conn = conn,
                            existingRule = primaryRule,
                            liveReport = liveReport,
                            timeText = timeFmt.format(Date(conn.lastTimestampMs)),
                            onLockAlways = {
                                onAddEndpointRule(rule.packageName, lockTarget, 0, EndpointAction.BLOCK)
                                if (conn.solvedDomain.isNotBlank() && conn.destIp.isNotBlank() &&
                                    !conn.destIp.startsWith("10.215.173.") && !conn.destIp.startsWith("fd00:10:215:173:")
                                ) {
                                    // Also lock the concrete IPv4/IPv6 if user wants watertight lock
                                    onAddEndpointRule(rule.packageName, conn.destIp, conn.destPort, EndpointAction.BLOCK)
                                }
                            },
                            onLockBgOnly = {
                                onAddEndpointRule(rule.packageName, lockTarget, 0, EndpointAction.BLOCK_BACKGROUND_ONLY)
                            },
                            onAllowEndpoint = {
                                // Clear any conflicting block rules on domain/IP first, then allow
                                matchingRules.filter { it.action != EndpointAction.ALLOW.name }
                                    .forEach { onDeleteEndpointRule(it.id) }
                                onAddEndpointRule(rule.packageName, lockTarget, 0, EndpointAction.ALLOW)
                            },
                            onUnlockRule = {
                                matchingRules.forEach { onDeleteEndpointRule(it.id) }
                            },
                            onReResolve = { onReResolveConnection(conn.solvedDomain, conn.destIp) },
                            onGlobalSinkhole = { onBlockDomainGlobally(lockTarget) }
                        )
                    }
                }

                HorizontalDivider(color = tactical.cardBorder)

                // Manual Per-App Endpoint Rule Editor (Domain, IPv4, IPv6, CIDR + Optional Port)
                Text(
                    text = "MANUAL DOMAIN / IPv4 / IPv6 / CIDR LOCK",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = newEndpointHost,
                        onValueChange = { newEndpointHost = it },
                        label = { Text("Domain, IPv4/v6 or CIDR") },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(1.7f)
                    )
                    OutlinedTextField(
                        value = newEndpointPort,
                        onValueChange = { if (it.length <= 5 && it.all(Char::isDigit)) newEndpointPort = it },
                        label = { Text("Port") },
                        placeholder = { Text("Any") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(0.8f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    EndpointAction.entries.forEach { act ->
                        FilterChip(
                            selected = selectedAction == act,
                            onClick = { selectedAction = act },
                            label = { Text(act.label, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
                Button(
                    onClick = {
                        if (newEndpointHost.isNotBlank()) {
                            val portInt = newEndpointPort.toIntOrNull()?.coerceIn(0, 65535) ?: 0
                            onAddEndpointRule(rule.packageName, newEndpointHost, portInt, selectedAction)
                            newEndpointHost = ""
                            newEndpointPort = ""
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Save Connection Rule for ${rule.appName}")
                }

                if (endpoints.isNotEmpty()) {
                    Text(
                        text = "ACTIVE CONNECTION RULES (${endpoints.size})",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        endpoints.forEach { ep ->
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = if (ep.port > 0) "${ep.hostOrIp}:${ep.port}" else ep.hostOrIp,
                                            style = MonoTelemetryStyle
                                        )
                                        Text(
                                            text = ep.action,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = if (ep.action == EndpointAction.ALLOW.name) tactical.safe else tactical.threat
                                        )
                                    }
                                    IconButton(onClick = { onDeleteEndpointRule(ep.id) }) {
                                        Icon(Icons.Filled.Delete, contentDescription = "Delete endpoint rule")
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(28.dp))
        }
    }
}

@Composable
private fun AppConnectionLockCard(
    conn: AggregatedAppConnection,
    existingRule: EndpointRuleEntity?,
    liveReport: HostResolutionReport?,
    timeText: String,
    onLockAlways: () -> Unit,
    onLockBgOnly: () -> Unit,
    onAllowEndpoint: () -> Unit,
    onUnlockRule: () -> Unit,
    onReResolve: () -> Unit,
    onGlobalSinkhole: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val isLockedRule = existingRule?.action == EndpointAction.BLOCK.name
    val isBgLockedRule = existingRule?.action == EndpointAction.BLOCK_BACKGROUND_ONLY.name
    val isExplicitAllow = existingRule?.action == EndpointAction.ALLOW.name
    val borderColor = when {
        isLockedRule -> tactical.threat.copy(alpha = 0.65f)
        isBgLockedRule -> tactical.warning.copy(alpha = 0.65f)
        isExplicitAllow -> tactical.safe.copy(alpha = 0.65f)
        else -> tactical.cardBorder
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f),
        border = BorderStroke(1.dp, borderColor),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            // Top badges: IPv4/IPv6 + Protocol + Source + Lock status
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                    TagBadge(
                        text = if (conn.isIpv6) "IPv6" else "IPv4",
                        color = MaterialTheme.colorScheme.primary
                    )
                    TagBadge(text = conn.protocol, color = MaterialTheme.colorScheme.secondary)
                    if (conn.resolutionSource.isNotBlank()) {
                        TagBadge(text = conn.resolutionSource, color = tactical.nearbyAccent)
                    }
                }
                TagBadge(
                    text = when {
                        isLockedRule -> "LOCKED"
                        isBgLockedRule -> "BG LOCK"
                        isExplicitAllow -> "ALLOWED RULE"
                        conn.blockedHits > 0 -> "${conn.blockedHits}/${conn.totalHits} BLOCKED"
                        else -> "${conn.totalHits} HITS"
                    },
                    color = when {
                        isLockedRule || conn.blockedHits > 0 -> tactical.threat
                        isBgLockedRule -> tactical.warning
                        else -> tactical.safe
                    }
                )
            }

            // Solved Domain (DNS / SNI)
            if (conn.solvedDomain.isNotBlank()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Filled.Dns,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(14.dp)
                    )
                    Spacer(Modifier.width(5.dp))
                    Text(
                        text = "Solved: ${conn.solvedDomain}",
                        style = MonoTelemetryStyle,
                        color = MaterialTheme.colorScheme.primary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            // Reverse-Resolved PTR Hostname
            val effectivePtr = liveReport?.reversePtrHost?.ifBlank { conn.reversePtrHost } ?: conn.reversePtrHost
            if (effectivePtr.isNotBlank()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Filled.Public,
                        contentDescription = null,
                        tint = tactical.trackerAccent,
                        modifier = Modifier.size(14.dp)
                    )
                    Spacer(Modifier.width(5.dp))
                    Text(
                        text = "rDNS PTR: $effectivePtr",
                        style = MonoTelemetryStyle,
                        color = tactical.trackerAccent,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            // Concrete IPv4 / IPv6 + Port + Timestamp + State
            Text(
                text = "${conn.destIp}:${conn.destPort} · ${conn.lastExecutionState} · $timeText",
                style = MonoTelemetryStyle,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )

            // Live Re-Resolution Result (IPv4 + IPv6 + PTR)
            if (liveReport != null) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.10f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = "Re-Resolved (${liveReport.latencyMs}ms): ${liveReport.summary}",
                            style = MonoTelemetryStyle,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        if (liveReport.resolvedIpv4s.isNotEmpty()) {
                            Text(
                                text = "IPv4 A: ${liveReport.resolvedIpv4s.joinToString(", ")}",
                                style = MonoTelemetryStyle,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                        if (liveReport.resolvedIpv6s.isNotEmpty()) {
                            Text(
                                text = "IPv6 AAAA: ${liveReport.resolvedIpv6s.take(2).joinToString(", ")}",
                                style = MonoTelemetryStyle,
                                color = tactical.nearbyAccent
                            )
                        }
                    }
                }
            }

            // Instant 1-Tap Per-Connection Lock / Allow / Re-Resolve Actions
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if ((isLockedRule || isBgLockedRule) && existingRule != null) {
                    FilledTonalButton(
                        onClick = onUnlockRule,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        modifier = Modifier.height(34.dp)
                    ) {
                        Text("Unlock", style = MaterialTheme.typography.labelSmall)
                    }
                } else {
                    FilledTonalButton(
                        onClick = onLockAlways,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        modifier = Modifier.height(34.dp)
                    ) {
                        Icon(Icons.Filled.Lock, contentDescription = null, modifier = Modifier.size(13.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Lock", style = MaterialTheme.typography.labelSmall, color = tactical.threat)
                    }
                }

                OutlinedButton(
                    onClick = onLockBgOnly,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.height(34.dp)
                ) {
                    Icon(Icons.Filled.VisibilityOff, contentDescription = null, modifier = Modifier.size(13.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("BG Lock", style = MaterialTheme.typography.labelSmall)
                }

                OutlinedButton(
                    onClick = onAllowEndpoint,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.height(34.dp)
                ) {
                    Icon(Icons.Filled.Check, contentDescription = null, modifier = Modifier.size(13.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Allow", style = MaterialTheme.typography.labelSmall, color = tactical.safe)
                }

                OutlinedButton(
                    onClick = onReResolve,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.height(34.dp)
                ) {
                    Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(13.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Re-Resolve", style = MaterialTheme.typography.labelSmall)
                }

                OutlinedButton(
                    onClick = onGlobalSinkhole,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.height(34.dp)
                ) {
                    Text("Global Block", style = MaterialTheme.typography.labelSmall)
                }
            }
        }
    }
}
