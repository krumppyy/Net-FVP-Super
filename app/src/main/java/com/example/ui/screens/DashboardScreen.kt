package com.example.ui.screens

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.hoverable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BatteryChargingFull
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.SimCard
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material.icons.filled.WifiOff
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PlainTooltip
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TooltipBox
import androidx.compose.material3.TooltipDefaults
import androidx.compose.material3.rememberTooltipState
import android.graphics.BitmapFactory
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.Inventory2
import androidx.compose.material.icons.filled.Widgets
import androidx.compose.material3.CircularProgressIndicator
import com.example.R
import com.example.data.local.AppRuleEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.ActiveTransport
import com.example.data.model.AutoIntelligentMode
import com.example.data.model.DeviceHealthSnapshot
import com.example.data.model.DeviceRootMode
import com.example.data.model.DeviceSecurityAuditReport
import com.example.data.model.FirewallPreferences
import com.example.data.model.SecurityRiskWarning
import com.example.data.model.SetupFlawItem
import com.example.data.model.SetupFlawSeverity
import com.example.data.model.TacticalProfile
import com.example.data.model.ThroughputPoint
import com.example.isolation.IsolationSessionState
import com.example.ui.PermissionReadinessState
import com.example.ui.components.SimpleHomeView
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoMetricLargeStyle
import com.example.ui.theme.MonoTelemetryStyle
import com.example.vpn.AntiKillRuntimeState
import com.example.vpn.DnsEngineTelemetry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private object BackdropBitmapCache {
    @Volatile
    var shieldBackdrop: ImageBitmap? = null
}

@Composable
fun DashboardScreen(
    isVpnRunning: Boolean,
    prefs: FirewallPreferences,
    activeNetwork: ActiveNetworkState,
    antiKillState: AntiKillRuntimeState,
    dnsTelemetry: DnsEngineTelemetry,
    deviceSecurityAudit: DeviceSecurityAuditReport,
    isolationState: IsolationSessionState,
    deviceHealth: DeviceHealthSnapshot,
    currentPps: Int,
    throughputHistory: List<ThroughputPoint>,
    blockedTotal: Int,
    adsBlocked: Int,
    bgTrackersBlocked: Int,
    fgTrackersBlocked: Int,
    nearbyBlocked: Int,
    activeThreats: Int,
    blockedAppsCount: Int,
    totalAppsCount: Int,
    lockdownAllowedCount: Int,
    topDataApps: List<AppRuleEntity>,
    permissionReadiness: PermissionReadinessState,
    antiDisconnectKillers: List<Pair<String, String>>,
    onToggleShield: () -> Unit,
    onToggleLockdown: () -> Unit,
    onOpenLockdownManager: () -> Unit,
    onToggleNearbyGlobal: () -> Unit,
    onToggleBgTrackersGlobal: () -> Unit,
    onToggleAdBlockerGlobal: () -> Unit,
    onTogglePaymentShield: () -> Unit,
    onToggleLivestreamAntiCut: () -> Unit,
    onToggleGlobalSim1Lock: () -> Unit,
    onToggleGlobalSim2Lock: () -> Unit,
    onToggleGlobalAllMobileLock: () -> Unit,
    onApplyProfile: (TacticalProfile) -> Unit,
    onStopIsolationBox: () -> Unit,
    onPinCleanerWidget: () -> Unit,
    onRequestPhonePermission: () -> Unit,
    onRequestNotificationPermission: () -> Unit,
    onOpenAlwaysOnVpn: () -> Unit,
    onOpenBatteryOptimization: () -> Unit,
    onOpenUsageAccess: () -> Unit,
    onOpenPrivateDnsSettings: () -> Unit,
    onNavigateToShield: () -> Unit,
    onNavigateToApps: () -> Unit,
    onOpenToolsSubTab: (Int) -> Unit,
    onOpenTutorialGuide: () -> Unit,
    setupFlawCount: Int = 0,
    pendingDiscoveredCount: Int = 0,
    onNavigateToTraffic: () -> Unit = {},
    isQuickScanning: Boolean = false,
    setupFlaws: List<SetupFlawItem> = emptyList(),
    onRunQuickScan: () -> Unit = {},
    onApplySetupFix: (SetupFlawItem) -> Unit = {},
    onSelectAutoIntelligentMode: (AutoIntelligentMode) -> Unit = {},
    auditScore: Int = 0,
    securityWarnings: List<SecurityRiskWarning> = emptyList(),
    isSuDetected: Boolean = false,
    onApplySimplePreset: (String) -> Unit = {},
    onSwitchRootMode: (DeviceRootMode) -> Unit = {},
    onSwitchToProMode: () -> Unit = {},
    onSaveMySettings: () -> Unit = {},
    onRestoreBaseDefaults: () -> Unit = {},
    onBackToMySettings: () -> Unit = {},
    onFixWarning: (SecurityRiskWarning) -> Unit = {},
    onOpenAudit: () -> Unit = {},
    rootModeBadgeLabel: String = if (isSuDetected) "ROOTED MODE" else "NON-ROOTED MODE",
    wifiSafetySummary: String = ""
) {
    if (prefs.isSimpleUiMode) {
        SimpleHomeView(
            isVpnRunning = isVpnRunning,
            prefs = prefs,
            blockedTotal = blockedTotal,
            adsBlocked = adsBlocked,
            blockedAppsCount = blockedAppsCount,
            totalAppsCount = totalAppsCount,
            auditScore = auditScore,
            warnings = securityWarnings,
            isSuDetected = isSuDetected,
            onToggleShield = onToggleShield,
            onApplySimplePreset = onApplySimplePreset,
            onSwitchRootMode = onSwitchRootMode,
            onSwitchToProMode = onSwitchToProMode,
            onSaveMySettings = onSaveMySettings,
            onRestoreBaseDefaults = onRestoreBaseDefaults,
            onBackToMySettings = onBackToMySettings,
            onFixWarning = onFixWarning,
            onOpenApps = onNavigateToApps,
            onOpenAudit = onOpenAudit,
            modeBadgeLabel = rootModeBadgeLabel,
            wifiSummary = wifiSafetySummary
        )
        return
    }

    val tactical = LocalTacticalColors.current
    val securityScore = remember(prefs, isVpnRunning, activeNetwork.isWifiUnsecured) {
        prefs.computeSecurityScore(isVpnRunning, activeNetwork.isWifiUnsecured)
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("dashboard_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            ShieldCoreHeroCard(
                isVpnRunning = isVpnRunning,
                prefs = prefs,
                activeNetwork = activeNetwork,
                currentPps = currentPps,
                securityScore = securityScore,
                onToggleShield = onToggleShield
            )
        }

        // Pro Mode compact status strip: Audit score + Non-Root/Root + active guard warnings
        item {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, tactical.cardBorder),
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(onClick = onOpenAudit)
                    .testTag("dashboard_pro_audit_strip")
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Audit $auditScore/100 · $rootModeBadgeLabel",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = buildString {
                                if (wifiSafetySummary.isNotBlank()) {
                                    append(wifiSafetySummary)
                                    append(" · ")
                                }
                                append(
                                    if (securityWarnings.isEmpty()) "All core switches hardened · Tap for audit"
                                    else "${securityWarnings.size} weakened setting(s) · Tap to fix"
                                )
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = if (securityWarnings.isEmpty()) tactical.safe else tactical.warning
                        )
                    }
                    Text(
                        text = if (securityWarnings.isEmpty()) "View" else "Review",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }

        // 1-Tap Smart Health & Quick-Fix Bar
        item {
            val privateDnsConflict = activeNetwork.isPrivateDnsActive || deviceSecurityAudit.isPrivateDnsActive
            val highRamOrStorage = deviceHealth.ram.usedPercent >= 80 || deviceHealth.storage.usedPercent >= 85
            val (bannerTitle, bannerBody, actionLabel, bannerAccent, onFixAction) = when {
                !isVpnRunning -> SmartBannerSpec(
                    title = "Firewall Shield Paused",
                    body = "Tap once to arm local VPN protection, AdBlocker & tracker defense.",
                    action = "Arm Now",
                    accent = tactical.warning,
                    onClick = onToggleShield
                )
                privateDnsConflict -> SmartBannerSpec(
                    title = "Android Private DNS Conflict",
                    body = "System Private DNS is bypassing local filtering. Set it to Off in Settings.",
                    action = "Fix DNS",
                    accent = tactical.warning,
                    onClick = onOpenPrivateDnsSettings
                )
                highRamOrStorage -> SmartBannerSpec(
                    title = "Memory ${deviceHealth.ram.usedPercent}% · Storage ${deviceHealth.storage.usedPercent}%",
                    body = "Open Intelligent Cleaner to tick safe items and reclaim RAM & SSD space.",
                    action = "Inspect",
                    accent = tactical.warning,
                    onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_CLEANER) }
                )
                else -> SmartBannerSpec(
                    title = "All Shields Nominal · Device Health ${deviceHealth.healthScore}%",
                    body = "RAM ${deviceHealth.ram.usedPercent}% · SSD ${deviceHealth.storage.usedPercent}% · Zero Google dependencies.",
                    action = "Cleaner",
                    accent = tactical.safe,
                    onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_CLEANER) }
                )
            }
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = bannerAccent.copy(alpha = 0.13f),
                border = BorderStroke(1.dp, bannerAccent.copy(alpha = 0.45f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("dashboard_smart_health_bar")
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = if (bannerAccent == tactical.safe) Icons.Filled.GppGood else Icons.Filled.Bolt,
                        contentDescription = null,
                        tint = bannerAccent,
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(bannerTitle, style = MaterialTheme.typography.titleSmall, color = bannerAccent, fontWeight = FontWeight.Bold)
                        Text(bannerBody, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Spacer(Modifier.width(8.dp))
                    FilledTonalButton(
                        onClick = onFixAction,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                        modifier = Modifier.heightIn(min = 48.dp)
                    ) {
                        Text(actionLabel, style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }

        // Kill-Switch Diagnostic Banner (shows allowed vs blocked apps honestly whenever Lockdown is ON)
        if (prefs.isLockdownMode) {
            item {
                val blockedByKill = (totalAppsCount - lockdownAllowedCount).coerceAtLeast(0)
                val zeroAllowed = lockdownAllowedCount == 0
                val accent = if (zeroAllowed) tactical.threat else tactical.warning
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = accent.copy(alpha = 0.14f),
                    border = BorderStroke(1.2.dp, accent.copy(alpha = 0.55f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("dashboard_killswitch_diagnostic_banner")
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Filled.Lock, contentDescription = null, tint = accent, modifier = Modifier.size(22.dp))
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (zeroAllowed) "Kill-Switch ON · 0 Apps Allowed!" else "Kill-Switch ON · $lockdownAllowedCount Allowed / $blockedByKill Sealed",
                                style = MaterialTheme.typography.labelLarge,
                                color = accent,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = if (zeroAllowed) {
                                    "Every app is currently blackholed. Allow essential or Stream-Hold apps so they work."
                                } else {
                                    "Only allowed & Stream-Hold apps pass through. All other apps are hard-blocked."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        FilledTonalButton(
                            onClick = onOpenLockdownManager,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.heightIn(min = 48.dp)
                        ) {
                            Text("Manage", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        }

        // Mode-Aware Quick Scan & Auto Intelligent Mode Card
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, tactical.cyanAccent.copy(alpha = 0.42f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("dashboard_quick_scan_card")
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Filled.AutoAwesome,
                                    contentDescription = null,
                                    tint = tactical.cyanAccent,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = "QUICK SCAN & AUTO INTELLIGENT MODE",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = tactical.cyanAccent
                                )
                            }
                            Text(
                                text = "VPN ${if (isVpnRunning) "ON" else "OFF"} · Kill-Switch ${if (prefs.isLockdownMode) "ON" else "OFF"} · Mode: ${prefs.autoIntelligentMode.label}",
                                style = MonoTelemetryStyle,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        FilledTonalButton(
                            onClick = onRunQuickScan,
                            enabled = !isQuickScanning,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("dashboard_quick_scan_button")
                        ) {
                            if (isQuickScanning) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp
                                )
                                Spacer(Modifier.width(6.dp))
                                Text("Scanning...", style = MaterialTheme.typography.labelSmall)
                            } else {
                                Text("Quick Scan", style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }

                    Text(
                        text = prefs.autoIntelligentMode.description,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        AutoIntelligentMode.entries.forEach { mode ->
                            FilterChip(
                                selected = prefs.autoIntelligentMode == mode,
                                onClick = { onSelectAutoIntelligentMode(mode) },
                                label = {
                                    Text(
                                        text = mode.label,
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 1
                                    )
                                },
                                modifier = Modifier
                                    .heightIn(min = 48.dp)
                                    .testTag("auto_mode_chip_${mode.name.lowercase()}")
                            )
                        }
                    }

                    if (setupFlaws.isNotEmpty()) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = "MODE-AWARE QUICK SUGGESTIONS (${setupFlaws.size})",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                            setupFlaws.take(3).forEach { flaw ->
                                val accent = when (flaw.severity) {
                                    SetupFlawSeverity.CRITICAL -> tactical.threat
                                    SetupFlawSeverity.WARNING -> tactical.warning
                                    SetupFlawSeverity.TIP -> tactical.cyanAccent
                                }
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = accent.copy(alpha = 0.11f),
                                    border = BorderStroke(0.8.dp, accent.copy(alpha = 0.42f)),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = flaw.title,
                                                style = MaterialTheme.typography.labelLarge,
                                                color = accent,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            Text(
                                                text = flaw.howToFix,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                maxLines = 2,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                        Spacer(Modifier.width(8.dp))
                                        FilledTonalButton(
                                            onClick = { onApplySetupFix(flaw) },
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                            modifier = Modifier
                                                .heightIn(min = 48.dp)
                                                .testTag("quick_fix_${flaw.id}")
                                        ) {
                                            Text(flaw.fixLabel, style = MaterialTheme.typography.labelSmall, maxLines = 1)
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = tactical.safe.copy(alpha = 0.12f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "Quick Scan clear for current mode — no urgent fixes detected.",
                                style = MaterialTheme.typography.labelSmall,
                                color = tactical.safe,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)
                            )
                        }
                    }
                }
            }
        }

        // Active Persistent App Isolation Box Banner (Never auto-turns off on app switch!)
        if (isolationState.isRunning) {
            item {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = tactical.cyanAccent.copy(alpha = 0.14f),
                    border = BorderStroke(1.2.dp, tactical.cyanAccent.copy(alpha = 0.6f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("dashboard_isolation_live_banner")
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Filled.Inventory2, contentDescription = null, tint = tactical.cyanAccent, modifier = Modifier.size(22.dp))
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "ISOLATION BOX ON · ${isolationState.activePackages.size} APPS",
                                style = MaterialTheme.typography.labelLarge,
                                color = tactical.cyanAccent,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Stays ON across app switches · ${isolationState.leaksBlockedInSession} leak(s) blocked",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        FilledTonalButton(
                            onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_ISOLATION) },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.height(48.dp)
                        ) { Text("Open", style = MaterialTheme.typography.labelSmall) }
                        Spacer(Modifier.width(4.dp))
                        FilledTonalButton(
                            onClick = onStopIsolationBox,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.height(48.dp)
                        ) { Text("Turn OFF", style = MaterialTheme.typography.labelSmall, color = tactical.threat) }
                    }
                }
            }
        }

        item {
            TacticalProfileStripCard(
                activeProfile = prefs.activeProfile,
                onApplyProfile = onApplyProfile
            )
        }

        // Quick Security Tools, Isolation Box, Cleaner Widget & Multi-SIM Control Strip
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, tactical.cardBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "SECURITY SUITE & MULTI-SIM LOCKS",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilterChip(
                            selected = prefs.lockSim1Global,
                            onClick = onToggleGlobalSim1Lock,
                            label = { Text(if (prefs.lockSim1Global) "SIM 1: LOCKED" else "SIM 1: OPEN", style = MaterialTheme.typography.labelSmall) }
                        )
                        FilterChip(
                            selected = prefs.lockSim2Global,
                            onClick = onToggleGlobalSim2Lock,
                            label = { Text(if (prefs.lockSim2Global) "SIM 2: LOCKED" else "SIM 2: OPEN", style = MaterialTheme.typography.labelSmall) }
                        )
                        FilterChip(
                            selected = prefs.lockAllMobileData,
                            onClick = onToggleGlobalAllMobileLock,
                            label = { Text(if (prefs.lockAllMobileData) "ALL SIM: LOCKED" else "ALL SIM: OPEN", style = MaterialTheme.typography.labelSmall) }
                        )
                        FilterChip(
                            selected = prefs.adBlockerGlobalEnabled,
                            onClick = onToggleAdBlockerGlobal,
                            label = { Text(if (prefs.adBlockerGlobalEnabled) "Ads: BLOCKED" else "Ads: OPEN", style = MaterialTheme.typography.labelSmall) }
                        )
                        FilterChip(
                            selected = prefs.paymentShieldMode,
                            onClick = onTogglePaymentShield,
                            label = {
                                Text(
                                    if (prefs.paymentShieldMode) "Pay Shield: ON" else "Pay Shield: OFF",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            },
                            modifier = Modifier.testTag("dashboard_payment_shield_chip")
                        )
                        FilterChip(
                            selected = prefs.livestreamAntiCutEnabled,
                            onClick = onToggleLivestreamAntiCut,
                            label = {
                                Text(
                                    if (prefs.livestreamAntiCutEnabled) "Stream Keep-Alive: ON" else "Stream Guard: OFF",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            },
                            modifier = Modifier.testTag("dashboard_livestream_guard_chip")
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilledTonalButton(
                            onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_ISOLATION) },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                            modifier = Modifier.weight(1f).testTag("dashboard_open_isolation")
                        ) {
                            Icon(Icons.Filled.Inventory2, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Isolation", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                        }
                        FilledTonalButton(
                            onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_CLEANER) },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                            modifier = Modifier.weight(1f).testTag("dashboard_open_cleaner")
                        ) {
                            Icon(Icons.Filled.CleaningServices, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("RAM ${deviceHealth.ram.usedPercent}%", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                        }
                        FilledTonalButton(
                            onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_AV) },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp),
                            modifier = Modifier.weight(1f).testTag("dashboard_open_av")
                        ) {
                            Icon(Icons.Filled.Shield, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("AV & Vulns", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilledTonalButton(
                            onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_VAULT) },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f).testTag("dashboard_open_vault")
                        ) { Text("Pass & Notes", style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                        FilledTonalButton(
                            onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_APPLOCK) },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text("App Lock", style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                        FilledTonalButton(
                            onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_UNINSTALLER) },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text("Uninstall", style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                        FilledTonalButton(
                            onClick = onPinCleanerWidget,
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f).testTag("dashboard_pin_widget")
                        ) {
                            Icon(Icons.Filled.Widgets, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(3.dp))
                            Text("Widget", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilledTonalButton(
                            onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_PERMISSIONS) },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f).testTag("dashboard_open_permissions")
                        ) {
                            Icon(Icons.Filled.AdminPanelSettings, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Permissions", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                        }
                        FilledTonalButton(
                            onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_ADVISOR) },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f).testTag("dashboard_open_advisor")
                        ) {
                            Text(
                                if (setupFlawCount > 0) "Advisor ($setupFlawCount)" else "Advisor",
                                style = MaterialTheme.typography.labelSmall,
                                maxLines = 1
                            )
                        }
                        FilledTonalButton(
                            onClick = onNavigateToTraffic,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f).testTag("dashboard_open_discovered")
                        ) {
                            Text(
                                if (pendingDiscoveredCount > 0) "New ($pendingDiscoveredCount)" else "Traffic",
                                style = MaterialTheme.typography.labelSmall,
                                maxLines = 1
                            )
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilledTonalButton(
                            onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_AUDIT_LAB) },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f).testTag("dashboard_open_audit_lab")
                        ) { Text("System Audit Lab", style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                        FilledTonalButton(
                            onClick = onOpenTutorialGuide,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text("Tutorial & Guide", style = MaterialTheme.typography.labelSmall, maxLines = 1) }
                    }
                    if (antiDisconnectKillers.isNotEmpty() || prefs.preventAutoDisconnect) {
                        val killerWarn = antiDisconnectKillers.isNotEmpty()
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = (if (killerWarn) tactical.warning else tactical.safe).copy(alpha = 0.12f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = if (killerWarn) {
                                    "Anti-Disconnect Armor Active · ${antiDisconnectKillers.size} background killer app(s) detected: ${antiDisconnectKillers.take(2).joinToString { it.second }}"
                                } else {
                                    "Anti-Auto-Disconnect Armor: Watching VPN slot + auto-reconnecting on revoke"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = if (killerWarn) tactical.warning else tactical.safe,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                            )
                        }
                    }
                }
            }
        }

        if (activeNetwork.isWifiUnsecured) {
            item {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = tactical.threat.copy(alpha = 0.16f),
                    border = BorderStroke(1.dp, tactical.threat.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Warning,
                            contentDescription = "Unsecured Wi-Fi warning",
                            tint = tactical.threat
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "UNSECURED WI-FI DETECTED",
                                style = MaterialTheme.typography.labelLarge,
                                color = tactical.threat
                            )
                            Text(
                                text = "Public or open network active. Enable Lockdown or keep DoH & Nearby Guard armed.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }
        }

        val privateDnsBypass = activeNetwork.isPrivateDnsActive || deviceSecurityAudit.isPrivateDnsActive
        if (privateDnsBypass) {
            val dnsServerLabel = activeNetwork.privateDnsServerName.ifBlank {
                deviceSecurityAudit.privateDnsServerName.ifBlank { "System Automatic" }
            }
            item {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = tactical.warning.copy(alpha = 0.14f),
                    border = BorderStroke(1.dp, tactical.warning.copy(alpha = 0.50f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Warning,
                            contentDescription = "Android Private DNS bypass warning",
                            tint = tactical.warning
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "ANDROID PRIVATE DNS BYPASS ACTIVE",
                                style = MaterialTheme.typography.labelLarge,
                                color = tactical.warning
                            )
                            Text(
                                text = "System Private DNS ($dnsServerLabel) routes queries outside local VPN DNS filtering. Set Android Private DNS to Off to let Net FVP Super filter & encrypt via DoH.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        FilledTonalButton(
                            onClick = onOpenPrivateDnsSettings,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.height(34.dp)
                        ) {
                            Text("Settings", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        }

        val nonDnsIntegrityRisks = deviceSecurityAudit.highRiskFindingCount - (if (deviceSecurityAudit.isPrivateDnsActive) 1 else 0)
        if (nonDnsIntegrityRisks > 0) {
            item {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = tactical.threat.copy(alpha = 0.14f),
                    border = BorderStroke(1.dp, tactical.threat.copy(alpha = 0.48f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(16.dp))
                        .clickable(onClick = onNavigateToShield)
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Filled.GppBad,
                            contentDescription = "Device integrity warning",
                            tint = tactical.threat
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "DEVICE INTEGRITY ALERT ($nonDnsIntegrityRisks FINDING${if (nonDnsIntegrityRisks > 1) "S" else ""})",
                                style = MaterialTheme.typography.labelLarge,
                                color = tactical.threat
                            )
                            Text(
                                text = "Proxy, User MITM CA, Spyware Accessibility, Sideload Risk, or Root/Hook detected. Tap to audit.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                QuickDefensePill(
                    title = "Kill-Switch",
                    stateBadge = if (prefs.isLockdownMode) "BLOCKED" else "OPEN",
                    actionHint = if (prefs.isLockdownMode) "Click to open" else "Click to lock all",
                    icon = Icons.Filled.Lock,
                    isSecured = prefs.isLockdownMode,
                    securedColor = tactical.threat,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("dashboard_lockdown_toggle"),
                    onClick = onToggleLockdown
                )
                QuickDefensePill(
                    title = "Nearby/LAN",
                    stateBadge = if (prefs.blockNearbyLanGlobal) "BLOCKED" else "OPEN",
                    actionHint = if (prefs.blockNearbyLanGlobal) "Click to open" else "Click to block",
                    icon = Icons.Filled.Radar,
                    isSecured = prefs.blockNearbyLanGlobal,
                    securedColor = tactical.nearbyAccent,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("dashboard_nearby_toggle"),
                    onClick = onToggleNearbyGlobal
                )
                val effectiveBgBlocked = prefs.isEffectiveBgTrackersBlocked()
                QuickDefensePill(
                    title = "BG Trackers",
                    stateBadge = if (effectiveBgBlocked) "BLOCKED" else "OPEN",
                    actionHint = if (effectiveBgBlocked) {
                        if (!prefs.blockBackgroundTrackersGlobal && prefs.autoBlockBgTrackersWithStrictMode) {
                            "Auto-coupled to Strict Mode"
                        } else "Click to open"
                    } else "Click to block",
                    icon = Icons.Filled.Shield,
                    isSecured = effectiveBgBlocked,
                    securedColor = tactical.trackerAccent,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("dashboard_bg_tracker_toggle"),
                    onClick = onToggleBgTrackersGlobal
                )
            }
        }

        item {
            val accent = if (prefs.isLockdownMode) tactical.threat else MaterialTheme.colorScheme.primary
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = accent.copy(alpha = if (prefs.isLockdownMode) 0.14f else 0.08f),
                border = BorderStroke(1.dp, accent.copy(alpha = 0.42f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .clickable(onClick = onOpenLockdownManager)
                    .testTag("dashboard_lockdown_whitelist_card")
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Filled.Lock,
                        contentDescription = "Manage apps in Lockdown Mode",
                        tint = accent,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Zero-Compromise Lockdown Whitelist (FG / BG)",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "$lockdownAllowedCount apps allowed in Lockdown (separate FG/BG rules)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    FilledTonalButton(
                        onClick = onOpenLockdownManager,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                        modifier = Modifier.height(34.dp)
                    ) {
                        Text("Manage", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }

        if (!prefs.isSimpleUiMode) {
            item {
                LiveTelemetryWaveformCard(
                    isVpnRunning = isVpnRunning,
                    points = throughputHistory,
                    currentPps = currentPps,
                    dnsTelemetry = dnsTelemetry,
                    engineTitle = prefs.engineMode.title,
                    postureTitle = prefs.posture.title
                )
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    MetricTileCard(
                        label = "TOTAL BLOCKED",
                        value = blockedTotal.toString(),
                        detail = "$blockedAppsCount / $totalAppsCount apps guarded",
                        accent = tactical.threat,
                        modifier = Modifier.weight(1f),
                        onClick = onNavigateToApps
                    )
                    MetricTileCard(
                        label = "ADS & TRACKERS",
                        value = (adsBlocked + bgTrackersBlocked + fgTrackersBlocked).toString(),
                        detail = "Ads: $adsBlocked · BG: $bgTrackersBlocked",
                        accent = tactical.trackerAccent,
                        modifier = Modifier.weight(1f),
                        onClick = onNavigateToShield
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    MetricTileCard(
                        label = "NEARBY / LAN DROPS",
                        value = nearbyBlocked.toString(),
                        detail = "mDNS · SSDP · Multicast",
                        accent = tactical.nearbyAccent,
                        modifier = Modifier.weight(1f),
                        onClick = onNavigateToShield
                    )
                    MetricTileCard(
                        label = "ACTIVE THREATS",
                        value = activeThreats.toString(),
                        detail = if (prefs.ddosProtectionEnabled) "DDoS guard <= ${prefs.ddosPpsThreshold} pps" else "DDoS guard paused",
                        accent = if (activeThreats > 0) tactical.warning else tactical.safe,
                        modifier = Modifier.weight(1f),
                        onClick = onNavigateToShield
                    )
                }
            }
        }

        if (topDataApps.isNotEmpty()) {
            item {
                TopDataTalkersCard(
                    apps = topDataApps,
                    onOpenApps = onNavigateToApps
                )
            }
        }

        item {
            SystemReadinessCard(
                hasPhonePerm = permissionReadiness.hasPhoneState,
                hasNotifPerm = permissionReadiness.hasNotifications,
                hasUsageAccess = permissionReadiness.hasUsageAccess,
                isBatteryUnrestricted = permissionReadiness.isBatteryUnrestricted,
                isKernelLockdown = antiKillState.isKernelLockdownActive,
                isAlwaysOn = antiKillState.isAlwaysOnActive,
                autoStartBoot = prefs.autoStartOnBoot,
                onRequestPhonePermission = onRequestPhonePermission,
                onRequestNotificationPermission = onRequestNotificationPermission,
                onOpenUsageAccess = onOpenUsageAccess,
                onOpenAlwaysOnVpn = onOpenAlwaysOnVpn,
                onOpenBatteryOptimization = onOpenBatteryOptimization
            )
        }

        item { Spacer(Modifier.height(12.dp)) }
    }
}

private data class SmartBannerSpec(
    val title: String,
    val body: String,
    val action: String,
    val accent: Color,
    val onClick: () -> Unit
)

@Composable
private fun ShieldCoreHeroCard(
    isVpnRunning: Boolean,
    prefs: FirewallPreferences,
    activeNetwork: ActiveNetworkState,
    currentPps: Int,
    securityScore: Int,
    onToggleShield: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val context = LocalContext.current
    val coreAccent = when {
        prefs.isLockdownMode && isVpnRunning -> tactical.threat
        isVpnRunning -> tactical.safe
        else -> MaterialTheme.colorScheme.primary
    }

    // Decode hero backdrop off the Main Thread (downsampled & cached) to eliminate Frame 1 Davey jank
    val backdropBitmap by produceState<ImageBitmap?>(
        initialValue = BackdropBitmapCache.shieldBackdrop,
        key1 = tactical.isDark
    ) {
        if (tactical.isDark && value == null) {
            val decoded = withContext(Dispatchers.IO) {
                runCatching {
                    val opts = BitmapFactory.Options().apply { inSampleSize = 2 }
                    BitmapFactory.decodeResource(
                        context.resources,
                        R.drawable.img_shield_backdrop_1797174586721,
                        opts
                    )?.asImageBitmap()
                }.getOrNull()
            }
            if (decoded != null) {
                BackdropBitmapCache.shieldBackdrop = decoded
                value = decoded
            }
        }
    }

    Card(
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, coreAccent.copy(alpha = if (isVpnRunning) 0.55f else 0.25f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Box(modifier = Modifier.fillMaxWidth()) {
            val loadedBackdrop = backdropBitmap
            if (tactical.isDark && loadedBackdrop != null) {
                Image(
                    bitmap = loadedBackdrop,
                    contentDescription = null,
                    contentScale = ContentScale.Crop,
                    alpha = 0.30f,
                    modifier = Modifier.matchParentSize()
                )
            }
            Box(
                modifier = Modifier
                    .matchParentSize()
                    .background(
                        Brush.verticalGradient(
                            listOf(
                                MaterialTheme.colorScheme.surface.copy(alpha = 0.45f),
                                MaterialTheme.colorScheme.surface.copy(alpha = 0.92f)
                            )
                        )
                    )
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = coreAccent.copy(alpha = 0.16f),
                        border = BorderStroke(1.dp, coreAccent.copy(alpha = 0.4f))
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = when (activeNetwork.transport) {
                                    ActiveTransport.WIFI -> Icons.Filled.Wifi
                                    ActiveTransport.CELLULAR -> Icons.Filled.SimCard
                                    ActiveTransport.NONE -> Icons.Filled.WifiOff
                                    else -> Icons.Filled.Bolt
                                },
                                contentDescription = "Active network transport",
                                tint = coreAccent,
                                modifier = Modifier.size(14.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = activeNetwork.badgeLabel,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    Surface(
                        shape = RoundedCornerShape(50),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.85f)
                    ) {
                        Text(
                            text = if (isVpnRunning) "$currentPps PPS" else "STANDBY",
                            style = MonoTelemetryStyle,
                            color = coreAccent,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                        )
                    }
                }

                Spacer(Modifier.height(18.dp))

                // Concentric Interactive Shield Core Button
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(146.dp)
                        .clip(CircleShape)
                        .clickable(onClick = onToggleShield)
                        .testTag("shield_power_button")
                ) {
                    ShieldCoreRingsCanvas(
                        isVpnRunning = isVpnRunning,
                        coreAccent = coreAccent,
                        modifier = Modifier.fillMaxSize()
                    )
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            imageVector = when {
                                prefs.isLockdownMode && isVpnRunning -> Icons.Filled.GppBad
                                isVpnRunning -> Icons.Filled.GppGood
                                else -> Icons.Filled.Security
                            },
                            contentDescription = if (isVpnRunning) "Disable firewall shield" else "Enable firewall shield",
                            tint = coreAccent,
                            modifier = Modifier.size(44.dp)
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = when {
                                prefs.isLockdownMode && isVpnRunning -> "LOCKED"
                                isVpnRunning -> "SECURED"
                                else -> "OFF (OPEN)"
                            },
                            style = MaterialTheme.typography.labelLarge,
                            color = coreAccent,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = if (isVpnRunning) "Click to pause" else "Click to secure",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Spacer(Modifier.height(14.dp))

                Text(
                    text = if (isVpnRunning) {
                        "Local Rootless VPN Firewall Active · Zero Google Deps"
                    } else {
                        "Firewall Paused · Tap Shield Core to Protect All Apps"
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Spacer(Modifier.height(10.dp))

                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    StatusMiniChip(text = prefs.engineMode.title, accent = MaterialTheme.colorScheme.primary)
                    StatusMiniChip(text = prefs.posture.title, accent = MaterialTheme.colorScheme.secondary)
                }

                Spacer(Modifier.height(14.dp))

                // Perimeter Security Score HUD
                val scoreColor = when {
                    securityScore >= 80 -> tactical.safe
                    securityScore >= 50 -> tactical.warning
                    else -> tactical.threat
                }
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "PERIMETER HARDENING SCORE",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = "$securityScore / 100",
                            style = MonoTelemetryStyle,
                            color = scoreColor,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(
                        progress = { securityScore / 100f },
                        color = scoreColor,
                        trackColor = MaterialTheme.colorScheme.surfaceVariant,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(4.dp))
                    )
                }
            }
        }
    }
}

@Composable
private fun ShieldCoreRingsCanvas(
    isVpnRunning: Boolean,
    coreAccent: Color,
    modifier: Modifier = Modifier
) {
    val pulseScale = if (isVpnRunning) {
        val pulseTransition = rememberInfiniteTransition(label = "shieldPulse")
        val animated by pulseTransition.animateFloat(
            initialValue = 0.88f,
            targetValue = 1.12f,
            animationSpec = infiniteRepeatable(
                animation = tween(1600, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "pulseScale"
        )
        animated
    } else {
        1f
    }

    Canvas(modifier = modifier) {
        val center = Offset(size.width / 2f, size.height / 2f)
        val baseR = size.minDimension * 0.38f
        if (isVpnRunning) {
            drawCircle(
                color = coreAccent.copy(alpha = 0.14f),
                radius = baseR * pulseScale * 1.18f,
                center = center
            )
            drawCircle(
                color = coreAccent.copy(alpha = 0.35f),
                radius = baseR * pulseScale,
                center = center,
                style = Stroke(width = 3f)
            )
        } else {
            drawCircle(
                color = coreAccent.copy(alpha = 0.22f),
                radius = baseR * 1.1f,
                center = center,
                style = Stroke(width = 2.5f)
            )
        }
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(
                    coreAccent.copy(alpha = 0.34f),
                    coreAccent.copy(alpha = 0.12f)
                ),
                center = center,
                radius = baseR
            ),
            radius = baseR,
            center = center
        )
        drawCircle(
            color = coreAccent,
            radius = baseR,
            center = center,
            style = Stroke(width = 4f)
        )
    }
}

@Composable
private fun TacticalProfileStripCard(
    activeProfile: TacticalProfile,
    onApplyProfile: (TacticalProfile) -> Unit
) {
    val tactical = LocalTacticalColors.current
    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "1-TAP TACTICAL PROFILES",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = activeProfile.title,
                    style = MaterialTheme.typography.labelSmall,
                    color = tactical.safe
                )
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                TacticalProfile.entries.forEach { profile ->
                    FilterChip(
                        selected = activeProfile == profile,
                        onClick = { onApplyProfile(profile) },
                        label = { Text(profile.title, style = MaterialTheme.typography.labelMedium) },
                        modifier = Modifier.testTag("profile_${profile.name.lowercase()}")
                    )
                }
            }
            Text(
                text = activeProfile.subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun TopDataTalkersCard(
    apps: List<AppRuleEntity>,
    onOpenApps: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .clickable(onClick = onOpenApps)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "TOP DATA CONSUMERS (LIVE UID STATS)",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "Manage",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
            apps.forEach { app ->
                val totalBytes = app.bytesRx + app.bytesTx
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    AppIconBadge(packageName = app.packageName, isSystem = app.isSystemApp)
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = app.appName,
                            style = MaterialTheme.typography.titleSmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "RX ${formatBytes(app.bytesRx)} · TX ${formatBytes(app.bytesTx)}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Text(
                        text = formatBytes(totalBytes),
                        style = MonoTelemetryStyle,
                        color = if (app.isAnyNetworkBlocked) tactical.threat else MaterialTheme.colorScheme.primary
                    )
                }
            }
        }
    }
}

@Composable
private fun StatusMiniChip(text: String, accent: Color) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = accent.copy(alpha = 0.12f),
        border = BorderStroke(0.5.dp, accent.copy(alpha = 0.35f))
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = accent,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun QuickDefensePill(
    title: String,
    stateBadge: String,
    actionHint: String,
    icon: ImageVector,
    isSecured: Boolean,
    securedColor: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val interactionSource = remember { MutableInteractionSource() }
    val isHovered by interactionSource.collectIsHoveredAsState()
    val tooltipState = rememberTooltipState()
    val accent = if (isSecured) securedColor else tactical.warning
    val bg = if (isSecured) securedColor.copy(alpha = if (isHovered) 0.26f else 0.16f)
    else MaterialTheme.colorScheme.surface
    val border = if (isHovered) accent else if (isSecured) securedColor.copy(alpha = 0.65f) else tactical.cardBorder
    val fullHint = "$title is $stateBadge — $actionHint"

    TooltipBox(
        positionProvider = TooltipDefaults.rememberPlainTooltipPositionProvider(),
        tooltip = {
            PlainTooltip(
                containerColor = MaterialTheme.colorScheme.inverseSurface,
                contentColor = MaterialTheme.colorScheme.inverseOnSurface
            ) {
                Text(fullHint, style = MaterialTheme.typography.labelSmall)
            }
        },
        state = tooltipState
    ) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = bg,
            border = BorderStroke(if (isHovered) 1.5.dp else 1.dp, border),
            modifier = modifier
                .heightIn(min = 96.dp)
                .clip(RoundedCornerShape(16.dp))
                .hoverable(interactionSource)
                .clickable(
                    interactionSource = interactionSource,
                    indication = androidx.compose.material3.ripple(),
                    onClick = onClick
                )
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = fullHint,
                        tint = accent,
                        modifier = Modifier.size(18.dp)
                    )
                    TagBadge(
                        text = stateBadge,
                        color = accent
                    )
                }
                Column {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = actionHint,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (isHovered) accent else MaterialTheme.colorScheme.onSurfaceVariant,
                        fontWeight = if (isHovered) FontWeight.Bold else FontWeight.Normal,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun LiveTelemetryWaveformCard(
    isVpnRunning: Boolean,
    points: List<ThroughputPoint>,
    currentPps: Int,
    dnsTelemetry: DnsEngineTelemetry,
    engineTitle: String,
    postureTitle: String
) {
    val tactical = LocalTacticalColors.current
    val lineColor = MaterialTheme.colorScheme.primary
    val blockedColor = tactical.threat
    val latestKbps = points.lastOrNull()?.allowedKbps ?: 0f

    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        text = "LIVE PACKET TELEMETRY",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = "$engineTitle · $postureTitle",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Text(
                    text = "%.1f KB/s".format(latestKbps),
                    style = MonoTelemetryStyle,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }

            Spacer(Modifier.height(12.dp))

            val strokePath = remember { Path() }
            val fillPath = remember { Path() }

            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(68.dp)
            ) {
                val gridColor = lineColor.copy(alpha = 0.10f)
                for (i in 1..3) {
                    val y = size.height * (i / 4f)
                    drawLine(gridColor, Offset(0f, y), Offset(size.width, y), strokeWidth = 1f)
                }

                if (points.size >= 2) {
                    val maxKbps = (points.maxOfOrNull { it.allowedKbps } ?: 10f).coerceAtLeast(10f)
                    val stepX = size.width / (points.size - 1).coerceAtLeast(1)
                    strokePath.reset()
                    fillPath.reset()
                    points.forEachIndexed { idx, pt ->
                        val x = idx * stepX
                        val normY = (pt.allowedKbps / maxKbps).coerceIn(0f, 1f)
                        val y = size.height - (normY * size.height * 0.85f) - 4f
                        if (idx == 0) {
                            strokePath.moveTo(x, y)
                            fillPath.moveTo(x, size.height)
                            fillPath.lineTo(x, y)
                        } else {
                            strokePath.lineTo(x, y)
                            fillPath.lineTo(x, y)
                        }
                        if (pt.blockedCount > 0) {
                            drawCircle(
                                color = blockedColor,
                                radius = 4f,
                                center = Offset(x, y)
                            )
                        }
                    }
                    fillPath.lineTo(size.width, size.height)
                    fillPath.close()
                    drawPath(
                        path = fillPath,
                        brush = Brush.verticalGradient(
                            listOf(lineColor.copy(alpha = 0.28f), Color.Transparent)
                        )
                    )
                    drawPath(
                        path = strokePath,
                        color = lineColor,
                        style = Stroke(width = 3f, cap = StrokeCap.Round)
                    )
                } else {
                    val midY = size.height * 0.65f
                    drawLine(
                        color = lineColor.copy(alpha = if (isVpnRunning) 0.55f else 0.25f),
                        start = Offset(0f, midY),
                        end = Offset(size.width, midY),
                        strokeWidth = 2.5f
                    )
                }
            }

            Spacer(Modifier.height(10.dp))

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                StatusMiniChip(
                    text = "DNS Cache ${dnsTelemetry.cacheHitPercent}% (${dnsTelemetry.cacheHits}/${dnsTelemetry.totalQueries})",
                    accent = tactical.safe
                )
                StatusMiniChip(
                    text = if (dnsTelemetry.lastLatencyMs > 0L) "DoH RTT ${dnsTelemetry.lastLatencyMs}ms" else "DoH RTT --",
                    accent = MaterialTheme.colorScheme.primary
                )
                if (dnsTelemetry.dohFailovers > 0) {
                    StatusMiniChip(
                        text = "DoH Failover ${dnsTelemetry.dohFailovers}",
                        accent = tactical.warning
                    )
                }
                if (dnsTelemetry.dnsTunnelsFlagged > 0) {
                    StatusMiniChip(
                        text = "DNS Tunnels ${dnsTelemetry.dnsTunnelsFlagged}",
                        accent = tactical.threat
                    )
                }
            }
        }
    }
}

@Composable
private fun MetricTileCard(
    label: String,
    value: String,
    detail: String,
    accent: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, LocalTacticalColors.current.cardBorder),
        modifier = modifier
            .clip(RoundedCornerShape(18.dp))
            .clickable(onClick = onClick)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = accent,
                maxLines = 1
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = value,
                style = MonoMetricLargeStyle,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = detail,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun SystemReadinessCard(
    hasPhonePerm: Boolean,
    hasNotifPerm: Boolean,
    hasUsageAccess: Boolean,
    isBatteryUnrestricted: Boolean,
    isKernelLockdown: Boolean,
    isAlwaysOn: Boolean,
    autoStartBoot: Boolean,
    onRequestPhonePermission: () -> Unit,
    onRequestNotificationPermission: () -> Unit,
    onOpenUsageAccess: () -> Unit,
    onOpenAlwaysOnVpn: () -> Unit,
    onOpenBatteryOptimization: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = "SYSTEM READINESS & ANTI-KILL SENSORS",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary
            )
            ReadinessRow(
                icon = Icons.Filled.VpnKey,
                title = "Kernel Zero-Leak Lock (Always-On VPN)",
                status = when {
                    isKernelLockdown -> "0 ys Locked"
                    isAlwaysOn -> "Enable Block-No-VPN"
                    autoStartBoot -> "Configure"
                    else -> "Off"
                },
                isReady = isKernelLockdown,
                onClick = onOpenAlwaysOnVpn
            )
            ReadinessRow(
                icon = Icons.Filled.BatteryChargingFull,
                title = "Anti-Kill Battery Unrestricted Mode",
                status = if (isBatteryUnrestricted) "Unrestricted" else "Tap to Exempt",
                isReady = isBatteryUnrestricted,
                onClick = onOpenBatteryOptimization
            )
            ReadinessRow(
                icon = Icons.Outlined.PhoneAndroid,
                title = "Dual-SIM & 2G/3G/4G/5G Sensor",
                status = if (hasPhonePerm) "Active" else "Tap to grant",
                isReady = hasPhonePerm,
                onClick = onRequestPhonePermission
            )
            ReadinessRow(
                icon = Icons.Outlined.Visibility,
                title = "Foreground vs Background Tracker",
                status = if (hasUsageAccess) "Usage Access Active" else "Enable Access",
                isReady = hasUsageAccess,
                onClick = onOpenUsageAccess
            )
            ReadinessRow(
                icon = Icons.Outlined.NotificationsActive,
                title = "Interactive Alerts & Status Bar",
                status = if (hasNotifPerm) "Active" else "Tap to grant",
                isReady = hasNotifPerm,
                onClick = onRequestNotificationPermission
            )
        }
    }
}

@Composable
private fun ReadinessRow(
    icon: ImageVector,
    title: String,
    status: String,
    isReady: Boolean,
    onClick: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp, horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = icon,
            contentDescription = title,
            tint = if (isReady) tactical.safe else tactical.warning,
            modifier = Modifier.size(20.dp)
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f)
        )
        FilledTonalButton(
            onClick = onClick,
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
            modifier = Modifier.height(34.dp)
        ) {
            Text(
                text = status,
                style = MaterialTheme.typography.labelSmall,
                color = if (isReady) tactical.safe else MaterialTheme.colorScheme.primary
            )
        }
    }
}
