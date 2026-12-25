package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.NotificationsOff
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.model.ActiveNetworkState
import com.example.data.model.FirewallPreferences
import com.example.data.model.GlobalRulePrecedence
import com.example.data.model.NetworkOnlyMode
import com.example.data.model.ResetScope
import com.example.ui.components.HumanVpnSlider
import com.example.ui.theme.LocalTacticalColors
import com.example.vpn.TotalScanReport

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SimpleHomeScreen(
    isVpnRunning: Boolean,
    prefs: FirewallPreferences,
    activeNetwork: ActiveNetworkState,
    rootModeBadgeLabel: String,
    blockedAppsCount: Int,
    pushBlockedCount: Int,
    adsAndTrackersBlockedCount: Int,
    lockdownAllowedCount: Int,
    onHumanSlideToState: (turnOn: Boolean) -> Unit,
    onSelectNetworkMode: (NetworkOnlyMode) -> Unit,
    onSelectRulePrecedence: (GlobalRulePrecedence) -> Unit,
    onTogglePushBlocker: (Boolean) -> Unit,
    onToggleAdBlocker: (Boolean) -> Unit,
    onOpenLockdownRules: () -> Unit,
    onOpenProTools: () -> Unit,
    totalScanReport: TotalScanReport? = null,
    onOpenTotalScan: () -> Unit = {},
    onResetHomePage: () -> Unit = {},
    onToggleStreamHoldShield: (Boolean) -> Unit = {},
    onOpenStreamHoldPanel: () -> Unit = {}
) {
    val tactical = LocalTacticalColors.current
    val activeMode = prefs.effectiveNetworkOnlyMode()
    val statusColor = if (isVpnRunning) tactical.safe else MaterialTheme.colorScheme.onSurfaceVariant
    var showResetHomeDialog by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("simple_home_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Primary Firewall Power Card
        item {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(
                    width = 1.dp,
                    color = if (isVpnRunning) tactical.safe.copy(alpha = 0.5f) else tactical.cardBorder
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = statusColor.copy(alpha = 0.14f)
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.Shield,
                                    contentDescription = if (isVpnRunning) "Firewall active" else "Firewall paused",
                                    tint = statusColor,
                                    modifier = Modifier.padding(12.dp).size(26.dp)
                                )
                            }
                            Spacer(Modifier.width(12.dp))
                            Column {
                                Text(
                                    text = if (isVpnRunning) "Firewall is ON" else "Firewall is OFF",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = "$rootModeBadgeLabel · ${activeNetwork.badgeLabel}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        IconButton(
                            onClick = { showResetHomeDialog = true },
                            modifier = Modifier.testTag("home_reset_page_button")
                        ) {
                            Icon(
                                imageVector = Icons.Filled.RestartAlt,
                                contentDescription = "Reset Home Page to default",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    HumanVpnSlider(
                        isVpnRunning = isVpnRunning,
                        humanOnlyLockEnabled = prefs.humanOnlyVpnControl,
                        onHumanSlideToState = onHumanSlideToState
                    )
                }
            }
        }

        // 1b. Total Scan & Auto-Fix Card
        item {
            SimpleCard(title = "Total Scan & Auto-Fix", icon = Icons.Filled.Security) {
                Text(
                    text = totalScanReport?.summary
                        ?: "Scan firewall rules, apps, Isolation Box, Wi-Fi safety, OS permissions & VPN lock.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Button(
                    onClick = onOpenTotalScan,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("home_total_scan_button")
                ) {
                    Icon(Icons.Filled.Shield, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (totalScanReport == null) "Run Total Scan"
                        else "View Scan (${totalScanReport.score}/100 · ${totalScanReport.flaws.size} flaws)"
                    )
                }
            }
        }

        // 1c. StreamHold 24x7 Shield & Auto-Watchdog Card
        item {
            SimpleCard(title = "StreamHold 24x7 Shield", icon = Icons.Filled.Lock) {
                SimpleToggleRow(
                    title = if (prefs.streamHoldShieldModeEnabled) "StreamHold Shield ON (Watchdog Active)" else "StreamHold Shield Mode",
                    subtitle = "Anti-cut, popups, ads, FG/BG trackers, mining, FTP, insecure ports, keylogger, phishing, DDoS & zero-log",
                    checked = prefs.streamHoldShieldModeEnabled,
                    testTag = "home_streamhold_switch",
                    onCheckedChange = onToggleStreamHoldShield
                )
                OutlinedButton(
                    onClick = onOpenStreamHoldPanel,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("home_open_streamhold_button")
                ) {
                    Icon(Icons.Filled.Shield, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Open StreamHold Watchdog & VPN Profile")
                }
            }
        }

        // 2. Network Mode Selector (All, Wi-Fi Only, SIM 1, SIM 2, Mobile, Other, Lockdown)
        item {
            SimpleCard(title = "Network Mode", icon = Icons.Filled.Wifi) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    NetworkOnlyMode.entries.forEach { mode ->
                        FilterChip(
                            selected = activeMode == mode,
                            onClick = { onSelectNetworkMode(mode) },
                            label = {
                                Text(
                                    text = mode.shortLabel,
                                    style = MaterialTheme.typography.labelMedium
                                )
                            },
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("home_network_mode_${mode.name.lowercase()}")
                        )
                    }
                }
                Text(
                    text = activeMode.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (activeMode == NetworkOnlyMode.LOCKDOWN) {
                    OutlinedButton(
                        onClick = onOpenLockdownRules,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("home_manage_lockdown_button")
                    ) {
                        Icon(Icons.Filled.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Manage Lockdown Apps ($lockdownAllowedCount allowed)")
                    }
                }
            }
        }

        // 3. How Global Mode Applies to Apps (All 3 Precedence Modes)
        item {
            SimpleCard(title = "How Network Mode Applies to Apps", icon = Icons.Filled.Lock) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    GlobalRulePrecedence.entries.forEach { mode ->
                        FilterChip(
                            selected = prefs.globalRulePrecedence == mode,
                            onClick = { onSelectRulePrecedence(mode) },
                            label = {
                                Text(
                                    text = mode.shortLabel,
                                    style = MaterialTheme.typography.labelMedium
                                )
                            },
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .testTag("home_precedence_${mode.name.lowercase()}")
                        )
                    }
                }
                Text(
                    text = prefs.globalRulePrecedence.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // 4. Quick Essentials (Push Blocker & AdBlocker)
        item {
            SimpleCard(title = "Quick Protection", icon = Icons.Filled.NotificationsOff) {
                SimpleToggleRow(
                    title = "Push Messaging Blocker",
                    subtitle = "Stops push pings, MQTT ports & in-app prompts",
                    checked = prefs.blockPushGlobal,
                    testTag = "home_push_blocker_switch",
                    onCheckedChange = onTogglePushBlocker
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SimpleToggleRow(
                    title = "Ad & Tracker Blocker",
                    subtitle = "Blocks known ads and tracking domains",
                    checked = prefs.adBlockerGlobalEnabled,
                    testTag = "home_ad_blocker_switch",
                    onCheckedChange = onToggleAdBlocker
                )
            }
        }

        // 5. Quiet Activity Counters
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                QuietStatCard(
                    label = "Apps Blocked",
                    value = blockedAppsCount.toString(),
                    modifier = Modifier.weight(1f),
                    testTag = "home_stat_apps_blocked"
                )
                QuietStatCard(
                    label = "Push Blocked",
                    value = pushBlockedCount.toString(),
                    modifier = Modifier.weight(1f),
                    testTag = "home_stat_push_blocked"
                )
                QuietStatCard(
                    label = "Ads/Trackers",
                    value = adsAndTrackersBlockedCount.toString(),
                    modifier = Modifier.weight(1f),
                    testTag = "home_stat_ads_blocked"
                )
            }
        }

        // 6. Pro Tools entry button — strictly hidden when Pro Mode is OFF!
        if (!prefs.isSimpleUiMode) {
            item {
                OutlinedButton(
                    onClick = onOpenProTools,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 50.dp)
                        .testTag("home_open_pro_tools_button")
                ) {
                    Icon(Icons.Filled.Build, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Open Pro Tools (Isolation, Cleaner, AV, Vault, Audit)")
                }
            }
        }
    }

    if (showResetHomeDialog) {
        AlertDialog(
            onDismissRequest = { showResetHomeDialog = false },
            icon = { Icon(Icons.Filled.RestartAlt, contentDescription = null) },
            title = { Text("Reset ${ResetScope.PAGE_HOME.title}?") },
            text = { Text(ResetScope.PAGE_HOME.description) },
            confirmButton = {
                Button(
                    onClick = {
                        showResetHomeDialog = false
                        onResetHomePage()
                    },
                    modifier = Modifier.heightIn(min = 48.dp).testTag("home_reset_confirm_button")
                ) {
                    Text("Reset")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showResetHomeDialog = false },
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    Text("Cancel")
                }
            }
        )
    }
}

@Composable
internal fun SimpleCard(
    title: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    content: @Composable () -> Unit
) {
    val tactical = LocalTacticalColors.current
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            content()
        }
    }
}

@Composable
internal fun SimpleToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    testTag: String,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            modifier = Modifier.testTag(testTag)
        )
    }
}

@Composable
private fun QuietStatCard(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    testTag: String
) {
    val tactical = LocalTacticalColors.current
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = modifier.testTag(testTag)
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
