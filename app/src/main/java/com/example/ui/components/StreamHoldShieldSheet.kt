package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.model.FirewallPreferences
import com.example.ui.theme.LocalTacticalColors
import com.example.vpn.StreamHoldCheckStatus
import com.example.vpn.StreamHoldWatchdogEngine
import com.example.vpn.StreamHoldWatchdogReport
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun StreamHoldShieldSheet(
    prefs: FirewallPreferences,
    isVpnRunning: Boolean,
    report: StreamHoldWatchdogReport?,
    onToggleStreamHoldShield: (Boolean) -> Unit,
    onUpdatePrefs: ((FirewallPreferences) -> FirewallPreferences) -> Unit,
    onRunWatchdogScanAndSeal: () -> Unit,
    onResetStreamHold: () -> Unit,
    onDismiss: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val lastScanText = if (prefs.streamHoldLastWatchdogScanMs > 0L) {
        SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(prefs.streamHoldLastWatchdogScanMs))
    } else {
        "Not run yet"
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .testTag("streamhold_shield_sheet"),
            contentPadding = PaddingValues(horizontal = 18.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Header
            item {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = (if (prefs.streamHoldShieldModeEnabled) tactical.safe else MaterialTheme.colorScheme.primary)
                            .copy(alpha = 0.14f)
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Shield,
                            contentDescription = null,
                            tint = if (prefs.streamHoldShieldModeEnabled) tactical.safe else MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(10.dp).size(24.dp)
                        )
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "StreamHold 24x7 Shield",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = if (prefs.streamHoldShieldModeEnabled) {
                                "Watchdog active · Last scan $lastScanText"
                            } else {
                                "Nonstop scan, anti-cut, anti-mining, anti-FTP & zero-log"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = prefs.streamHoldShieldModeEnabled,
                        onCheckedChange = onToggleStreamHoldShield,
                        modifier = Modifier.testTag("streamhold_master_switch")
                    )
                }
            }

            // Assigned Most Secure VPN Profile Card
            item {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                    border = BorderStroke(1.dp, tactical.cardBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Lock,
                                contentDescription = null,
                                tint = if (isVpnRunning) tactical.safe else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                text = "Auto-Assigned VPN / DoH Profile",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                        Text(
                            text = StreamHoldWatchdogEngine.ASSIGNED_VPN_PROFILE_LABEL,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = if (isVpnRunning) {
                                "Live VPN tunnel is ON and enforcing all StreamHold guards."
                            } else {
                                "Profile is pre-sealed. Use the Home human-only VPN slider to turn the live tunnel ON."
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = if (isVpnRunning) tactical.safe else tactical.warning
                        )
                    }
                }
            }

            // Action Buttons
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = onRunWatchdogScanAndSeal,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .testTag("streamhold_scan_seal_button")
                    ) {
                        Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Scan & Seal Now")
                    }
                    OutlinedButton(
                        onClick = onResetStreamHold,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("streamhold_reset_button")
                    ) {
                        Icon(Icons.Filled.RestartAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Reset")
                    }
                }
            }

            // Individual Module Switches
            item {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, tactical.cardBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                        Text(
                            text = "StreamHold Protection Controls",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(bottom = 6.dp)
                        )
                        StreamHoldToggleLine(
                            title = "24x7 Auto Watchdog",
                            subtitle = "Continuously scans & seals drifted protections",
                            checked = prefs.streamHoldWatchdogEnabled,
                            testTag = "streamhold_toggle_watchdog",
                            onCheckedChange = { onUpdatePrefs { p -> p.copy(streamHoldWatchdogEnabled = it) } }
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        StreamHoldToggleLine(
                            title = "Insecure Port & Connection Block",
                            subtitle = "Blocks HTTP 80, DoT 853, Telnet, SMB, RDP, DB & cleartext ports",
                            checked = prefs.streamHoldInsecurePortBlock,
                            testTag = "streamhold_toggle_insecure_ports",
                            onCheckedChange = { onUpdatePrefs { p -> p.copy(streamHoldInsecurePortBlock = it) } }
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        StreamHoldToggleLine(
                            title = "Anti-Mining & Stratum Block",
                            subtitle = "Blocks cryptomining pools & ports (3333, 4444, 5555, 7777, 14444)",
                            checked = prefs.streamHoldAntiMiningEnabled,
                            testTag = "streamhold_toggle_mining",
                            onCheckedChange = { onUpdatePrefs { p -> p.copy(streamHoldAntiMiningEnabled = it) } }
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        StreamHoldToggleLine(
                            title = "Anti-FTP Hack",
                            subtitle = "Blocks plaintext FTP/TFTP ports (20, 21, 69) & ftp.* hosts",
                            checked = prefs.streamHoldAntiFtpHackEnabled,
                            testTag = "streamhold_toggle_ftp",
                            onCheckedChange = { onUpdatePrefs { p -> p.copy(streamHoldAntiFtpHackEnabled = it) } }
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        StreamHoldToggleLine(
                            title = "Popup & Overlay Blocker",
                            subtitle = "Blocks interstitials, popunders & in-app prompt SDKs",
                            checked = prefs.streamHoldAntiPopupEnabled,
                            testTag = "streamhold_toggle_popup",
                            onCheckedChange = { onUpdatePrefs { p -> p.copy(streamHoldAntiPopupEnabled = it) } }
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        StreamHoldToggleLine(
                            title = "Anti-API-Disconnect & Anti-Cut",
                            subtitle = "Blocks server-cut & pin-lock triggers while holding stream media",
                            checked = prefs.streamHoldAntiApiDisconnectEnabled,
                            testTag = "streamhold_toggle_api_cut",
                            onCheckedChange = { onUpdatePrefs { p -> p.copy(streamHoldAntiApiDisconnectEnabled = it) } }
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        StreamHoldToggleLine(
                            title = "SSD Write Prevention (Zero-Log)",
                            subtitle = "Stops app log, PCAP & temp disk writes (non-root app scope)",
                            checked = prefs.streamHoldSsdWriteGuardEnabled,
                            testTag = "streamhold_toggle_ssd_guard",
                            onCheckedChange = { onUpdatePrefs { p -> p.copy(streamHoldSsdWriteGuardEnabled = it) } }
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        StreamHoldToggleLine(
                            title = "Anti-Network-Disconnect Monitor",
                            subtitle = "Tracks active link drops & Evil-Twin Wi-Fi risk",
                            checked = prefs.streamHoldAntiNetworkDropEnabled,
                            testTag = "streamhold_toggle_net_drop",
                            onCheckedChange = { onUpdatePrefs { p -> p.copy(streamHoldAntiNetworkDropEnabled = it) } }
                        )
                    }
                }
            }

            // Watchdog Checklist
            if (report != null) {
                item {
                    Text(
                        text = "Watchdog Checklist (${report.summary})",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                }
                items(report.items, key = { it.id }) { check ->
                    val tint = when (check.status) {
                        StreamHoldCheckStatus.PASS -> tactical.safe
                        StreamHoldCheckStatus.SEALED -> MaterialTheme.colorScheme.primary
                        StreamHoldCheckStatus.NEEDS_USER -> tactical.warning
                    }
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                imageVector = if (check.status == StreamHoldCheckStatus.NEEDS_USER) {
                                    Icons.Filled.Warning
                                } else {
                                    Icons.Filled.CheckCircle
                                },
                                contentDescription = check.status.label,
                                tint = tint,
                                modifier = Modifier.size(18.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = check.title,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = check.detail,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Text(
                                text = check.status.label,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = tint
                            )
                        }
                    }
                }
            }

            item {
                Text(
                    text = "Note: On non-root Android, SSD Write Prevention stops Net FVP Super's own logs, PCAP capture, and cache writes—Android prevents apps from write-locking other apps' storage. The human-only VPN slider remains strictly under your control.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

@Composable
private fun StreamHoldToggleLine(
    title: String,
    subtitle: String,
    checked: Boolean,
    testTag: String,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelSmall,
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
