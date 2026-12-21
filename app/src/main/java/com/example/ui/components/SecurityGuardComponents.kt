package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.LiveTv
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Payment
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.AppRuleEntity
import com.example.data.model.AutoIntelligentMode
import com.example.data.model.DeviceRootMode
import com.example.data.model.FirewallPreferences
import com.example.data.model.SecurityRiskSeverity
import com.example.data.model.SecurityRiskWarning
import com.example.data.model.TotalAuditReport
import com.example.ui.theme.LocalTacticalColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Calm, flat, zero-glow alert strip displayed immediately when a user turns OFF a protective switch,
 * explaining what could go wrong, what to do, and offering a 1-tap Fix Now button.
 */
@Composable
fun SmartSecurityWeaknessBanner(
    warning: SecurityRiskWarning,
    onFixNow: () -> Unit,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier
) {
    val tactical = LocalTacticalColors.current
    val accent = when (warning.severity) {
        SecurityRiskSeverity.HIGH -> tactical.threat
        SecurityRiskSeverity.MEDIUM -> tactical.warning
        SecurityRiskSeverity.LOW -> MaterialTheme.colorScheme.primary
    }

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 6.dp)
            .testTag("smart_security_warning_banner")
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(28.dp)
                        .clip(CircleShape)
                        .background(accent.copy(alpha = 0.14f))
                ) {
                    Icon(
                        imageVector = Icons.Filled.Warning,
                        contentDescription = warning.severity.label,
                        tint = accent,
                        modifier = Modifier.size(16.dp)
                    )
                }
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "${warning.severity.label} · ${warning.title}",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
                IconButton(onClick = onDismiss) {
                    Icon(
                        imageVector = Icons.Filled.Close,
                        contentDescription = "Dismiss warning",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Risk: ${warning.whatCouldGoWrong}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = "Advice: ${warning.whatToDo}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(
                    onClick = onDismiss,
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    Text("Keep Off")
                }
                Spacer(Modifier.width(8.dp))
                Button(
                    onClick = onFixNow,
                    colors = ButtonDefaults.buttonColors(containerColor = tactical.safe, contentColor = Color.White),
                    modifier = Modifier
                        .heightIn(min = 48.dp)
                        .testTag("smart_warning_fix_button")
                ) {
                    Text("Turn Back On (Safe)")
                }
            }
        }
    }
}

/**
 * Ultra-calm, minimal, zero-glow SIMPLE MODE Home Screen for novices.
 * Completely separates beginner UX from Pro Mode engineering density.
 */
@Composable
fun SimpleHomeView(
    isVpnRunning: Boolean,
    prefs: FirewallPreferences,
    blockedTotal: Int,
    adsBlocked: Int,
    blockedAppsCount: Int,
    totalAppsCount: Int,
    auditScore: Int,
    warnings: List<SecurityRiskWarning>,
    isSuDetected: Boolean,
    onToggleShield: () -> Unit,
    onApplySimplePreset: (String) -> Unit,
    onSwitchRootMode: (DeviceRootMode) -> Unit,
    onSwitchToProMode: () -> Unit,
    onSaveMySettings: () -> Unit,
    onRestoreBaseDefaults: () -> Unit,
    onBackToMySettings: () -> Unit,
    onFixWarning: (SecurityRiskWarning) -> Unit,
    onOpenApps: () -> Unit,
    onOpenAudit: () -> Unit,
    modeBadgeLabel: String = if (isSuDetected) "ROOTED MODE" else "NON-ROOTED MODE",
    wifiSummary: String = ""
) {
    val tactical = LocalTacticalColors.current
    val statusColor = if (isVpnRunning) tactical.safe else tactical.warning

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("simple_home_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Calm Main Protection Card
        item {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, tactical.cardBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Box(
                        contentAlignment = Alignment.Center,
                        modifier = Modifier
                            .size(64.dp)
                            .clip(CircleShape)
                            .background(statusColor.copy(alpha = 0.14f))
                    ) {
                        Icon(
                            imageVector = if (isVpnRunning) Icons.Filled.Shield else Icons.Filled.Warning,
                            contentDescription = if (isVpnRunning) "Protection is ON" else "Protection is paused",
                            tint = statusColor,
                            modifier = Modifier.size(32.dp)
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = if (isVpnRunning) "You are Protected" else "Protection is Paused",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = if (isVpnRunning) {
                            "Simple Mode is running quietly. Ads & trackers are filtered automatically."
                        } else {
                            "Tap Turn On below to start blocking ads, trackers, and unsafe connections."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(8.dp))
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f),
                        border = BorderStroke(1.dp, tactical.cardBorder),
                        modifier = Modifier.testTag("simple_home_mode_badge")
                    ) {
                        Text(
                            text = if (wifiSummary.isNotBlank()) "$modeBadgeLabel · $wifiSummary" else modeBadgeLabel,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                        )
                    }
                    Spacer(Modifier.height(14.dp))
                    Button(
                        onClick = onToggleShield,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isVpnRunning) MaterialTheme.colorScheme.surfaceVariant else tactical.safe,
                            contentColor = if (isVpnRunning) MaterialTheme.colorScheme.onSurface else Color.White
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 52.dp)
                            .testTag("simple_power_button")
                    ) {
                        Icon(Icons.Filled.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(if (isVpnRunning) "Pause Protection" else "Turn Protection ON", fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        // 2. Simple 3-Number Summary
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                SimpleMetricTile("Blocked", blockedTotal.toString(), tactical.safe, Modifier.weight(1f))
                SimpleMetricTile("Ads Stopped", adsBlocked.toString(), MaterialTheme.colorScheme.primary, Modifier.weight(1f))
                SimpleMetricTile(
                    "Audit",
                    "$auditScore/100",
                    if (auditScore >= 85) tactical.safe else tactical.warning,
                    Modifier.weight(1f).clickable(onClick = onOpenAudit)
                )
            }
        }

        // 3. One-Tap Protection Style (Plain English)
        item {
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
                    Text(
                        text = "Choose Protection Level",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    SimplePresetRow(
                        title = "Balanced (Recommended)",
                        subtitle = "Blocks ads & trackers while keeping all your normal apps working",
                        selected = !prefs.isLockdownMode && prefs.autoIntelligentMode != AutoIntelligentMode.APEX_ZERO_TRUST_STREAM && !prefs.paymentShieldMode,
                        onClick = { onApplySimplePreset("BALANCED") }
                    )
                    SimplePresetRow(
                        title = "Livestream Safe",
                        subtitle = "Keeps live videos playing while blocking side-channel kick/lock signals",
                        selected = prefs.autoIntelligentMode == AutoIntelligentMode.APEX_ZERO_TRUST_STREAM,
                        onClick = { onApplySimplePreset("LIVESTREAM") }
                    )
                    SimplePresetRow(
                        title = "Safe Payments",
                        subtitle = "Extra protection when using banking, UPI, or shopping apps",
                        selected = prefs.paymentShieldMode,
                        onClick = { onApplySimplePreset("PAYMENT") }
                    )
                }
            }
        }

        // 4. Smart Background Security Advice (only when something is OFF)
        if (warnings.isNotEmpty()) {
            item {
                val top = warnings.first()
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, tactical.cardBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Filled.Warning,
                                contentDescription = null,
                                tint = tactical.warning,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "${warnings.size} Safety Suggestion(s)",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                        Text(
                            text = "${top.title} — ${top.whatToDo}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = { onFixWarning(top) },
                                colors = ButtonDefaults.buttonColors(containerColor = tactical.safe, contentColor = Color.White),
                                modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                            ) {
                                Text("Fix Now")
                            }
                            OutlinedButton(
                                onClick = onOpenAudit,
                                modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                            ) {
                                Text("See All (${warnings.size})")
                            }
                        }
                    }
                }
            }
        }

        // 5. One-Button Device Mode (Non-Root vs Root)
        item {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, tactical.cardBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Device Setup (1-Tap)",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = if (isSuDetected) "Root detected. Choose Non-Root (VPN) or Rooted (Hybrid)."
                        else "Normal phone detected (no root). Non-Root VPN is safest.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    MinimalModeSwitch(
                        isRightSelected = prefs.deviceRootMode == DeviceRootMode.ROOT_HYBRID,
                        leftLabel = "Non-Root (VPN)",
                        rightLabel = "Rooted (Hybrid)",
                        onSelectRight = { isRoot ->
                            onSwitchRootMode(if (isRoot) DeviceRootMode.ROOT_HYBRID else DeviceRootMode.NON_ROOT_VPN)
                        }
                    )
                }
            }
        }

        // 6. One-Click Save / Total Reset / Back to My Settings
        item {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, tactical.cardBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Quick Reset & Restore",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Passwords, Secure Notes, and Vault Lock are never erased by reset.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilledTonalButton(
                            onClick = onSaveMySettings,
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("simple_save_settings_button")
                        ) {
                            Icon(Icons.Filled.Save, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Save")
                        }
                        OutlinedButton(
                            onClick = onRestoreBaseDefaults,
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("simple_reset_defaults_button")
                        ) {
                            Icon(Icons.Filled.RestartAlt, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Reset")
                        }
                    }
                    OutlinedButton(
                        onClick = onBackToMySettings,
                        enabled = prefs.hasSavedUserSnapshot,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("simple_back_to_user_settings_button")
                    ) {
                        Icon(Icons.Filled.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            if (prefs.hasSavedUserSnapshot) "Back to My Saved Settings (1-Click)"
                            else "Back to My Settings (Save or Reset first)"
                        )
                    }
                }
            }
        }

        // 7. Quick Links: Apps & Switch to Pro Mode
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilledTonalButton(
                    onClick = onOpenApps,
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                ) {
                    Text("Apps ($blockedAppsCount/$totalAppsCount blk)")
                }
                OutlinedButton(
                    onClick = onSwitchToProMode,
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("switch_to_pro_mode_button")
                ) {
                    Text("Switch to Pro")
                }
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun SimpleMetricTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    val tactical = LocalTacticalColors.current
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(value, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, color = accent)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun SimplePresetRow(
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
        border = BorderStroke(1.dp, if (selected) MaterialTheme.colorScheme.primary else tactical.cardBorder),
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Medium)
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (selected) {
                Icon(Icons.Filled.CheckCircle, contentDescription = "Selected", tint = MaterialTheme.colorScheme.primary)
            }
        }
    }
}

/**
 * Minimal, spacious, zero-glow SIMPLE MODE row for the Apps screen.
 * Shows crystal-clear Internet switch, Ads/Trackers switch, and separate Anti-Kick / Anti-Block
 * buttons for livestream apps (honestly noting side-channel DNS/SNI scope inside details).
 */
@Composable
fun SimpleAppRowCard(
    rule: AppRuleEntity,
    onToggleInternet: () -> Unit,
    onToggleAdsTrackers: () -> Unit,
    onToggleAntiKick: () -> Unit,
    onToggleAntiBlock: () -> Unit,
    onOpenDetails: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val context = LocalContext.current
    val appIcon by produceState<android.graphics.Bitmap?>(initialValue = null, rule.packageName) {
        value = withContext(Dispatchers.IO) { AppIconCache.loadIcon(context, rule.packageName) }
    }
    val isInternetOpen = rule.allowWifi || rule.allowSim1 || rule.allowSim2
    val areAdsBlocked = !rule.allowAdsOverride && rule.blockBackgroundTrackers

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onOpenDetails)
            .testTag("simple_app_card_${rule.packageName}")
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(40.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                ) {
                    val bmp = appIcon
                    if (bmp != null) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = rule.appName,
                            modifier = Modifier.size(32.dp)
                        )
                    } else {
                        Icon(
                            imageVector = Icons.Filled.Android,
                            contentDescription = rule.appName,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                }
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = rule.appName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = if (isInternetOpen) "Internet ON" else "Internet BLOCKED",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (isInternetOpen) tactical.safe else tactical.threat,
                            fontWeight = FontWeight.Medium
                        )
                        if (rule.isLivestreamSafe) {
                            Icon(Icons.Filled.LiveTv, contentDescription = "Livestream app", tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(13.dp))
                        }
                        if (rule.isPaymentApp) {
                            Icon(Icons.Filled.Payment, contentDescription = "Payment app", tint = tactical.safe, modifier = Modifier.size(13.dp))
                        }
                        if (rule.isAppLocked) {
                            Icon(Icons.Filled.Lock, contentDescription = "App locked", tint = tactical.warning, modifier = Modifier.size(13.dp))
                        }
                    }
                }
                TextButton(
                    onClick = onOpenDetails,
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    Text("More")
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                SimpleToggleButton(
                    label = if (isInternetOpen) "Internet: ON" else "Internet: OFF",
                    isSafe = isInternetOpen,
                    hint = if (isInternetOpen) "Tap to block app" else "Tap to allow app",
                    onClick = onToggleInternet,
                    modifier = Modifier.weight(1f)
                )
                SimpleToggleButton(
                    label = if (areAdsBlocked) "Trackers: BLK" else "Trackers: ON",
                    isSafe = areAdsBlocked,
                    hint = if (areAdsBlocked) "Safe · Tap to open" else "Open · Tap to block",
                    onClick = onToggleAdsTrackers,
                    modifier = Modifier.weight(1f)
                )
            }

            if (rule.isLivestreamSafe || rule.antiKickEnabled || rule.antiBlockEnabled || rule.streamHoldEnabled) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    SimpleToggleButton(
                        label = if (rule.antiKickEnabled) "Anti-Kick: ON" else "Anti-Kick: OFF",
                        isSafe = rule.antiKickEnabled,
                        hint = "Side-channel kick filter",
                        onClick = onToggleAntiKick,
                        modifier = Modifier.weight(1f)
                    )
                    SimpleToggleButton(
                        label = if (rule.antiBlockEnabled) "Anti-Block: ON" else "Anti-Block: OFF",
                        isSafe = rule.antiBlockEnabled,
                        hint = "Side-channel lock filter",
                        onClick = onToggleAntiBlock,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }
    }
}

@Composable
private fun SimpleToggleButton(
    label: String,
    isSafe: Boolean,
    hint: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val tactical = LocalTacticalColors.current
    val accent = if (isSafe) tactical.safe else tactical.warning
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = accent.copy(alpha = 0.12f),
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = modifier
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.Center
        ) {
            Text(label, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = accent, maxLines = 1)
            Text(hint, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
        }
    }
}

/**
 * Unbiased 0-100 Total Audit Scorecard with competitor comparisons and honest OS limitations.
 */
@Composable
fun UnbiasedAuditScorecardSection(
    report: TotalAuditReport,
    modifier: Modifier = Modifier
) {
    val tactical = LocalTacticalColors.current
    val scoreColor = when {
        report.totalScore >= 88 -> tactical.safe
        report.totalScore >= 75 -> tactical.warning
        else -> tactical.threat
    }
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = modifier.fillMaxWidth().testTag("unbiased_audit_scorecard")
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = scoreColor, modifier = Modifier.size(22.dp))
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text("Unbiased Security Audit", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text(report.gradeLabel, style = MaterialTheme.typography.bodySmall, color = scoreColor)
                }
                Text(
                    text = "${report.totalScore}/100",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                    color = scoreColor
                )
            }
            HorizontalDivider(color = tactical.cardBorder)
            report.categories.forEach { cat ->
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(cat.name, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Medium)
                        Text("${cat.score}/${cat.maxScore}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    LinearProgressIndicator(
                        progress = { cat.score.toFloat() / cat.maxScore.coerceAtLeast(1).toFloat() },
                        color = if (cat.score >= cat.maxScore * 0.85f) tactical.safe else tactical.warning,
                        trackColor = MaterialTheme.colorScheme.surfaceVariant,
                        modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(4.dp))
                    )
                    Text(cat.note, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            HorizontalDivider(color = tactical.cardBorder)
            Text("Comparison vs Similar Apps (Unbiased)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            report.comparisons.forEach { comp ->
                Column(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(comp.appName, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Medium)
                        Text("~${comp.estimatedScore}/100", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                    }
                    Text("+ ${comp.strength}", style = MaterialTheme.typography.labelSmall, color = tactical.safe)
                    Text("- ${comp.limitation}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            HorizontalDivider(color = tactical.cardBorder)
            Text("Honest Android OS Limits", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            report.osLimitations.forEach { limit ->
                Text("• $limit", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/**
 * Calm, zero-glow Self-Integrity & Defensive Overlay/Screen-Lock Hijack Scanner card.
 */
@Composable
fun SelfIntegrityAndOverlayCard(
    report: com.example.vpn.SelfIntegrityReport,
    onRefresh: () -> Unit,
    onCopyFingerprint: (String) -> Unit,
    onBlockOverlayApp: (String) -> Unit,
    onOpenOverlaySettings: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val tactical = LocalTacticalColors.current
    val scoreColor = when {
        report.selfScore >= 85 -> tactical.safe
        report.selfScore >= 65 -> tactical.warning
        else -> tactical.threat
    }
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = modifier.fillMaxWidth().testTag("self_integrity_card")
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Security, contentDescription = null, tint = scoreColor, modifier = Modifier.size(22.dp))
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text("App Self-Integrity & Overlay Shield", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text("Self-score ${report.selfScore}/100 · Checks APK, hooks, backups & overlays", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                TextButton(
                    onClick = onRefresh,
                    modifier = Modifier.heightIn(min = 48.dp).testTag("self_integrity_refresh_button")
                ) {
                    Text("Scan")
                }
            }

            if (report.apkCertSha256.isNotBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                    border = BorderStroke(1.dp, tactical.cardBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("APK Signing SHA-256", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(
                                text = report.apkCertSha256.take(35) + if (report.apkCertSha256.length > 35) "…" else "",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        TextButton(
                            onClick = { onCopyFingerprint(report.apkCertSha256) },
                            modifier = Modifier.heightIn(min = 48.dp)
                        ) {
                            Text("Copy")
                        }
                    }
                }
            }

            report.checks.forEach { check ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = if (check.isPassing) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                        contentDescription = if (check.isPassing) "Passing" else "Needs review",
                        tint = if (check.isPassing) tactical.safe else tactical.warning,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(check.label, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Medium)
                        Text(check.detail, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }

            HorizontalDivider(color = tactical.cardBorder)
            Text(
                text = "Overlay & Screen-Lock Hijack Scanner (${report.riskyOverlayApps.size})",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text = "Flags sideloaded or high-risk apps that can draw over other apps (SYSTEM_ALERT_WINDOW), alter keyguard, or pair overlays with SMS/Accessibility.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            if (report.riskyOverlayApps.isEmpty()) {
                Text(
                    text = "No sideloaded or high-risk overlay apps found.",
                    style = MaterialTheme.typography.labelMedium,
                    color = tactical.safe
                )
            } else {
                report.riskyOverlayApps.forEach { app ->
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                        border = BorderStroke(1.dp, tactical.cardBorder),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.Block, contentDescription = null, tint = tactical.warning, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(app.appName, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text(app.riskSummary, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    onClick = { onOpenOverlaySettings(app.packageName) },
                                    modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                                ) {
                                    Text("Revoke Overlay", maxLines = 1)
                                }
                                Button(
                                    onClick = { onBlockOverlayApp(app.packageName) },
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = if (app.isNetworkBlocked) tactical.safe else tactical.threat,
                                        contentColor = Color.White
                                    ),
                                    modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                                ) {
                                    Text(if (app.isNetworkBlocked) "Net Blocked" else "Block Net", maxLines = 1)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/**
 * Calm, zero-glow Wi-Fi Generation & Encryption Vulnerability Guard card.
 * Highlights 802.11a/b/g/n/ac/ax/be standard, encryption type, CVE advisories (KRACK, FragAttacks,
 * Dragonblood), captive portal exposure, and provides a 1-tap defensive hardening action.
 */
@Composable
fun WifiSecurityGuardCard(
    report: com.example.vpn.WifiSecurityReport,
    onRefresh: () -> Unit,
    onAutoHarden: () -> Unit,
    modifier: Modifier = Modifier
) {
    val tactical = LocalTacticalColors.current
    val levelColor = when (report.securityLevel) {
        com.example.vpn.WifiSecurityLevel.CRITICAL -> tactical.threat
        com.example.vpn.WifiSecurityLevel.HIGH -> tactical.threat
        com.example.vpn.WifiSecurityLevel.MEDIUM -> tactical.warning
        com.example.vpn.WifiSecurityLevel.SAFE -> tactical.safe
        com.example.vpn.WifiSecurityLevel.UNKNOWN -> MaterialTheme.colorScheme.primary
    }

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = modifier.fillMaxWidth().testTag("wifi_security_guard_card")
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Filled.Security,
                    contentDescription = "Wi-Fi Vulnerability Guard",
                    tint = levelColor,
                    modifier = Modifier.size(22.dp)
                )
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Wi-Fi Version & Security Guard",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "${report.securityLevel.label} · Safety ${report.safetyScore}/100",
                        style = MaterialTheme.typography.bodySmall,
                        color = levelColor
                    )
                }
                TextButton(
                    onClick = onRefresh,
                    modifier = Modifier.heightIn(min = 48.dp).testTag("wifi_guard_rescan_button")
                ) {
                    Text("Scan")
                }
            }

            Surface(
                shape = RoundedCornerShape(10.dp),
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                border = BorderStroke(1.dp, tactical.cardBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "Standard: ${report.standardLabel}",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        text = "Encryption: ${report.encryptionLabel}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (report.frequencyBandLabel.isNotBlank() || report.linkSpeedMbps > 0) {
                        Text(
                            text = buildString {
                                if (report.frequencyBandLabel.isNotBlank()) append(report.frequencyBandLabel)
                                if (report.linkSpeedMbps > 0) {
                                    if (isNotEmpty()) append(" · ")
                                    append("${report.linkSpeedMbps} Mbps")
                                }
                                if (report.isCaptivePortal) append(" · Captive Portal")
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Text(
                        text = report.summary,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            if (report.vulnerabilities.isNotEmpty()) {
                report.vulnerabilities.forEach { vuln ->
                    val vColor = when (vuln.severity) {
                        com.example.vpn.WifiSecurityLevel.CRITICAL,
                        com.example.vpn.WifiSecurityLevel.HIGH -> tactical.threat
                        com.example.vpn.WifiSecurityLevel.MEDIUM -> tactical.warning
                        else -> MaterialTheme.colorScheme.primary
                    }
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
                        border = BorderStroke(1.dp, tactical.cardBorder),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            Text(
                                text = "${vuln.severity.label} · ${vuln.title}",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                color = vColor
                            )
                            Text(
                                text = "Ref: ${vuln.cveOrRef}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = vuln.explanation,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "Mitigation: ${vuln.mitigation}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            Button(
                onClick = onAutoHarden,
                colors = ButtonDefaults.buttonColors(containerColor = tactical.safe, contentColor = Color.White),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .testTag("wifi_guard_harden_button")
            ) {
                Text("Auto-Harden Wi-Fi Guard (1-Tap)")
            }
        }
    }
}


