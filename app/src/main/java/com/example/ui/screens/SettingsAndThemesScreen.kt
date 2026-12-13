package com.example.ui.screens

import android.os.Build
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.filled.BatteryChargingFull
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.example.data.model.AppThemeOption
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.ui.components.TacticalSwitchRow
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import com.example.ui.theme.themePreviewSwatches
import com.example.vpn.AntiKillRuntimeState

@Composable
fun SettingsAndThemesScreen(
    prefs: FirewallPreferences,
    antiKillState: AntiKillRuntimeState,
    isBatteryUnrestricted: Boolean,
    onSetEngineMode: (EngineMode) -> Unit,
    onSetPosture: (FirewallPosture) -> Unit,
    onSetTheme: (AppThemeOption) -> Unit,
    onUpdatePrefs: ((FirewallPreferences) -> FirewallPreferences) -> Unit,
    onEnablePin: (String) -> Unit,
    onDisablePin: () -> Unit,
    onLockVaultNow: () -> Unit,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit,
    onOpenAlwaysOnVpn: () -> Unit,
    onOpenBatteryOptimization: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    var showPinDialog by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("settings_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Visual Theme Gallery (6 Pro Themes + Material You)
        item {
            SettingsCard(
                title = "PRO THEME GALLERY (6 THEMES)",
                icon = Icons.Filled.Palette
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    AppThemeOption.entries.forEach { option ->
                        val selected = prefs.theme == option && !prefs.dynamicMaterialYou
                        val (bgSwatch, primarySwatch, secSwatch) = themePreviewSwatches(option)
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                            else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                            border = BorderStroke(
                                1.5.dp,
                                if (selected) MaterialTheme.colorScheme.primary else tactical.cardBorder
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .clickable {
                                    onSetTheme(option)
                                }
                                .testTag("theme_option_${option.name.lowercase()}")
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Box(
                                        Modifier
                                            .size(20.dp)
                                            .clip(CircleShape)
                                            .background(bgSwatch)
                                    )
                                    Box(
                                        Modifier
                                            .size(20.dp)
                                            .clip(CircleShape)
                                            .background(primarySwatch)
                                    )
                                    Box(
                                        Modifier
                                            .size(20.dp)
                                            .clip(CircleShape)
                                            .background(secSwatch)
                                    )
                                }
                                Spacer(Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(option.displayName, style = MaterialTheme.typography.titleSmall)
                                    Text(
                                        option.subtitle,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                if (selected) {
                                    Icon(
                                        Icons.Filled.CheckCircle,
                                        contentDescription = "Active theme",
                                        tint = MaterialTheme.colorScheme.primary
                                    )
                                }
                            }
                        }
                    }

                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        Spacer(Modifier.height(4.dp))
                        TacticalSwitchRow(
                            title = "Dynamic Material You",
                            subtitle = "Adapt colors automatically from your Android wallpaper",
                            isRightSelected = prefs.dynamicMaterialYou,
                            leftLabel = "OFF",
                            rightLabel = "ON",
                            leftColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            rightColor = MaterialTheme.colorScheme.primary,
                            leftStatusHint = "Using selected Pro Theme · Click to enable Material You",
                            rightStatusHint = "Material You Active · Click to return to Pro Theme",
                            onToggle = { onUpdatePrefs { p -> p.copy(dynamicMaterialYou = it) } }
                        )
                    }
                }
            }
        }

        // 2. VPN Engine Mode Switcher
        item {
            SettingsCard(
                title = "LOCAL VPN ENGINE MODE",
                icon = Icons.Filled.Memory
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    EngineMode.entries.forEach { mode ->
                        val selected = prefs.engineMode == mode
                        SelectableOptionRow(
                            title = mode.title,
                            subtitle = mode.subtitle,
                            selected = selected,
                            onClick = { onSetEngineMode(mode) }
                        )
                    }
                }
            }
        }

        // 3. Firewall Posture Switcher
        item {
            SettingsCard(
                title = "FIREWALL POSTURE",
                icon = Icons.Filled.Security
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    FirewallPosture.entries.forEach { posture ->
                        val selected = prefs.posture == posture
                        SelectableOptionRow(
                            title = posture.title,
                            subtitle = posture.subtitle,
                            selected = selected,
                            onClick = { onSetPosture(posture) }
                        )
                    }
                }
            }
        }

        // 4. Anti-Kill, Zero-Gap Kernel Lockdown & Boot Persistence
        item {
            SettingsCard(
                title = "ANTI-KILL & ZERO-GAP KERNEL SHIELD",
                icon = Icons.Filled.GppGood
            ) {
                Text(
                    text = "Other apps cannot kill an active Android Foreground VpnService. To prevent even a single yoctosecond of packet leak if the OS or an OEM task cleaner restarts the process, arm all three hardware/OS layers below:",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                    border = BorderStroke(1.dp, tactical.cardBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        AntiKillStatusLine(
                            label = "1. Kernel Zero-Leak Lock (Always-On + Block Without VPN)",
                            status = when {
                                antiKillState.isKernelLockdownActive -> "LOCKED (0 ys leak)"
                                antiKillState.isAlwaysOnActive -> "ALWAYS-ON ONLY"
                                else -> "ENABLE IN VPN SETTINGS"
                            },
                            active = antiKillState.isKernelLockdownActive
                        )
                        AntiKillStatusLine(
                            label = "2. OEM Battery-Killer & Doze Exemption",
                            status = if (isBatteryUnrestricted) "UNRESTRICTED" else "OPTIMIZED",
                            active = isBatteryUnrestricted
                        )
                        AntiKillStatusLine(
                            label = "3. Make-Before-Break TUN + Task-Swipe & Watchdog",
                            status = "ARMED · ${antiKillState.watchdogRecoveries} recoveries",
                            active = true
                        )
                    }
                }

                Spacer(Modifier.height(4.dp))
                TacticalSwitchRow(
                    title = "Auto-Start on Boot & Reboot",
                    subtitle = "Automatically arms Net FVP Super after device boot, direct-boot unlock, or app update",
                    isRightSelected = prefs.autoStartOnBoot,
                    leftLabel = "OFF",
                    rightLabel = "ARMED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Boot Auto-Start OFF (Unprotected on reboot) · Click to arm",
                    rightStatusHint = "Boot Auto-Start ARMED (Secured) · Click to turn off",
                    onToggle = { onUpdatePrefs { p -> p.copy(autoStartOnBoot = it) } }
                )

                FilledTonalButton(
                    onClick = onOpenAlwaysOnVpn,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("open_always_on_vpn_button")
                ) {
                    Icon(Icons.Filled.VpnKey, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Enable Always-On VPN & Block Connections Without VPN")
                }

                OutlinedButton(
                    onClick = onOpenBatteryOptimization,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("open_battery_unrestricted_button")
                ) {
                    Icon(Icons.Filled.BatteryChargingFull, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (isBatteryUnrestricted) "Battery Optimization Exempted (Verified)"
                        else "Set Net FVP Super to Unrestricted Battery"
                    )
                }

                Text(
                    text = "Tip: Pull down your Android Quick Settings shade and add the 'Net FVP Shield' tile for one-tap control from anywhere.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // 4b. App Self-Hardening (Anti-Tapjacking & Screen-Capture Protection)
        item {
            SettingsCard(
                title = "APP SELF-HARDENING (ANTI-TAPJACKING & SCREEN PRIVACY)",
                icon = Icons.Filled.VerifiedUser
            ) {
                TacticalSwitchRow(
                    title = "Anti-Tapjacking Overlay Shield",
                    subtitle = "Automatically rejects taps when any malicious overlay covers Net FVP Super controls",
                    isRightSelected = prefs.antiTapjackingEnabled,
                    leftLabel = "OPEN",
                    rightLabel = "SECURED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Overlay clicks OPEN · Click SECURED to block tapjacking",
                    rightStatusHint = "Tapjacking BLOCKED (Secured) · Click OPEN to allow overlays",
                    onToggle = { onUpdatePrefs { p -> p.copy(antiTapjackingEnabled = it) } }
                )
                TacticalSwitchRow(
                    title = "Screenshot & Screen-Recorder Shield (FLAG_SECURE)",
                    subtitle = "Opt-in: blocks screenshots, screen recorders, and remote/emulator display mirroring when secured",
                    isRightSelected = prefs.screenPrivacyFlagSecure,
                    leftLabel = "OPEN",
                    rightLabel = "SECURED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Display & screenshots OPEN · Click SECURED to enable FLAG_SECURE",
                    rightStatusHint = "Screen capture BLOCKED (FLAG_SECURE) · Click OPEN to allow",
                    onToggle = { onUpdatePrefs { p -> p.copy(screenPrivacyFlagSecure = it) } }
                )
            }
        }

        // 5. PIN Vault Lock & Tamper Protection
        item {
            SettingsCard(
                title = "PIN VAULT LOCK & TAMPER PROTECTION",
                icon = Icons.Filled.Lock
            ) {
                TacticalSwitchRow(
                    title = if (prefs.pinVaultEnabled) "PIN Vault Lock Active" else "PIN Vault Lock",
                    subtitle = "Stored locally using salted SHA-256 hash. Prevents unauthorized changes to firewall rules.",
                    isRightSelected = prefs.pinVaultEnabled,
                    leftLabel = "OPEN",
                    rightLabel = "LOCKED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "App is OPEN without PIN · Click LOCKED to set PIN",
                    rightStatusHint = "PIN Vault LOCKED (Secured) · Click OPEN to disable",
                    onToggle = { enable ->
                        if (enable) showPinDialog = true else onDisablePin()
                    }
                )
                if (prefs.pinVaultEnabled) {
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { showPinDialog = true },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Change PIN")
                        }
                        Button(
                            onClick = onLockVaultNow,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Lock Now")
                        }
                    }
                }
            }
        }

        // 6. Rule Backup & Restore (SAF - Zero Storage Permissions)
        item {
            SettingsCard(
                title = "PORTABLE RULE BACKUP & RESTORE",
                icon = Icons.Filled.Backup
            ) {
                Text(
                    text = "Export or restore all per-app 13-channel rules, endpoint overrides, custom blocklists, and settings as local JSON.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onExportBackup,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("export_backup_button")
                    ) {
                        Icon(Icons.Filled.Backup, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Export JSON")
                    }
                    OutlinedButton(
                        onClick = onImportBackup,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("import_backup_button")
                    ) {
                        Icon(Icons.Filled.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Restore JSON")
                    }
                }
            }
        }

        // 7. Zero Google Dependencies Verification Card
        item {
            Surface(
                shape = RoundedCornerShape(18.dp),
                color = tactical.safe.copy(alpha = 0.10f),
                border = BorderStroke(1.dp, tactical.safe.copy(alpha = 0.35f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Filled.VerifiedUser,
                        contentDescription = "Zero Google dependencies verified",
                        tint = tactical.safe,
                        modifier = Modifier.size(28.dp)
                    )
                    Spacer(Modifier.width(12.dp))
                    Column {
                        Text(
                            text = "100% Zero Google Dependencies",
                            style = MaterialTheme.typography.titleSmall,
                            color = tactical.safe
                        )
                        Text(
                            text = "Net FVP Super uses zero Firebase, zero Google Play Services, zero analytics SDKs, and stores all rules locally on-device.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }
        }

        item { Spacer(Modifier.height(20.dp)) }
    }

    if (showPinDialog) {
        SetupPinDialog(
            onDismiss = { showPinDialog = false },
            onConfirmPin = { pin ->
                onEnablePin(pin)
                showPinDialog = false
            }
        )
    }
}

@Composable
private fun AntiKillStatusLine(
    label: String,
    status: String,
    active: Boolean
) {
    val tactical = LocalTacticalColors.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f)
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = status,
            style = MonoTelemetryStyle,
            color = if (active) tactical.safe else tactical.warning
        )
    }
}

@Composable
private fun SettingsCard(
    title: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    content: @Composable () -> Unit
) {
    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, LocalTacticalColors.current.cardBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(title, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
            }
            content()
        }
    }
}

@Composable
private fun SelectableOptionRow(
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit
) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
        else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
        border = BorderStroke(
            1.dp,
            if (selected) MaterialTheme.colorScheme.primary else LocalTacticalColors.current.cardBorder
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (selected) {
                Icon(Icons.Filled.CheckCircle, contentDescription = "Selected", tint = MaterialTheme.colorScheme.primary)
            }
        }
    }
}

@Composable
private fun SetupPinDialog(
    onDismiss: () -> Unit,
    onConfirmPin: (String) -> Unit
) {
    var pin1 by remember { mutableStateOf("") }
    var pin2 by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Configure PIN Vault Lock") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Choose a 4 to 6 digit numeric PIN to protect Net FVP Super.")
                OutlinedTextField(
                    value = pin1,
                    onValueChange = { if (it.length <= 6 && it.all(Char::isDigit)) pin1 = it },
                    label = { Text("Enter PIN (4-6 digits)") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    singleLine = true
                )
                OutlinedTextField(
                    value = pin2,
                    onValueChange = { if (it.length <= 6 && it.all(Char::isDigit)) pin2 = it },
                    label = { Text("Confirm PIN") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    singleLine = true
                )
                if (error != null) {
                    Text(error!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    when {
                        pin1.length < 4 -> error = "PIN must be at least 4 digits"
                        pin1 != pin2 -> error = "PINs do not match"
                        else -> onConfirmPin(pin1)
                    }
                }
            ) {
                Text("Save PIN")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}
