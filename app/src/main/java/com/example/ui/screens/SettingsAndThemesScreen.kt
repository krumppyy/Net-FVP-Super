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
import androidx.compose.foundation.layout.heightIn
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
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.GridOn
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.MenuBook
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.example.data.local.DualKeySettingsCrypto
import com.example.data.model.AppThemeOption
import com.example.data.model.DeviceRootMode
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.data.model.ResetScope
import com.example.ui.components.MinimalModeSwitch
import com.example.ui.components.PatternLockPad
import com.example.ui.components.TacticalSwitchRow
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import com.example.ui.theme.themePreviewSwatches
import com.example.vpn.AntiKillRuntimeState
import com.example.vpn.BiometricAuthHelper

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
    onEnablePattern: (List<Int>) -> Unit,
    onDisablePattern: () -> Unit,
    onLockVaultNow: () -> Unit,
    onOpenTutorialGuide: () -> Unit,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit,
    onExportDualKeySettings: (String, String) -> Unit = { _, _ -> },
    onRequestImportDualKeySettings: () -> Unit = {},
    onRestoreAllToBaseDefaults: () -> Unit = {},
    onOpenAlwaysOnVpn: () -> Unit,
    onOpenBatteryOptimization: () -> Unit,
    isSuDetected: Boolean = false,
    onSwitchRootMode: (DeviceRootMode) -> Unit = {},
    onCopyRootScript: () -> Unit = {},
    onSaveMySettings: () -> Unit = {},
    onBackToMySettings: () -> Unit = {},
    rootDetection: com.example.vpn.RootDetectionResult = com.example.vpn.RootDetectionResult(isRooted = isSuDetected),
    onRedetectRoot: () -> Unit = {},
    onCopyRootRollbackScript: () -> Unit = {},
    lastBackupStatus: String = "",
    onSetHumanOnlyVpnControl: (Boolean) -> Unit = {},
    onOpenTotalScan: () -> Unit = {},
    onResetScopeToDefaults: (ResetScope) -> Unit = {}
) {
    val tactical = LocalTacticalColors.current
    val context = LocalContext.current
    val biometricSupported = remember { BiometricAuthHelper.isBiometricAvailable(context) }
    var showPinDialog by remember { mutableStateOf(false) }
    var showPatternDialog by remember { mutableStateOf(false) }
    var showDualKeyExportDialog by remember { mutableStateOf(false) }
    var showRestoreDefaultsDialog by remember { mutableStateOf(false) }
    var pendingResetScope by remember { mutableStateOf<ResetScope?>(null) }

    val darkThemes = remember { AppThemeOption.entries.filter { it.isDark } }
    val lightThemes = remember { AppThemeOption.entries.filter { !it.isDark } }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("settings_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 0. PROMINENT NOVICE TUTORIAL & COMPLETE GUIDEBOOK MENU CARD
        item {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.13f),
                border = BorderStroke(1.3.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(20.dp))
                    .clickable(onClick = onOpenTutorialGuide)
                    .testTag("settings_tutorial_menu_card")
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.primary
                    ) {
                        Icon(
                            imageVector = Icons.Filled.MenuBook,
                            contentDescription = "Open Tutorial Guidebook",
                            tint = MaterialTheme.colorScheme.onPrimary,
                            modifier = Modifier.padding(12.dp).size(26.dp)
                        )
                    }
                    Spacer(Modifier.width(14.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Novice Tutorial & Complete Guidebook",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Searchable 10-chapter plain-English manual covering Isolation Box, Hold-to-Inspect buttons, Intelligent RAM/SSD Cleaner, Home Widget & all shields.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // 0.5. Pro Mode toggle (OFF = clean 5-tab firewall; ON = unlocks Pro Tools)
        item {
            SettingsCard(
                title = "PRO MODE",
                icon = Icons.Filled.VerifiedUser
            ) {
                Text(
                    text = if (prefs.isSimpleUiMode) {
                        "Off = simple 5-tab firewall. On = shows Isolation Box, Cleaner, AV, Vault, Audit Lab, Root scripts & Pro Dashboard."
                    } else {
                        "Pro Mode is ON — Isolation Box, Cleaner, AV, Vault, Audit Lab, Permissions, Uninstaller, Root scripts & Pro controls are unlocked."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                MinimalModeSwitch(
                    isRightSelected = !prefs.isSimpleUiMode,
                    leftLabel = "Simple",
                    rightLabel = "Pro Mode",
                    modifier = Modifier.testTag("settings_simple_pro_switch"),
                    onSelectRight = { isPro -> onUpdatePrefs { p -> p.copy(isSimpleUiMode = !isPro) } }
                )
            }
        }

        // 0.55. Human-Only VPN Control & Total Scan (visible in Simple & Pro modes)
        item {
            SettingsCard(
                title = "VPN CONTROL & TOTAL SCAN",
                icon = Icons.Filled.Security
            ) {
                TacticalSwitchRow(
                    title = "Human-Only VPN Control",
                    subtitle = "When ON, only sliding the VPN switch on Home can turn VPN ON or OFF. Boot rules, watchdogs, Auto-Fix, imports, and resets will never toggle it.",
                    isRightSelected = prefs.humanOnlyVpnControl,
                    leftLabel = "OFF",
                    rightLabel = "LOCKED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Auto-start & watchdog may restart VPN",
                    rightStatusHint = "Human-Only Lock ON — only your slider controls VPN",
                    onToggle = onSetHumanOnlyVpnControl
                )
                Spacer(Modifier.height(4.dp))
                Button(
                    onClick = onOpenTotalScan,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .testTag("settings_total_scan_button")
                ) {
                    Icon(Icons.Filled.GppGood, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Run Total Scan & Auto-Fix")
                }
            }
        }

        // 0.6. Device Mode (Auto-Detected Non-Root VPN vs Rooted Hybrid)
        item {
            val isRootMode = prefs.deviceRootMode == DeviceRootMode.ROOT_HYBRID
            SettingsCard(
                title = "DEVICE MODE · ${rootDetection.modeLabel}",
                icon = Icons.Filled.Security
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = (if (rootDetection.isRooted) tactical.warning else tactical.safe).copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, tactical.cardBorder),
                    modifier = Modifier.fillMaxWidth().testTag("settings_detected_root_badge")
                ) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(
                            text = "Auto-Detected: ${rootDetection.modeLabel}",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = if (rootDetection.isRooted) tactical.warning else tactical.safe
                        )
                        Text(
                            text = rootDetection.summary,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (rootDetection.detectedIndicators.isNotEmpty()) {
                            Text(
                                text = rootDetection.detectedIndicators.take(3).joinToString(" · "),
                                style = MonoTelemetryStyle,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                MinimalModeSwitch(
                    isRightSelected = isRootMode,
                    leftLabel = "Non-Root",
                    rightLabel = "Rooted",
                    modifier = Modifier.testTag("settings_root_mode_switch"),
                    onSelectRight = { selectRoot ->
                        onSwitchRootMode(if (selectRoot) DeviceRootMode.ROOT_HYBRID else DeviceRootMode.NON_ROOT_VPN)
                    }
                )
                OutlinedButton(
                    onClick = onRedetectRoot,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("redetect_root_button")
                ) {
                    Text("Re-Detect Device & Auto-Tune")
                }
                if (isRootMode && !prefs.isSimpleUiMode) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = onCopyRootScript,
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("copy_root_script_button")
                        ) {
                            Text("Copy Apply Script", maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = onCopyRootRollbackScript,
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("copy_root_rollback_button")
                        ) {
                            Text("Copy Rollback", maxLines = 1)
                        }
                    }
                }
            }
        }

        // 1. Visual Theme Gallery (10 Pro Themes: 5 Dark Ops + 5 Daylight Light Themes + Material You)
        item {
            SettingsCard(
                title = "PRO THEME GALLERY (10 THEMES · 5 DARK + 5 LIGHT)",
                icon = Icons.Filled.Palette
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "DAYLIGHT & STUDIO LIGHT THEMES (5)",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold
                    )
                    lightThemes.forEach { option ->
                        ThemeOptionRow(
                            option = option,
                            selected = prefs.theme == option && !prefs.dynamicMaterialYou,
                            onClick = { onSetTheme(option) }
                        )
                    }

                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "DARK OPS & STEALTH THEMES (5)",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.Bold
                    )
                    darkThemes.forEach { option ->
                        ThemeOptionRow(
                            option = option,
                            selected = prefs.theme == option && !prefs.dynamicMaterialYou,
                            onClick = { onSetTheme(option) }
                        )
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

        // 2. Multi-Modal Vault Security (Biometric / Fingerprint + 3x3 Pattern + PIN)
        item {
            SettingsCard(
                title = "VAULT LOCK (BIOMETRIC · 3×3 PATTERN · PIN)",
                icon = Icons.Filled.Lock
            ) {
                Text(
                    text = "Protects both Net FVP Super and all locked apps in Tools > App Lock. 5 failed attempts trigger a 30s anti-brute-force lockout.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                TacticalSwitchRow(
                    title = if (prefs.vaultPatternEnabled) "3×3 Pattern Vault Active" else "3×3 Pattern Vault Lock",
                    subtitle = "Salted SHA-256 pattern lock with haptic grid & stealth hide-line option.",
                    isRightSelected = prefs.vaultPatternEnabled,
                    leftLabel = "OFF",
                    rightLabel = "LOCKED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Pattern Lock OFF · Click LOCKED to draw pattern",
                    rightStatusHint = "Pattern Lock ACTIVE · Click OFF to disable",
                    onToggle = { enable -> if (enable) showPatternDialog = true else onDisablePattern() }
                )

                if (prefs.vaultPatternEnabled) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { showPatternDialog = true }, modifier = Modifier.weight(1f)) {
                            Icon(Icons.Filled.GridOn, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Change Pattern")
                        }
                    }
                    TacticalSwitchRow(
                        title = "Stealth Pattern Mode (Hide Trace Line)",
                        subtitle = "Stops shoulder-surfers from seeing your pattern path while drawing",
                        isRightSelected = prefs.vaultHidePatternLine,
                        leftLabel = "VISIBLE",
                        rightLabel = "STEALTH",
                        leftColor = tactical.warning,
                        rightColor = tactical.safe,
                        leftStatusHint = "Pattern line visible · Click STEALTH to hide line",
                        rightStatusHint = "Stealth mode active · Pattern line hidden",
                        onToggle = { hide -> onUpdatePrefs { it.copy(vaultHidePatternLine = hide) } }
                    )
                }

                HorizontalDivider(color = tactical.cardBorder)

                TacticalSwitchRow(
                    title = if (prefs.pinVaultEnabled) "Numeric PIN Vault Active" else "Numeric PIN Vault Lock",
                    subtitle = "4–6 digit salted SHA-256 PIN (works standalone or as backup to Pattern/Biometric).",
                    isRightSelected = prefs.pinVaultEnabled,
                    leftLabel = "OFF",
                    rightLabel = "LOCKED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "PIN OFF · Click LOCKED to set PIN",
                    rightStatusHint = "PIN Vault ACTIVE · Click OFF to disable",
                    onToggle = { enable -> if (enable) showPinDialog = true else onDisablePin() }
                )

                if (prefs.pinVaultEnabled) {
                    OutlinedButton(onClick = { showPinDialog = true }, modifier = Modifier.fillMaxWidth()) {
                        Text("Change PIN")
                    }
                }

                HorizontalDivider(color = tactical.cardBorder)

                TacticalSwitchRow(
                    title = "Fingerprint / Biometric Unlock",
                    subtitle = if (biometricSupported) "Use Android hardware Fingerprint or Face unlock for instant Vault access"
                    else "Enroll a Fingerprint/Biometric in Android Settings to use hardware unlock",
                    isRightSelected = prefs.vaultUseBiometric && biometricSupported,
                    leftLabel = "OFF",
                    rightLabel = "ACTIVE",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Biometric unlock OFF · Click ACTIVE to enable",
                    rightStatusHint = "Biometric unlock ACTIVE · Click OFF to disable",
                    onToggle = { useBio -> onUpdatePrefs { it.copy(vaultUseBiometric = useBio) } }
                )

                if (prefs.hasVaultLockConfigured) {
                    Spacer(Modifier.height(4.dp))
                    Button(
                        onClick = onLockVaultNow,
                        modifier = Modifier.fillMaxWidth().testTag("lock_vault_now_button")
                    ) {
                        Icon(Icons.Filled.Fingerprint, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Lock Vault Now")
                    }
                }
            }
        }

        // 3. VPN Engine Mode Switcher (Pro Mode)
        if (!prefs.isSimpleUiMode) {
        item {
            SettingsCard(
                title = "LOCAL VPN ENGINE MODE",
                icon = Icons.Filled.Memory
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    EngineMode.entries.forEach { mode ->
                        SelectableOptionRow(
                            title = mode.title,
                            subtitle = mode.subtitle,
                            selected = prefs.engineMode == mode,
                            onClick = { onSetEngineMode(mode) }
                        )
                    }
                }
            }
        }

        // 4. Firewall Posture Switcher
        item {
            SettingsCard(
                title = "FIREWALL POSTURE",
                icon = Icons.Filled.Security
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    FirewallPosture.entries.forEach { posture ->
                        SelectableOptionRow(
                            title = posture.title,
                            subtitle = posture.subtitle,
                            selected = prefs.posture == posture,
                            onClick = { onSetPosture(posture) }
                        )
                    }
                }
            }
        }
        } // end Pro Mode Engine & Posture

        // 5. Anti-Kill, Zero-Gap Kernel Lockdown & Boot Persistence
        item {
            SettingsCard(
                title = "ANTI-KILL & ZERO-GAP KERNEL SHIELD",
                icon = Icons.Filled.GppGood
            ) {
                Text(
                    text = "To prevent packet leaks if the OS restarts the process, arm all three hardware/OS layers below:",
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
                                antiKillState.isKernelLockdownActive -> "LOCKED (0 leak)"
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
                            label = "3. Make-Before-Break TUN + Watchdog",
                            status = "ARMED · ${antiKillState.watchdogRecoveries} recoveries",
                            active = true
                        )
                    }
                }

                Spacer(Modifier.height(4.dp))
                TacticalSwitchRow(
                    title = "Auto-Start on Boot & Reboot",
                    subtitle = "Automatically arms Net FVP Super after device boot or update",
                    isRightSelected = prefs.autoStartOnBoot,
                    leftLabel = "OFF",
                    rightLabel = "ARMED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Boot Auto-Start OFF · Click to arm",
                    rightStatusHint = "Boot Auto-Start ARMED · Click to turn off",
                    onToggle = { onUpdatePrefs { p -> p.copy(autoStartOnBoot = it) } }
                )

                FilledTonalButton(
                    onClick = onOpenAlwaysOnVpn,
                    modifier = Modifier.fillMaxWidth().testTag("open_always_on_vpn_button")
                ) {
                    Icon(Icons.Filled.VpnKey, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Enable Always-On VPN & Block Without VPN")
                }

                OutlinedButton(
                    onClick = onOpenBatteryOptimization,
                    modifier = Modifier.fillMaxWidth().testTag("open_battery_unrestricted_button")
                ) {
                    Icon(Icons.Filled.BatteryChargingFull, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (isBatteryUnrestricted) "Battery Optimization Exempted (Verified)"
                        else "Set Net FVP Super to Unrestricted Battery"
                    )
                }
            }
        }

        // 6. App Self-Hardening (Pro Mode)
        if (!prefs.isSimpleUiMode) {
        item {
            SettingsCard(
                title = "APP SELF-HARDENING (TAPJACKING & SCREEN PRIVACY)",
                icon = Icons.Filled.VerifiedUser
            ) {
                TacticalSwitchRow(
                    title = "Anti-Tapjacking Overlay Shield",
                    subtitle = "Rejects taps when any malicious overlay covers Net FVP Super controls",
                    isRightSelected = prefs.antiTapjackingEnabled,
                    leftLabel = "OPEN",
                    rightLabel = "SECURED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Overlay clicks OPEN · Click SECURED to block",
                    rightStatusHint = "Tapjacking BLOCKED · Click OPEN to allow",
                    onToggle = { onUpdatePrefs { p -> p.copy(antiTapjackingEnabled = it) } }
                )
                TacticalSwitchRow(
                    title = "Screenshot & Screen-Recorder Shield (FLAG_SECURE)",
                    subtitle = "Opt-in: blocks screenshots, screen recorders, and display mirroring when secured",
                    isRightSelected = prefs.screenPrivacyFlagSecure,
                    leftLabel = "OPEN",
                    rightLabel = "SECURED",
                    leftColor = tactical.warning,
                    rightColor = tactical.safe,
                    leftStatusHint = "Display & screenshots OPEN · Click SECURED for FLAG_SECURE",
                    rightStatusHint = "Screen capture BLOCKED (FLAG_SECURE) · Click OPEN",
                    onToggle = { onUpdatePrefs { p -> p.copy(screenPrivacyFlagSecure = it) } }
                )
            }
        }
        } // end Pro Mode Self-Hardening

        // 7. Export & Import Settings (Backup) — visible in BOTH Simple & Pro modes
        item {
            SettingsCard(
                title = "EXPORT & IMPORT SETTINGS (BACKUP)",
                icon = Icons.Filled.Backup
            ) {
                Text(
                    text = "Save or restore your settings, per-app rules, endpoint overrides, and custom DNS rules using Android's file picker. No storage permission required. Vault secrets & VPN ON/OFF state are excluded.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onExportBackup,
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("export_backup_button")
                    ) {
                        Icon(Icons.Filled.Backup, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Export")
                    }
                    OutlinedButton(
                        onClick = onImportBackup,
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("import_backup_button")
                    ) {
                        Icon(Icons.Filled.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Import")
                    }
                }
                if (lastBackupStatus.isNotBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = lastBackupStatus,
                        style = MaterialTheme.typography.labelSmall,
                        color = tactical.safe,
                        modifier = Modifier.testTag("settings_backup_status")
                    )
                }
            }
        }

        if (!prefs.isSimpleUiMode) {

        // 7b. Two-Key Settings Reassignment (Zero Secrets)
        item {
            SettingsCard(
                title = "TWO-KEY SETTINGS REASSIGNMENT (ZERO SECRETS)",
                icon = Icons.Filled.VpnKey
            ) {
                Text(
                    text = "Reassign or transfer ALL non-sensitive firewall settings, per-app rules, endpoint overrides, and custom DNS rules encrypted with TWO different keys (PBKDF2-HMAC-SHA256 + AES-256-GCM). Both keys are required to unlock.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(6.dp))
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = tactical.safe.copy(alpha = 0.10f),
                    border = BorderStroke(1.dp, tactical.safe.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Lock,
                            contentDescription = "Secrets strictly excluded",
                            tint = tactical.safe,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Strictly excluded: Password Manager, Secure Notes, Vault PIN/Pattern, Biometric, Proxy credentials, SAF folder URIs & logs are NEVER exported or overwritten.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = { showDualKeyExportDialog = true },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("dual_key_export_button")
                    ) {
                        Icon(Icons.Filled.VpnKey, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Export (2 Keys)")
                    }
                    OutlinedButton(
                        onClick = onRequestImportDualKeySettings,
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("dual_key_import_button")
                    ) {
                        Icon(Icons.Filled.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Apply (2 Keys)")
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Scope note: Apex Zero-Trust side-channel anti-kick filtering blocks separate kick/eviction signaling domains only; a rootless Android VPN cannot decrypt or strip in-band TLS/WebSocket commands inside the same video socket.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        } // end Pro Mode Dual-Key Backups

        // 7b2. Reset by Page or Function (visible in Simple & Pro modes)
        item {
            SettingsCard(
                title = "RESET BY PAGE OR FUNCTION",
                icon = Icons.Filled.RestartAlt
            ) {
                Text(
                    text = "Reset a single page or feature back to defaults without touching Vault locks or VPN ON/OFF.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "PAGES",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold
                )
                ResetScope.pages.forEach { scope ->
                    OutlinedButton(
                        onClick = { pendingResetScope = scope },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("reset_scope_${scope.name.lowercase()}")
                    ) {
                        Icon(Icons.Filled.RestartAlt, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(scope.title, modifier = Modifier.weight(1f))
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "FUNCTIONS",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold
                )
                ResetScope.functions.forEach { scope ->
                    OutlinedButton(
                        onClick = { pendingResetScope = scope },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .testTag("reset_scope_${scope.name.lowercase()}")
                    ) {
                        Icon(Icons.Filled.RestartAlt, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(scope.title, modifier = Modifier.weight(1f))
                    }
                }
            }
        }

        // 7c. Restore All to Base Defaults (Vault-Safe) + 1-Click Back to My Saved Settings
        item {
            SettingsCard(
                title = "RESTORE ALL TO BASE DEFAULTS",
                icon = Icons.Filled.RestartAlt
            ) {
                Text(
                    text = "Reverts all firewall settings, posture, per-app rules, endpoint rules, permission policies, custom DNS blocklists, Isolation Box, discovery queue, and logs back to baseline (before user intervention).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(6.dp))
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = tactical.safe.copy(alpha = 0.08f),
                    border = BorderStroke(1.dp, tactical.safe.copy(alpha = 0.30f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Vault Protected: Password Manager entries, Secure Notes, Vault PIN/Pattern/Biometric lock, and SAF cleaner permissions remain intact.",
                        style = MaterialTheme.typography.bodySmall,
                        color = tactical.safe,
                        modifier = Modifier.padding(10.dp)
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = onSaveMySettings,
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("save_user_settings_button")
                    ) {
                        Icon(Icons.Filled.Save, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Save Mine")
                    }
                    Button(
                        onClick = onBackToMySettings,
                        enabled = prefs.hasSavedUserSnapshot,
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                        modifier = Modifier.weight(1.2f).heightIn(min = 48.dp).testTag("back_to_user_settings_button")
                    ) {
                        Icon(Icons.Filled.Restore, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Back to Mine")
                    }
                }
                if (prefs.hasSavedUserSnapshot) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Saved snapshot ready (1-click restores your settings; auto-saved before every reset).",
                        style = MaterialTheme.typography.labelSmall,
                        color = tactical.safe
                    )
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { showRestoreDefaultsDialog = true },
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.error),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("restore_base_defaults_button")
                ) {
                    Icon(Icons.Filled.RestartAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Total Reset to Base Defaults")
                }
            }
        }

        // 8. Zero Google Dependencies Badge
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
                        Text("100% Zero Google Dependencies", style = MaterialTheme.typography.titleSmall, color = tactical.safe)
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

    if (showPatternDialog) {
        SetupPatternDialog(
            onDismiss = { showPatternDialog = false },
            onConfirmPattern = { nodes ->
                onEnablePattern(nodes)
                showPatternDialog = false
            }
        )
    }

    if (showDualKeyExportDialog) {
        DualKeySettingsDialog(
            title = "Export & Reassign (2 Keys)",
            description = "Choose TWO different keys (min ${DualKeySettingsCrypto.MIN_KEY_LENGTH} chars each). Both keys are required to unlock and apply this bundle. Passwords, Secure Notes & Vault Lock are excluded.",
            confirmLabel = "Choose File & Encrypt",
            onDismiss = { showDualKeyExportDialog = false },
            onConfirm = { key1, key2 ->
                showDualKeyExportDialog = false
                onExportDualKeySettings(key1, key2)
            }
        )
    }

    if (showRestoreDefaultsDialog) {
        AlertDialog(
            onDismissRequest = { showRestoreDefaultsDialog = false },
            icon = {
                Icon(
                    imageVector = Icons.Filled.Warning,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error
                )
            },
            title = { Text("Restore All to Base Defaults?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "This resets ALL firewall settings, profiles, per-app rules, endpoint overrides, permission policies, custom DNS rules, discovery queue, and logs back to baseline defaults."
                    )
                    Text(
                        "Your Password Manager entries, Secure Notes, and Vault PIN/Pattern/Biometric lock will NOT be touched.",
                        style = MaterialTheme.typography.bodySmall,
                        color = tactical.safe,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showRestoreDefaultsDialog = false
                        onRestoreAllToBaseDefaults()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.heightIn(min = 48.dp).testTag("confirm_restore_base_defaults_button")
                ) {
                    Text("Reset Now")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showRestoreDefaultsDialog = false },
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    Text("Cancel")
                }
            }
        )
    }

    pendingResetScope?.let { scope ->
        AlertDialog(
            onDismissRequest = { pendingResetScope = null },
            icon = { Icon(Icons.Filled.RestartAlt, contentDescription = null) },
            title = { Text("Reset ${scope.title}?") },
            text = { Text(scope.description) },
            confirmButton = {
                Button(
                    onClick = {
                        pendingResetScope = null
                        onResetScopeToDefaults(scope)
                    },
                    modifier = Modifier.heightIn(min = 48.dp).testTag("confirm_reset_scope_button")
                ) {
                    Text("Reset")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { pendingResetScope = null },
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    Text("Cancel")
                }
            }
        )
    }
}

@Composable
fun DualKeySettingsDialog(
    title: String,
    description: String,
    confirmLabel: String,
    onDismiss: () -> Unit,
    onConfirm: (String, String) -> Unit
) {
    var key1 by remember { mutableStateOf("") }
    var key2 by remember { mutableStateOf("") }
    val validationError = remember(key1, key2) {
        if (key1.isEmpty() && key2.isEmpty()) null
        else DualKeySettingsCrypto.validateKeys(key1, key2)
    }
    val canSubmit = DualKeySettingsCrypto.validateKeys(key1, key2) == null

    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Filled.VpnKey, contentDescription = null) },
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedTextField(
                    value = key1,
                    onValueChange = { key1 = it },
                    label = { Text("Key 1 (Primary)") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth().testTag("dual_key_primary_input")
                )
                OutlinedTextField(
                    value = key2,
                    onValueChange = { key2 = it },
                    label = { Text("Key 2 (Secondary · Different)") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth().testTag("dual_key_secondary_input")
                )
                if (validationError != null) {
                    Text(
                        text = validationError,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(key1.trim(), key2.trim()) },
                enabled = canSubmit,
                modifier = Modifier.heightIn(min = 48.dp).testTag("dual_key_confirm_button")
            ) {
                Text(confirmLabel)
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.heightIn(min = 48.dp)
            ) {
                Text("Cancel")
            }
        }
    )
}

@Composable
private fun ThemeOptionRow(
    option: AppThemeOption,
    selected: Boolean,
    onClick: () -> Unit
) {
    val tactical = LocalTacticalColors.current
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
            .clickable(onClick = onClick)
            .testTag("theme_option_${option.name.lowercase()}")
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Box(Modifier.size(20.dp).clip(CircleShape).background(bgSwatch))
                Box(Modifier.size(20.dp).clip(CircleShape).background(primarySwatch))
                Box(Modifier.size(20.dp).clip(CircleShape).background(secSwatch))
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
                Icon(Icons.Filled.CheckCircle, contentDescription = "Active theme", tint = MaterialTheme.colorScheme.primary)
            }
        }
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
                Text("Choose a 4 to 6 digit numeric PIN to protect Net FVP Super & App Lock.")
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
            ) { Text("Save PIN") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun SetupPatternDialog(
    onDismiss: () -> Unit,
    onConfirmPattern: (List<Int>) -> Unit
) {
    var firstPattern by remember { mutableStateOf<List<Int>?>(null) }
    var statusMsg by remember { mutableStateOf("Draw your new pattern (connect at least 4 dots)") }
    var isError by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (firstPattern == null) "Draw 3×3 Vault Pattern" else "Confirm Your Pattern") },
        text = {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = statusMsg,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
                )
                PatternLockPad(
                    enabled = true,
                    hidePatternLine = false,
                    onPatternComplete = { nodes ->
                        if (nodes.size < 4) {
                            statusMsg = "Too short — connect at least 4 dots"
                            isError = true
                        } else if (firstPattern == null) {
                            firstPattern = nodes
                            statusMsg = "Great! Draw the same pattern again to confirm"
                            isError = false
                        } else if (firstPattern == nodes) {
                            onConfirmPattern(nodes)
                        } else {
                            statusMsg = "Patterns did not match. Try confirming again or reset."
                            isError = true
                        }
                    }
                )
            }
        },
        confirmButton = {
            if (firstPattern != null) {
                TextButton(onClick = {
                    firstPattern = null
                    statusMsg = "Draw your new pattern (connect at least 4 dots)"
                    isError = false
                }) { Text("Start Over") }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}
