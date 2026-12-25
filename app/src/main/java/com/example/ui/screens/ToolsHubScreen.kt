package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Inventory2
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.AppRuleEntity
import com.example.data.local.SecureNoteEntity
import com.example.data.local.VaultCredentialEntity
import com.example.data.model.AppPermissionProfile
import com.example.data.model.PermissionBulkPreset
import com.example.data.model.AppStorageUsageInfo
import com.example.data.model.AvCloudSyncResult
import com.example.data.model.AvScanReport
import com.example.data.model.DeviceHealthSnapshot
import com.example.data.model.FirewallPreferences
import com.example.data.model.SafeCleanerFile
import com.example.data.model.SecurityRiskWarning
import com.example.data.model.SetupFlawItem
import com.example.data.model.TotalAuditReport
import com.example.data.model.UninstallAppInfo
import com.example.isolation.IsolationSessionState
import com.example.ui.components.DualStatePillToggle
import com.example.ui.components.TacticalSwitchRow
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle

const val TOOLS_SUBTAB_ISOLATION = 0
const val TOOLS_SUBTAB_CLEANER = 1
const val TOOLS_SUBTAB_AV = 2
const val TOOLS_SUBTAB_VAULT = 3
const val TOOLS_SUBTAB_APPLOCK = 4
const val TOOLS_SUBTAB_UNINSTALLER = 5
const val TOOLS_SUBTAB_PERMISSIONS = 6
const val TOOLS_SUBTAB_ADVISOR = 7
const val TOOLS_SUBTAB_AUDIT_LAB = 8

@Composable
fun ToolsHubScreen(
    initialSubTab: Int,
    navNonce: Int = 0,
    prefs: FirewallPreferences,
    hasUsageAccess: Boolean,
    appRules: List<AppRuleEntity>,
    isolationState: IsolationSessionState,
    deviceHealth: DeviceHealthSnapshot,
    appStorageUsage: List<AppStorageUsageInfo>,
    cleanerFiles: List<SafeCleanerFile>,
    isScanningCleaner: Boolean,
    avScanReport: AvScanReport,
    isScanningAv: Boolean,
    avCloudSyncResult: AvCloudSyncResult?,
    isSyncingAvCloud: Boolean,
    avSelfTestStatus: String?,
    vaultCredentials: List<VaultCredentialEntity>,
    secureNotes: List<SecureNoteEntity>,
    uninstallApps: List<UninstallAppInfo>,
    isLoadingUninstallApps: Boolean,
    permissionProfiles: List<AppPermissionProfile>,
    isLoadingPermissions: Boolean,
    initialPermissionPackage: String? = null,
    onUpdatePrefs: ((FirewallPreferences) -> FirewallPreferences) -> Unit,
    onToggleAppInIsolationBox: (String) -> Unit,
    onStartIsolationBox: () -> Unit,
    onStopAndSealIsolationBox: () -> Unit,
    onLaunchAppInIsolationBox: (String) -> Unit,
    onOpenWebSandbox: () -> Unit,
    onShredWebSandbox: () -> Unit,
    onHardenIsolationBox: () -> Unit = {},
    onRunIntelligentAutoScan: (Boolean) -> Unit,
    onSetDailyCleanerAutoCheck: (Boolean) -> Unit,
    onRequestPinCleanerWidget: () -> Unit,
    onPickCleanerFolder: () -> Unit,
    onPickPresetCleanerFolder: (String) -> Unit,
    onRemoveCleanerFolder: (String) -> Unit,
    onPerformSelectedManualClean: (
        cleanOwnCache: Boolean,
        wipeClipboard: Boolean,
        refreshRam: Boolean,
        selectedFiles: List<SafeCleanerFile>
    ) -> Unit,
    onRunAvScan: () -> Unit,
    onRunAvSelfTest: () -> Unit,
    onSyncAvCloudDb: () -> Unit,
    onHardenAllStacks: () -> Unit,
    onIgnoreAvTarget: (String) -> Unit,
    onUnignoreAvTarget: (String) -> Unit,
    decryptVaultText: (String) -> String,
    generateStrongPassword: (Int, Boolean) -> String,
    evaluatePasswordStrength: (String) -> Int,
    onSaveVaultCredential: (Long, String, String, String, String, String, String, Boolean) -> Unit,
    onDeleteVaultCredential: (Long) -> Unit,
    onTogglePinVaultCredential: (VaultCredentialEntity) -> Unit,
    onSaveSecureNote: (Long, String, String, String, Boolean) -> Unit,
    onDeleteSecureNote: (Long) -> Unit,
    onTogglePinSecureNote: (SecureNoteEntity) -> Unit,
    onCopyVaultSensitive: (String, String) -> Unit,
    onSetAppLocked: (String, Boolean) -> Unit,
    onSetAppLockedForGroup: (Boolean, Boolean) -> Unit,
    onSetAppLockedForAll: (Boolean) -> Unit,
    onOpenUsageAccess: () -> Unit,
    onOpenVaultSettings: () -> Unit,
    onRefreshUninstallApps: () -> Unit,
    onLaunchUserUninstall: (String) -> Unit,
    onOpenSystemAppDetails: (String) -> Unit,
    onQuickBlockNet: (String) -> Unit,
    onRefreshPermissions: () -> Unit,
    onTogglePermissionPolicy: (String, String, Boolean) -> Unit,
    onCutOffSingleAppPermissions: (AppPermissionProfile, Boolean) -> Unit,
    onCutOffBulkPermissions: (List<AppPermissionProfile>, Boolean, String) -> Unit,
    onRestorePermissionPolicies: (String?) -> Unit,
    onOpenOsAppPermissions: (String, Boolean) -> Unit,
    onCopyAdbPermissionScript: (List<AppPermissionProfile>) -> List<String>,
    setupFlaws: List<SetupFlawItem> = emptyList(),
    onRefreshSetupAudit: () -> Unit = {},
    onApplySetupFlawFix: (SetupFlawItem) -> Unit = {},
    onApplyAllSafeSetupFixes: () -> Unit = {},
    onOpenLocationSettings: () -> Unit = {},
    onApplyPermissionPresetBulk: (List<AppPermissionProfile>, PermissionBulkPreset, String) -> Unit = { _, _, _ -> },
    totalAuditReport: TotalAuditReport? = null,
    securityWarnings: List<SecurityRiskWarning> = emptyList(),
    onFixWarning: (SecurityRiskWarning) -> Unit = {},
    selfIntegrityReport: com.example.vpn.SelfIntegrityReport? = null,
    onRefreshSelfIntegrity: () -> Unit = {},
    onCopyApkFingerprint: (String) -> Unit = {},
    onBlockOverlayApp: (String) -> Unit = {},
    onOpenOverlaySettings: (String) -> Unit = {},
    wifiSecurityReport: com.example.vpn.WifiSecurityReport? = null,
    onRefreshWifiSecurity: () -> Unit = {},
    onAutoHardenWifi: () -> Unit = {},
    auditLabReport: com.example.tools.SystemAuditLabReport = com.example.tools.SystemAuditLabReport(),
    isScanningAuditLab: Boolean = false,
    onRunAuditLabScan: () -> Unit = {},
    onAutoFixAuditLab: () -> Unit = {},
    onRecheckAuditLabRoot: () -> Unit = {},
    onAuditLabFindingAction: (com.example.tools.AuditLabFinding, () -> Unit) -> Unit = { _, _ -> },
    onCopyAuditLabReport: (String) -> Unit = {},
    onCopyAuditLabSnippet: (String, String) -> Unit = { _, _ -> },
    onOpenTutorialGuide: () -> Unit = {}
) {
    var selectedSubTab by remember(initialSubTab, navNonce) { mutableIntStateOf(initialSubTab.coerceIn(0, 8)) }

    LaunchedEffect(selectedSubTab) {
        if (selectedSubTab == TOOLS_SUBTAB_UNINSTALLER && uninstallApps.isEmpty()) {
            onRefreshUninstallApps()
        } else if (selectedSubTab == TOOLS_SUBTAB_PERMISSIONS && permissionProfiles.isEmpty()) {
            onRefreshPermissions()
        } else if (selectedSubTab == TOOLS_SUBTAB_ADVISOR) {
            onRefreshSetupAudit()
        } else if (selectedSubTab == TOOLS_SUBTAB_AUDIT_LAB && auditLabReport.scannedAtMs == 0L && !isScanningAuditLab) {
            onRunAuditLabScan()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .testTag("tools_hub_screen")
    ) {
        // 6-Segment Security Tools Switcher (Scrollable for crisp finger-friendly labels on all widths)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(
                selected = selectedSubTab == TOOLS_SUBTAB_ISOLATION,
                onClick = { selectedSubTab = TOOLS_SUBTAB_ISOLATION },
                leadingIcon = { Icon(Icons.Filled.Inventory2, null, Modifier.size(16.dp)) },
                label = {
                    Text(
                        if (isolationState.isRunning) "Isolation · ON" else "Isolation Box",
                        style = MaterialTheme.typography.labelMedium
                    )
                },
                modifier = Modifier.testTag("tools_tab_isolation")
            )
            FilterChip(
                selected = selectedSubTab == TOOLS_SUBTAB_CLEANER,
                onClick = { selectedSubTab = TOOLS_SUBTAB_CLEANER },
                leadingIcon = { Icon(Icons.Filled.CleaningServices, null, Modifier.size(16.dp)) },
                label = { Text("RAM & SSD", style = MaterialTheme.typography.labelMedium) },
                modifier = Modifier.testTag("tools_tab_cleaner")
            )
            FilterChip(
                selected = selectedSubTab == TOOLS_SUBTAB_AV,
                onClick = { selectedSubTab = TOOLS_SUBTAB_AV },
                leadingIcon = { Icon(Icons.Filled.Shield, null, Modifier.size(16.dp)) },
                label = {
                    Text(
                        if (avScanReport.findings.isNotEmpty()) "AV (${avScanReport.findings.size})" else "AV & Vulns",
                        style = MaterialTheme.typography.labelMedium
                    )
                },
                modifier = Modifier.testTag("tools_tab_av")
            )
            FilterChip(
                selected = selectedSubTab == TOOLS_SUBTAB_VAULT,
                onClick = { selectedSubTab = TOOLS_SUBTAB_VAULT },
                leadingIcon = { Icon(Icons.Filled.Lock, null, Modifier.size(16.dp)) },
                label = { Text("Pass & Notes", style = MaterialTheme.typography.labelMedium) },
                modifier = Modifier.testTag("tools_tab_vault")
            )
            FilterChip(
                selected = selectedSubTab == TOOLS_SUBTAB_APPLOCK,
                onClick = { selectedSubTab = TOOLS_SUBTAB_APPLOCK },
                leadingIcon = { Icon(Icons.Filled.Key, null, Modifier.size(16.dp)) },
                label = { Text("App Lock", style = MaterialTheme.typography.labelMedium) },
                modifier = Modifier.testTag("tools_tab_applock")
            )
            FilterChip(
                selected = selectedSubTab == TOOLS_SUBTAB_UNINSTALLER,
                onClick = { selectedSubTab = TOOLS_SUBTAB_UNINSTALLER },
                leadingIcon = { Icon(Icons.Filled.DeleteSweep, null, Modifier.size(16.dp)) },
                label = { Text("Uninstall", style = MaterialTheme.typography.labelMedium) },
                modifier = Modifier.testTag("tools_tab_uninstaller")
            )
            FilterChip(
                selected = selectedSubTab == TOOLS_SUBTAB_PERMISSIONS,
                onClick = { selectedSubTab = TOOLS_SUBTAB_PERMISSIONS },
                leadingIcon = { Icon(Icons.Filled.AdminPanelSettings, null, Modifier.size(16.dp)) },
                label = { Text("Permissions", style = MaterialTheme.typography.labelMedium) },
                modifier = Modifier.testTag("tools_tab_permissions")
            )
            FilterChip(
                selected = selectedSubTab == TOOLS_SUBTAB_ADVISOR,
                onClick = { selectedSubTab = TOOLS_SUBTAB_ADVISOR },
                leadingIcon = { Icon(Icons.Filled.AutoFixHigh, null, Modifier.size(16.dp)) },
                label = {
                    Text(
                        if (setupFlaws.isNotEmpty()) "Advisor (${setupFlaws.size})" else "Advisor",
                        style = MaterialTheme.typography.labelMedium
                    )
                },
                modifier = Modifier.testTag("tools_tab_advisor")
            )
            FilterChip(
                selected = selectedSubTab == TOOLS_SUBTAB_AUDIT_LAB,
                onClick = { selectedSubTab = TOOLS_SUBTAB_AUDIT_LAB },
                leadingIcon = { Icon(Icons.Filled.BugReport, null, Modifier.size(16.dp)) },
                label = {
                    Text(
                        if (auditLabReport.findings.isNotEmpty()) "Audit Lab (${auditLabReport.findings.size})" else "Audit Lab",
                        style = MaterialTheme.typography.labelMedium
                    )
                },
                modifier = Modifier.testTag("tools_tab_audit_lab")
            )
        }

        when (selectedSubTab) {
            TOOLS_SUBTAB_ISOLATION -> IsolationBoxSubScreen(
                prefs = prefs,
                isolationState = isolationState,
                appRules = appRules,
                onUpdatePrefs = onUpdatePrefs,
                onToggleAppInBox = onToggleAppInIsolationBox,
                onStartIsolationBox = onStartIsolationBox,
                onStopAndSealBox = onStopAndSealIsolationBox,
                onLaunchAppInBox = onLaunchAppInIsolationBox,
                onOpenWebSandbox = onOpenWebSandbox,
                onShredWebSandbox = onShredWebSandbox,
                onOpenLocationSettings = onOpenLocationSettings,
                onHardenIsolationBox = onHardenIsolationBox
            )
            TOOLS_SUBTAB_CLEANER -> IntelligentCleanerSubScreen(
                prefs = prefs,
                hasUsageAccess = hasUsageAccess,
                appStorageUsage = appStorageUsage,
                deviceHealth = deviceHealth,
                files = cleanerFiles,
                isScanning = isScanningCleaner,
                onUpdatePrefs = onUpdatePrefs,
                onRunIntelligentAutoScan = onRunIntelligentAutoScan,
                onSetDailyAutoCheck = onSetDailyCleanerAutoCheck,
                onRequestPinWidget = onRequestPinCleanerWidget,
                onPickFolder = onPickCleanerFolder,
                onPickPresetFolder = onPickPresetCleanerFolder,
                onRemoveFolder = onRemoveCleanerFolder,
                onOpenUsageAccess = onOpenUsageAccess,
                onOpenAppStorageInfo = onOpenSystemAppDetails,
                onPerformSelectedManualClean = onPerformSelectedManualClean
            )
            TOOLS_SUBTAB_AV -> MalwareAvSubScreen(
                prefs = prefs,
                scanReport = avScanReport,
                isScanning = isScanningAv,
                cloudSyncResult = avCloudSyncResult,
                isSyncingCloud = isSyncingAvCloud,
                avSelfTestStatus = avSelfTestStatus,
                onRunScan = onRunAvScan,
                onRunSelfTest = onRunAvSelfTest,
                onSyncCloudDb = onSyncAvCloudDb,
                onUpdatePrefs = onUpdatePrefs,
                onHardenAllStacks = onHardenAllStacks,
                onBlockPackage = onQuickBlockNet,
                onLockPackage = { pkg -> onSetAppLocked(pkg, true) },
                onUninstallPackage = onLaunchUserUninstall,
                onIgnoreTarget = onIgnoreAvTarget,
                onUnignoreTarget = onUnignoreAvTarget
            )
            TOOLS_SUBTAB_VAULT -> VaultManagerSubScreen(
                prefs = prefs,
                credentials = vaultCredentials,
                notes = secureNotes,
                decryptText = decryptVaultText,
                generateStrongPassword = generateStrongPassword,
                evaluateStrength = evaluatePasswordStrength,
                onSaveCredential = onSaveVaultCredential,
                onDeleteCredential = onDeleteVaultCredential,
                onTogglePinCredential = onTogglePinVaultCredential,
                onSaveNote = onSaveSecureNote,
                onDeleteNote = onDeleteSecureNote,
                onTogglePinNote = onTogglePinSecureNote,
                onCopySensitive = onCopyVaultSensitive,
                onOpenSecuritySetup = onOpenVaultSettings
            )
            TOOLS_SUBTAB_APPLOCK -> AppLockSubScreen(
                prefs = prefs,
                hasUsageAccess = hasUsageAccess,
                appRules = appRules,
                onUpdatePrefs = onUpdatePrefs,
                onSetAppLocked = onSetAppLocked,
                onSetAppLockedForGroup = onSetAppLockedForGroup,
                onSetAppLockedForAll = onSetAppLockedForAll,
                onOpenUsageAccess = onOpenUsageAccess,
                onOpenVaultSettings = onOpenVaultSettings
            )
            TOOLS_SUBTAB_UNINSTALLER -> AppUninstallerSubScreen(
                apps = uninstallApps,
                isLoading = isLoadingUninstallApps,
                onRefresh = onRefreshUninstallApps,
                onLaunchUserUninstall = onLaunchUserUninstall,
                onOpenSystemAppDetails = onOpenSystemAppDetails,
                onQuickBlockNet = onQuickBlockNet,
                onToggleAppLock = onSetAppLocked
            )
            TOOLS_SUBTAB_PERMISSIONS -> PermissionsManagerSubScreen(
                profiles = permissionProfiles,
                isLoading = isLoadingPermissions,
                initialSearchPackage = initialPermissionPackage,
                onRefresh = onRefreshPermissions,
                onTogglePermissionPolicy = onTogglePermissionPolicy,
                onCutOffSingleApp = onCutOffSingleAppPermissions,
                onCutOffBulk = onCutOffBulkPermissions,
                onRestorePolicies = onRestorePermissionPolicies,
                onOpenOsAppPermissions = onOpenOsAppPermissions,
                onQuickBlockNet = onQuickBlockNet,
                onToggleAppLock = onSetAppLocked,
                onCopyAdbScript = onCopyAdbPermissionScript,
                onApplyPresetBulk = onApplyPermissionPresetBulk
            )
            TOOLS_SUBTAB_ADVISOR -> SetupAdvisorSubScreen(
                flaws = setupFlaws,
                onRefresh = onRefreshSetupAudit,
                onApplyFix = onApplySetupFlawFix,
                onApplyAllSafeFixes = onApplyAllSafeSetupFixes,
                totalAuditReport = totalAuditReport,
                securityWarnings = securityWarnings,
                onFixWarning = onFixWarning,
                selfIntegrityReport = selfIntegrityReport,
                onRefreshSelfIntegrity = onRefreshSelfIntegrity,
                onCopyApkFingerprint = onCopyApkFingerprint,
                onBlockOverlayApp = onBlockOverlayApp,
                onOpenOverlaySettings = onOpenOverlaySettings,
                wifiSecurityReport = wifiSecurityReport,
                onRefreshWifiSecurity = onRefreshWifiSecurity,
                onAutoHardenWifi = onAutoHardenWifi
            )
            else -> SystemAuditLabSubScreen(
                report = auditLabReport,
                isScanning = isScanningAuditLab,
                onRunFullScan = onRunAuditLabScan,
                onAutoFixSafeIssues = onAutoFixAuditLab,
                onRecheckRoot = onRecheckAuditLabRoot,
                onFindingAction = { finding ->
                    onAuditLabFindingAction(finding) { selectedSubTab = TOOLS_SUBTAB_CLEANER }
                },
                onCopySanitizedReport = onCopyAuditLabReport,
                onCopySnippet = onCopyAuditLabSnippet,
                onOpenCleanerFolders = { selectedSubTab = TOOLS_SUBTAB_CLEANER },
                onOpenTutorialGuide = onOpenTutorialGuide
            )
        }
    }
}

@Composable
private fun AppLockSubScreen(
    prefs: FirewallPreferences,
    hasUsageAccess: Boolean,
    appRules: List<AppRuleEntity>,
    onUpdatePrefs: ((FirewallPreferences) -> FirewallPreferences) -> Unit,
    onSetAppLocked: (String, Boolean) -> Unit,
    onSetAppLockedForGroup: (Boolean, Boolean) -> Unit,
    onSetAppLockedForAll: (Boolean) -> Unit,
    onOpenUsageAccess: () -> Unit,
    onOpenVaultSettings: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    var query by remember { mutableStateOf("") }
    var filterGroup by remember { mutableIntStateOf(0) } // 0=All, 1=Installed, 2=System, 3=Locked

    val lockedCount = remember(appRules) { appRules.count { it.isAppLocked } }
    val filtered = remember(appRules, query, filterGroup) {
        appRules.filter { rule ->
            val q = query.isBlank() || rule.appName.contains(query, true) || rule.packageName.contains(query, true)
            val g = when (filterGroup) {
                1 -> !rule.isSystemApp
                2 -> rule.isSystemApp
                3 -> rule.isAppLocked
                else -> true
            }
            q && g
        }.sortedWith(compareByDescending<AppRuleEntity> { it.isAppLocked }.thenBy { it.isSystemApp }.thenBy { it.appName.lowercase() })
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        // Master App Lock Engine Card
        item {
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, tactical.cardBorder)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.Key, null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("App Lock Shield (Biometric · Pattern · PIN)", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "$lockedCount of ${appRules.size} apps locked · Auto-relock ${prefs.vaultAutoRelockSeconds}s",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    if (!prefs.hasVaultLockConfigured) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = tactical.warning.copy(alpha = 0.14f),
                            border = BorderStroke(1.dp, tactical.warning.copy(alpha = 0.5f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    "Set a PIN or 3×3 Pattern first so locked apps require authentication.",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.weight(1f)
                                )
                                TextButton(onClick = onOpenVaultSettings) { Text("Setup Vault") }
                            }
                        }
                    }

                    if (!hasUsageAccess) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    "Grant Usage Access so App Lock detects when a locked app opens.",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.weight(1f)
                                )
                                TextButton(onClick = onOpenUsageAccess) { Text("Grant") }
                            }
                        }
                    }

                    val appLockContext = androidx.compose.ui.platform.LocalContext.current
                    val appLockReadiness = androidx.compose.runtime.remember(prefs.appLockEngineEnabled, hasUsageAccess) {
                        com.example.vpn.AppLockGuardMonitor.checkReadiness(appLockContext)
                    }
                    if (!appLockReadiness.hasOverlayPermission && prefs.appLockEngineEnabled) {
                        Surface(
                            color = tactical.warning.copy(alpha = 0.12f),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, tactical.warning.copy(alpha = 0.35f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "Heads up: ${appLockReadiness.statusMessage}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                    }

                    TacticalSwitchRow(
                        title = "App Lock Engine",
                        subtitle = "Overlay lock screen on locked apps (Android 10+ requires Usage Access + Overlay permission)",
                        isRightSelected = prefs.appLockEngineEnabled,
                        leftLabel = "OFF",
                        rightLabel = "ARMED",
                        leftColor = tactical.warning,
                        rightColor = tactical.safe,
                        leftStatusHint = "App Lock paused · Click to arm",
                        rightStatusHint = "App Lock ARMED · Click to pause",
                        onToggle = { enabled -> onUpdatePrefs { it.copy(appLockEngineEnabled = enabled) } }
                    )

                    // Relock timeout pills
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Relock:", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        listOf(15 to "15s", 30 to "30s", 60 to "1m", 300 to "5m").forEach { (sec, lbl) ->
                            FilterChip(
                                selected = prefs.vaultAutoRelockSeconds == sec,
                                onClick = { onUpdatePrefs { it.copy(vaultAutoRelockSeconds = sec) } },
                                label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                            )
                        }
                    }

                    // Bulk Lock Controls: Installed, System, All, Unlock All
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(
                            onClick = { onSetAppLockedForGroup(false, true) },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text("Lock Installed", style = MaterialTheme.typography.labelSmall) }
                        OutlinedButton(
                            onClick = { onSetAppLockedForGroup(true, true) },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text("Lock System", style = MaterialTheme.typography.labelSmall) }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Button(
                            onClick = { onSetAppLockedForAll(true) },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text("Lock ALL Apps", style = MaterialTheme.typography.labelSmall) }
                        OutlinedButton(
                            onClick = { onSetAppLockedForAll(false) },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f)
                        ) { Text("Unlock All", style = MaterialTheme.typography.labelSmall) }
                    }
                }
            }
        }

        // Search & Filter Bar
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = { Text("Search individual app to lock...") },
                    leadingIcon = { Icon(Icons.Filled.Search, null) },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("All", "Installed", "System", "Locked ($lockedCount)").forEachIndexed { idx, lbl ->
                        FilterChip(
                            selected = filterGroup == idx,
                            onClick = { filterGroup = idx },
                            label = { Text(lbl, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
            }
        }

        items(filtered, key = { it.packageName }) { rule ->
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(
                    0.9.dp,
                    if (rule.isAppLocked) tactical.threat.copy(alpha = 0.55f) else tactical.cardBorder
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    AppIconBadge(packageName = rule.packageName, isSystem = rule.isSystemApp, sizeDp = 32)
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                rule.appName,
                                style = MaterialTheme.typography.titleSmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false)
                            )
                            if (rule.isSystemApp) {
                                Spacer(Modifier.width(5.dp))
                                TagBadge("SYS", MaterialTheme.colorScheme.tertiary)
                            }
                        }
                        Text(
                            rule.packageName,
                            style = MonoTelemetryStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    DualStatePillToggle(
                        isRightSelected = rule.isAppLocked,
                        leftLabel = "OPEN",
                        rightLabel = "LOCKED",
                        leftColor = tactical.safe,
                        rightColor = tactical.threat,
                        leftIcon = Icons.Filled.LockOpen,
                        rightIcon = Icons.Filled.Lock,
                        hoverActionText = if (rule.isAppLocked) "App is LOCKED — Click to unlock" else "App is OPEN — Click to lock",
                        onToggle = { locked -> onSetAppLocked(rule.packageName, locked) }
                    )
                }
            }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}


@Composable
private fun AppUninstallerSubScreen(
    apps: List<UninstallAppInfo>,
    isLoading: Boolean,
    onRefresh: () -> Unit,
    onLaunchUserUninstall: (String) -> Unit,
    onOpenSystemAppDetails: (String) -> Unit,
    onQuickBlockNet: (String) -> Unit,
    onToggleAppLock: (String, Boolean) -> Unit
) {
    val tactical = LocalTacticalColors.current
    var showSystemTab by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }

    val userCount = remember(apps) { apps.count { !it.isSystemApp } }
    val systemCount = remember(apps) { apps.count { it.isSystemApp } }

    val filtered = remember(apps, showSystemTab, query) {
        apps.filter { app ->
            app.isSystemApp == showSystemTab && (
                query.isBlank() ||
                    app.appName.contains(query, true) ||
                    app.packageName.contains(query, true)
                )
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                // Distinct User vs System App Uninstaller Tabs
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !showSystemTab,
                        onClick = { showSystemTab = false },
                        leadingIcon = { Icon(Icons.Filled.PhoneAndroid, null, Modifier.size(16.dp)) },
                        label = { Text("Installed Apps ($userCount)", style = MaterialTheme.typography.labelMedium) },
                        modifier = Modifier.weight(1f).testTag("uninstaller_tab_user")
                    )
                    FilterChip(
                        selected = showSystemTab,
                        onClick = { showSystemTab = true },
                        leadingIcon = { Icon(Icons.Filled.Settings, null, Modifier.size(16.dp)) },
                        label = { Text("System Apps ($systemCount)", style = MaterialTheme.typography.labelMedium) },
                        modifier = Modifier.weight(1f).testTag("uninstaller_tab_system")
                    )
                }

                if (showSystemTab) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = tactical.warning.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, tactical.warning.copy(alpha = 0.5f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "System Apps Section: Android protects OS partitions without root. You can safely Disable OEM bloatware via App Info, OR 1-tap Firewall-Block its internet & Lock it here without harming your phone!",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }

                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = { Text(if (showSystemTab) "Search system packages..." else "Search installed apps...") },
                        leadingIcon = { Icon(Icons.Filled.Search, null) },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = onRefresh) {
                        if (isLoading) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                        else Icon(Icons.Filled.Refresh, contentDescription = "Refresh app list")
                    }
                }
            }
        }

        items(filtered, key = { it.packageName }) { app ->
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(
                    0.9.dp,
                    when {
                        app.isCriticalCoreSystem -> tactical.warning.copy(alpha = 0.55f)
                        app.isSideloaded -> tactical.threat.copy(alpha = 0.5f)
                        else -> tactical.cardBorder
                    }
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        AppIconBadge(packageName = app.packageName, isSystem = app.isSystemApp, sizeDp = 34)
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    app.appName,
                                    style = MaterialTheme.typography.titleSmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                Spacer(Modifier.width(5.dp))
                                if (app.isCriticalCoreSystem) {
                                    TagBadge("CORE OS", tactical.warning)
                                } else if (app.isSideloaded) {
                                    TagBadge("SIDELOADED", tactical.threat)
                                } else if (app.isSystemApp) {
                                    TagBadge("SYSTEM", MaterialTheme.colorScheme.tertiary)
                                }
                            }
                            Text(
                                "${app.packageName} · v${app.versionName} · ${formatBytes(app.apkSizeBytes)}",
                                style = MonoTelemetryStyle,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                app.riskSummary,
                                style = MaterialTheme.typography.labelSmall,
                                color = if (app.isSideloaded) tactical.threat else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (!app.isSystemApp) {
                            Button(
                                onClick = { onLaunchUserUninstall(app.packageName) },
                                colors = ButtonDefaults.buttonColors(containerColor = tactical.threat),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Filled.Delete, null, Modifier.size(14.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Uninstall", style = MaterialTheme.typography.labelSmall)
                            }
                        } else {
                            OutlinedButton(
                                onClick = { onOpenSystemAppDetails(app.packageName) },
                                enabled = !app.isCriticalCoreSystem,
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    if (app.isCriticalCoreSystem) "OS Protected" else "Disable / App Info",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        }
                        OutlinedButton(
                            onClick = { onQuickBlockNet(app.packageName) },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Filled.Shield, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(if (app.isNetworkBlocked) "Net Blocked" else "Block Net", style = MaterialTheme.typography.labelSmall)
                        }
                        OutlinedButton(
                            onClick = { onToggleAppLock(app.packageName, !app.isAppLocked) },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                        ) {
                            Icon(if (app.isAppLocked) Icons.Filled.Lock else Icons.Filled.LockOpen, null, Modifier.size(14.dp))
                        }
                    }
                }
            }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}
