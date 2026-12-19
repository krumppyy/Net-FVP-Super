package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Contacts
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.LocationOn
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Sms
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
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
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.model.AppPermissionEntry
import com.example.data.model.AppPermissionProfile
import com.example.data.model.PermissionBulkPreset
import com.example.data.model.PermissionDomain
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle

private enum class PermFilterMode(val label: String) {
    ALL("All"),
    CAM_MIC("Cam & Mic"),
    LOCATION("Location"),
    SMS_CALL("SMS & Calls"),
    CONTACTS("Contacts"),
    FILES("Files"),
    NEARBY("Nearby"),
    SPECIAL("Special"),
    CUT_OFF("Cut Off"),
    OS_DRIFT("OS Drift")
}

private enum class CutoffScope {
    CURRENT_TAB,
    ALL_NON_CORE_APPS
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun PermissionsManagerSubScreen(
    profiles: List<AppPermissionProfile>,
    isLoading: Boolean,
    initialSearchPackage: String? = null,
    onRefresh: () -> Unit,
    onTogglePermissionPolicy: (String, String, Boolean) -> Unit,
    onCutOffSingleApp: (AppPermissionProfile, Boolean) -> Unit,
    onCutOffBulk: (List<AppPermissionProfile>, Boolean, String) -> Unit,
    onRestorePolicies: (String?) -> Unit,
    onOpenOsAppPermissions: (String, Boolean) -> Unit,
    onQuickBlockNet: (String) -> Unit,
    onToggleAppLock: (String, Boolean) -> Unit,
    onCopyAdbScript: (List<AppPermissionProfile>) -> List<String>,
    onApplyPresetBulk: (List<AppPermissionProfile>, PermissionBulkPreset, String) -> Unit = { _, _, _ -> }
) {
    val tactical = LocalTacticalColors.current
    var showSystemTab by remember { mutableStateOf(false) }
    var searchQuery by remember(initialSearchPackage) { mutableStateOf(initialSearchPackage.orEmpty()) }
    var filterMode by remember { mutableStateOf(PermFilterMode.ALL) }
    var inspectingPackage by remember { mutableStateOf<String?>(null) }
    var pendingCutoffScope by remember { mutableStateOf<CutoffScope?>(null) }
    var alsoLockFullInternet by remember { mutableStateOf(false) }
    var adbScriptLines by remember { mutableStateOf<List<String>?>(null) }

    val installedProfiles = remember(profiles) { profiles.filter { !it.isSystemApp } }
    val systemProfiles = remember(profiles) { profiles.filter { it.isSystemApp } }
    val tabProfiles = if (showSystemTab) systemProfiles else installedProfiles

    val filtered = remember(tabProfiles, searchQuery, filterMode) {
        val q = searchQuery.trim()
        tabProfiles.filter { app ->
            val matchesQuery = q.isBlank() ||
                app.appName.contains(q, ignoreCase = true) ||
                app.packageName.contains(q, ignoreCase = true) ||
                app.entries.any {
                    it.shortLabel.contains(q, ignoreCase = true) ||
                        it.permissionName.contains(q, ignoreCase = true)
                }
            val matchesFilter = when (filterMode) {
                PermFilterMode.ALL -> true
                PermFilterMode.CAM_MIC -> app.entries.any { it.domain == PermissionDomain.CAMERA_MIC }
                PermFilterMode.LOCATION -> app.entries.any { it.domain == PermissionDomain.LOCATION }
                PermFilterMode.SMS_CALL -> app.entries.any { it.domain == PermissionDomain.SMS_CALL_LOG }
                PermFilterMode.CONTACTS -> app.entries.any { it.domain == PermissionDomain.CONTACTS_PHONE }
                PermFilterMode.FILES -> app.entries.any { it.domain == PermissionDomain.STORAGE_MEDIA }
                PermFilterMode.NEARBY -> app.entries.any { it.domain == PermissionDomain.SENSORS_NEARBY }
                PermFilterMode.SPECIAL -> app.entries.any { it.domain == PermissionDomain.SPECIAL_ELEVATED }
                PermFilterMode.CUT_OFF -> app.cutOffCount > 0
                PermFilterMode.OS_DRIFT -> app.driftExposedCount > 0
            }
            matchesQuery && matchesFilter
        }
    }

    val totalDriftInTab = remember(tabProfiles) { tabProfiles.sumOf { it.driftExposedCount } }
    val totalCutOffInTab = remember(tabProfiles) { tabProfiles.sumOf { it.cutOffCount } }
    val totalAllDrift = remember(profiles) { profiles.sumOf { it.driftExposedCount } }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("permissions_manager_screen"),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        // 1. Separate Installed Apps vs System Apps Switcher + Refresh
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    FilterChip(
                        selected = !showSystemTab,
                        onClick = { showSystemTab = false },
                        leadingIcon = { Icon(Icons.Filled.PhoneAndroid, null, Modifier.size(16.dp)) },
                        label = {
                            Text(
                                "Installed (${installedProfiles.size})",
                                style = MaterialTheme.typography.labelMedium,
                                maxLines = 1
                            )
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("perms_tab_installed")
                    )
                    FilterChip(
                        selected = showSystemTab,
                        onClick = { showSystemTab = true },
                        leadingIcon = { Icon(Icons.Filled.Settings, null, Modifier.size(16.dp)) },
                        label = {
                            Text(
                                "System (${systemProfiles.size})",
                                style = MaterialTheme.typography.labelMedium,
                                maxLines = 1
                            )
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("perms_tab_system")
                    )
                    IconButton(
                        onClick = onRefresh,
                        modifier = Modifier.testTag("perms_refresh_btn")
                    ) {
                        if (isLoading) {
                            CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Filled.Refresh, contentDescription = "Rescan app permissions")
                        }
                    }
                }

                // 2. Hero Policy & One-Click Permission Cutoff Command Card
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, tactical.cardBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Filled.AdminPanelSettings,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary
                            )
                            Spacer(Modifier.width(8.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "Per-App Permission Guard & 1-Click Cutoff",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    "Tick/untick permissions per app · $totalCutOffInTab cut off · $totalDriftInTab OS drift exposed",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (totalDriftInTab > 0) tactical.warning else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }

                        Text(
                            text = "Unchecking permissions cuts off Background, Trackers & Nearby exfiltration instantly in Net FVP (plus optional Full Internet cutoff) and guides Android OS revocation via 1-tap Settings or ADB script.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        if (showSystemTab) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = tactical.warning.copy(alpha = 0.14f),
                                border = BorderStroke(1.dp, tactical.warning.copy(alpha = 0.5f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = "System Apps Guard: Essential CORE OS services (SystemUI, Phone, Keychain, NetworkStack) are shielded from 1-Click bulk cutoffs so calls & Android stability stay safe.",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(9.dp)
                                )
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Button(
                                onClick = {
                                    alsoLockFullInternet = false
                                    pendingCutoffScope = CutoffScope.CURRENT_TAB
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = tactical.threat),
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("perms_one_click_cutoff_tab")
                            ) {
                                Icon(Icons.Filled.Block, null, Modifier.size(14.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(
                                    if (showSystemTab) "Cutoff System" else "Cutoff Installed",
                                    style = MaterialTheme.typography.labelSmall,
                                    maxLines = 1
                                )
                            }
                            Button(
                                onClick = {
                                    alsoLockFullInternet = false
                                    pendingCutoffScope = CutoffScope.ALL_NON_CORE_APPS
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("perms_one_click_cutoff_all")
                            ) {
                                Icon(Icons.Filled.Shield, null, Modifier.size(14.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Cutoff ALL Apps", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                            }
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            PermissionBulkPreset.entries.forEach { preset ->
                                FilterChip(
                                    selected = false,
                                    onClick = {
                                        val scopeName = if (showSystemTab) "System (Non-Core)" else "Installed"
                                        onApplyPresetBulk(tabProfiles, preset, scopeName)
                                    },
                                    label = { Text("1-Tap: ${preset.label}", style = MaterialTheme.typography.labelSmall) },
                                    modifier = Modifier.testTag("perms_preset_${preset.name.lowercase()}")
                                )
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            OutlinedButton(
                                onClick = { adbScriptLines = onCopyAdbScript(profiles) },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("perms_adb_script_btn")
                            ) {
                                Icon(Icons.Filled.Terminal, null, Modifier.size(14.dp))
                                Spacer(Modifier.width(4.dp))
                                Text(
                                    "ADB Script ($totalAllDrift)",
                                    style = MaterialTheme.typography.labelSmall,
                                    maxLines = 1
                                )
                            }
                            OutlinedButton(
                                onClick = { onRestorePolicies(null) },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("perms_restore_all_btn")
                            ) {
                                Icon(Icons.Filled.RestartAlt, null, Modifier.size(14.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Restore All Policies", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                            }
                        }
                    }
                }

                // 3. Search & Permission Domain Filter Strip
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("Search app, package, or permission (camera, sms, location)...") },
                    leadingIcon = { Icon(Icons.Filled.Search, null) },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("perms_search_input")
                )

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    PermFilterMode.entries.forEach { mode ->
                        FilterChip(
                            selected = filterMode == mode,
                            onClick = { filterMode = mode },
                            label = { Text(mode.label, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
            }
        }

        if (isLoading && profiles.isEmpty()) {
            item {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 40.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        CircularProgressIndicator()
                        Spacer(Modifier.height(10.dp))
                        Text("Inspecting runtime & special permissions...", style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        } else if (filtered.isEmpty()) {
            item {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "No apps matched your current tab or permission filter.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(18.dp)
                    )
                }
            }
        } else {
            items(filtered, key = { it.packageName }) { app ->
                AppPermissionSummaryCard(
                    app = app,
                    onOpenChecklist = { inspectingPackage = app.packageName },
                    onCutOffApp = { onCutOffSingleApp(app, false) },
                    onRestoreApp = { onRestorePolicies(app.packageName) },
                    onOpenOsSettings = { onOpenOsAppPermissions(app.packageName, false) }
                )
            }
        }
        item { Spacer(Modifier.height(20.dp)) }
    }

    // Per-App Individual Permission Checkbox Sheet
    val inspectedProfile = inspectingPackage?.let { pkg -> profiles.firstOrNull { it.packageName == pkg } }
    if (inspectedProfile != null) {
        AppPermissionChecklistSheet(
            profile = inspectedProfile,
            onDismiss = { inspectingPackage = null },
            onTogglePermission = { permName, allowed ->
                onTogglePermissionPolicy(inspectedProfile.packageName, permName, allowed)
            },
            onCutAllSensitive = { lockFullNet ->
                onCutOffSingleApp(inspectedProfile, lockFullNet)
            },
            onAllowAllInPolicy = {
                onRestorePolicies(inspectedProfile.packageName)
            },
            onOpenOsSettings = { isOverlay ->
                onOpenOsAppPermissions(inspectedProfile.packageName, isOverlay)
            },
            onQuickBlockNet = { onQuickBlockNet(inspectedProfile.packageName) },
            onToggleAppLock = { locked -> onToggleAppLock(inspectedProfile.packageName, locked) }
        )
    }

    // One-Click Cutoff Confirmation Dialog
    pendingCutoffScope?.let { scope ->
        val targetProfiles = if (scope == CutoffScope.CURRENT_TAB) tabProfiles else profiles
        val eligibleCount = targetProfiles.count { !it.isCriticalCoreOs }
        val scopeLabel = when (scope) {
            CutoffScope.CURRENT_TAB -> if (showSystemTab) "System Apps (Non-Core)" else "Installed Apps"
            CutoffScope.ALL_NON_CORE_APPS -> "ALL Non-Core Apps (Installed + System)"
        }
        AlertDialog(
            onDismissRequest = { pendingCutoffScope = null },
            icon = { Icon(Icons.Filled.Shield, null, tint = tactical.threat) },
            title = { Text("1-Click Permission Cutoff") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Cuts off all sensitive permissions across $eligibleCount $scopeLabel, immediately sealing Background data, Background Trackers & Nearby discovery.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { alsoLockFullInternet = !alsoLockFullInternet }
                            .padding(vertical = 4.dp)
                    ) {
                        Checkbox(
                            checked = alsoLockFullInternet,
                            onCheckedChange = { alsoLockFullInternet = it }
                        )
                        Column {
                            Text(
                                "Also cut off Full Internet (Wi-Fi + SIM 1/2 + FG)",
                                style = MaterialTheme.typography.labelLarge
                            )
                            Text(
                                "Turn ON for complete offline air-gap containment.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Text(
                        text = "Protected: Core Android OS services are automatically skipped. An UNDO banner stays available after applying.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onCutOffBulk(targetProfiles, alsoLockFullInternet, scopeLabel)
                        pendingCutoffScope = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = tactical.threat)
                ) {
                    Text("Cut Off Now")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingCutoffScope = null }) { Text("Cancel") }
            }
        )
    }

    // ADB / Shizuku Revoke Script Viewer
    adbScriptLines?.let { lines ->
        AlertDialog(
            onDismissRequest = { adbScriptLines = null },
            icon = { Icon(Icons.Filled.Terminal, null, tint = MaterialTheme.colorScheme.primary) },
            title = { Text("ADB / Shizuku OS Revoke Script") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = if (lines.isEmpty()) {
                            "Zero OS Drift permissions right now! Every unchecked permission has already been revoked in Android Settings."
                        } else {
                            "${lines.size} command(s) copied/ready to revoke unchecked permissions at the Android OS level via ADB or Shizuku:"
                        },
                        style = MaterialTheme.typography.bodySmall
                    )
                    if (lines.isNotEmpty()) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = 260.dp)
                        ) {
                            Column(
                                modifier = Modifier
                                    .verticalScroll(rememberScrollState())
                                    .padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                lines.take(60).forEach { cmd ->
                                    Text(cmd, style = MonoTelemetryStyle)
                                }
                                if (lines.size > 60) {
                                    Text(
                                        "... +${lines.size - 60} more commands (all included when copied)",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { adbScriptLines = null }) { Text("Close") }
            }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AppPermissionSummaryCard(
    app: AppPermissionProfile,
    onOpenChecklist: () -> Unit,
    onCutOffApp: () -> Unit,
    onRestoreApp: () -> Unit,
    onOpenOsSettings: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val riskColor = when {
        app.privacyRiskScore >= 65 -> tactical.threat
        app.privacyRiskScore >= 35 -> tactical.warning
        else -> tactical.safe
    }
    val borderTint = when {
        app.driftExposedCount > 0 -> tactical.warning.copy(alpha = 0.65f)
        app.cutOffCount > 0 -> tactical.threat.copy(alpha = 0.45f)
        else -> tactical.cardBorder
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(0.95.dp, borderTint),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onOpenChecklist)
            .testTag("perm_app_card_${app.packageName}")
    ) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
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
                        Spacer(Modifier.width(6.dp))
                        if (app.isCriticalCoreOs) {
                            TagBadge("CORE OS", tactical.warning)
                        } else if (app.isSideloaded) {
                            TagBadge("SIDELOAD", tactical.threat)
                        } else if (app.isSystemApp) {
                            TagBadge("SYSTEM", MaterialTheme.colorScheme.tertiary)
                        }
                    }
                    Text(
                        "${app.packageName} · ${app.installerLabel}",
                        style = MonoTelemetryStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(6.dp))
                TagBadge("RISK ${app.privacyRiskScore}", riskColor)
            }

            // Held Sensitive Domains + Status Counts
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(5.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                TagBadge(
                    "${app.osGrantedSensitiveCount} OS Granted",
                    if (app.osGrantedSensitiveCount > 0) MaterialTheme.colorScheme.primary else tactical.safe
                )
                if (app.cutOffCount > 0) {
                    TagBadge("${app.cutOffCount} Cut Off", tactical.threat)
                }
                if (app.driftExposedCount > 0) {
                    TagBadge("${app.driftExposedCount} OS Exposed", tactical.warning)
                }
                if (app.isNetworkBlocked) {
                    TagBadge("NET SEALED", tactical.safe)
                }
                app.heldDomains.sortedBy { it.ordinal }.take(4).forEach { dom ->
                    TagBadge(dom.label, MaterialTheme.colorScheme.secondary)
                }
            }

            // Action Buttons
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Button(
                    onClick = onOpenChecklist,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                    modifier = Modifier.weight(1.35f)
                ) {
                    Icon(Icons.Filled.Tune, null, Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Select (${app.entries.size})", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                }
                if (app.cutOffCount > 0) {
                    OutlinedButton(
                        onClick = onRestoreApp,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Filled.RestartAlt, null, Modifier.size(14.dp))
                        Spacer(Modifier.width(3.dp))
                        Text("Restore", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                    }
                } else {
                    OutlinedButton(
                        onClick = onCutOffApp,
                        enabled = !app.isCriticalCoreOs,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Filled.Block, null, Modifier.size(14.dp), tint = tactical.threat)
                        Spacer(Modifier.width(3.dp))
                        Text("Cut App", style = MaterialTheme.typography.labelSmall, maxLines = 1)
                    }
                }
                OutlinedButton(
                    onClick = onOpenOsSettings,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Icon(Icons.Filled.Settings, contentDescription = "Open Android App Permissions", modifier = Modifier.size(14.dp))
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun AppPermissionChecklistSheet(
    profile: AppPermissionProfile,
    onDismiss: () -> Unit,
    onTogglePermission: (String, Boolean) -> Unit,
    onCutAllSensitive: (Boolean) -> Unit,
    onAllowAllInPolicy: () -> Unit,
    onOpenOsSettings: (Boolean) -> Unit,
    onQuickBlockNet: () -> Unit,
    onToggleAppLock: (Boolean) -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val tactical = LocalTacticalColors.current

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 4.dp)
                .testTag("perm_checklist_sheet"),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // App Header
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIconBadge(packageName = profile.packageName, isSystem = profile.isSystemApp, sizeDp = 42)
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(profile.appName, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                    Text(
                        "${profile.packageName} · Risk ${profile.privacyRiskScore}/100 · ${profile.installerLabel}",
                        style = MonoTelemetryStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            // Quick Action Bar inside Sheet
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Button(
                    onClick = { onCutAllSensitive(false) },
                    enabled = !profile.isCriticalCoreOs,
                    colors = ButtonDefaults.buttonColors(containerColor = tactical.threat),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Icon(Icons.Filled.Block, null, Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Uncheck Sensitive + Seal BG", style = MaterialTheme.typography.labelSmall)
                }
                OutlinedButton(
                    onClick = onAllowAllInPolicy,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Text("Reset Checkboxes", style = MaterialTheme.typography.labelSmall)
                }
                OutlinedButton(
                    onClick = { onOpenOsSettings(false) },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Icon(Icons.Filled.Settings, null, Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("OS Permissions", style = MaterialTheme.typography.labelSmall)
                }
                OutlinedButton(
                    onClick = onQuickBlockNet,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Icon(Icons.Filled.Shield, null, Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(if (profile.isNetworkBlocked) "Net Sealed" else "Seal Full Net", style = MaterialTheme.typography.labelSmall)
                }
                OutlinedButton(
                    onClick = { onToggleAppLock(!profile.isAppLocked) },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Icon(if (profile.isAppLocked) Icons.Filled.Lock else Icons.Filled.LockOpen, null, Modifier.size(14.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(if (profile.isAppLocked) "App Locked" else "Lock App", style = MaterialTheme.typography.labelSmall)
                }
            }

            if (profile.driftExposedCount > 0) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = tactical.warning.copy(alpha = 0.14f),
                    border = BorderStroke(1.dp, tactical.warning.copy(alpha = 0.55f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(9.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Filled.Warning, null, tint = tactical.warning, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "${profile.driftExposedCount} unchecked permission(s) are still granted by Android OS. Background exfiltration is sealed by Net FVP — tap 'Revoke in OS' on any highlighted item to turn it off in Android Settings too.",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            HorizontalDivider(color = tactical.cardBorder)

            var showAllDeclaredPerms by remember(profile.packageName) { mutableStateOf(false) }
            val visibleEntries = remember(profile.entries, showAllDeclaredPerms) {
                if (showAllDeclaredPerms) profile.entries
                else profile.entries.filter { it.isDangerousOrSpecial || it.isVpnEnforceable }
                    .ifEmpty { profile.entries }
            }
            val hiddenNormalCount = (profile.entries.size - profile.entries.count { it.isDangerousOrSpecial || it.isVpnEnforceable }).coerceAtLeast(0)

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                FilterChip(
                    selected = !showAllDeclaredPerms,
                    onClick = { showAllDeclaredPerms = false },
                    label = { Text("Key (${profile.entries.size - hiddenNormalCount})", style = MaterialTheme.typography.labelSmall) }
                )
                FilterChip(
                    selected = showAllDeclaredPerms,
                    onClick = { showAllDeclaredPerms = true },
                    label = { Text("All Permissions (${profile.entries.size})", style = MaterialTheme.typography.labelSmall) },
                    modifier = Modifier.testTag("perm_show_all_declared_chip")
                )
            }

            // Individual Checkable Permission List
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 240.dp, max = 460.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                items(visibleEntries, key = { it.permissionName }) { entry ->
                    PermissionCheckboxRow(
                        entry = entry,
                        isCriticalCoreOs = profile.isCriticalCoreOs,
                        onToggle = { allowed -> onTogglePermission(entry.permissionName, allowed) },
                        onOpenOsRevoke = {
                            onOpenOsSettings(entry.permissionName == android.Manifest.permission.SYSTEM_ALERT_WINDOW)
                        }
                    )
                }
                item { Spacer(Modifier.height(18.dp)) }
            }
        }
    }
}

@Composable
private fun PermissionCheckboxRow(
    entry: AppPermissionEntry,
    isCriticalCoreOs: Boolean,
    onToggle: (Boolean) -> Unit,
    onOpenOsRevoke: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val domainIcon = iconForDomain(entry.domain)
    val rowBg = when {
        entry.hasOsDrift -> tactical.warning.copy(alpha = 0.11f)
        !entry.userAllowed -> tactical.threat.copy(alpha = 0.08f)
        else -> MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f)
    }
    val border = when {
        entry.hasOsDrift -> tactical.warning.copy(alpha = 0.5f)
        !entry.userAllowed -> tactical.threat.copy(alpha = 0.45f)
        else -> tactical.cardBorder
    }

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = rowBg,
        border = BorderStroke(0.9.dp, border),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .clickable(enabled = !isCriticalCoreOs) { onToggle(!entry.userAllowed) }
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Checkbox(
                checked = entry.userAllowed,
                enabled = !isCriticalCoreOs,
                onCheckedChange = { onToggle(it) },
                modifier = Modifier.testTag("perm_checkbox_${entry.permissionName.substringAfterLast('.')}")
            )
            Icon(
                imageVector = domainIcon,
                contentDescription = entry.domain.label,
                tint = if (entry.userAllowed) MaterialTheme.colorScheme.primary else tactical.threat,
                modifier = Modifier.size(18.dp)
            )
            Spacer(Modifier.width(8.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                    Text(
                        text = entry.shortLabel,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    TagBadge(
                        text = when {
                            entry.hasOsDrift -> "OS: GRANTED · CUT"
                            !entry.userAllowed -> "CUT OFF"
                            entry.isOsGranted -> "OS: GRANTED"
                            else -> "OS: DENIED"
                        },
                        color = when {
                            entry.hasOsDrift -> tactical.warning
                            !entry.userAllowed -> tactical.threat
                            entry.isOsGranted -> tactical.safe
                            else -> MaterialTheme.colorScheme.onSurfaceVariant
                        }
                    )
                    TagBadge(
                        text = if (entry.isVpnEnforceable) "VPN" else "OS LINK",
                        color = if (entry.isVpnEnforceable) tactical.cyanAccent else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Text(
                    text = entry.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (entry.hasOsDrift) {
                    TextButton(
                        onClick = onOpenOsRevoke,
                        contentPadding = PaddingValues(horizontal = 4.dp, vertical = 4.dp),
                        modifier = Modifier.heightIn(min = 48.dp)
                    ) {
                        Icon(Icons.Filled.Settings, null, Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Revoke in Android OS Settings", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
    }
}

private fun iconForDomain(domain: PermissionDomain): ImageVector = when (domain) {
    PermissionDomain.CAMERA_MIC -> Icons.Filled.CameraAlt
    PermissionDomain.LOCATION -> Icons.Filled.LocationOn
    PermissionDomain.SMS_CALL_LOG -> Icons.Filled.Sms
    PermissionDomain.CONTACTS_PHONE -> Icons.Filled.Contacts
    PermissionDomain.STORAGE_MEDIA -> Icons.Filled.Folder
    PermissionDomain.SENSORS_NEARBY -> Icons.Filled.Radar
    PermissionDomain.SPECIAL_ELEVATED -> Icons.Filled.Warning
    PermissionDomain.NETWORK_IDENTITY -> Icons.Filled.Public
}
