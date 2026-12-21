package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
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
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.Inventory2
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.SignalCellularOff
import androidx.compose.material.icons.filled.SimCard
import androidx.compose.material.icons.filled.Sort
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.ViewAgenda
import androidx.compose.material.icons.filled.ViewColumn
import androidx.compose.material.icons.filled.ViewList
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material.icons.filled.WifiOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.data.local.AppRuleEntity
import com.example.data.local.ConnectionLogEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.model.AppRowLayoutMode
import com.example.data.model.EndpointAction
import com.example.data.model.FirewallPreferences
import com.example.data.model.HostResolutionReport
import com.example.ui.components.AppFirewallInspectorSheet
import com.example.ui.components.AppIconCache
import com.example.ui.components.SimpleAppRowCard
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch

private enum class AppFilterTab(val label: String) {
    ALL("All"),
    USER("Installed"),
    SYSTEM("System"),
    BLOCKED("Blocked"),
    ISOLATED("Isolated"),
    LOCKED_APPS("App Locked"),
    ADS_ALLOWED("Ads Allowed"),
    LOCKDOWN("Lockdown OK"),
    PAYMENT("Payment"),
    LIVESTREAM("Livestream"),
    FG_BLOCKED("FG Blocked"),
    BG_BLOCKED("BG Blocked")
}

private enum class AppSortOption(val label: String) {
    NAME("A–Z"),
    MOST_DATA("Most Data"),
    MOST_BLOCKED("Most Blocked"),
    BLOCKED_FIRST("Blocked First")
}

private data class ButtonFeatureInfo(
    val shortCode: String,
    val title: String,
    val appName: String,
    val icon: ImageVector,
    val isCurrentlyOpen: Boolean,
    val openLabel: String,
    val blockedLabel: String,
    val plainExplanation: String,
    val onToggleNow: () -> Unit
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppsFirewallScreen(
    rules: List<AppRuleEntity>,
    prefs: FirewallPreferences,
    isSyncing: Boolean,
    foregroundPackage: String?,
    activeNetworkBadge: String,
    isolatedPackagesActive: Set<String>,
    lastUndoLabel: String?,
    hostResolutionReports: Map<String, HostResolutionReport>,
    evaluateLiveAppStatus: (AppRuleEntity) -> Pair<Boolean, String>,
    onUpdateRule: (AppRuleEntity) -> Unit,
    onUpdatePrefs: ((FirewallPreferences) -> FirewallPreferences) -> Unit,
    onToggleLockdownAll: () -> Unit,
    onSetApplyRules: (String, Boolean) -> Unit,
    onSetLockdownBypass: (String, Boolean) -> Unit,
    onSetLockdownFgBg: (String, Boolean, Boolean) -> Unit,
    onSetAllowAdsOverride: (String, Boolean) -> Unit,
    onSetAppLocked: (String, Boolean) -> Unit,
    onSetLivestreamSafe: (String, Boolean) -> Unit,
    onSetPaymentApp: (String, Boolean) -> Unit,
    onToggleAppIsolation: (String) -> Unit,
    onQuickBlockAllForApp: (AppRuleEntity) -> Unit,
    onUndoLastChange: () -> Unit,
    onDismissUndo: () -> Unit,
    onResetAppRules: (String) -> Unit,
    onOpenLockdownManager: () -> Unit,
    onBulkBlockAllApps: () -> Unit,
    onBulkBlockUserApps: () -> Unit,
    onBulkBlockSystem: () -> Unit,
    onToggleGlobalSim1Lock: () -> Unit,
    onToggleGlobalSim2Lock: () -> Unit,
    onToggleGlobalAllMobileLock: () -> Unit,
    onToggleBulkForegroundAll: () -> Unit,
    onToggleBulkBackgroundAll: () -> Unit,
    onBulkForegroundOnly: () -> Unit,
    onBulkResetAll: () -> Unit,
    onRescanApps: () -> Unit,
    onManageAppPermissions: (String) -> Unit,
    onUninstallApp: (String, Boolean) -> Unit,
    observeEndpointsForApp: (String) -> Flow<List<EndpointRuleEntity>>,
    observeLogsForApp: (String) -> Flow<List<ConnectionLogEntity>>,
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
    permissionProfiles: List<com.example.data.model.AppPermissionProfile> = emptyList(),
    onSetDataDirectionBlock: (String, Boolean, Boolean) -> Unit = { _, _, _ -> },
    onSetNoLogPolicy: (String, Boolean) -> Unit = { _, _ -> },
    onSetNoLogPolicyForAll: (Boolean) -> Unit = {},
    onSetBlockLogSharing: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockLogSharingForAll: (Boolean) -> Unit = {},
    onSetStreamDefenseControls: (String, Boolean, Boolean, Boolean) -> Unit = { _, _, _, _ -> },
    onApplyAuditSuggestion: (AppRuleEntity, com.example.data.model.AppAuditActionType) -> Unit = { _, _ -> },
    onSetBlockShortConnections: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockWriteSettings: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockOtherAppAccess: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockAdsPerApp: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockDirectRawIp: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockBlurScreenOverlay: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockGooglePlayServices: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockOtherVpnAccess: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockOtherVpnForAll: (Boolean) -> Unit = {},
    onSetBlockCleartextHttpPerApp: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockQuicPerApp: (String, Boolean) -> Unit = { _, _ -> },
    onOpenWriteSettings: (String) -> Unit = {},
    onOpenOverlaySettings: (String) -> Unit = {},
    onSetRouteThroughVpn: (String, Boolean) -> Unit = { _, _ -> },
    onSetPerAppKillSwitch: (String, Boolean) -> Unit = { _, _ -> },
    onSetVpnOnlySelectedAppsMode: (Boolean) -> Unit = {},
    onSetPerAppKillSwitchForAll: (Boolean) -> Unit = {},
    onSetBlockTelemetryFingerprinting: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockAutoUpdateEndpoints: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockWebRtcStunTurn: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockSmtpMailRelay: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockRemoteDesktopP2p: (String, Boolean) -> Unit = { _, _ -> },
    onSetBlockCloudStorageExfil: (String, Boolean) -> Unit = { _, _ -> },
    onSetAntiKick: (String, Boolean) -> Unit = { _, _ -> },
    onSetAntiBlock: (String, Boolean) -> Unit = { _, _ -> }
) {
    val tactical = LocalTacticalColors.current
    val listState = rememberLazyListState()
    val scope = rememberCoroutineScope()

    var searchQuery by remember { mutableStateOf("") }
    var selectedFilter by remember { mutableStateOf(AppFilterTab.ALL) }
    var selectedSort by remember { mutableStateOf(AppSortOption.NAME) }
    var sortMenuExpanded by remember { mutableStateOf(false) }
    var menuExpanded by remember { mutableStateOf(false) }
    var showColumnDialog by remember { mutableStateOf(false) }
    var inspectingPackage by remember { mutableStateOf<String?>(null) }
    var inspectOpenConnectionsTab by remember { mutableStateOf(false) }
    var inspectedButton by remember { mutableStateOf<ButtonFeatureInfo?>(null) }
    var expandedThumbRows by remember { mutableStateOf<Set<String>>(emptySet()) }

    val filteredRules = remember(rules, searchQuery, selectedFilter, selectedSort, prefs.isolatedPackages) {
        val base = rules.filter { rule ->
            val matchesQuery = searchQuery.isBlank() ||
                rule.appName.contains(searchQuery, ignoreCase = true) ||
                rule.packageName.contains(searchQuery, ignoreCase = true)
            val matchesTab = when (selectedFilter) {
                AppFilterTab.ALL -> true
                AppFilterTab.USER -> !rule.isSystemApp
                AppFilterTab.SYSTEM -> rule.isSystemApp
                AppFilterTab.BLOCKED -> rule.isAnyNetworkBlocked
                AppFilterTab.ISOLATED -> rule.packageName in prefs.isolatedPackages
                AppFilterTab.LOCKED_APPS -> rule.isAppLocked
                AppFilterTab.ADS_ALLOWED -> rule.allowAdsOverride
                AppFilterTab.LOCKDOWN -> rule.bypassLockdown
                AppFilterTab.PAYMENT -> rule.isPaymentApp
                AppFilterTab.LIVESTREAM -> rule.isLivestreamSafe
                AppFilterTab.FG_BLOCKED -> !rule.allowForeground
                AppFilterTab.BG_BLOCKED -> !rule.allowBackground || !rule.allowScreenOff
            }
            matchesQuery && matchesTab
        }
        when (selectedSort) {
            AppSortOption.NAME -> base.sortedWith(compareBy<AppRuleEntity> { it.isSystemApp }.thenBy { it.appName.lowercase() })
            AppSortOption.MOST_DATA -> base.sortedByDescending { it.bytesRx + it.bytesTx }
            AppSortOption.MOST_BLOCKED -> base.sortedWith(compareByDescending<AppRuleEntity> { it.blockedHits }.thenBy { it.appName.lowercase() })
            AppSortOption.BLOCKED_FIRST -> base.sortedWith(compareByDescending<AppRuleEntity> { it.isAnyNetworkBlocked }.thenBy { it.appName.lowercase() })
        }
    }

    val letterIndexMap = remember(filteredRules, selectedSort) {
        if (selectedSort != AppSortOption.NAME) emptyMap()
        else {
            val map = linkedMapOf<Char, Int>()
            filteredRules.forEachIndexed { idx, r ->
                val ch = r.appName.firstOrNull()?.uppercaseChar() ?: '#'
                val key = if (ch in 'A'..'Z') ch else '#'
                if (key !in map) map[key] = idx
            }
            map
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .testTag("apps_firewall_screen")
    ) {
        // Row 1: Compact Search + 1-Tap LOCKDOWN ALL + Layout Mode Switcher + Column Customizer + Bulk Menu
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Search apps...", style = MaterialTheme.typography.bodySmall) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = "Search apps", modifier = Modifier.size(18.dp)) },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                textStyle = MaterialTheme.typography.bodySmall,
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 46.dp)
                    .testTag("apps_search_input")
            )

            // Prominent 1-Tap LOCKDOWN ALL button (hidden in Simple Mode for calm beginner UI)
            if (!prefs.isSimpleUiMode) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = if (prefs.isLockdownMode) tactical.threat else tactical.threat.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, tactical.threat.copy(alpha = 0.7f)),
                modifier = Modifier
                    .heightIn(min = 46.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .clickable(onClick = onToggleLockdownAll)
                    .testTag("apps_lockdown_all_button")
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = if (prefs.isLockdownMode) Icons.Filled.Lock else Icons.Filled.LockOpen,
                        contentDescription = if (prefs.isLockdownMode) "Lockdown ALL Active — Click to open" else "Click to Lockdown ALL apps",
                        tint = if (prefs.isLockdownMode) Color.White else tactical.threat,
                        modifier = Modifier.size(15.dp)
                    )
                    Spacer(Modifier.width(3.dp))
                    Text(
                        text = if (prefs.isLockdownMode) "LD ON" else "LD ALL",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.ExtraBold,
                        color = if (prefs.isLockdownMode) Color.White else tactical.threat
                    )
                }
            }

            // Cycle 3 Finger-Friendly Modes: Big 8-Icon Row -> 4+4 Thumb Mode -> Detailed Cards
            IconButton(
                onClick = {
                    val nextMode = when (prefs.appRowLayoutMode) {
                        AppRowLayoutMode.SINGLE_ROW_8_BIG -> AppRowLayoutMode.THUMB_4_PLUS_4
                        AppRowLayoutMode.THUMB_4_PLUS_4 -> AppRowLayoutMode.DETAILED_CARD
                        AppRowLayoutMode.DETAILED_CARD -> AppRowLayoutMode.SINGLE_ROW_8_BIG
                    }
                    onUpdatePrefs {
                        it.copy(
                            appRowLayoutMode = nextMode,
                            compactAppListMode = nextMode != AppRowLayoutMode.DETAILED_CARD
                        )
                    }
                },
                modifier = Modifier.size(42.dp).testTag("apps_density_toggle")
            ) {
                Icon(
                    imageVector = when (prefs.appRowLayoutMode) {
                        AppRowLayoutMode.SINGLE_ROW_8_BIG -> Icons.Filled.ViewColumn
                        AppRowLayoutMode.THUMB_4_PLUS_4 -> Icons.Filled.ViewList
                        AppRowLayoutMode.DETAILED_CARD -> Icons.Filled.ViewAgenda
                    },
                    contentDescription = "Layout: ${prefs.appRowLayoutMode.label} — Tap to switch",
                    tint = MaterialTheme.colorScheme.primary
                )
            }

            IconButton(
                onClick = { showColumnDialog = true },
                modifier = Modifier.size(42.dp).testTag("apps_columns_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.Tune,
                    contentDescription = "Customize columns & row layout",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Box {
                IconButton(
                    onClick = { menuExpanded = true },
                    modifier = Modifier.size(48.dp).testTag("apps_bulk_menu_button")
                ) {
                    Icon(Icons.Filled.MoreVert, contentDescription = "Bulk lock & SIM actions")
                }
                DropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false }
                ) {
                    DropdownMenuItem(
                        text = { Text("Manage Lockdown Whitelist (FG/BG)") },
                        leadingIcon = { Icon(Icons.Filled.Lock, null, tint = tactical.threat) },
                        onClick = { menuExpanded = false; onOpenLockdownManager() }
                    )
                    HorizontalDivider()
                    DropdownMenuItem(
                        text = { Text("Lock ALL Apps (Every Network)") },
                        leadingIcon = { Icon(Icons.Filled.Block, null, tint = tactical.threat) },
                        onClick = { menuExpanded = false; onBulkBlockAllApps() }
                    )
                    DropdownMenuItem(
                        text = { Text("Lock All Installed (User) Apps") },
                        leadingIcon = { Icon(Icons.Filled.PhoneAndroid, null, tint = tactical.threat) },
                        onClick = { menuExpanded = false; onBulkBlockUserApps() }
                    )
                    DropdownMenuItem(
                        text = { Text("Lock All System Apps") },
                        leadingIcon = { Icon(Icons.Filled.Shield, null, tint = tactical.warning) },
                        onClick = { menuExpanded = false; onBulkBlockSystem() }
                    )
                    HorizontalDivider()
                    DropdownMenuItem(
                        text = { Text(if (prefs.lockSim1Global) "Unlock SIM 1 Globally" else "Lock SIM 1 Globally") },
                        leadingIcon = { Icon(Icons.Filled.SimCard, null) },
                        onClick = { menuExpanded = false; onToggleGlobalSim1Lock() }
                    )
                    DropdownMenuItem(
                        text = { Text(if (prefs.lockSim2Global) "Unlock SIM 2 / eSIM Globally" else "Lock SIM 2 / eSIM Globally") },
                        leadingIcon = { Icon(Icons.Filled.SimCard, null) },
                        onClick = { menuExpanded = false; onToggleGlobalSim2Lock() }
                    )
                    DropdownMenuItem(
                        text = { Text(if (prefs.lockAllMobileData) "Unlock All Mobile Data" else "Lock ALL Mobile (SIM) Data") },
                        leadingIcon = { Icon(Icons.Filled.SignalCellularOff, null, tint = tactical.threat) },
                        onClick = { menuExpanded = false; onToggleGlobalAllMobileLock() }
                    )
                    HorizontalDivider()
                    val allFgLockedMenu = rules.isNotEmpty() && rules.all { !it.allowForeground }
                    val allBgLockedMenu = rules.isNotEmpty() && rules.all { !it.allowBackground }
                    DropdownMenuItem(
                        text = { Text(if (allFgLockedMenu) "Unlock Foreground (FG) for ALL Apps" else "Lock Foreground (FG) for ALL Apps") },
                        leadingIcon = { Icon(if (allFgLockedMenu) Icons.Filled.Visibility else Icons.Filled.VisibilityOff, null, tint = tactical.threat) },
                        onClick = { menuExpanded = false; onToggleBulkForegroundAll() }
                    )
                    DropdownMenuItem(
                        text = { Text(if (allBgLockedMenu) "Unlock Background (BG) for ALL Apps" else "Lock Background (BG) for ALL Apps") },
                        leadingIcon = { Icon(if (allBgLockedMenu) Icons.Filled.Visibility else Icons.Filled.VisibilityOff, null, tint = tactical.warning) },
                        onClick = { menuExpanded = false; onToggleBulkBackgroundAll() }
                    )
                    DropdownMenuItem(
                        text = { Text("Foreground-Only for User Apps") },
                        leadingIcon = { Icon(Icons.Filled.VisibilityOff, null) },
                        onClick = { menuExpanded = false; onBulkForegroundOnly() }
                    )
                    DropdownMenuItem(
                        text = { Text("Reset All App & SIM Rules to Open") },
                        leadingIcon = { Icon(Icons.Filled.Check, null, tint = tactical.safe) },
                        onClick = { menuExpanded = false; onBulkResetAll() }
                    )
                    DropdownMenuItem(
                        text = { Text("Rescan Installed Apps") },
                        leadingIcon = { Icon(Icons.Filled.Refresh, null) },
                        onClick = { menuExpanded = false; onRescanApps() }
                    )
                }
            }
            } // end !prefs.isSimpleUiMode Pro toolbar controls
        }

        // Row 2: Simple Mode shows only 5 plain chips; Pro Mode shows full bulk bar + all chips
        if (prefs.isSimpleUiMode) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 10.dp, vertical = 2.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                listOf(
                    AppFilterTab.ALL,
                    AppFilterTab.USER,
                    AppFilterTab.SYSTEM,
                    AppFilterTab.BLOCKED,
                    AppFilterTab.LIVESTREAM
                ).forEach { tab ->
                    FilterChip(
                        selected = selectedFilter == tab,
                        onClick = { selectedFilter = tab },
                        label = { Text(tab.label, style = MaterialTheme.typography.labelMedium) },
                        modifier = Modifier.heightIn(min = 48.dp).testTag("apps_simple_filter_${tab.name.lowercase()}")
                    )
                }
            }
        } else {
        val allFgLocked = remember(rules) { rules.isNotEmpty() && rules.all { !it.allowForeground } }
        val allBgLocked = remember(rules) { rules.isNotEmpty() && rules.all { !it.allowBackground } }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            GlobalSimQuickPill(
                label = "FG ALL",
                locked = allFgLocked,
                openIcon = Icons.Filled.Visibility,
                lockedIcon = Icons.Filled.VisibilityOff,
                testTag = "apps_one_tap_fg_lock",
                onClick = onToggleBulkForegroundAll
            )
            GlobalSimQuickPill(
                label = "BG ALL",
                locked = allBgLocked,
                openIcon = Icons.Filled.Visibility,
                lockedIcon = Icons.Filled.VisibilityOff,
                testTag = "apps_one_tap_bg_lock",
                onClick = onToggleBulkBackgroundAll
            )
            GlobalSimQuickPill("SIM 1", locked = prefs.lockSim1Global, onClick = onToggleGlobalSim1Lock)
            GlobalSimQuickPill("SIM 2", locked = prefs.lockSim2Global, onClick = onToggleGlobalSim2Lock)
            GlobalSimQuickPill("ALL SIM", locked = prefs.lockAllMobileData, onClick = onToggleGlobalAllMobileLock)
            GlobalSimQuickPill(
                label = "LOG-BLK ALL",
                locked = prefs.blockLogSharingGlobal,
                openIcon = Icons.Filled.Visibility,
                lockedIcon = Icons.Filled.VisibilityOff,
                testTag = "apps_one_tap_log_share_all",
                onClick = { onSetBlockLogSharingForAll(!prefs.blockLogSharingGlobal) }
            )
            GlobalSimQuickPill(
                label = "NO-LOG ALL",
                locked = prefs.noLogGlobalPolicy,
                openIcon = Icons.Filled.Visibility,
                lockedIcon = Icons.Filled.VisibilityOff,
                testTag = "apps_one_tap_no_log_all",
                onClick = { onSetNoLogPolicyForAll(!prefs.noLogGlobalPolicy) }
            )
            GlobalSimQuickPill(
                label = "NO-VPN ALL",
                locked = prefs.blockOtherVpnsGlobal,
                openIcon = Icons.Filled.LockOpen,
                lockedIcon = Icons.Filled.Lock,
                testTag = "apps_one_tap_no_vpn_all",
                onClick = { onSetBlockOtherVpnForAll(!prefs.blockOtherVpnsGlobal) }
            )
            GlobalSimQuickPill(
                label = "VPN-ONLY",
                locked = prefs.vpnOnlySelectedAppsMode,
                openIcon = Icons.Filled.LockOpen,
                lockedIcon = Icons.Filled.Lock,
                testTag = "apps_one_tap_vpn_only_selected",
                onClick = { onSetVpnOnlySelectedAppsMode(!prefs.vpnOnlySelectedAppsMode) }
            )
            val allKillSwitch = remember(rules) {
                rules.isNotEmpty() && rules.filter { !it.isSystemApp }.all { it.perAppKillSwitch }
            }
            GlobalSimQuickPill(
                label = "VPN-KS ALL",
                locked = allKillSwitch,
                openIcon = Icons.Filled.LockOpen,
                lockedIcon = Icons.Filled.Lock,
                testTag = "apps_one_tap_vpn_ks_all",
                onClick = { onSetPerAppKillSwitchForAll(!allKillSwitch) }
            )

            AppFilterTab.entries.forEach { tab ->
                FilterChip(
                    selected = selectedFilter == tab,
                    onClick = { selectedFilter = tab },
                    label = { Text(tab.label, style = MaterialTheme.typography.labelSmall) },
                    modifier = Modifier.height(34.dp).testTag("apps_filter_${tab.name.lowercase()}")
                )
            }
        }
        } // end !prefs.isSimpleUiMode filter strip

        // 1-Tap Undo Banner (protects against accidental bulk locks or swipes)
        AnimatedVisibility(visible = lastUndoLabel != null) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = tactical.warning.copy(alpha = 0.16f),
                border = BorderStroke(1.dp, tactical.warning.copy(alpha = 0.6f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 10.dp, vertical = 4.dp)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = lastUndoLabel.orEmpty(),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    TextButton(
                        onClick = onUndoLastChange,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                    ) {
                        Icon(Icons.AutoMirrored.Filled.Undo, null, Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("UNDO", fontWeight = FontWeight.Bold)
                    }
                    IconButton(onClick = onDismissUndo) {
                        Icon(Icons.Filled.Close, contentDescription = "Dismiss undo", modifier = Modifier.size(18.dp))
                    }
                }
            }
        }

        // Row 3: Crisp 1-line Legend (Tap=Toggle · Hold=Guide · Swipe=Block/Isolate) + Mode Pill + Sort
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 10.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(Modifier.size(7.dp).clip(CircleShape).background(tactical.safe))
            Spacer(Modifier.width(3.dp))
            Text("OPEN", style = MaterialTheme.typography.labelSmall, color = tactical.safe, fontWeight = FontWeight.Bold)
            Spacer(Modifier.width(6.dp))
            Box(Modifier.size(7.dp).clip(CircleShape).background(tactical.threat))
            Spacer(Modifier.width(3.dp))
            Text("BLOCKED", style = MaterialTheme.typography.labelSmall, color = tactical.threat, fontWeight = FontWeight.Bold)
            Spacer(Modifier.width(6.dp))
            Text(
                text = if (prefs.isSimpleUiMode) {
                    "· ${filteredRules.size} apps · Simple Mode (tap More for Anti-Kick/Block)"
                } else {
                    "· ${filteredRules.size} · Hold icon for guide"
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Box {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { sortMenuExpanded = true }
                        .testTag("apps_sort_button")
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Filled.Sort, null, Modifier.size(13.dp), tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(3.dp))
                        Text(selectedSort.label, style = MaterialTheme.typography.labelSmall)
                    }
                }
                DropdownMenu(
                    expanded = sortMenuExpanded,
                    onDismissRequest = { sortMenuExpanded = false }
                ) {
                    AppSortOption.entries.forEach { opt ->
                        DropdownMenuItem(
                            text = { Text(opt.label) },
                            onClick = { selectedSort = opt; sortMenuExpanded = false }
                        )
                    }
                }
            }
        }

        if (isSyncing && rules.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    CircularProgressIndicator()
                    Spacer(Modifier.height(12.dp))
                    Text("Indexing installed & system apps...", style = MaterialTheme.typography.bodyMedium)
                }
            }
        } else if (filteredRules.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize().padding(32.dp), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(Icons.Filled.Radar, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(44.dp))
                    Spacer(Modifier.height(10.dp))
                    Text("No matching apps", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Try clearing your search or switching the filter chip above.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            // Main App List + Optional Right-Edge A–Z Fast-Scrubber Rail
            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                val showScrubber = letterIndexMap.size >= 6 && filteredRules.size >= 18
                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(end = if (showScrubber) 20.dp else 0.dp),
                    contentPadding = PaddingValues(
                        start = 8.dp,
                        end = 8.dp,
                        top = 4.dp,
                        bottom = 16.dp
                    ),
                    verticalArrangement = Arrangement.spacedBy(if (prefs.appRowLayoutMode == AppRowLayoutMode.DETAILED_CARD) 10.dp else 6.dp)
                ) {
                    items(filteredRules, key = { it.packageName }) { rule ->
                        val isIsolated = rule.packageName in prefs.isolatedPackages
                        val isIsolationLive = rule.packageName in isolatedPackagesActive
                        val openFeatureHelp: (ButtonFeatureInfo) -> Unit = { inspectedButton = it }

                        val cardContent: @Composable () -> Unit = {
                            if (prefs.isSimpleUiMode) {
                                val isInternetOpen = rule.allowWifi || rule.allowSim1 || rule.allowSim2
                                val areAdsBlocked = !rule.allowAdsOverride && rule.blockBackgroundTrackers
                                SimpleAppRowCard(
                                    rule = rule,
                                    onToggleInternet = {
                                        val next = !isInternetOpen
                                        onUpdateRule(
                                            rule.copy(
                                                applyRules = true,
                                                allowWifi = next,
                                                allowSim1 = next,
                                                allowSim2 = next,
                                                allowForeground = next,
                                                allowBackground = next,
                                                allowScreenOff = next,
                                                isCustomConfigured = true
                                            )
                                        )
                                    },
                                    onToggleAdsTrackers = {
                                        val blockNow = !areAdsBlocked
                                        onSetAllowAdsOverride(rule.packageName, !blockNow)
                                        onUpdateRule(rule.copy(blockBackgroundTrackers = blockNow, isCustomConfigured = true))
                                    },
                                    onToggleAntiKick = { onSetAntiKick(rule.packageName, !rule.antiKickEnabled) },
                                    onToggleAntiBlock = { onSetAntiBlock(rule.packageName, !rule.antiBlockEnabled) },
                                    onOpenDetails = {
                                        inspectOpenConnectionsTab = false
                                        inspectingPackage = rule.packageName
                                    }
                                )
                            } else when (prefs.appRowLayoutMode) {
                                AppRowLayoutMode.SINGLE_ROW_8_BIG -> {
                                    BigRightAlignedAppRow(
                                        rule = rule,
                                        prefs = prefs,
                                        isForegroundNow = foregroundPackage == rule.packageName,
                                        isIsolated = isIsolated,
                                        isIsolationLive = isIsolationLive,
                                        onToggleWifi = { onUpdateRule(rule.copy(allowWifi = !rule.allowWifi)) },
                                        onToggleSim1 = { onUpdateRule(rule.copy(allowSim1 = !rule.allowSim1)) },
                                        onToggleSim2 = { onUpdateRule(rule.copy(allowSim2 = !rule.allowSim2)) },
                                        onToggleFg = { onUpdateRule(rule.copy(allowForeground = !rule.allowForeground)) },
                                        onToggleBg = {
                                            val nextBg = !rule.allowBackground
                                            onUpdateRule(rule.copy(allowBackground = nextBg, allowScreenOff = nextBg))
                                        },
                                        onToggleAds = { onSetAllowAdsOverride(rule.packageName, !rule.allowAdsOverride) },
                                        onToggleAppLock = { onSetAppLocked(rule.packageName, !rule.isAppLocked) },
                                        onToggleLockdown = {
                                            if (rule.bypassLockdown) onSetLockdownBypass(rule.packageName, false)
                                            else onAllowInLockdownEssential(rule.packageName)
                                        },
                                        onHoldInspect = openFeatureHelp,
                                        onOpenDetail = {
                                            inspectOpenConnectionsTab = false
                                            inspectingPackage = rule.packageName
                                        }
                                    )
                                }
                                AppRowLayoutMode.THUMB_4_PLUS_4 -> {
                                    ThumbFourPlusFourAppRow(
                                        rule = rule,
                                        prefs = prefs,
                                        isForegroundNow = foregroundPackage == rule.packageName,
                                        isIsolated = isIsolated,
                                        isIsolationLive = isIsolationLive,
                                        isExpanded = rule.packageName in expandedThumbRows,
                                        onToggleExpand = {
                                            expandedThumbRows = if (rule.packageName in expandedThumbRows) {
                                                expandedThumbRows - rule.packageName
                                            } else {
                                                expandedThumbRows + rule.packageName
                                            }
                                        },
                                        onToggleWifi = { onUpdateRule(rule.copy(allowWifi = !rule.allowWifi)) },
                                        onToggleSim1 = { onUpdateRule(rule.copy(allowSim1 = !rule.allowSim1)) },
                                        onToggleSim2 = { onUpdateRule(rule.copy(allowSim2 = !rule.allowSim2)) },
                                        onToggleFg = { onUpdateRule(rule.copy(allowForeground = !rule.allowForeground)) },
                                        onToggleBg = {
                                            val nextBg = !rule.allowBackground
                                            onUpdateRule(rule.copy(allowBackground = nextBg, allowScreenOff = nextBg))
                                        },
                                        onToggleAds = { onSetAllowAdsOverride(rule.packageName, !rule.allowAdsOverride) },
                                        onToggleAppLock = { onSetAppLocked(rule.packageName, !rule.isAppLocked) },
                                        onToggleLockdown = {
                                            if (rule.bypassLockdown) onSetLockdownBypass(rule.packageName, false)
                                            else onAllowInLockdownEssential(rule.packageName)
                                        },
                                        onHoldInspect = openFeatureHelp,
                                        onOpenDetail = {
                                            inspectOpenConnectionsTab = false
                                            inspectingPackage = rule.packageName
                                        }
                                    )
                                }
                                AppRowLayoutMode.DETAILED_CARD -> {
                                    DetailedAppMatrixCard(
                                        rule = rule,
                                        prefs = prefs,
                                        isForegroundNow = foregroundPackage == rule.packageName,
                                        isIsolated = isIsolated,
                                        onToggleWifi = { onUpdateRule(rule.copy(allowWifi = !rule.allowWifi)) },
                                        onToggleSim1 = { onUpdateRule(rule.copy(allowSim1 = !rule.allowSim1)) },
                                        onToggleSim2 = { onUpdateRule(rule.copy(allowSim2 = !rule.allowSim2)) },
                                        onToggleFg = { onUpdateRule(rule.copy(allowForeground = !rule.allowForeground)) },
                                        onToggleBg = {
                                            val nextBg = !rule.allowBackground
                                            onUpdateRule(rule.copy(allowBackground = nextBg, allowScreenOff = nextBg))
                                        },
                                        onToggleAds = { onSetAllowAdsOverride(rule.packageName, !rule.allowAdsOverride) },
                                        onToggleAppLock = { onSetAppLocked(rule.packageName, !rule.isAppLocked) },
                                        onToggleApplyRules = { onSetApplyRules(rule.packageName, !rule.applyRules) },
                                        onToggleLockdownBypass = {
                                            if (rule.bypassLockdown) onSetLockdownBypass(rule.packageName, false)
                                            else onAllowInLockdownEssential(rule.packageName)
                                        },
                                        onHoldInspect = openFeatureHelp,
                                        onOpenRules = {
                                            inspectOpenConnectionsTab = false
                                            inspectingPackage = rule.packageName
                                        },
                                        onOpenConnections = {
                                            inspectOpenConnectionsTab = true
                                            inspectingPackage = rule.packageName
                                        }
                                    )
                                }
                            }
                        }

                        // Swipe Right = Quick Block All Networks | Swipe Left = Toggle Isolation Box
                        val latestRule by rememberUpdatedState(rule)
                        val swipeState = rememberSwipeToDismissBoxState(
                            positionalThreshold = { totalDistance -> totalDistance * 0.42f }
                        )
                        LaunchedEffect(swipeState.currentValue) {
                            when (swipeState.currentValue) {
                                SwipeToDismissBoxValue.StartToEnd -> {
                                    onQuickBlockAllForApp(latestRule)
                                    swipeState.snapTo(SwipeToDismissBoxValue.Settled)
                                }
                                SwipeToDismissBoxValue.EndToStart -> {
                                    onToggleAppIsolation(latestRule.packageName)
                                    swipeState.snapTo(SwipeToDismissBoxValue.Settled)
                                }
                                SwipeToDismissBoxValue.Settled -> Unit
                            }
                        }

                        SwipeToDismissBox(
                            state = swipeState,
                            backgroundContent = {
                                val direction = swipeState.dismissDirection
                                val bgColor = when (direction) {
                                    SwipeToDismissBoxValue.StartToEnd -> tactical.threat.copy(alpha = 0.25f)
                                    SwipeToDismissBoxValue.EndToStart -> tactical.cyanAccent.copy(alpha = 0.25f)
                                    else -> Color.Transparent
                                }
                                Row(
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .clip(RoundedCornerShape(14.dp))
                                        .background(bgColor)
                                        .padding(horizontal = 16.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = if (direction == SwipeToDismissBoxValue.StartToEnd) {
                                        Arrangement.Start
                                    } else {
                                        Arrangement.End
                                    }
                                ) {
                                    if (direction == SwipeToDismissBoxValue.StartToEnd) {
                                        Icon(Icons.Filled.Block, null, tint = tactical.threat, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("Block All Net", style = MaterialTheme.typography.labelMedium, color = tactical.threat, fontWeight = FontWeight.Bold)
                                    } else if (direction == SwipeToDismissBoxValue.EndToStart) {
                                        Text(
                                            if (isIsolated) "Remove from Box" else "Add to Isolation Box",
                                            style = MaterialTheme.typography.labelMedium,
                                            color = tactical.cyanAccent,
                                            fontWeight = FontWeight.Bold
                                        )
                                        Spacer(Modifier.width(6.dp))
                                        Icon(Icons.Filled.Inventory2, null, tint = tactical.cyanAccent, modifier = Modifier.size(18.dp))
                                    }
                                }
                            },
                            content = { cardContent() }
                        )
                    }
                }

                // Right-Edge A–Z Fast-Scrubber Rail
                if (showScrubber) {
                    val letters = remember(letterIndexMap) { letterIndexMap.keys.toList() }
                    Column(
                        modifier = Modifier
                            .align(Alignment.CenterEnd)
                            .fillMaxHeight()
                            .width(20.dp)
                            .padding(vertical = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.SpaceEvenly
                    ) {
                        letters.forEach { letter ->
                            Text(
                                text = letter.toString(),
                                style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.sp, lineHeight = 10.sp),
                                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.85f),
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(4.dp))
                                    .clickable {
                                        letterIndexMap[letter]?.let { idx ->
                                            scope.launch { listState.animateScrollToItem(idx) }
                                        }
                                    }
                                    .padding(horizontal = 2.dp, vertical = 1.dp)
                            )
                        }
                    }
                }
            }
        }
    }

    // Hold-to-Inspect Feature Guide Popover Dialog
    inspectedButton?.let { info ->
        val stateTint = if (info.isCurrentlyOpen) tactical.safe else tactical.threat
        AlertDialog(
            onDismissRequest = { inspectedButton = null },
            icon = {
                Icon(info.icon, contentDescription = null, tint = stateTint, modifier = Modifier.size(30.dp))
            },
            title = {
                Text("${info.title} (${info.shortCode})", style = MaterialTheme.typography.titleMedium)
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "App: ${info.appName}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = stateTint.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, stateTint.copy(alpha = 0.6f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = if (info.isCurrentlyOpen) "Current State: ${info.openLabel}"
                            else "Current State: ${info.blockedLabel}",
                            style = MaterialTheme.typography.labelLarge,
                            color = stateTint,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                        )
                    }
                    Text(
                        text = info.plainExplanation,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "Tip: Quick-tap any icon to toggle instantly. Hold any icon anytime to inspect its feature.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        info.onToggleNow()
                        inspectedButton = null
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (info.isCurrentlyOpen) tactical.threat else tactical.safe
                    )
                ) {
                    Text(if (info.isCurrentlyOpen) "Switch to Blocked / Secured" else "Switch to Open / Allowed")
                }
            },
            dismissButton = {
                TextButton(onClick = { inspectedButton = null }) { Text("Close") }
            }
        )
    }

    if (showColumnDialog) {
        ColumnCustomizerDialog(
            prefs = prefs,
            onUpdatePrefs = onUpdatePrefs,
            onDismiss = { showColumnDialog = false }
        )
    }

    val activeRule = inspectingPackage?.let { pkg -> rules.firstOrNull { it.packageName == pkg } }
    if (activeRule != null) {
        val endpoints by remember(activeRule.packageName) {
            observeEndpointsForApp(activeRule.packageName)
        }.collectAsStateWithLifecycle(initialValue = emptyList())
        val appLogs by remember(activeRule.packageName) {
            observeLogsForApp(activeRule.packageName)
        }.collectAsStateWithLifecycle(initialValue = emptyList())
        val liveStatus = remember(activeRule, prefs, activeNetworkBadge) {
            evaluateLiveAppStatus(activeRule)
        }

        AppFirewallInspectorSheet(
            rule = activeRule,
            activeNetworkBadge = activeNetworkBadge,
            isBlockedNow = liveStatus.first,
            liveStatusReason = liveStatus.second,
            globalAdBlockEnabled = prefs.adBlockerGlobalEnabled,
            endpoints = endpoints,
            recentAppLogs = appLogs,
            hostResolutionReports = hostResolutionReports,
            initialTabConnections = inspectOpenConnectionsTab,
            onDismiss = { inspectingPackage = null },
            onUpdateRule = onUpdateRule,
            onSetApplyRules = onSetApplyRules,
            onSetLockdownBypass = onSetLockdownBypass,
            onSetLockdownFgBg = onSetLockdownFgBg,
            onSetAllowAdsOverride = onSetAllowAdsOverride,
            onSetAppLocked = onSetAppLocked,
            onSetLivestreamSafe = onSetLivestreamSafe,
            onSetPaymentApp = onSetPaymentApp,
            onResetAppRules = onResetAppRules,
            onManagePermissions = {
                val pkg = activeRule.packageName
                inspectingPackage = null
                onManageAppPermissions(pkg)
            },
            onUninstallApp = { onUninstallApp(activeRule.packageName, activeRule.isSystemApp) },
            onAddEndpointRule = onAddEndpointRule,
            onDeleteEndpointRule = onDeleteEndpointRule,
            onBlockDomainGlobally = onBlockDomainGlobally,
            onReResolveConnection = onReResolveConnection,
            onClearAppLogs = onClearAppLogs,
            onAllowInLockdownEssential = onAllowInLockdownEssential,
            onSetLockdownEssentialOnly = onSetLockdownEssentialOnly,
            onSetStreamHold = onSetStreamHold,
            onSetBlockIpSharing = onSetBlockIpSharing,
            onSetBlockLocationSharing = onSetBlockLocationSharing,
            onSetPushControls = onSetPushControls,
            onSetBlockOverlayTriggers = onSetBlockOverlayTriggers,
            onSetStreamMediaOnlyMode = onSetStreamMediaOnlyMode,
            prefs = prefs,
            permissionProfile = permissionProfiles.firstOrNull { it.packageName == activeRule.packageName },
            onSetDataDirectionBlock = onSetDataDirectionBlock,
            onSetNoLogPolicy = onSetNoLogPolicy,
            onSetBlockLogSharing = onSetBlockLogSharing,
            onSetStreamDefenseControls = onSetStreamDefenseControls,
            onApplyAuditSuggestion = { actionType -> onApplyAuditSuggestion(activeRule, actionType) },
            onSetBlockShortConnections = onSetBlockShortConnections,
            onSetBlockWriteSettings = onSetBlockWriteSettings,
            onSetBlockOtherAppAccess = onSetBlockOtherAppAccess,
            onSetBlockAdsPerApp = onSetBlockAdsPerApp,
            onSetBlockDirectRawIp = onSetBlockDirectRawIp,
            onSetBlockBlurScreenOverlay = onSetBlockBlurScreenOverlay,
            onSetBlockGooglePlayServices = onSetBlockGooglePlayServices,
            onSetBlockOtherVpnAccess = onSetBlockOtherVpnAccess,
            onSetBlockCleartextHttpPerApp = onSetBlockCleartextHttpPerApp,
            onSetBlockQuicPerApp = onSetBlockQuicPerApp,
            onOpenWriteSettings = onOpenWriteSettings,
            onOpenOverlaySettings = onOpenOverlaySettings,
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
    }
}

@Composable
private fun GlobalSimQuickPill(
    label: String,
    locked: Boolean,
    openIcon: ImageVector = Icons.Filled.SimCard,
    lockedIcon: ImageVector = Icons.Filled.Lock,
    testTag: String? = null,
    onClick: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val tint = if (locked) tactical.threat else tactical.safe
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = tint.copy(alpha = if (locked) 0.22f else 0.12f),
        border = BorderStroke(1.dp, tint.copy(alpha = 0.65f)),
        modifier = Modifier
            .height(36.dp)
            .clip(RoundedCornerShape(8.dp))
            .clickable(onClick = onClick)
            .then(if (testTag != null) Modifier.testTag(testTag) else Modifier)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 9.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = if (locked) lockedIcon else openIcon,
                contentDescription = "$label 1-tap toggle",
                tint = tint,
                modifier = Modifier.size(14.dp)
            )
            Spacer(Modifier.width(4.dp))
            Text(
                text = if (locked) "$label: LOCKED" else "$label: OPEN",
                style = MaterialTheme.typography.labelSmall,
                color = tint,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

/**
 * MODE 1 (DEFAULT): Single-Row Bigger Finger-Friendly Icons — ZERO wasted right space!
 * Starts aligned from the right edge (Arrangement.End) and stretches cleanly across full width
 * with 46dp touch height and 18dp crisp icons. Tap = toggle, Hold = plain-English feature guide!
 */
@Composable
private fun BigRightAlignedAppRow(
    rule: AppRuleEntity,
    prefs: FirewallPreferences,
    isForegroundNow: Boolean,
    isIsolated: Boolean,
    isIsolationLive: Boolean,
    onToggleWifi: () -> Unit,
    onToggleSim1: () -> Unit,
    onToggleSim2: () -> Unit,
    onToggleFg: () -> Unit,
    onToggleBg: () -> Unit,
    onToggleAds: () -> Unit,
    onToggleAppLock: () -> Unit,
    onToggleLockdown: () -> Unit,
    onHoldInspect: (ButtonFeatureInfo) -> Unit,
    onOpenDetail: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val adsAllowedEffective = !prefs.adBlockerGlobalEnabled || rule.allowAdsOverride
    val sim1Effective = rule.allowSim1 && !prefs.lockSim1Global && !prefs.lockAllMobileData
    val sim2Effective = rule.allowSim2 && !prefs.lockSim2Global && !prefs.lockAllMobileData

    val pills = buildToggleSpecs(
        rule = rule,
        prefs = prefs,
        sim1Effective = sim1Effective,
        sim2Effective = sim2Effective,
        adsAllowedEffective = adsAllowedEffective,
        onToggleWifi = onToggleWifi,
        onToggleSim1 = onToggleSim1,
        onToggleSim2 = onToggleSim2,
        onToggleFg = onToggleFg,
        onToggleBg = onToggleBg,
        onToggleAds = onToggleAds,
        onToggleAppLock = onToggleAppLock,
        onToggleLockdown = onToggleLockdown
    )

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(
            width = if (isIsolationLive) 1.3.dp else 0.9.dp,
            color = when {
                isIsolationLive -> tactical.cyanAccent.copy(alpha = 0.8f)
                !rule.applyRules -> tactical.warning.copy(alpha = 0.55f)
                rule.isAnyNetworkBlocked -> tactical.threat.copy(alpha = 0.42f)
                else -> tactical.cardBorder
            }
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onOpenDetail)
    ) {
        Column(modifier = Modifier.padding(horizontal = 8.dp, vertical = 7.dp)) {
            AppHeaderLine(rule, isForegroundNow, isIsolated, isIsolationLive)
            Spacer(Modifier.height(6.dp))

            // Full-width, right-aligned single row — ZERO dead space left!
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.End),
                verticalAlignment = Alignment.CenterVertically
            ) {
                val stretchFull = pills.size >= 5
                pills.forEach { spec ->
                    FingerBigIconPill(
                        spec = spec,
                        iconSizeDp = if (pills.size <= 6) 20 else 18,
                        heightDp = 46,
                        modifier = if (stretchFull) Modifier.weight(1f) else Modifier.width(58.dp),
                        onClick = spec.onToggle,
                        onLongClick = { onHoldInspect(spec.toFeatureInfo(rule.appName)) }
                    )
                }
            }
        }
    }
}

/**
 * MODE 2 (4+4 THUMB MODE): 4 extra-wide right-aligned primary buttons + 1-tap "+4" expand pill
 * that smoothly reveals the secondary 4 extra-wide buttons right-aligned underneath!
 */
@Composable
private fun ThumbFourPlusFourAppRow(
    rule: AppRuleEntity,
    prefs: FirewallPreferences,
    isForegroundNow: Boolean,
    isIsolated: Boolean,
    isIsolationLive: Boolean,
    isExpanded: Boolean,
    onToggleExpand: () -> Unit,
    onToggleWifi: () -> Unit,
    onToggleSim1: () -> Unit,
    onToggleSim2: () -> Unit,
    onToggleFg: () -> Unit,
    onToggleBg: () -> Unit,
    onToggleAds: () -> Unit,
    onToggleAppLock: () -> Unit,
    onToggleLockdown: () -> Unit,
    onHoldInspect: (ButtonFeatureInfo) -> Unit,
    onOpenDetail: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val adsAllowedEffective = !prefs.adBlockerGlobalEnabled || rule.allowAdsOverride
    val sim1Effective = rule.allowSim1 && !prefs.lockSim1Global && !prefs.lockAllMobileData
    val sim2Effective = rule.allowSim2 && !prefs.lockSim2Global && !prefs.lockAllMobileData

    val allSpecs = buildToggleSpecs(
        rule, prefs, sim1Effective, sim2Effective, adsAllowedEffective,
        onToggleWifi, onToggleSim1, onToggleSim2, onToggleFg, onToggleBg,
        onToggleAds, onToggleAppLock, onToggleLockdown
    )
    val primaryCodes = setOf("WiFi", "S1", "S2", "BG")
    val primarySpecs = allSpecs.filter { it.label in primaryCodes }.ifEmpty { allSpecs.take(4) }
    val secondarySpecs = allSpecs.filter { it !in primarySpecs }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(
            width = if (isIsolationLive) 1.3.dp else 0.9.dp,
            color = when {
                isIsolationLive -> tactical.cyanAccent.copy(alpha = 0.8f)
                rule.isAnyNetworkBlocked -> tactical.threat.copy(alpha = 0.42f)
                else -> tactical.cardBorder
            }
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onOpenDetail)
    ) {
        Column(modifier = Modifier.padding(horizontal = 8.dp, vertical = 7.dp)) {
            AppHeaderLine(rule, isForegroundNow, isIsolated, isIsolationLive)
            Spacer(Modifier.height(6.dp))

            // Primary 4 large buttons + "+4" expand button aligned from right
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.End),
                verticalAlignment = Alignment.CenterVertically
            ) {
                primarySpecs.forEach { spec ->
                    FingerBigIconPill(
                        spec = spec,
                        iconSizeDp = 21,
                        heightDp = 48,
                        modifier = Modifier.weight(1f),
                        onClick = spec.onToggle,
                        onLongClick = { onHoldInspect(spec.toFeatureInfo(rule.appName)) }
                    )
                }
                if (secondarySpecs.isNotEmpty()) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.primary.copy(alpha = if (isExpanded) 0.24f else 0.12f),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)),
                        modifier = Modifier
                            .width(50.dp)
                            .height(48.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .clickable(onClick = onToggleExpand)
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.Center
                        ) {
                            Icon(
                                imageVector = if (isExpanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                                contentDescription = if (isExpanded) "Hide extra 4 buttons" else "Show 4 more buttons",
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(19.dp)
                            )
                            Text(
                                text = if (isExpanded) "Less" else "+${secondarySpecs.size}",
                                style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.5.sp),
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                }
            }

            AnimatedVisibility(visible = isExpanded && secondarySpecs.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 5.dp),
                    horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.End),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    secondarySpecs.forEach { spec ->
                        FingerBigIconPill(
                            spec = spec,
                            iconSizeDp = 20,
                            heightDp = 46,
                            modifier = Modifier.weight(1f),
                            onClick = spec.onToggle,
                            onLongClick = { onHoldInspect(spec.toFeatureInfo(rule.appName)) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AppHeaderLine(
    rule: AppRuleEntity,
    isForegroundNow: Boolean,
    isIsolated: Boolean,
    isIsolationLive: Boolean
) {
    val tactical = LocalTacticalColors.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth()
    ) {
        AppIconBadge(packageName = rule.packageName, isSystem = rule.isSystemApp, sizeDp = 26)
        Spacer(Modifier.width(7.dp))
        Text(
            text = rule.appName,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (isIsolated) {
            Spacer(Modifier.width(4.dp))
            TinyTag(
                text = if (isIsolationLive) "BOX ON" else "BOX",
                color = tactical.cyanAccent
            )
        }
        if (rule.isPaymentApp) {
            Spacer(Modifier.width(4.dp))
            TinyTag("PAY", tactical.safe)
        }
        if (rule.bypassLockdown && rule.lockdownEssentialOnly) {
            Spacer(Modifier.width(4.dp))
            TinyTag("LD-E", tactical.safe)
        }
        if (rule.streamHoldEnabled || rule.streamMediaOnlyMode) {
            Spacer(Modifier.width(4.dp))
            TinyTag(if (rule.streamMediaOnlyMode) "MEDIA" else "HOLD", tactical.cyanAccent)
        } else if (rule.isLivestreamSafe) {
            Spacer(Modifier.width(4.dp))
            TinyTag("STREAM", tactical.cyanAccent)
        }
        if (rule.blockPushForeground || rule.blockPushBackground || rule.blockPushInApp) {
            Spacer(Modifier.width(4.dp))
            TinyTag("PUSH", tactical.trackerAccent)
        }
        if (rule.blockLogSharing || rule.noLogPolicy) {
            Spacer(Modifier.width(4.dp))
            TinyTag(if (rule.noLogPolicy) "NO-LOG" else "LOG-BLK", tactical.safe)
        }
        if (rule.blockIncomingData || rule.blockOutgoingData) {
            Spacer(Modifier.width(4.dp))
            TinyTag(
                text = when {
                    rule.blockIncomingData && rule.blockOutgoingData -> "IN/OUT"
                    rule.blockOutgoingData -> "NO-OUT"
                    else -> "NO-IN"
                },
                color = tactical.threat
            )
        }
        if (rule.isSystemApp) {
            Spacer(Modifier.width(4.dp))
            TinyTag("SYS", MaterialTheme.colorScheme.tertiary)
        }
        if (isForegroundNow) {
            Spacer(Modifier.width(4.dp))
            Box(Modifier.size(7.dp).clip(CircleShape).background(tactical.safe))
            Spacer(Modifier.width(3.dp))
            TinyTag("LIVE", tactical.safe)
        }
        if (!rule.applyRules) {
            Spacer(Modifier.width(4.dp))
            TinyTag("BYPASS", tactical.warning)
        }
        if (rule.blockedHits > 0) {
            Spacer(Modifier.width(4.dp))
            TinyTag("${rule.blockedHits} blk", tactical.threat)
        } else if (rule.bytesRx + rule.bytesTx > 0L) {
            Spacer(Modifier.width(4.dp))
            Text(
                text = formatBytes(rule.bytesRx + rule.bytesTx),
                style = MonoTelemetryStyle.copy(fontSize = 10.sp),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

private data class TogglePillSpec(
    val label: String,
    val fullTitle: String,
    val icon: ImageVector,
    val isOpen: Boolean,
    val openLabel: String,
    val blockedLabel: String,
    val explanation: String,
    val onToggle: () -> Unit
) {
    fun toFeatureInfo(appName: String) = ButtonFeatureInfo(
        shortCode = label,
        title = fullTitle,
        appName = appName,
        icon = icon,
        isCurrentlyOpen = isOpen,
        openLabel = openLabel,
        blockedLabel = blockedLabel,
        plainExplanation = explanation,
        onToggleNow = onToggle
    )
}

private fun buildToggleSpecs(
    rule: AppRuleEntity,
    prefs: FirewallPreferences,
    sim1Effective: Boolean,
    sim2Effective: Boolean,
    adsAllowedEffective: Boolean,
    onToggleWifi: () -> Unit,
    onToggleSim1: () -> Unit,
    onToggleSim2: () -> Unit,
    onToggleFg: () -> Unit,
    onToggleBg: () -> Unit,
    onToggleAds: () -> Unit,
    onToggleAppLock: () -> Unit,
    onToggleLockdown: () -> Unit
): List<TogglePillSpec> = buildList {
    if (prefs.showColWifi) {
        add(
            TogglePillSpec(
                label = "WiFi",
                fullTitle = "Wi-Fi Network Access",
                icon = if (rule.allowWifi) Icons.Filled.Wifi else Icons.Filled.WifiOff,
                isOpen = rule.allowWifi,
                openLabel = "OPEN (Wi-Fi Allowed)",
                blockedLabel = "BLOCKED (Wi-Fi Secured)",
                explanation = "Controls whether this app can use your Wi-Fi connection. Turn red (Blocked) to keep it completely offline on Wi-Fi.",
                onToggle = onToggleWifi
            )
        )
    }
    if (prefs.showColSim1) {
        add(
            TogglePillSpec(
                label = "S1",
                fullTitle = "SIM 1 Mobile Data",
                icon = Icons.Filled.SimCard,
                isOpen = sim1Effective,
                openLabel = "OPEN (SIM 1 Allowed)",
                blockedLabel = "BLOCKED (SIM 1 Secured)",
                explanation = "Controls mobile cellular data specifically on SIM Slot 1. Great for stopping data-hungry apps from burning your SIM 1 plan.",
                onToggle = onToggleSim1
            )
        )
    }
    if (prefs.showColSim2) {
        add(
            TogglePillSpec(
                label = "S2",
                fullTitle = "SIM 2 / eSIM Data",
                icon = Icons.Filled.SimCard,
                isOpen = sim2Effective,
                openLabel = "OPEN (SIM 2 / eSIM Allowed)",
                blockedLabel = "BLOCKED (SIM 2 / eSIM Secured)",
                explanation = "Controls mobile cellular data specifically on your second SIM card or eSIM independently from SIM 1.",
                onToggle = onToggleSim2
            )
        )
    }
    if (prefs.showColFg) {
        add(
            TogglePillSpec(
                label = "FG",
                fullTitle = "Foreground Connection",
                icon = Icons.Filled.Visibility,
                isOpen = rule.allowForeground,
                openLabel = "OPEN (Allowed while on screen)",
                blockedLabel = "BLOCKED (No net even on screen)",
                explanation = "Controls internet access while this app is open on your screen right in front of you. Separate from Background (BG) access.",
                onToggle = onToggleFg
            )
        )
    }
    if (prefs.showColBg) {
        add(
            TogglePillSpec(
                label = "BG",
                fullTitle = "Background & Screen-Off Data",
                icon = Icons.Filled.VisibilityOff,
                isOpen = rule.allowBackground,
                openLabel = "OPEN (Allowed in background)",
                blockedLabel = "BLOCKED (Silent background sealed)",
                explanation = "Stops apps from secretly phoning home, uploading telemetry, or draining battery when you minimize them or turn off the screen.",
                onToggle = onToggleBg
            )
        )
    }
    if (prefs.showColAds) {
        add(
            TogglePillSpec(
                label = "Ads",
                fullTitle = "Per-App AdBlocker Override",
                icon = Icons.Filled.GppBad,
                isOpen = adsAllowedEffective,
                openLabel = "OPEN (Ads Allowed for this app)",
                blockedLabel = "BLOCKED (Ads Stripped & Secured)",
                explanation = "Green allows ads specifically for this app (useful if an app needs rewarded ads). Red strips ad networks while keeping the app working.",
                onToggle = onToggleAds
            )
        )
    }
    if (prefs.showColLock) {
        add(
            TogglePillSpec(
                label = "Lock",
                fullTitle = "Biometric / Pattern / PIN App Lock",
                icon = if (rule.isAppLocked) Icons.Filled.Key else Icons.Filled.LockOpen,
                isOpen = !rule.isAppLocked,
                openLabel = "OPEN (Not Password-Locked)",
                blockedLabel = "LOCKED (Requires Vault Unlock)",
                explanation = "When red/locked, opening this app immediately triggers your Fingerprint, 3×3 Pattern, or PIN screen so nobody else can peek inside.",
                onToggle = onToggleAppLock
            )
        )
    }
    if (prefs.showColLockdown) {
        add(
            TogglePillSpec(
                label = if (rule.bypassLockdown && rule.lockdownEssentialOnly) "LD-E" else "LD",
                fullTitle = "Allow in Lockdown (Essential-Only)",
                icon = if (rule.bypassLockdown) Icons.Filled.LockOpen else Icons.Filled.Lock,
                isOpen = rule.bypassLockdown,
                openLabel = if (rule.lockdownEssentialOnly) "ESSENTIAL-ONLY (Allowed in Lockdown)" else "WHITELISTED (Allowed in Lockdown)",
                blockedLabel = "SEALED (Blocked in Lockdown Mode)",
                explanation = "1-tap allows this app in Lockdown Mode with ONLY essential connections (ads, FG+BG trackers, cleartext HTTP, IP-sharing, and location endpoints stay blocked). Tap again to seal it back.",
                onToggle = onToggleLockdown
            )
        )
    }
}

/**
 * Finger-friendly big-icon toggle button with ZERO dead-space layout bug:
 * receives Modifier.weight(1f) directly on the Surface, supports tap=toggle AND long-press=feature guide!
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun FingerBigIconPill(
    spec: TogglePillSpec,
    iconSizeDp: Int,
    heightDp: Int,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
    onLongClick: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val haptic = LocalHapticFeedback.current
    val tint = if (spec.isOpen) tactical.safe else tactical.threat
    val interactionSource = remember { MutableInteractionSource() }
    val isHovered by interactionSource.collectIsHoveredAsState()

    Surface(
        shape = RoundedCornerShape(10.dp),
        color = tint.copy(alpha = if (isHovered) 0.30f else if (spec.isOpen) 0.14f else 0.22f),
        border = BorderStroke(
            width = if (isHovered) 1.5.dp else 1.dp,
            color = tint.copy(alpha = if (isHovered) 0.95f else 0.62f)
        ),
        modifier = modifier
            .height(heightDp.dp)
            .clip(RoundedCornerShape(10.dp))
            .hoverable(interactionSource)
            .combinedClickable(
                interactionSource = interactionSource,
                indication = androidx.compose.material3.ripple(),
                onClick = onClick,
                onLongClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    onLongClick()
                }
            )
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 2.dp, vertical = 2.dp)
        ) {
            Icon(
                imageVector = spec.icon,
                contentDescription = "${spec.fullTitle}: ${if (spec.isOpen) spec.openLabel else spec.blockedLabel}",
                tint = tint,
                modifier = Modifier.size(iconSizeDp.dp)
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = spec.label,
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.5.sp, lineHeight = 11.sp),
                fontWeight = FontWeight.ExtraBold,
                color = tint,
                maxLines = 1
            )
        }
    }
}

@Composable
private fun DetailedAppMatrixCard(
    rule: AppRuleEntity,
    prefs: FirewallPreferences,
    isForegroundNow: Boolean,
    isIsolated: Boolean,
    onToggleWifi: () -> Unit,
    onToggleSim1: () -> Unit,
    onToggleSim2: () -> Unit,
    onToggleFg: () -> Unit,
    onToggleBg: () -> Unit,
    onToggleAds: () -> Unit,
    onToggleAppLock: () -> Unit,
    onToggleApplyRules: () -> Unit,
    onToggleLockdownBypass: () -> Unit,
    onHoldInspect: (ButtonFeatureInfo) -> Unit,
    onOpenRules: () -> Unit,
    onOpenConnections: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val adsAllowed = !prefs.adBlockerGlobalEnabled || rule.allowAdsOverride
    val sim1Eff = rule.allowSim1 && !prefs.lockSim1Global && !prefs.lockAllMobileData
    val sim2Eff = rule.allowSim2 && !prefs.lockSim2Global && !prefs.lockAllMobileData
    val specs = buildToggleSpecs(
        rule, prefs, sim1Eff, sim2Eff, adsAllowed,
        onToggleWifi, onToggleSim1, onToggleSim2, onToggleFg, onToggleBg,
        onToggleAds, onToggleAppLock, onToggleLockdownBypass
    )

    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(
            width = 1.dp,
            color = if (!rule.applyRules) tactical.warning.copy(alpha = 0.6f)
            else if (rule.isAnyNetworkBlocked) tactical.threat.copy(alpha = 0.45f)
            else tactical.cardBorder
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .clickable(onClick = onOpenRules)
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIconBadge(packageName = rule.packageName, isSystem = rule.isSystemApp, sizeDp = 38)
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = rule.appName,
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        if (isIsolated) {
                            Spacer(Modifier.width(5.dp))
                            TagBadge("BOX", tactical.cyanAccent)
                        }
                        if (rule.isSystemApp) {
                            Spacer(Modifier.width(5.dp))
                            TagBadge("SYS", MaterialTheme.colorScheme.tertiary)
                        }
                        if (isForegroundNow) {
                            Spacer(Modifier.width(5.dp))
                            TagBadge("LIVE", tactical.safe)
                        }
                    }
                    val activeControlBadges = remember(
                        rule.perAppKillSwitch,
                        rule.routeThroughVpn,
                        rule.blockGooglePlayServices,
                        rule.blockOtherVpnAccess,
                        rule.blockShortConnections,
                        rule.blockWriteSettings,
                        rule.blockOtherAppAccess,
                        rule.blockDirectRawIp,
                        rule.blockBlurScreenOverlay,
                        rule.blockAdsPerApp,
                        rule.blockTelemetryFingerprinting,
                        rule.blockAutoUpdateEndpoints,
                        rule.blockWebRtcStunTurn,
                        rule.blockSmtpMailRelay,
                        rule.blockRemoteDesktopP2p,
                        rule.blockCloudStorageExfil
                    ) {
                        buildList {
                            if (rule.perAppKillSwitch) add("VPN-KS" to tactical.threat)
                            else if (!rule.routeThroughVpn) add("DIRECT" to tactical.warning)
                            if (rule.blockGooglePlayServices) add("GMS" to tactical.trackerAccent)
                            if (rule.blockOtherVpnAccess) add("VPN-X" to tactical.threat)
                            if (rule.blockShortConnections) add("SHORT" to tactical.warning)
                            if (rule.blockWriteSettings) add("WSET" to tactical.warning)
                            if (rule.blockOtherAppAccess) add("IPC" to tactical.warning)
                            if (rule.blockDirectRawIp) add("RAW" to tactical.warning)
                            if (rule.blockBlurScreenOverlay) add("BLUR" to tactical.cyanAccent)
                            if (rule.blockAdsPerApp) add("NO-AD" to tactical.safe)
                            if (rule.blockTelemetryFingerprinting) add("ANTI-FP" to tactical.safe)
                            if (rule.blockAutoUpdateEndpoints) add("NO-UPD" to tactical.warning)
                            if (rule.blockWebRtcStunTurn) add("WRTC" to tactical.cyanAccent)
                            if (rule.blockSmtpMailRelay) add("SMTP" to tactical.threat)
                            if (rule.blockRemoteDesktopP2p) add("P2P" to tactical.threat)
                            if (rule.blockCloudStorageExfil) add("EXFIL" to tactical.threat)
                        }
                    }
                    if (activeControlBadges.isNotEmpty()) {
                        Spacer(Modifier.height(3.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            activeControlBadges.take(5).forEach { (label, color) ->
                                TagBadge(label, color)
                            }
                            if (activeControlBadges.size > 5) {
                                TagBadge("+${activeControlBadges.size - 5}", MaterialTheme.colorScheme.primary)
                            }
                        }
                    }
                    Text(
                        text = "${rule.packageName} · RX ${formatBytes(rule.bytesRx)} · TX ${formatBytes(rule.bytesTx)}",
                        style = MonoTelemetryStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            // Two crisp 4-button rows with 48dp touch height + long-press feature guide
            specs.chunked(4).forEach { chunk ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.End)
                ) {
                    chunk.forEach { spec ->
                        FingerBigIconPill(
                            spec = spec,
                            iconSizeDp = 20,
                            heightDp = 48,
                            modifier = Modifier.weight(1f),
                            onClick = spec.onToggle,
                            onLongClick = { onHoldInspect(spec.toFeatureInfo(rule.appName)) }
                        )
                    }
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                MiniActionPill(
                    label = if (rule.applyRules) "Rules: ON" else "Rules: OFF",
                    subHint = if (rule.applyRules) "Secured" else "Bypassed",
                    icon = Icons.Filled.Shield,
                    tint = if (rule.applyRules) tactical.safe else tactical.warning,
                    modifier = Modifier.weight(1f),
                    onClick = onToggleApplyRules
                )
                MiniActionPill(
                    label = "Connections",
                    subHint = "IPv4/v6 & DNS",
                    icon = Icons.Filled.Dns,
                    tint = MaterialTheme.colorScheme.secondary,
                    modifier = Modifier.weight(1f),
                    onClick = onOpenConnections
                )
            }
        }
    }
}

@Composable
private fun ColumnCustomizerDialog(
    prefs: FirewallPreferences,
    onUpdatePrefs: ((FirewallPreferences) -> FirewallPreferences) -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Row Layout & Visible Columns") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Row Style:", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                AppRowLayoutMode.entries.forEach { mode ->
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .clickable {
                                onUpdatePrefs {
                                    it.copy(
                                        appRowLayoutMode = mode,
                                        compactAppListMode = mode != AppRowLayoutMode.DETAILED_CARD
                                    )
                                }
                            }
                            .padding(vertical = 4.dp)
                    ) {
                        Checkbox(
                            checked = prefs.appRowLayoutMode == mode,
                            onCheckedChange = {
                                onUpdatePrefs {
                                    it.copy(
                                        appRowLayoutMode = mode,
                                        compactAppListMode = mode != AppRowLayoutMode.DETAILED_CARD
                                    )
                                }
                            }
                        )
                        Column {
                            Text(mode.label, style = MaterialTheme.typography.labelLarge)
                            Text(mode.hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                Text("Quick-Toggle Columns:", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                ColumnCheckRow("Wi-Fi", prefs.showColWifi) { v -> onUpdatePrefs { it.copy(showColWifi = v) } }
                ColumnCheckRow("SIM 1 Mobile", prefs.showColSim1) { v -> onUpdatePrefs { it.copy(showColSim1 = v) } }
                ColumnCheckRow("SIM 2 / eSIM", prefs.showColSim2) { v -> onUpdatePrefs { it.copy(showColSim2 = v) } }
                ColumnCheckRow("Foreground (FG)", prefs.showColFg) { v -> onUpdatePrefs { it.copy(showColFg = v) } }
                ColumnCheckRow("Background (BG)", prefs.showColBg) { v -> onUpdatePrefs { it.copy(showColBg = v) } }
                ColumnCheckRow("Per-App Ads", prefs.showColAds) { v -> onUpdatePrefs { it.copy(showColAds = v) } }
                ColumnCheckRow("App Lock (Key)", prefs.showColLock) { v -> onUpdatePrefs { it.copy(showColLock = v) } }
                ColumnCheckRow("Lockdown Whitelist (LD)", prefs.showColLockdown) { v -> onUpdatePrefs { it.copy(showColLockdown = v) } }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Done") }
        }
    )
}

@Composable
private fun ColumnCheckRow(label: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCheckedChange(!checked) }
            .padding(vertical = 1.dp)
    ) {
        Checkbox(checked = checked, onCheckedChange = onCheckedChange)
        Text(label, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun TinyTag(text: String, color: Color) {
    Surface(
        shape = RoundedCornerShape(4.dp),
        color = color.copy(alpha = 0.16f)
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.sp),
            color = color,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp)
        )
    }
}

@Composable
private fun MiniActionPill(
    label: String,
    subHint: String,
    icon: ImageVector,
    tint: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = tint.copy(alpha = 0.12f),
        border = BorderStroke(0.9.dp, tint.copy(alpha = 0.48f)),
        modifier = modifier
            .heightIn(min = 44.dp)
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 4.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = label, tint = tint, modifier = Modifier.size(14.dp))
                Spacer(Modifier.width(4.dp))
                Text(label, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, color = tint, maxLines = 1)
            }
            Text(subHint, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
        }
    }
}

@Composable
fun AppIconBadge(packageName: String, isSystem: Boolean, sizeDp: Int = 40) {
    val context = LocalContext.current
    val bitmap by produceState(
        initialValue = AppIconCache.getCached(packageName),
        key1 = packageName
    ) {
        if (value == null) {
            value = AppIconCache.loadIcon(context, packageName)
        }
    }

    if (bitmap != null) {
        Image(
            bitmap = bitmap!!.asImageBitmap(),
            contentDescription = "$packageName icon",
            modifier = Modifier
                .size(sizeDp.dp)
                .clip(RoundedCornerShape((sizeDp / 4).coerceAtLeast(6).dp))
        )
    } else {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(sizeDp.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Icon(
                imageVector = Icons.Filled.Android,
                contentDescription = "App icon",
                tint = if (isSystem) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.primary,
                modifier = Modifier.size((sizeDp * 0.6f).dp)
            )
        }
    }
}

@Composable
fun TagBadge(text: String, color: Color) {
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = color.copy(alpha = 0.16f),
        border = BorderStroke(0.5.dp, color.copy(alpha = 0.5f))
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return "%.1f KB".format(kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return "%.1f MB".format(mb)
    return "%.2f GB".format(mb / 1024.0)
}
