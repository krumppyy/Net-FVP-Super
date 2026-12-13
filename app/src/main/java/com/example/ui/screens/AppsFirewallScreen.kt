package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.SimCard
import androidx.compose.material.icons.filled.Sort
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material.icons.filled.WifiOff
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PlainTooltip
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TooltipBox
import androidx.compose.material3.TooltipDefaults
import androidx.compose.material3.rememberTooltipState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.data.local.AppRuleEntity
import com.example.data.local.ConnectionLogEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.model.EndpointAction
import com.example.data.model.HostResolutionReport
import com.example.ui.components.AppFirewallInspectorSheet
import com.example.ui.components.AppIconCache
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import kotlinx.coroutines.flow.Flow

private enum class AppFilterTab(val label: String) {
    ALL("All"),
    USER("User"),
    SYSTEM("System"),
    BLOCKED("Blocked"),
    LOCKDOWN("Lockdown OK"),
    BYPASSED("Rules Off"),
    BG_BLOCKED("BG Guarded"),
    NEARBY("Nearby Perms")
}

private enum class AppSortOption(val label: String) {
    NAME("A–Z"),
    MOST_DATA("Most Data"),
    MOST_BLOCKED("Most Blocked"),
    BLOCKED_FIRST("Blocked First")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppsFirewallScreen(
    rules: List<AppRuleEntity>,
    isSyncing: Boolean,
    isLockdownMode: Boolean,
    foregroundPackage: String?,
    activeNetworkBadge: String,
    hostResolutionReports: Map<String, HostResolutionReport>,
    evaluateLiveAppStatus: (AppRuleEntity) -> Pair<Boolean, String>,
    onUpdateRule: (AppRuleEntity) -> Unit,
    onSetApplyRules: (String, Boolean) -> Unit,
    onSetLockdownBypass: (String, Boolean) -> Unit,
    onResetAppRules: (String) -> Unit,
    onOpenLockdownManager: () -> Unit,
    onBulkBlockSystem: () -> Unit,
    onBulkForegroundOnly: () -> Unit,
    onBulkResetAll: () -> Unit,
    onRescanApps: () -> Unit,
    observeEndpointsForApp: (String) -> Flow<List<EndpointRuleEntity>>,
    observeLogsForApp: (String) -> Flow<List<ConnectionLogEntity>>,
    onAddEndpointRule: (String, String, Int, EndpointAction) -> Unit,
    onDeleteEndpointRule: (Long) -> Unit,
    onBlockDomainGlobally: (String) -> Unit,
    onReResolveConnection: (String, String) -> Unit,
    onClearAppLogs: (String) -> Unit
) {
    val tactical = LocalTacticalColors.current
    var searchQuery by remember { mutableStateOf("") }
    var selectedFilter by remember { mutableStateOf(AppFilterTab.ALL) }
    var selectedSort by remember { mutableStateOf(AppSortOption.NAME) }
    var sortMenuExpanded by remember { mutableStateOf(false) }
    var menuExpanded by remember { mutableStateOf(false) }
    var inspectingPackage by remember { mutableStateOf<String?>(null) }
    var inspectOpenConnectionsTab by remember { mutableStateOf(false) }

    val filteredRules = remember(rules, searchQuery, selectedFilter, selectedSort) {
        val base = rules.filter { rule ->
            val matchesQuery = searchQuery.isBlank() ||
                rule.appName.contains(searchQuery, ignoreCase = true) ||
                rule.packageName.contains(searchQuery, ignoreCase = true)
            val matchesTab = when (selectedFilter) {
                AppFilterTab.ALL -> true
                AppFilterTab.USER -> !rule.isSystemApp
                AppFilterTab.SYSTEM -> rule.isSystemApp
                AppFilterTab.BLOCKED -> rule.isAnyNetworkBlocked
                AppFilterTab.LOCKDOWN -> rule.bypassLockdown
                AppFilterTab.BYPASSED -> !rule.applyRules
                AppFilterTab.BG_BLOCKED -> !rule.allowBackground || !rule.allowScreenOff || rule.blockBackgroundTrackers
                AppFilterTab.NEARBY -> rule.hasNearbyPermissions || !rule.allowLanNearby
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

    Column(
        modifier = Modifier
            .fillMaxSize()
            .testTag("apps_firewall_screen")
    ) {
        // Search + Lockdown Whitelist + Bulk Actions Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Search user or system apps...") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = "Search apps") },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .weight(1f)
                    .testTag("apps_search_input")
            )
            Spacer(Modifier.width(4.dp))
            IconButton(
                onClick = onOpenLockdownManager,
                modifier = Modifier.testTag("apps_lockdown_manager_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.Lock,
                    contentDescription = "Manage apps allowed in Lockdown Mode",
                    tint = if (isLockdownMode) tactical.threat else MaterialTheme.colorScheme.primary
                )
            }
            Box {
                IconButton(
                    onClick = { menuExpanded = true },
                    modifier = Modifier.testTag("apps_bulk_menu_button")
                ) {
                    Icon(Icons.Filled.MoreVert, contentDescription = "Bulk firewall actions")
                }
                DropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false }
                ) {
                    DropdownMenuItem(
                        text = { Text("Manage Lockdown Mode Apps") },
                        leadingIcon = { Icon(Icons.Filled.Lock, contentDescription = null) },
                        onClick = {
                            menuExpanded = false
                            onOpenLockdownManager()
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Block All System Apps") },
                        leadingIcon = { Icon(Icons.Filled.Block, contentDescription = null) },
                        onClick = {
                            menuExpanded = false
                            onBulkBlockSystem()
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Foreground-Only for User Apps") },
                        leadingIcon = { Icon(Icons.Filled.VisibilityOff, contentDescription = null) },
                        onClick = {
                            menuExpanded = false
                            onBulkForegroundOnly()
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Reset All Rules to Allow") },
                        leadingIcon = { Icon(Icons.Filled.Check, contentDescription = null) },
                        onClick = {
                            menuExpanded = false
                            onBulkResetAll()
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Rescan Installed Apps") },
                        leadingIcon = { Icon(Icons.Filled.Refresh, contentDescription = null) },
                        onClick = {
                            menuExpanded = false
                            onRescanApps()
                        }
                    )
                }
            }
        }

        // Filter Chips
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            AppFilterTab.entries.forEach { tab ->
                FilterChip(
                    selected = selectedFilter == tab,
                    onClick = { selectedFilter = tab },
                    label = { Text(tab.label, style = MaterialTheme.typography.labelLarge) },
                    modifier = Modifier.testTag("apps_filter_${tab.name.lowercase()}")
                )
            }
        }

        // Unmistakable OPEN vs BLOCKED Legend Banner for First-Time Clarity
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
            border = BorderStroke(0.8.dp, tactical.cardBorder),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 4.dp)
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "● OPEN = Allowed (Click to block)",
                    style = MaterialTheme.typography.labelSmall,
                    color = tactical.safe,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "● BLOCKED = Secured (Click to open)",
                    style = MaterialTheme.typography.labelSmall,
                    color = tactical.threat,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        // Summary Count + Sort Selector Strip
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
            ) {
                Text(
                    text = "${filteredRules.size} apps · Tap for Rules, Apply & Connections",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (isSyncing) {
                    Spacer(Modifier.width(8.dp))
                    CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                }
            }
            Box {
                FilterChip(
                    selected = selectedSort != AppSortOption.NAME,
                    onClick = { sortMenuExpanded = true },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Filled.Sort,
                            contentDescription = "Sort apps",
                            modifier = Modifier.size(16.dp)
                        )
                    },
                    label = { Text(selectedSort.label, style = MaterialTheme.typography.labelSmall) },
                    modifier = Modifier.testTag("apps_sort_chip")
                )
                DropdownMenu(
                    expanded = sortMenuExpanded,
                    onDismissRequest = { sortMenuExpanded = false }
                ) {
                    AppSortOption.entries.forEach { option ->
                        DropdownMenuItem(
                            text = { Text("Sort: ${option.label}") },
                            onClick = {
                                selectedSort = option
                                sortMenuExpanded = false
                            }
                        )
                    }
                }
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            items(filteredRules, key = { it.packageName }) { rule ->
                AppMatrixRowCard(
                    rule = rule,
                    isForegroundNow = rule.packageName == foregroundPackage,
                    onToggleWifi = { onUpdateRule(rule.copy(allowWifi = !rule.allowWifi)) },
                    onToggleMobile = {
                        val next = !rule.isAllMobileAllowed
                        onUpdateRule(
                            rule.copy(
                                allowSim1 = next,
                                allowSim2 = next,
                                allow2G = next,
                                allow3G = next,
                                allow4G = next,
                                allow5G = next
                            )
                        )
                    },
                    onToggleBg = { onUpdateRule(rule.copy(allowBackground = !rule.allowBackground)) },
                    onToggleNearby = { onUpdateRule(rule.copy(allowLanNearby = !rule.allowLanNearby)) },
                    onToggleApplyRules = { onSetApplyRules(rule.packageName, !rule.applyRules) },
                    onToggleLockdownBypass = { onSetLockdownBypass(rule.packageName, !rule.bypassLockdown) },
                    onOpenDetail = {
                        inspectOpenConnectionsTab = false
                        inspectingPackage = rule.packageName
                    },
                    onOpenConnections = {
                        inspectOpenConnectionsTab = true
                        inspectingPackage = rule.packageName
                    }
                )
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    val activeInspectRule = inspectingPackage?.let { pkg -> rules.firstOrNull { it.packageName == pkg } }
    if (activeInspectRule != null) {
        val endpoints by observeEndpointsForApp(activeInspectRule.packageName)
            .collectAsStateWithLifecycle(initialValue = emptyList())
        val appLogs by observeLogsForApp(activeInspectRule.packageName)
            .collectAsStateWithLifecycle(initialValue = emptyList())

        val (isBlockedNow, liveReason) = remember(activeInspectRule, activeNetworkBadge, isLockdownMode, foregroundPackage) {
            evaluateLiveAppStatus(activeInspectRule)
        }

        AppFirewallInspectorSheet(
            rule = activeInspectRule,
            activeNetworkBadge = activeNetworkBadge,
            isBlockedNow = isBlockedNow,
            liveStatusReason = liveReason,
            endpoints = endpoints,
            recentAppLogs = appLogs,
            hostResolutionReports = hostResolutionReports,
            initialTabConnections = inspectOpenConnectionsTab,
            onDismiss = { inspectingPackage = null },
            onUpdateRule = onUpdateRule,
            onSetApplyRules = onSetApplyRules,
            onSetLockdownBypass = onSetLockdownBypass,
            onResetAppRules = onResetAppRules,
            onAddEndpointRule = onAddEndpointRule,
            onDeleteEndpointRule = onDeleteEndpointRule,
            onBlockDomainGlobally = onBlockDomainGlobally,
            onReResolveConnection = onReResolveConnection,
            onClearAppLogs = onClearAppLogs
        )
    }
}

@Composable
private fun AppMatrixRowCard(
    rule: AppRuleEntity,
    isForegroundNow: Boolean,
    onToggleWifi: () -> Unit,
    onToggleMobile: () -> Unit,
    onToggleBg: () -> Unit,
    onToggleNearby: () -> Unit,
    onToggleApplyRules: () -> Unit,
    onToggleLockdownBypass: () -> Unit,
    onOpenDetail: () -> Unit,
    onOpenConnections: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(
            width = 1.dp,
            color = when {
                !rule.applyRules -> tactical.warning.copy(alpha = 0.55f)
                rule.isAnyNetworkBlocked -> tactical.threat.copy(alpha = 0.45f)
                else -> tactical.cardBorder
            }
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .clickable(onClick = onOpenDetail)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIconBadge(packageName = rule.packageName, isSystem = rule.isSystemApp)
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = rule.appName,
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        if (rule.isSystemApp) {
                            Spacer(Modifier.width(5.dp))
                            TagBadge("SYS", MaterialTheme.colorScheme.tertiary)
                        }
                        if (isForegroundNow) {
                            Spacer(Modifier.width(5.dp))
                            TagBadge("FG", tactical.safe)
                        }
                        if (rule.bypassLockdown) {
                            Spacer(Modifier.width(5.dp))
                            TagBadge("LOCK OK", tactical.safe)
                        }
                        if (!rule.applyRules) {
                            Spacer(Modifier.width(5.dp))
                            TagBadge("RULES OFF", tactical.warning)
                        }
                    }
                    Text(
                        text = "${rule.packageName} · UID ${rule.uid}",
                        style = MonoTelemetryStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "RX ${formatBytes(rule.bytesRx)} · TX ${formatBytes(rule.bytesTx)}" +
                            if (rule.blockedHits > 0) " · ${rule.blockedHits} blocked" else "",
                        style = MaterialTheme.typography.bodySmall,
                        color = if (rule.blockedHits > 0) tactical.threat else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Spacer(Modifier.height(10.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                MiniMatrixToggle(
                    label = "Wi-Fi",
                    icon = if (rule.allowWifi) Icons.Filled.Wifi else Icons.Filled.WifiOff,
                    allowed = rule.allowWifi,
                    modifier = Modifier.weight(1f),
                    onClick = onToggleWifi
                )
                MiniMatrixToggle(
                    label = "SIM/Mob",
                    icon = Icons.Filled.SimCard,
                    allowed = rule.isAllMobileAllowed,
                    modifier = Modifier.weight(1f),
                    onClick = onToggleMobile
                )
                MiniMatrixToggle(
                    label = "BG",
                    icon = Icons.Filled.VisibilityOff,
                    allowed = rule.allowBackground,
                    modifier = Modifier.weight(1f),
                    onClick = onToggleBg
                )
                MiniMatrixToggle(
                    label = "Nearby",
                    icon = Icons.Filled.Radar,
                    allowed = rule.allowLanNearby,
                    modifier = Modifier.weight(1f),
                    onClick = onToggleNearby
                )
            }

            Spacer(Modifier.height(6.dp))

            // Secondary NetGuard & Per-App Connections Quick Bar
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                MiniActionPill(
                    label = if (rule.applyRules) "Rules: ON" else "Rules: OFF",
                    subHint = if (rule.applyRules) "Click to bypass" else "Click to secure",
                    tooltipText = if (rule.applyRules) "Firewall rules are ACTIVE (Secured) — Click to bypass" else "Firewall rules are OFF (Open) — Click to apply rules",
                    icon = Icons.Filled.Shield,
                    tint = if (rule.applyRules) tactical.safe else tactical.warning,
                    modifier = Modifier.weight(1f),
                    onClick = onToggleApplyRules
                )
                MiniActionPill(
                    label = if (rule.bypassLockdown) "Lock: OPEN" else "Lock: BLOCKED",
                    subHint = if (rule.bypassLockdown) "Click to block" else "Click to allow",
                    tooltipText = if (rule.bypassLockdown) "OPEN during Lockdown — Click to block in Lockdown" else "BLOCKED (Secured) in Lockdown — Click to whitelist",
                    icon = Icons.Filled.Lock,
                    tint = if (rule.bypassLockdown) tactical.safe else tactical.threat,
                    modifier = Modifier.weight(1f),
                    onClick = onToggleLockdownBypass
                )
                MiniActionPill(
                    label = "Connections",
                    subHint = "Inspect & lock",
                    tooltipText = "Open per-app IPv4/IPv6 & Domain Connection Log",
                    icon = Icons.Filled.Dns,
                    tint = MaterialTheme.colorScheme.secondary,
                    modifier = Modifier.weight(1f),
                    onClick = onOpenConnections
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MiniActionPill(
    label: String,
    subHint: String,
    tooltipText: String,
    icon: ImageVector,
    tint: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val interactionSource = remember { MutableInteractionSource() }
    val isHovered by interactionSource.collectIsHoveredAsState()
    val tooltipState = rememberTooltipState()

    TooltipBox(
        positionProvider = TooltipDefaults.rememberPlainTooltipPositionProvider(),
        tooltip = {
            PlainTooltip(
                containerColor = MaterialTheme.colorScheme.inverseSurface,
                contentColor = MaterialTheme.colorScheme.inverseOnSurface
            ) {
                Text(tooltipText, style = MaterialTheme.typography.labelSmall)
            }
        },
        state = tooltipState
    ) {
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = tint.copy(alpha = if (isHovered) 0.22f else 0.11f),
            border = BorderStroke(if (isHovered) 1.4.dp else 0.8.dp, tint.copy(alpha = if (isHovered) 0.85f else 0.45f)),
            modifier = modifier
                .heightIn(min = 44.dp)
                .clip(RoundedCornerShape(10.dp))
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
                    .padding(horizontal = 5.dp, vertical = 4.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(icon, contentDescription = tooltipText, tint = tint, modifier = Modifier.size(12.dp))
                    Spacer(Modifier.width(3.dp))
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = tint,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Text(
                    text = subHint,
                    style = MaterialTheme.typography.labelSmall,
                    color = if (isHovered) tint else MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MiniMatrixToggle(
    label: String,
    icon: ImageVector,
    allowed: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val tint = if (allowed) tactical.safe else tactical.threat
    val stateWord = if (allowed) "OPEN" else "BLOCKED"
    val hoverAction = if (allowed) "Click to block" else "Click to open"
    val fullHint = "$label is $stateWord — $hoverAction"
    val interactionSource = remember { MutableInteractionSource() }
    val isHovered by interactionSource.collectIsHoveredAsState()
    val tooltipState = rememberTooltipState()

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
            shape = RoundedCornerShape(10.dp),
            color = tint.copy(alpha = if (isHovered) 0.25f else 0.14f),
            border = BorderStroke(if (isHovered) 1.5.dp else 1.dp, tint.copy(alpha = if (isHovered) 0.9f else 0.5f)),
            modifier = modifier
                .heightIn(min = 50.dp)
                .clip(RoundedCornerShape(10.dp))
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
                    .padding(horizontal = 4.dp, vertical = 5.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center
                ) {
                    Icon(icon, contentDescription = fullHint, tint = tint, modifier = Modifier.size(13.dp))
                    Spacer(Modifier.width(3.dp))
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1
                    )
                }
                Text(
                    text = if (isHovered) hoverAction else stateWord,
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,
                    color = tint,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
fun AppIconBadge(packageName: String, isSystem: Boolean) {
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
                .size(42.dp)
                .clip(RoundedCornerShape(10.dp))
        )
    } else {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(42.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.surfaceVariant)
        ) {
            Icon(
                imageVector = Icons.Filled.Android,
                contentDescription = "App icon",
                tint = if (isSystem) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.primary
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
