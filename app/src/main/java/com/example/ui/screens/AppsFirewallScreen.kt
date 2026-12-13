package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.SimCard
import androidx.compose.material.icons.filled.Sort
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material.icons.filled.WifiOff
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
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
import com.example.ui.components.AppIconCache
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import kotlinx.coroutines.flow.Flow

private enum class AppFilterTab(val label: String) {
    ALL("All"),
    USER("User"),
    SYSTEM("System"),
    BLOCKED("Blocked"),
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
    foregroundPackage: String?,
    activeNetworkBadge: String,
    evaluateLiveAppStatus: (AppRuleEntity) -> Pair<Boolean, String>,
    onUpdateRule: (AppRuleEntity) -> Unit,
    onBulkBlockSystem: () -> Unit,
    onBulkForegroundOnly: () -> Unit,
    onBulkResetAll: () -> Unit,
    onRescanApps: () -> Unit,
    observeEndpointsForApp: (String) -> Flow<List<EndpointRuleEntity>>,
    observeLogsForApp: (String) -> Flow<List<ConnectionLogEntity>>,
    onAddEndpointRule: (String, String, Int, EndpointAction) -> Unit,
    onDeleteEndpointRule: (Long) -> Unit
) {
    var searchQuery by remember { mutableStateOf("") }
    var selectedFilter by remember { mutableStateOf(AppFilterTab.ALL) }
    var selectedSort by remember { mutableStateOf(AppSortOption.NAME) }
    var sortMenuExpanded by remember { mutableStateOf(false) }
    var menuExpanded by remember { mutableStateOf(false) }
    var inspectingPackage by remember { mutableStateOf<String?>(null) }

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
        // Search + Bulk Actions Bar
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
            Spacer(Modifier.width(8.dp))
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
                    text = "${filteredRules.size} apps · Tap for 13-channel matrix",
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
                    onOpenDetail = { inspectingPackage = rule.packageName }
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

        val (isBlockedNow, liveReason) = remember(activeInspectRule, activeNetworkBadge) {
            evaluateLiveAppStatus(activeInspectRule)
        }

        AppFirewallInspectorSheet(
            rule = activeInspectRule,
            activeNetworkBadge = activeNetworkBadge,
            isBlockedNow = isBlockedNow,
            liveStatusReason = liveReason,
            endpoints = endpoints,
            recentAppLogs = appLogs,
            onDismiss = { inspectingPackage = null },
            onUpdateRule = onUpdateRule,
            onAddEndpointRule = onAddEndpointRule,
            onDeleteEndpointRule = onDeleteEndpointRule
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
    onOpenDetail: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(
            width = 1.dp,
            color = if (rule.isAnyNetworkBlocked) tactical.threat.copy(alpha = 0.45f) else tactical.cardBorder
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
                            Spacer(Modifier.width(6.dp))
                            TagBadge("SYS", MaterialTheme.colorScheme.tertiary)
                        }
                        if (isForegroundNow) {
                            Spacer(Modifier.width(6.dp))
                            TagBadge("FG", tactical.safe)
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
        }
    }
}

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
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = tint.copy(alpha = 0.14f),
        border = BorderStroke(1.dp, tint.copy(alpha = 0.45f)),
        modifier = modifier
            .height(42.dp)
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            Icon(icon, contentDescription = "$label toggle", tint = tint, modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(4.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = tint,
                maxLines = 1
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun AppFirewallInspectorSheet(
    rule: AppRuleEntity,
    activeNetworkBadge: String,
    isBlockedNow: Boolean,
    liveStatusReason: String,
    endpoints: List<EndpointRuleEntity>,
    recentAppLogs: List<ConnectionLogEntity>,
    onDismiss: () -> Unit,
    onUpdateRule: (AppRuleEntity) -> Unit,
    onAddEndpointRule: (String, String, Int, EndpointAction) -> Unit,
    onDeleteEndpointRule: (Long) -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val tactical = LocalTacticalColors.current
    var newEndpointHost by remember { mutableStateOf("") }
    var selectedAction by remember { mutableStateOf(EndpointAction.BLOCK) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AppIconBadge(packageName = rule.packageName, isSystem = rule.isSystemApp)
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = rule.appName,
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "${rule.packageName} · UID ${rule.uid}",
                        style = MonoTelemetryStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            // Live Network Evaluation Banner
            val statusTint = if (isBlockedNow) tactical.threat else tactical.safe
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = statusTint.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, statusTint.copy(alpha = 0.45f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = if (isBlockedNow) Icons.Filled.Block else Icons.Filled.Check,
                        contentDescription = "Live app status",
                        tint = statusTint,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (isBlockedNow) "LIVE STATUS: BLOCKED" else "LIVE STATUS: ALLOWED",
                            style = MaterialTheme.typography.labelLarge,
                            color = statusTint,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "$activeNetworkBadge · $liveStatusReason",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }

            HorizontalDivider(color = tactical.cardBorder)

            // Section 1: Wireless, Multi-SIM & Other Networks
            Text(
                text = "WI-FI, DUAL-SIM & OTHER NETWORKS",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                ChannelToggleChip("Wi-Fi", rule.allowWifi) { onUpdateRule(rule.copy(allowWifi = !rule.allowWifi)) }
                ChannelToggleChip("SIM 1", rule.allowSim1) { onUpdateRule(rule.copy(allowSim1 = !rule.allowSim1)) }
                ChannelToggleChip("SIM 2 / eSIM", rule.allowSim2) { onUpdateRule(rule.copy(allowSim2 = !rule.allowSim2)) }
                ChannelToggleChip("Ethernet / Other", rule.allowOtherNetwork) {
                    onUpdateRule(rule.copy(allowOtherNetwork = !rule.allowOtherNetwork))
                }
                ChannelToggleChip("Roaming", rule.allowRoaming) { onUpdateRule(rule.copy(allowRoaming = !rule.allowRoaming)) }
            }

            // Section 2: Cellular Generation Granularity (2G / 3G / 4G / 5G)
            Text(
                text = "CELLULAR RADIO GENERATIONS",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                ChannelToggleChip("2G", rule.allow2G) { onUpdateRule(rule.copy(allow2G = !rule.allow2G)) }
                ChannelToggleChip("3G", rule.allow3G) { onUpdateRule(rule.copy(allow3G = !rule.allow3G)) }
                ChannelToggleChip("4G LTE", rule.allow4G) { onUpdateRule(rule.copy(allow4G = !rule.allow4G)) }
                ChannelToggleChip("5G NR", rule.allow5G) { onUpdateRule(rule.copy(allow5G = !rule.allow5G)) }
            }

            // Section 3: Foreground / Background Activity & Tracker Blocking
            Text(
                text = "FOREGROUND, BACKGROUND & TRACKER CONTROL",
                style = MaterialTheme.typography.labelMedium,
                color = tactical.trackerAccent
            )
            InspectorSwitchRow(
                title = "Allow in Foreground",
                subtitle = "Permit network access while actively open on screen",
                checked = rule.allowForeground,
                onCheckedChange = { onUpdateRule(rule.copy(allowForeground = it)) }
            )
            InspectorSwitchRow(
                title = "Allow in Background",
                subtitle = "Disable to enforce Foreground-Only mode for this app",
                checked = rule.allowBackground,
                onCheckedChange = { onUpdateRule(rule.copy(allowBackground = it)) }
            )
            InspectorSwitchRow(
                title = "Allow While Screen-Off",
                subtitle = "Automatically cut network when screen locks if OFF",
                checked = rule.allowScreenOff,
                onCheckedChange = { onUpdateRule(rule.copy(allowScreenOff = it)) }
            )
            InspectorSwitchRow(
                title = "Block Background Trackers",
                subtitle = "Sinkhole analytics/ads/telemetry whenever app is in background",
                checked = rule.blockBackgroundTrackers,
                onCheckedChange = { onUpdateRule(rule.copy(blockBackgroundTrackers = it)) }
            )
            InspectorSwitchRow(
                title = "Block Foreground Trackers",
                subtitle = "Also block trackers even while actively using this app",
                checked = rule.blockForegroundTrackers,
                onCheckedChange = { onUpdateRule(rule.copy(blockForegroundTrackers = it)) }
            )

            // Section 4: Nearby Services & Lockdown Override
            Text(
                text = "NEARBY SERVICES & SECURITY OVERRIDES",
                style = MaterialTheme.typography.labelMedium,
                color = tactical.nearbyAccent
            )
            InspectorSwitchRow(
                title = "Allow LAN & Nearby Discovery",
                subtitle = "Controls mDNS, SSDP/UPnP, Cast, and local subnet discovery",
                checked = rule.allowLanNearby,
                onCheckedChange = { onUpdateRule(rule.copy(allowLanNearby = it)) }
            )
            InspectorSwitchRow(
                title = "Bypass Emergency Lockdown",
                subtitle = "Whitelist this app to stay connected during Kill-Switch",
                checked = rule.bypassLockdown,
                onCheckedChange = { onUpdateRule(rule.copy(bypassLockdown = it)) }
            )

            HorizontalDivider(color = tactical.cardBorder)

            // Section 5: Per-App Endpoint (Domain / IP) Rules
            Text(
                text = "PER-APP DOMAIN & IP OVERRIDES",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary
            )
            OutlinedTextField(
                value = newEndpointHost,
                onValueChange = { newEndpointHost = it },
                label = { Text("Domain, IP, or CIDR (e.g. 185.220.101.0/24)") },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                EndpointAction.entries.forEach { act ->
                    FilterChip(
                        selected = selectedAction == act,
                        onClick = { selectedAction = act },
                        label = { Text(act.label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }
            Button(
                onClick = {
                    if (newEndpointHost.isNotBlank()) {
                        onAddEndpointRule(rule.packageName, newEndpointHost, 0, selectedAction)
                        newEndpointHost = ""
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Add Endpoint Rule for ${rule.appName}")
            }

            if (endpoints.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    endpoints.forEach { ep ->
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(ep.hostOrIp, style = MonoTelemetryStyle)
                                    Text(
                                        ep.action,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (ep.action == EndpointAction.ALLOW.name) tactical.safe else tactical.threat
                                    )
                                }
                                IconButton(onClick = { onDeleteEndpointRule(ep.id) }) {
                                    Icon(Icons.Filled.Delete, contentDescription = "Delete endpoint rule")
                                }
                            }
                        }
                    }
                }
            }

            if (recentAppLogs.isNotEmpty()) {
                Text(
                    text = "RECENT OBSERVED ENDPOINTS (${recentAppLogs.size})",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                recentAppLogs.take(6).forEach { log ->
                    val target = log.resolvedDomain.ifBlank { "${log.destIp}:${log.destPort}" }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "${log.protocol} · $target",
                            style = MonoTelemetryStyle,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        Text(
                            text = log.decision,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (log.decision == "ALLOWED") tactical.safe else tactical.threat
                        )
                    }
                }
            }

            Spacer(Modifier.height(28.dp))
        }
    }
}

@Composable
private fun ChannelToggleChip(label: String, allowed: Boolean, onClick: () -> Unit) {
    val tactical = LocalTacticalColors.current
    val tint = if (allowed) tactical.safe else tactical.threat
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = tint.copy(alpha = 0.16f),
        border = BorderStroke(1.dp, tint.copy(alpha = 0.55f)),
        modifier = Modifier
            .height(44.dp)
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = if (allowed) Icons.Filled.Check else Icons.Filled.Block,
                contentDescription = "$label status",
                tint = tint,
                modifier = Modifier.size(16.dp)
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                color = tint
            )
        }
    }
}

@Composable
private fun InspectorSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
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
