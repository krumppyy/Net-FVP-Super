package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.NotificationsOff
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.SimCard
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.AppRuleEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.FirewallPreferences
import com.example.data.model.NetworkOnlyMode
import com.example.data.model.ResetScope
import com.example.ui.components.AppGranularRuleDrawer
import com.example.ui.components.AppIconCache
import com.example.ui.components.NetGuardIconToggle
import com.example.ui.theme.LocalTacticalColors

private enum class SimpleAppsFilter(val label: String) {
    ALL("All"),
    USER("User"),
    SYSTEM("System"),
    BLOCKED("Blocked"),
    LOCKDOWN_OK("Lockdown OK")
}

@Composable
fun SimpleAppsScreen(
    rules: List<AppRuleEntity>,
    prefs: FirewallPreferences,
    activeNetwork: ActiveNetworkState,
    isSyncing: Boolean,
    evaluateLiveAppStatus: (AppRuleEntity) -> Pair<Boolean, String>,
    onUpdateRule: (AppRuleEntity) -> Unit,
    onSetApplyRules: (String, Boolean) -> Unit,
    onSetLockdownBypass: (String, Boolean) -> Unit,
    onSetFollowGlobalMode: (String, Boolean) -> Unit,
    onTogglePushAllForApp: (String, Boolean) -> Unit,
    onResetApp: (String) -> Unit,
    onRefreshApps: () -> Unit,
    onOpenOsPermissions: (String) -> Unit,
    onResetAppsPage: () -> Unit = {}
) {
    var searchQuery by remember { mutableStateOf("") }
    var activeFilter by remember { mutableStateOf(SimpleAppsFilter.USER) }
    var expandedPkg by remember { mutableStateOf<String?>(null) }
    var showResetAppsDialog by remember { mutableStateOf(false) }

    val filteredRules = remember(rules, searchQuery, activeFilter) {
        val q = searchQuery.trim().lowercase()
        rules.filter { rule ->
            val matchesQuery = q.isEmpty() ||
                rule.appName.lowercase().contains(q) ||
                rule.packageName.lowercase().contains(q)
            val matchesFilter = when (activeFilter) {
                SimpleAppsFilter.ALL -> true
                SimpleAppsFilter.USER -> !rule.isSystemApp
                SimpleAppsFilter.SYSTEM -> rule.isSystemApp
                SimpleAppsFilter.BLOCKED -> rule.isAnyNetworkBlocked
                SimpleAppsFilter.LOCKDOWN_OK -> rule.bypassLockdown
            }
            matchesQuery && matchesFilter
        }.sortedWith(compareBy<AppRuleEntity> { it.isSystemApp }.thenBy { it.appName.lowercase() })
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .testTag("simple_apps_screen")
    ) {
        // Search + Sync header
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("Search ${rules.size} apps...") },
                    leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                    trailingIcon = {
                        if (searchQuery.isNotEmpty()) {
                            IconButton(onClick = { searchQuery = "" }) {
                                Icon(Icons.Filled.Close, contentDescription = "Clear search")
                            }
                        }
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .testTag("simple_apps_search")
                )
                IconButton(
                    onClick = onRefreshApps,
                    modifier = Modifier.testTag("simple_apps_refresh_btn")
                ) {
                    Icon(Icons.Filled.Refresh, contentDescription = "Refresh app list")
                }
                IconButton(
                    onClick = { showResetAppsDialog = true },
                    modifier = Modifier.testTag("simple_apps_reset_btn")
                ) {
                    Icon(Icons.Filled.RestartAlt, contentDescription = "Reset Apps Page to default")
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                SimpleAppsFilter.entries.forEach { filter ->
                    FilterChip(
                        selected = activeFilter == filter,
                        onClick = { activeFilter = filter },
                        label = { Text(filter.label, style = MaterialTheme.typography.labelMedium) },
                        modifier = Modifier
                            .heightIn(min = 48.dp)
                            .testTag("simple_apps_filter_${filter.name.lowercase()}")
                    )
                }
            }

            Text(
                text = "Green = Allowed · Red = Blocked · Tap an app for Lockdown, Overlays, Anti-Detect & full rules",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (isSyncing) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        if (filteredRules.isEmpty()) {
            Box(
                modifier = Modifier.fillMaxSize().padding(24.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "No apps match this filter.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                items(items = filteredRules, key = { it.packageName }) { rule ->
                    val expanded = expandedPkg == rule.packageName
                    val (isBlockedNow, statusReason) = remember(rule, prefs, activeNetwork) {
                        evaluateLiveAppStatus(rule)
                    }
                    SimpleNetGuardAppRow(
                        rule = rule,
                        prefs = prefs,
                        isBlockedNow = isBlockedNow,
                        statusReason = statusReason,
                        expanded = expanded,
                        onToggleExpand = {
                            expandedPkg = if (expanded) null else rule.packageName
                        },
                        onUpdateRule = onUpdateRule,
                        onSetApplyRules = onSetApplyRules,
                        onSetLockdownBypass = onSetLockdownBypass,
                        onSetFollowGlobalMode = onSetFollowGlobalMode,
                        onTogglePushAllForApp = onTogglePushAllForApp,
                        onResetApp = onResetApp,
                        onOpenOsPermissions = onOpenOsPermissions
                    )
                }
            }
        }
    }

    if (showResetAppsDialog) {
        AlertDialog(
            onDismissRequest = { showResetAppsDialog = false },
            icon = { Icon(Icons.Filled.RestartAlt, contentDescription = null) },
            title = { Text("Reset ${ResetScope.PAGE_APPS.title}?") },
            text = { Text(ResetScope.PAGE_APPS.description) },
            confirmButton = {
                Button(
                    onClick = {
                        showResetAppsDialog = false
                        onResetAppsPage()
                    },
                    modifier = Modifier.heightIn(min = 48.dp).testTag("apps_reset_confirm_button")
                ) {
                    Text("Reset")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showResetAppsDialog = false },
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    Text("Cancel")
                }
            }
        )
    }
}

@Composable
private fun SimpleNetGuardAppRow(
    rule: AppRuleEntity,
    prefs: FirewallPreferences,
    isBlockedNow: Boolean,
    statusReason: String,
    expanded: Boolean,
    onToggleExpand: () -> Unit,
    onUpdateRule: (AppRuleEntity) -> Unit,
    onSetApplyRules: (String, Boolean) -> Unit,
    onSetLockdownBypass: (String, Boolean) -> Unit,
    onSetFollowGlobalMode: (String, Boolean) -> Unit,
    onTogglePushAllForApp: (String, Boolean) -> Unit,
    onResetApp: (String) -> Unit,
    onOpenOsPermissions: (String) -> Unit
) {
    val context = LocalContext.current
    val tactical = LocalTacticalColors.current
    val pkg = rule.packageName
    var iconBitmap by remember(pkg) { mutableStateOf(AppIconCache.getCached(pkg)) }
    LaunchedEffect(pkg) {
        if (iconBitmap == null) {
            iconBitmap = AppIconCache.loadIcon(context, pkg, 72)
        }
    }

    val appPushAllowed = !(rule.blockPushForeground || rule.blockPushBackground || rule.blockPushInApp)
    val pushEffectivelyAllowed = appPushAllowed && !prefs.blockPushGlobal
    val isEssentialOnlyInLockdown = prefs.effectiveNetworkOnlyMode() == NetworkOnlyMode.LOCKDOWN &&
        rule.bypassLockdown &&
        rule.lockdownEssentialOnly
    val adsAllowed = !rule.blockAdsPerApp && !isEssentialOnlyInLockdown &&
        (rule.allowAdsOverride || !prefs.adBlockerGlobalEnabled)

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("simple_app_row_$pkg")
    ) {
        Column {
            // Top header: icon + name + plain-English status + expand chevron
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onToggleExpand)
                    .padding(start = 12.dp, end = 4.dp, top = 10.dp, bottom = 4.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.size(38.dp)
                ) {
                    val bmp = iconBitmap
                    if (bmp != null) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = rule.appName,
                            modifier = Modifier.size(36.dp)
                        )
                    } else {
                        Icon(
                            imageVector = Icons.Filled.Android,
                            contentDescription = rule.appName,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(28.dp)
                        )
                    }
                }
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = rule.appName,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = statusReason,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (isBlockedNow) tactical.threat else tactical.safe,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                IconButton(
                    onClick = onToggleExpand,
                    modifier = Modifier.testTag("simple_app_expand_$pkg")
                ) {
                    Icon(
                        imageVector = if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                        contentDescription = if (expanded) "Collapse rules for ${rule.appName}" else "Expand rules for ${rule.appName}"
                    )
                }
            }

            // Single clean NetGuard-style row of 8 color-coded icon toggles (48.dp+ touch targets)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(2.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                NetGuardIconToggle(
                    label = "Wi-Fi",
                    icon = Icons.Filled.Wifi,
                    isAllowed = rule.allowWifi,
                    contentDesc = "${rule.appName} Wi-Fi ${if (rule.allowWifi) "Allowed" else "Blocked"}",
                    testTag = "app_toggle_wifi_$pkg",
                    onClick = { onUpdateRule(rule.copy(allowWifi = !rule.allowWifi)) }
                )
                NetGuardIconToggle(
                    label = "SIM 1",
                    icon = Icons.Filled.SimCard,
                    isAllowed = rule.allowSim1,
                    contentDesc = "${rule.appName} SIM 1 ${if (rule.allowSim1) "Allowed" else "Blocked"}",
                    testTag = "app_toggle_sim1_$pkg",
                    onClick = { onUpdateRule(rule.copy(allowSim1 = !rule.allowSim1)) }
                )
                NetGuardIconToggle(
                    label = "SIM 2",
                    icon = Icons.Filled.SimCard,
                    isAllowed = rule.allowSim2,
                    contentDesc = "${rule.appName} SIM 2 ${if (rule.allowSim2) "Allowed" else "Blocked"}",
                    testTag = "app_toggle_sim2_$pkg",
                    onClick = { onUpdateRule(rule.copy(allowSim2 = !rule.allowSim2)) }
                )
                NetGuardIconToggle(
                    label = "FG",
                    icon = Icons.Filled.PhoneAndroid,
                    isAllowed = rule.allowForeground,
                    contentDesc = "${rule.appName} Foreground ${if (rule.allowForeground) "Allowed" else "Blocked"}",
                    testTag = "app_toggle_fg_$pkg",
                    onClick = { onUpdateRule(rule.copy(allowForeground = !rule.allowForeground)) }
                )
                NetGuardIconToggle(
                    label = "BG",
                    icon = Icons.Filled.Layers,
                    isAllowed = rule.allowBackground,
                    contentDesc = "${rule.appName} Background ${if (rule.allowBackground) "Allowed" else "Blocked"}",
                    testTag = "app_toggle_bg_$pkg",
                    onClick = { onUpdateRule(rule.copy(allowBackground = !rule.allowBackground)) }
                )
                NetGuardIconToggle(
                    label = "Push",
                    icon = if (pushEffectivelyAllowed) Icons.Filled.Notifications else Icons.Filled.NotificationsOff,
                    isAllowed = pushEffectivelyAllowed,
                    contentDesc = "${rule.appName} Push ${
                        when {
                            prefs.blockPushGlobal -> "Blocked globally"
                            pushEffectivelyAllowed -> "Allowed"
                            else -> "Blocked"
                        }
                    }",
                    testTag = "app_toggle_push_$pkg",
                    onClick = { onTogglePushAllForApp(pkg, appPushAllowed) }
                )
                NetGuardIconToggle(
                    label = "Ads",
                    icon = Icons.Filled.Block,
                    isAllowed = adsAllowed,
                    contentDesc = "${rule.appName} Ads ${if (adsAllowed) "Allowed" else "Blocked"}",
                    testTag = "app_toggle_ads_$pkg",
                    onClick = {
                        if (adsAllowed) {
                            onUpdateRule(rule.copy(allowAdsOverride = false, blockAdsPerApp = true))
                        } else {
                            onUpdateRule(rule.copy(allowAdsOverride = true, blockAdsPerApp = false))
                        }
                    }
                )
                NetGuardIconToggle(
                    label = "Lock OK",
                    icon = Icons.Filled.Lock,
                    isAllowed = rule.bypassLockdown,
                    contentDesc = "${rule.appName} Allow in Lockdown ${if (rule.bypassLockdown) "Yes" else "No"}",
                    testTag = "app_toggle_lockdown_$pkg",
                    onClick = { onSetLockdownBypass(pkg, !rule.bypassLockdown) }
                )
            }
            Spacer(Modifier.height(4.dp))

            AnimatedVisibility(visible = expanded) {
                AppGranularRuleDrawer(
                    rule = rule,
                    prefs = prefs,
                    onUpdateRule = onUpdateRule,
                    onSetApplyRules = onSetApplyRules,
                    onSetLockdownBypass = onSetLockdownBypass,
                    onSetFollowGlobalMode = onSetFollowGlobalMode,
                    onResetApp = onResetApp,
                    onOpenOsPermissions = onOpenOsPermissions
                )
            }
        }
    }
}
