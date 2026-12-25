package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.NotificationsOff
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import com.example.data.local.DnsBlocklistEntity
import com.example.data.model.DohProvider
import com.example.data.model.FirewallPreferences
import com.example.data.model.NetworkOnlyMode
import com.example.data.model.ResetScope
import com.example.ui.components.AppGranularRuleDrawer
import com.example.ui.components.AppIconCache
import com.example.ui.components.summarizeAppliedLockdownRules
import com.example.ui.theme.LocalTacticalColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SimpleRulesScreen(
    prefs: FirewallPreferences,
    appRules: List<AppRuleEntity>,
    dnsRules: List<DnsBlocklistEntity>,
    onUpdatePrefs: ((FirewallPreferences) -> FirewallPreferences) -> Unit,
    onToggleGlobalPushBlocker: (Boolean) -> Unit,
    onToggleLockdownMode: () -> Unit,
    onSetDohProvider: (DohProvider) -> Unit,
    onAddDnsRule: (String, Boolean) -> Unit,
    onDeleteDnsRule: (String) -> Unit,
    onUpdateAppRule: (AppRuleEntity) -> Unit,
    onSetApplyRules: (String, Boolean) -> Unit,
    onSetLockdownBypass: (String, Boolean) -> Unit,
    onSetFollowGlobalMode: (String, Boolean) -> Unit,
    onResetApp: (String) -> Unit,
    onOpenOsPermissions: (String) -> Unit,
    onResetRulesPage: () -> Unit = {}
) {
    val tactical = LocalTacticalColors.current
    val isLockdownOn = prefs.effectiveNetworkOnlyMode() == NetworkOnlyMode.LOCKDOWN

    var lockdownQuery by remember { mutableStateOf("") }
    var showOnlyAllowedInLockdown by remember { mutableStateOf(false) }
    var expandedLockdownPkg by remember { mutableStateOf<String?>(null) }

    var domainInput by remember { mutableStateOf("") }
    var showCustomDomains by remember { mutableStateOf(false) }
    var showResetRulesDialog by remember { mutableStateOf(false) }

    val customDnsRules = remember(dnsRules) {
        dnsRules.filter { it.category == "CUSTOM" }
    }

    val filteredLockdownApps = remember(appRules, lockdownQuery, showOnlyAllowedInLockdown) {
        val q = lockdownQuery.trim().lowercase()
        appRules.filter { rule ->
            val matchesQuery = q.isEmpty() ||
                rule.appName.lowercase().contains(q) ||
                rule.packageName.lowercase().contains(q)
            val matchesFilter = !showOnlyAllowedInLockdown || rule.bypassLockdown
            matchesQuery && matchesFilter
        }.sortedWith(
            compareByDescending<AppRuleEntity> { it.bypassLockdown }
                .thenBy { it.isSystemApp }
                .thenBy { it.appName.lowercase() }
        )
    }

    val allowedCount = remember(appRules) { appRules.count { it.bypassLockdown } }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("simple_rules_screen"),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 0. Reset Rules Page bar
        item {
            OutlinedButton(
                onClick = { showResetRulesDialog = true },
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .testTag("rules_reset_page_button")
            ) {
                Icon(Icons.Filled.RestartAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Reset Rules Page to Default")
            }
        }

        // 1. Push Messaging Blocker
        item {
            SimpleCard(title = "Push Messaging Blocker", icon = Icons.Filled.NotificationsOff) {
                SimpleToggleRow(
                    title = "Block Push Messaging Globally",
                    subtitle = "Blocks push control hosts for all apps before Lockdown overrides",
                    checked = prefs.blockPushGlobal,
                    testTag = "rules_push_global_switch",
                    onCheckedChange = onToggleGlobalPushBlocker
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SimpleToggleRow(
                    title = "Block MQTT / FCM Ports",
                    subtitle = "Stops silent push sockets on ports 1883, 8883, 5228–5230",
                    checked = prefs.blockPushMqttPorts,
                    testTag = "rules_push_mqtt_switch",
                    onCheckedChange = { enabled -> onUpdatePrefs { it.copy(blockPushMqttPorts = enabled) } }
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SimpleToggleRow(
                    title = "Block In-App Prompts & Overlays",
                    subtitle = "Blocks pop-ups, promo cards & remote overlay triggers",
                    checked = prefs.blockOverlaySignalingGlobal,
                    testTag = "rules_push_overlay_switch",
                    onCheckedChange = { enabled -> onUpdatePrefs { it.copy(blockOverlaySignalingGlobal = enabled) } }
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Note: On non-rooted phones, apps using shared Google Play Services (com.google.android.gms) receive FCM pushes through that system app. Turn on Push Blocker above or block Play Services per-app to silence them.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }
        }

        // 2. Ads, Trackers & DNS
        item {
            SimpleCard(title = "Ads, Trackers & DNS", icon = Icons.Filled.Dns) {
                SimpleToggleRow(
                    title = "Global AdBlocker",
                    subtitle = "Blocks known ad & telemetry domains across all apps",
                    checked = prefs.adBlockerGlobalEnabled,
                    testTag = "rules_adblocker_switch",
                    onCheckedChange = { next ->
                        onUpdatePrefs { it.copy(adBlockerGlobalEnabled = next, categoryAdsEnabled = next) }
                    }
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SimpleToggleRow(
                    title = "Encrypted DNS (DoH)",
                    subtitle = "Hides DNS lookups from Wi-Fi / ISP snooping",
                    checked = prefs.dohEnabled,
                    testTag = "rules_doh_switch",
                    onCheckedChange = { next -> onUpdatePrefs { it.copy(dohEnabled = next) } }
                )
                if (prefs.dohEnabled) {
                    val quickProviders = remember {
                        listOf(DohProvider.QUAD9, DohProvider.ADGUARD, DohProvider.CLOUDFLARE, DohProvider.MULLVAD_ADBLOCK)
                    }
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        quickProviders.forEach { provider ->
                            FilterChip(
                                selected = prefs.dohProvider == provider,
                                onClick = { onSetDohProvider(provider) },
                                label = {
                                    Text(
                                        text = provider.displayName.substringBefore(" "),
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                },
                                modifier = Modifier.heightIn(min = 48.dp)
                            )
                        }
                    }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                OutlinedTextField(
                    value = domainInput,
                    onValueChange = { domainInput = it },
                    placeholder = { Text("Add domain (e.g. ads.example.com)") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("rules_domain_input")
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = {
                            if (domainInput.isNotBlank()) {
                                onAddDnsRule(domainInput.trim(), false)
                                domainInput = ""
                            }
                        },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("rules_domain_block_btn")
                    ) {
                        Icon(Icons.Filled.Block, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Block")
                    }
                    OutlinedButton(
                        onClick = {
                            if (domainInput.isNotBlank()) {
                                onAddDnsRule(domainInput.trim(), true)
                                domainInput = ""
                            }
                        },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp).testTag("rules_domain_allow_btn")
                    ) {
                        Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Allow")
                    }
                }
                if (customDnsRules.isNotEmpty()) {
                    OutlinedButton(
                        onClick = { showCustomDomains = !showCustomDomains },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                    ) {
                        Text(if (showCustomDomains) "Hide Custom Rules (${customDnsRules.size})" else "Show Custom Rules (${customDnsRules.size})")
                    }
                    AnimatedVisibility(visible = showCustomDomains) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            customDnsRules.forEach { entry ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = entry.domain,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                        Text(
                                            text = if (entry.isAllowException) "Allowed" else "Blocked",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = if (entry.isAllowException) tactical.safe else tactical.threat
                                        )
                                    }
                                    IconButton(onClick = { onDeleteDnsRule(entry.domain) }) {
                                        Icon(Icons.Filled.Delete, contentDescription = "Delete ${entry.domain}")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Essential Safety Guards
        item {
            SimpleCard(title = "Essential Safety", icon = Icons.Filled.Security) {
                SimpleToggleRow(
                    title = "IPv6 Leak Protection",
                    subtitle = "Stops apps from bypassing rules over IPv6",
                    checked = prefs.ipv6LeakProtection,
                    testTag = "rules_ipv6_switch",
                    onCheckedChange = { next -> onUpdatePrefs { it.copy(ipv6LeakProtection = next) } }
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SimpleToggleRow(
                    title = "Block Local Wi-Fi / LAN Scans",
                    subtitle = "Blocks mDNS, SSDP, NetBIOS & nearby device discovery",
                    checked = prefs.blockNearbyLanGlobal,
                    testTag = "rules_lan_switch",
                    onCheckedChange = { next -> onUpdatePrefs { it.copy(blockNearbyLanGlobal = next) } }
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SimpleToggleRow(
                    title = "Block Plaintext HTTP (Port 80)",
                    subtitle = "Requires encrypted HTTPS connections",
                    checked = prefs.blockPlaintextHttp,
                    testTag = "rules_http_switch",
                    onCheckedChange = { next -> onUpdatePrefs { it.copy(blockPlaintextHttp = next) } }
                )
            }
        }

        // 4. Lockdown Allowlist & Full Granular Permission Controls
        item {
            SimpleCard(title = "Lockdown Allowlist & Permission Controls", icon = Icons.Filled.Lock) {
                SimpleToggleRow(
                    title = if (isLockdownOn) "Lockdown Mode is ON" else "Lockdown Mode is OFF",
                    subtitle = "$allowedCount app(s) allowed in Lockdown — tap any app below to control Wi-Fi, Mobile, Trackers, Push, Overlays, Install Services, Anti-Detect & more.",
                    checked = isLockdownOn,
                    testTag = "rules_lockdown_master_switch",
                    onCheckedChange = { onToggleLockdownMode() }
                )
                OutlinedTextField(
                    value = lockdownQuery,
                    onValueChange = { lockdownQuery = it },
                    placeholder = { Text("Search apps to allow or tune in Lockdown") },
                    leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                    trailingIcon = {
                        if (lockdownQuery.isNotEmpty()) {
                            IconButton(onClick = { lockdownQuery = "" }) {
                                Icon(Icons.Filled.Close, contentDescription = "Clear search")
                            }
                        }
                    },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("rules_lockdown_search")
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !showOnlyAllowedInLockdown,
                        onClick = { showOnlyAllowedInLockdown = false },
                        label = { Text("All Apps (${appRules.size})") },
                        modifier = Modifier.heightIn(min = 48.dp)
                    )
                    FilterChip(
                        selected = showOnlyAllowedInLockdown,
                        onClick = { showOnlyAllowedInLockdown = true },
                        label = { Text("Allowed ($allowedCount)") },
                        modifier = Modifier.heightIn(min = 48.dp)
                    )
                }
            }
        }

        // Render compact Lockdown app cards directly in LazyColumn for smooth scrolling
        items(items = filteredLockdownApps, key = { "lock_${it.packageName}" }) { rule ->
            val expanded = expandedLockdownPkg == rule.packageName
            LockdownAllowlistAppCard(
                rule = rule,
                prefs = prefs,
                expanded = expanded,
                onToggleExpand = {
                    expandedLockdownPkg = if (expanded) null else rule.packageName
                },
                onToggleAllowInLockdown = { allowed ->
                    onSetLockdownBypass(rule.packageName, allowed)
                },
                onUpdateRule = onUpdateAppRule,
                onSetApplyRules = onSetApplyRules,
                onSetLockdownBypass = onSetLockdownBypass,
                onSetFollowGlobalMode = onSetFollowGlobalMode,
                onResetApp = onResetApp,
                onOpenOsPermissions = onOpenOsPermissions
            )
        }
    }

    if (showResetRulesDialog) {
        AlertDialog(
            onDismissRequest = { showResetRulesDialog = false },
            icon = { Icon(Icons.Filled.RestartAlt, contentDescription = null) },
            title = { Text("Reset ${ResetScope.PAGE_RULES.title}?") },
            text = { Text(ResetScope.PAGE_RULES.description) },
            confirmButton = {
                Button(
                    onClick = {
                        showResetRulesDialog = false
                        onResetRulesPage()
                    },
                    modifier = Modifier.heightIn(min = 48.dp).testTag("rules_reset_confirm_button")
                ) {
                    Text("Reset")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showResetRulesDialog = false },
                    modifier = Modifier.heightIn(min = 48.dp)
                ) {
                    Text("Cancel")
                }
            }
        )
    }
}

@Composable
private fun LockdownAllowlistAppCard(
    rule: AppRuleEntity,
    prefs: FirewallPreferences,
    expanded: Boolean,
    onToggleExpand: () -> Unit,
    onToggleAllowInLockdown: (Boolean) -> Unit,
    onUpdateRule: (AppRuleEntity) -> Unit,
    onSetApplyRules: (String, Boolean) -> Unit,
    onSetLockdownBypass: (String, Boolean) -> Unit,
    onSetFollowGlobalMode: (String, Boolean) -> Unit,
    onResetApp: (String) -> Unit,
    onOpenOsPermissions: (String) -> Unit
) {
    val context = LocalContext.current
    val tactical = LocalTacticalColors.current
    var iconBitmap by remember(rule.packageName) {
        mutableStateOf(AppIconCache.getCached(rule.packageName))
    }
    LaunchedEffect(rule.packageName) {
        if (iconBitmap == null) {
            iconBitmap = AppIconCache.loadIcon(context, rule.packageName, 72)
        }
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(
            1.dp,
            if (rule.bypassLockdown) tactical.safe.copy(alpha = 0.45f) else tactical.cardBorder
        ),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("lockdown_app_card_${rule.packageName}")
    ) {
        Column {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onToggleExpand)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.size(36.dp)
                ) {
                    val bmp = iconBitmap
                    if (bmp != null) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = rule.appName,
                            modifier = Modifier.size(34.dp)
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
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = if (rule.bypassLockdown) {
                            summarizeAppliedLockdownRules(rule, prefs)
                        } else {
                            "Blocked in Lockdown · tap to configure"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = if (rule.bypassLockdown) tactical.safe else MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                IconButton(onClick = onToggleExpand) {
                    Icon(
                        imageVector = if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                        contentDescription = if (expanded) "Hide Lockdown controls" else "Show Lockdown controls"
                    )
                }
                Switch(
                    checked = rule.bypassLockdown,
                    onCheckedChange = onToggleAllowInLockdown,
                    modifier = Modifier.testTag("lockdown_allow_switch_${rule.packageName}")
                )
            }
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
