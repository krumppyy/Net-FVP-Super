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
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Inventory2
import androidx.compose.material.icons.filled.Launch
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.StopCircle
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.AppRuleEntity
import com.example.data.model.FirewallPreferences
import com.example.isolation.IsolationBoxRuntime
import com.example.isolation.IsolationSessionState
import com.example.ui.components.TacticalSwitchRow
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import com.example.vpn.SecurityImpactGuard

/**
 * Persistent App Isolation Box (Native App Sandbox + Isolated Private Web Browser).
 * Stays ON across app switches, Home presses, and multitasking —
 * only turns OFF when you manually tap "Turn OFF & Clear Data".
 */
@Composable
fun IsolationBoxSubScreen(
    prefs: FirewallPreferences,
    isolationState: IsolationSessionState,
    appRules: List<AppRuleEntity>,
    onUpdatePrefs: ((FirewallPreferences) -> FirewallPreferences) -> Unit,
    onToggleAppInBox: (String) -> Unit,
    onStartIsolationBox: () -> Unit,
    onStopAndSealBox: () -> Unit,
    onLaunchAppInBox: (String) -> Unit,
    onOpenWebSandbox: () -> Unit,
    onShredWebSandbox: () -> Unit,
    onOpenLocationSettings: () -> Unit = {},
    onHardenIsolationBox: () -> Unit = {}
) {
    val tactical = LocalTacticalColors.current
    var boxMode by remember { mutableIntStateOf(0) } // 0 = Native App Sandbox, 1 = Private Web Browser
    var search by remember { mutableStateOf("") }
    var showOnlyInBox by remember { mutableStateOf(false) }

    val isolatedRules = remember(appRules, prefs.isolatedPackages) {
        appRules.filter { it.packageName in prefs.isolatedPackages }
            .sortedBy { it.appName.lowercase() }
    }

    val browsableRules = remember(appRules, search, showOnlyInBox, prefs.isolatedPackages) {
        appRules.filter { rule ->
            val matchText = search.isBlank() ||
                rule.appName.contains(search, ignoreCase = true) ||
                rule.packageName.contains(search, ignoreCase = true)
            val matchBox = !showOnlyInBox || rule.packageName in prefs.isolatedPackages
            matchText && matchBox
        }.sortedWith(
            compareByDescending<AppRuleEntity> { it.packageName in prefs.isolatedPackages }
                .thenBy { it.isSystemApp }
                .thenBy { it.appName.lowercase() }
        )
    }

    val advisorReport = remember(prefs, appRules) {
        SecurityImpactGuard.evaluateIsolationAdvisor(prefs, appRules)
    }

    val policySha256 = remember(
        prefs.isolatedPackages,
        prefs.isolationBlockBgAndLan,
        prefs.isolationStripAdsTrackers,
        prefs.isolationBlockCleartextQuicStun,
        prefs.isolationBlockIpAndLocation,
        prefs.isolationAirGapOffline,
        prefs.isolationForceProxy,
        prefs.isolationWipeClipboardOnSwitch
    ) {
        IsolationBoxRuntime.computePolicyIntegritySha256(
            isolatedPackages = prefs.isolatedPackages,
            blockBgAndLan = prefs.isolationBlockBgAndLan,
            stripAds = prefs.isolationStripAdsTrackers,
            blockCleartextQuicStun = prefs.isolationBlockCleartextQuicStun,
            blockIpLocation = prefs.isolationBlockIpAndLocation,
            airGap = prefs.isolationAirGapOffline,
            forceProxy = prefs.isolationForceProxy,
            wipeClipboard = prefs.isolationWipeClipboardOnSwitch
        )
    }

    val isBoxOn = isolationState.isRunning || (prefs.isolationSessionActive && prefs.isolatedPackages.isNotEmpty())

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("isolation_box_subscreen"),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Hero Persistent Isolation Box Status Card
        item {
            val activeAccent = if (isBoxOn) tactical.cyanAccent else MaterialTheme.colorScheme.primary
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(
                    width = 1.dp,
                    color = activeAccent.copy(alpha = if (isBoxOn) 0.55f else 0.30f)
                )
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = activeAccent.copy(alpha = 0.14f),
                            modifier = Modifier.size(44.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Inventory2,
                                contentDescription = null,
                                tint = activeAccent,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text("App Isolation Box", style = MaterialTheme.typography.titleMedium)
                                Spacer(Modifier.width(6.dp))
                                TagBadge(
                                    text = if (isBoxOn) "ACTIVE · STAYS ON" else "OFF",
                                    color = if (isBoxOn) tactical.safe else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Text(
                                text = "Does NOT turn off when you switch apps or press Home. Stays ON until you tap Turn OFF & Clear Data.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    // Plain-English stats row
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        IsolationStatTile(
                            label = "Isolated Apps",
                            value = "${prefs.isolatedPackages.size}",
                            accent = activeAccent,
                            modifier = Modifier.weight(1f)
                        )
                        IsolationStatTile(
                            label = "Web Tabs",
                            value = "${isolationState.webTabs.size}",
                            accent = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.weight(1f)
                        )
                        IsolationStatTile(
                            label = "Leaks Blocked",
                            value = "${isolationState.leaksBlockedInSession + isolationState.totalWebTrackersBlocked}",
                            accent = tactical.safe,
                            modifier = Modifier.weight(1f)
                        )
                    }

                    // Plain-English Turn ON / Turn OFF & Clear Data controls
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (!isBoxOn) {
                            Button(
                                onClick = onStartIsolationBox,
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(48.dp)
                                    .testTag("isolation_start_button")
                            ) {
                                Icon(Icons.Filled.Shield, null, Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Turn ON Isolation", fontWeight = FontWeight.Bold)
                            }
                        } else {
                            Button(
                                onClick = onStopAndSealBox,
                                colors = ButtonDefaults.buttonColors(containerColor = tactical.threat),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(48.dp)
                                    .testTag("isolation_stop_button")
                            ) {
                                Icon(Icons.Filled.StopCircle, null, Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Turn OFF & Clear Data", fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
            }
        }

        // Plain-English: Why Isolate Apps & Websites? + How It Works with Firewall, VPN & Auto-Guard
        item {
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, tactical.cardBorder)
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.Info, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = "WHY ISOLATE APPS & WEBSITES?",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        text = "• Maximum control: keeps risky or untrusted apps inside stricter network walls without slowing down your normal apps.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = "• Stops silent leaks: blocks ads, trackers, background wake-ups, home Wi-Fi scans, and copied passwords when you switch away.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = "• Works together automatically: Isolation Box locks each isolated app inside the VPN tunnel and Firewall rules. Built-in offline Auto-Guard watches every switch below (zero Google/cloud calls).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // Honest Connection Encryption & SHA-256 Policy Integrity Card
        item {
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, tactical.safe.copy(alpha = 0.4f))
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = tactical.safe, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = "CONNECTION ENCRYPTION & SHA-256 INTEGRITY",
                            style = MaterialTheme.typography.labelSmall,
                            color = tactical.safe,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        text = "Honest fact: SHA-256 is an integrity fingerprint (checks that nothing changed), NOT live traffic encryption. Live connections are encrypted using HTTPS/TLS (AES-256-GCM / ChaCha20) and encrypted DNS (DoH). Isolation Box blocks plain unencrypted HTTP (port 80) and external plain DNS (port 53) without breaking normal HTTPS apps.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
                            Text(
                                text = "Active Policy SHA-256 Fingerprint:",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                text = if (policySha256.length >= 24) {
                                    "${policySha256.take(24)}…${policySha256.takeLast(12)}"
                                } else policySha256.ifBlank { "Unavailable" },
                                style = MonoTelemetryStyle,
                                color = tactical.safe,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.testTag("isolation_sha256_fingerprint")
                            )
                        }
                    }
                }
            }
        }

        // Built-in Offline Auto-Guard Intelligence Advisor for Isolation Box
        item {
            val advisorColor = if (advisorReport.needsHardening) tactical.warning else tactical.safe
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, advisorColor.copy(alpha = 0.45f))
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.AutoFixHigh, contentDescription = null, tint = advisorColor, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "OFFLINE AUTO-GUARD INTELLIGENCE",
                                style = MaterialTheme.typography.labelSmall,
                                color = advisorColor,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = advisorReport.statusTitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                    advisorReport.tips.take(4).forEach { tip ->
                        Text(
                            text = "• $tip",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (advisorReport.needsHardening) {
                        Button(
                            onClick = onHardenIsolationBox,
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("isolation_harden_all_button")
                        ) {
                            Icon(Icons.Filled.Shield, null, Modifier.size(17.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Harden All & Lock App Rules ON")
                        }
                    }
                }
            }
        }

        // Sandbox Type Selector: Native App Sandbox vs Private Web Browser
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = boxMode == 0,
                    onClick = { boxMode = 0 },
                    leadingIcon = { Icon(Icons.Filled.Lock, null, Modifier.size(16.dp)) },
                    label = { Text("App Sandbox (${prefs.isolatedPackages.size})", style = MaterialTheme.typography.labelMedium) },
                    modifier = Modifier.weight(1f).height(48.dp).testTag("isolation_mode_native")
                )
                FilterChip(
                    selected = boxMode == 1,
                    onClick = { boxMode = 1 },
                    leadingIcon = { Icon(Icons.Filled.Public, null, Modifier.size(16.dp)) },
                    label = { Text("Private Browser (${isolationState.webTabs.size})", style = MaterialTheme.typography.labelMedium) },
                    modifier = Modifier.weight(1f).height(48.dp).testTag("isolation_mode_web")
                )
            }
        }

        if (boxMode == 0) {
            // Active Isolated App Quick-Launch Dock
            if (isolatedRules.isNotEmpty()) {
                item {
                    Card(
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        border = BorderStroke(1.dp, tactical.cyanAccent.copy(alpha = 0.45f))
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                text = "YOUR ISOLATED APPS · TAP TO OPEN",
                                style = MaterialTheme.typography.labelSmall,
                                color = tactical.cyanAccent,
                                fontWeight = FontWeight.Bold
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                isolatedRules.forEach { rule ->
                                    Surface(
                                        shape = RoundedCornerShape(12.dp),
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
                                        border = BorderStroke(1.dp, tactical.cyanAccent.copy(alpha = 0.45f)),
                                        modifier = Modifier
                                            .height(48.dp)
                                            .clip(RoundedCornerShape(12.dp))
                                            .clickable { onLaunchAppInBox(rule.packageName) }
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            AppIconBadge(rule.packageName, rule.isSystemApp, sizeDp = 28)
                                            Spacer(Modifier.width(7.dp))
                                            Text(
                                                text = rule.appName.take(14),
                                                style = MaterialTheme.typography.labelMedium,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1
                                            )
                                            Spacer(Modifier.width(5.dp))
                                            Icon(Icons.Filled.Launch, null, tint = tactical.cyanAccent, modifier = Modifier.size(15.dp))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Plain-English Isolation Protection Rules Card
            item {
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, tactical.cardBorder)
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = "PROTECTIONS FOR ALL ISOLATED APPS",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                        TacticalSwitchRow(
                            title = "Block Background & Local Wi-Fi Scans",
                            subtitle = "Stops isolated apps from sending data when closed or scanning devices on your home Wi-Fi",
                            isRightSelected = prefs.isolationBlockBgAndLan,
                            leftLabel = "Allowed",
                            rightLabel = "Blocked",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Background & Wi-Fi scans allowed",
                            rightStatusHint = "Background & Wi-Fi scans blocked",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationBlockBgAndLan = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Block Ads & Trackers Inside Box",
                            subtitle = "Blocks ads and tracking domains for isolated apps even if ads are allowed elsewhere",
                            isRightSelected = prefs.isolationStripAdsTrackers,
                            leftLabel = "Allowed",
                            rightLabel = "Blocked",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Ads & trackers not forced off",
                            rightStatusHint = "Ads & trackers blocked inside Box",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationStripAdsTrackers = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Force Encrypted HTTPS/TLS & DoH",
                            subtitle = "Blocks unencrypted HTTP (port 80), plain external DNS (port 53), QUIC UDP/443 & STUN leaks",
                            isRightSelected = prefs.isolationBlockCleartextQuicStun,
                            leftLabel = "Allowed",
                            rightLabel = "Encrypted Only",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Plain unencrypted traffic allowed",
                            rightStatusHint = "Encrypted HTTPS/TLS + DoH enforced",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationBlockCleartextQuicStun = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Block IP Sharing & Location Lookups",
                            subtitle = "Stops isolated apps from checking your real IP address or sending GPS/Geo-IP lookup calls",
                            isRightSelected = prefs.isolationBlockIpAndLocation,
                            leftLabel = "Allowed",
                            rightLabel = "Blocked",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "IP & location endpoints allowed",
                            rightStatusHint = "IP & location endpoints blocked",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationBlockIpAndLocation = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Prefer Proxy Tunnel (SOCKS5 / Tor)",
                            subtitle = "Flags isolated apps for upstream proxy routing when configured in Shield > Ads, DNS & VPN",
                            isRightSelected = prefs.isolationForceProxy,
                            leftLabel = "Direct",
                            rightLabel = "Proxy",
                            leftColor = tactical.warning,
                            rightColor = tactical.cyanAccent,
                            leftStatusHint = "Uses direct local VPN tunnel",
                            rightStatusHint = "Upstream proxy preferred",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationForceProxy = v) } }
                        )
                        TacticalSwitchRow(
                            title = "100% Offline Mode (No Internet)",
                            subtitle = "Cuts all internet access for isolated apps — useful for offline readers or untrusted tools",
                            isRightSelected = prefs.isolationAirGapOffline,
                            leftLabel = "Online",
                            rightLabel = "Offline",
                            leftColor = tactical.safe,
                            rightColor = tactical.threat,
                            leftStatusHint = "Filtered HTTPS internet allowed when open",
                            rightStatusHint = "100% offline — all internet blocked",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationAirGapOffline = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Clear Clipboard When Turning OFF",
                            subtitle = "Automatically erases copied passwords or links when you turn OFF the Isolation Box",
                            isRightSelected = prefs.isolationWipeClipboardOnSwitch,
                            leftLabel = "Keep",
                            rightLabel = "Clear",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Clipboard stays after turning OFF",
                            rightStatusHint = "Clipboard auto-cleared on Turn OFF",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationWipeClipboardOnSwitch = v) } }
                        )
                        OutlinedButton(
                            onClick = onOpenLocationSettings,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("isolation_location_settings_button")
                        ) {
                            Text("Review Android OS Location Settings")
                        }
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "Honest non-root limit: Without root or a Work Profile, Android blocks one app from creating a separate file folder container for another app. Isolation Box strictly protects all network traffic, VPN routing, DNS, ads/trackers, IP/location leaks, and clipboard.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                    }
                }
            }

            // Pick Apps to Put Inside Isolation Box
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = search,
                        onValueChange = { search = it },
                        placeholder = { Text("Search apps to add to Isolation Box...", style = MaterialTheme.typography.bodySmall) },
                        leadingIcon = { Icon(Icons.Filled.Search, null, Modifier.size(18.dp)) },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(1f)
                    )
                    FilterChip(
                        selected = showOnlyInBox,
                        onClick = { showOnlyInBox = !showOnlyInBox },
                        label = { Text("In Box", style = MaterialTheme.typography.labelSmall) },
                        modifier = Modifier.height(48.dp)
                    )
                }
            }

            items(browsableRules.take(80), key = { it.packageName }) { rule ->
                val inBox = rule.packageName in prefs.isolatedPackages
                val rulesHeldText = buildString {
                    append("Rules Held: VPN ")
                    append(if (rule.routeThroughVpn || inBox) "ON" else "OFF")
                    append(" · Firewall ")
                    append(if (rule.applyRules || inBox) "ON" else "OFF")
                    if (prefs.isolationAirGapOffline) {
                        append(" · Offline")
                    } else if (prefs.isolationBlockCleartextQuicStun) {
                        append(" · TLS-Only")
                    }
                    if (prefs.isolationBlockBgAndLan) {
                        append(" · BG Blocked")
                    }
                }
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(
                        width = 1.dp,
                        color = if (inBox) tactical.cyanAccent.copy(alpha = 0.6f) else tactical.cardBorder
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        AppIconBadge(rule.packageName, rule.isSystemApp, sizeDp = 34)
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(rule.appName, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(
                                text = if (inBox) rulesHeldText else rule.packageName,
                                style = MonoTelemetryStyle,
                                color = if (inBox) tactical.safe else MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        if (inBox) {
                            FilledTonalButton(
                                onClick = { onLaunchAppInBox(rule.packageName) },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.height(48.dp)
                            ) {
                                Icon(Icons.Filled.Launch, null, Modifier.size(15.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Open", style = MaterialTheme.typography.labelSmall)
                            }
                            Spacer(Modifier.width(6.dp))
                        }
                        OutlinedButton(
                            onClick = { onToggleAppInBox(rule.packageName) },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.height(48.dp)
                        ) {
                            Icon(if (inBox) Icons.Filled.Check else Icons.Filled.Add, null, Modifier.size(15.dp))
                            Spacer(Modifier.width(3.dp))
                            Text(if (inBox) "In Box" else "Isolate", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        } else {
            // PRIVATE ISOLATED WEB BROWSER PANEL
            item {
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, tactical.cyanAccent.copy(alpha = 0.45f))
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Private Isolated Web Browser", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "Open suspicious links or websites safely inside a separate browser container. Tabs stay open when you switch apps and are erased only when you tap Clear Data.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        // Plain-English privacy checklist
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("Built-in Browser Protections:", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
                                Text("• HTTPS-Only auto-upgrade (encrypts links automatically)", style = MaterialTheme.typography.bodySmall)
                                Text("• Tracking code stripper (removes utm_*, fbclid, gclid)", style = MaterialTheme.typography.bodySmall)
                                Text("• No-Referrer + DNT + Global Privacy Control (Sec-GPC) headers", style = MaterialTheme.typography.bodySmall)
                                Text("• Anti-fingerprint shield (hides battery, plugins, WebRTC IP & GPS)", style = MaterialTheme.typography.bodySmall)
                                Text("• Download blocker (stops risky .apk, .dex, .exe, .sh files)", style = MaterialTheme.typography.bodySmall)
                                Text("• Zero third-party cookies & zero Google Safe Browsing pings", style = MaterialTheme.typography.bodySmall)
                            }
                        }

                        Button(
                            onClick = onOpenWebSandbox,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("open_web_sandbox_button")
                        ) {
                            Icon(Icons.Filled.Public, null, Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Open Private Browser (${isolationState.webTabs.size} tab${if (isolationState.webTabs.size == 1) "" else "s"})")
                        }

                        Text("Quick Private Sites:", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            listOf(
                                "DuckDuckGo" to "https://duckduckgo.com/",
                                "Startpage" to "https://www.startpage.com/",
                                "Wikipedia" to "https://en.m.wikipedia.org/",
                                "Privacy Guides" to "https://www.privacyguides.org/"
                            ).forEach { (name, url) ->
                                FilledTonalButton(
                                    onClick = {
                                        IsolationBoxRuntime.openOrSelectWebTab(url, name)
                                        onOpenWebSandbox()
                                    },
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                    modifier = Modifier.height(48.dp)
                                ) {
                                    Text(name, style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }

                        OutlinedButton(
                            onClick = onShredWebSandbox,
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = tactical.threat),
                            border = BorderStroke(1.dp, tactical.threat.copy(alpha = 0.55f)),
                            modifier = Modifier.fillMaxWidth().height(48.dp)
                        ) {
                            Icon(Icons.Filled.DeleteForever, null, Modifier.size(17.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Clear All Browser Cookies, Cache & Tabs")
                        }
                    }
                }
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun IsolationStatTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = accent.copy(alpha = 0.10f),
        border = BorderStroke(0.8.dp, accent.copy(alpha = 0.30f)),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(value, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = accent)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
        }
    }
}
