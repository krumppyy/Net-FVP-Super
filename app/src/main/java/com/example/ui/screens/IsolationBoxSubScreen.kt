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
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Inventory2
import androidx.compose.material.icons.filled.Launch
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.StopCircle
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

/**
 * Persistent App Isolation Box (Native App Sandbox + Isolated Private WebApp Sandbox).
 * Key differentiator: Stays continuously ARMED across app switches, Home presses, and multitasking —
 * NEVER turns off automatically until the user manually taps "Stop & Seal Isolation".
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
    onOpenLocationSettings: () -> Unit = {}
) {
    val tactical = LocalTacticalColors.current
    var boxMode by remember { mutableIntStateOf(0) } // 0 = Native App Sandbox, 1 = Isolated Web Sandbox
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

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("isolation_box_subscreen"),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Hero Persistent Isolation Box Status Card
        item {
            val activeAccent = if (isolationState.isRunning) tactical.cyanAccent else MaterialTheme.colorScheme.primary
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(
                    width = if (isolationState.isRunning) 1.5.dp else 1.dp,
                    color = activeAccent.copy(alpha = if (isolationState.isRunning) 0.85f else 0.4f)
                )
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = activeAccent.copy(alpha = 0.16f),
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
                                Text("Persistent App Isolation Box", style = MaterialTheme.typography.titleMedium)
                                Spacer(Modifier.width(6.dp))
                                TagBadge(
                                    text = if (isolationState.isRunning) "LIVE · STAYS ON" else "STANDBY",
                                    color = if (isolationState.isRunning) tactical.cyanAccent else tactical.warning
                                )
                            }
                            Text(
                                text = "Does NOT turn off when you open or switch between apps. Stays sealed until you manually stop it.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    // Live telemetry strip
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
                            label = "Leaks Sealed",
                            value = "${isolationState.leaksBlockedInSession + isolationState.totalWebTrackersBlocked}",
                            accent = tactical.safe,
                            modifier = Modifier.weight(1f)
                        )
                    }

                    // Manual Start vs Manual Stop & Seal Controls
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (!isolationState.isRunning) {
                            Button(
                                onClick = onStartIsolationBox,
                                colors = ButtonDefaults.buttonColors(containerColor = tactical.cyanAccent),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(48.dp)
                                    .testTag("isolation_start_button")
                            ) {
                                Icon(Icons.Filled.Shield, null, Modifier.size(18.dp), tint = Color(0xFF04131A))
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    "Arm Persistent Isolation Box",
                                    color = Color(0xFF04131A),
                                    fontWeight = FontWeight.Bold
                                )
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
                                Text("Stop & Seal Isolation Box", fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
            }
        }

        // Sandbox Type Selector: Native App Sandbox vs Isolated Web Sandbox
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = boxMode == 0,
                    onClick = { boxMode = 0 },
                    leadingIcon = { Icon(Icons.Filled.Lock, null, Modifier.size(16.dp)) },
                    label = { Text("Native App Sandbox (${prefs.isolatedPackages.size})", style = MaterialTheme.typography.labelMedium) },
                    modifier = Modifier.weight(1f).height(42.dp).testTag("isolation_mode_native")
                )
                FilterChip(
                    selected = boxMode == 1,
                    onClick = { boxMode = 1 },
                    leadingIcon = { Icon(Icons.Filled.Public, null, Modifier.size(16.dp)) },
                    label = { Text("Web Sandbox (${isolationState.webTabs.size})", style = MaterialTheme.typography.labelMedium) },
                    modifier = Modifier.weight(1f).height(42.dp).testTag("isolation_mode_web")
                )
            }
        }

        if (boxMode == 0) {
            // Active Isolated App Quick-Launch Dock (Switch between isolated apps effortlessly!)
            if (isolatedRules.isNotEmpty()) {
                item {
                    Card(
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(containerColor = tactical.cyanAccent.copy(alpha = 0.09f)),
                        border = BorderStroke(1.dp, tactical.cyanAccent.copy(alpha = 0.45f))
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                text = "ACTIVE ISOLATION DOCK · TAP TO LAUNCH OR SWITCH",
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
                                        color = MaterialTheme.colorScheme.surface,
                                        border = BorderStroke(1.dp, tactical.cyanAccent.copy(alpha = 0.65f)),
                                        modifier = Modifier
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

            // Isolation Armor Rules Card
            item {
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, tactical.cardBorder)
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = "ISOLATION BOX SECURITY ARMOR (APPLIES TO ALL ISOLATED APPS)",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                        TacticalSwitchRow(
                            title = "Seal Background & Local LAN Probes",
                            subtitle = "Instantly freezes background leaks & mDNS/SSDP/LAN scans whenever you switch away",
                            isRightSelected = prefs.isolationBlockBgAndLan,
                            leftLabel = "OPEN",
                            rightLabel = "SEALED",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Background/LAN open · Tap to seal",
                            rightStatusHint = "Background & LAN SEALED on switch",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationBlockBgAndLan = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Strip Ads & Trackers Inside Box",
                            subtitle = "Forces ad/tracker sinkholing for all apps inside Isolation Box even if allowed globally",
                            isRightSelected = prefs.isolationStripAdsTrackers,
                            leftLabel = "OFF",
                            rightLabel = "STRIP",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Ads/trackers not forced off in Box",
                            rightStatusHint = "Ads & trackers STRIPPED inside Box",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationStripAdsTrackers = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Block Cleartext HTTP, QUIC & STUN/TURN",
                            subtitle = "Blocks unencrypted HTTP/FTP/Telnet, QUIC UDP/443 & WebRTC STUN/TURN ports inside the box",
                            isRightSelected = prefs.isolationBlockCleartextQuicStun,
                            leftLabel = "OFF",
                            rightLabel = "ARMED",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Protocol strip OFF",
                            rightStatusHint = "Protocol & leak stripping ARMED",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationBlockCleartextQuicStun = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Block IP Sharing & Live/Precise Location",
                            subtitle = "Stops isolated apps from calling Geo-IP, A-GPS, STUN/TURN, or IP-lookup endpoints",
                            isRightSelected = prefs.isolationBlockIpAndLocation,
                            leftLabel = "OPEN",
                            rightLabel = "SEALED",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "IP/location endpoints open inside Box",
                            rightStatusHint = "IP sharing & location endpoints SEALED",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationBlockIpAndLocation = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Require Upstream Proxy Chain Flag",
                            subtitle = "Marks isolated apps as proxy-preferred (configure SOCKS5/Tor host in Shield > Ads, DNS & VPN)",
                            isRightSelected = prefs.isolationForceProxy,
                            leftLabel = "DIRECT",
                            rightLabel = "PROXY",
                            leftColor = tactical.warning,
                            rightColor = tactical.cyanAccent,
                            leftStatusHint = "Direct local tunnel",
                            rightStatusHint = "Upstream proxy preference flagged",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationForceProxy = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Air-Gap Offline Sandbox Mode",
                            subtitle = "Cut 100% of internet access for isolated apps (ideal for offline documents & untrusted tools)",
                            isRightSelected = prefs.isolationAirGapOffline,
                            leftLabel = "ONLINE",
                            rightLabel = "AIR-GAP",
                            leftColor = tactical.safe,
                            rightColor = tactical.threat,
                            leftStatusHint = "Filtered internet allowed in foreground",
                            rightStatusHint = "100% OFFLINE Air-Gap sealed",
                            onToggle = { v -> onUpdatePrefs { it.copy(isolationAirGapOffline = v) } }
                        )
                        TacticalSwitchRow(
                            title = "Wipe Clipboard When Sealing Box",
                            subtitle = "Prevents copied passwords or links inside isolated apps from leaking to other apps",
                            isRightSelected = prefs.isolationWipeClipboardOnSwitch,
                            leftLabel = "KEEP",
                            rightLabel = "WIPE",
                            leftColor = tactical.warning,
                            rightColor = tactical.safe,
                            leftStatusHint = "Clipboard kept",
                            rightStatusHint = "Clipboard auto-wiped on seal",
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
                                text = "Non-root boundary: Net FVP seals network traffic, LAN, ads/trackers, IP/location endpoints, and clipboard. Android does not allow creating a separate OS filesystem container for third-party APKs without root or a Work Profile.",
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
                        label = { Text("In Box", style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }

            items(browsableRules.take(80), key = { it.packageName }) { rule ->
                val inBox = rule.packageName in prefs.isolatedPackages
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(
                        width = if (inBox) 1.1.dp else 0.8.dp,
                        color = if (inBox) tactical.cyanAccent.copy(alpha = 0.65f) else tactical.cardBorder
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
                                text = if (inBox) "Inside Isolation Box" else rule.packageName,
                                style = MonoTelemetryStyle,
                                color = if (inBox) tactical.cyanAccent else MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        if (inBox) {
                            FilledTonalButton(
                                onClick = { onLaunchAppInBox(rule.packageName) },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.height(38.dp)
                            ) {
                                Icon(Icons.Filled.Launch, null, Modifier.size(15.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Run", style = MaterialTheme.typography.labelSmall)
                            }
                            Spacer(Modifier.width(6.dp))
                        }
                        OutlinedButton(
                            onClick = { onToggleAppInBox(rule.packageName) },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier.height(38.dp)
                        ) {
                            Icon(if (inBox) Icons.Filled.Check else Icons.Filled.Add, null, Modifier.size(15.dp))
                            Spacer(Modifier.width(3.dp))
                            Text(if (inBox) "In Box" else "Isolate", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        } else {
            // ISOLATED PRIVATE WEB SANDBOX PANEL
            item {
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    border = BorderStroke(1.dp, tactical.cyanAccent.copy(alpha = 0.5f))
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Isolated Private WebApp Container", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "Browse websites or web-apps (social, banking, email) in a tracker-blocking sandbox with 3rd-party cookies disabled. Tabs stay alive when you switch to other apps and are only cleared when YOU tap Shred.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        Button(
                            onClick = onOpenWebSandbox,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("open_web_sandbox_button")
                        ) {
                            Icon(Icons.Filled.Public, null, Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Open Isolated Web Sandbox (${isolationState.webTabs.size} tab${if (isolationState.webTabs.size == 1) "" else "s"})")
                        }

                        Text("Quick Isolated Presets:", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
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
                                    modifier = Modifier.height(40.dp)
                                ) {
                                    Text(name, style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }

                        OutlinedButton(
                            onClick = onShredWebSandbox,
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = tactical.threat),
                            border = BorderStroke(1.dp, tactical.threat.copy(alpha = 0.55f)),
                            modifier = Modifier.fillMaxWidth().height(44.dp)
                        ) {
                            Icon(Icons.Filled.DeleteForever, null, Modifier.size(17.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Manually Shred All Web Sandbox Cookies & Cache")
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
        color = accent.copy(alpha = 0.11f),
        border = BorderStroke(0.8.dp, accent.copy(alpha = 0.35f)),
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
