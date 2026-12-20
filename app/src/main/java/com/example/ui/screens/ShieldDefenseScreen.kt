package com.example.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bedtime
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.ui.text.input.KeyboardType
import com.example.data.local.AppRuleEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.local.ThreatEventEntity
import com.example.data.model.DeviceSecurityAuditReport
import com.example.data.model.DnsSelfTestResult
import com.example.data.model.DohProvider
import com.example.data.model.FirewallPreferences
import com.example.data.model.KeyloggerRiskApp
import com.example.data.model.NearbyAuditApp
import com.example.data.model.ProxyProtocol
import com.example.data.model.ProxyTestResult
import com.example.data.model.ThreatSeverity
import com.example.ui.components.DualStatePillToggle
import com.example.ui.components.TacticalSwitchRow
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import com.example.vpn.InstalledVpnCompanion
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class ShieldTab(val label: String) {
    TRACKERS_DNS("Ads, DNS & VPN"),
    NEARBY_LAN("Nearby & LAN"),
    DDOS_THREATS("DDoS & Audit")
}

@Composable
fun ShieldDefenseScreen(
    prefs: FirewallPreferences,
    dnsRules: List<DnsBlocklistEntity>,
    threats: List<ThreatEventEntity>,
    nearbyAuditApps: List<NearbyAuditApp>,
    appRules: List<AppRuleEntity>,
    deviceSecurityAudit: DeviceSecurityAuditReport,
    adsBlocked: Int,
    bgTrackersBlocked: Int,
    fgTrackersBlocked: Int,
    nearbyBlocked: Int,
    dnsSelfTestResult: DnsSelfTestResult?,
    isRunningSelfTest: Boolean,
    proxyTestResult: ProxyTestResult?,
    isTestingProxy: Boolean,
    installedVpnCompanions: List<InstalledVpnCompanion>,
    antiDisconnectKillers: List<Pair<String, String>>,
    onRunDnsSelfTest: () -> Unit,
    onTestProxyConnection: () -> Unit,
    onApplyProxyPreset: (String, Int, ProxyProtocol) -> Unit,
    onClearAllAdsOverrides: () -> Unit,
    onRescanSecurityAudit: () -> Unit,
    onOpenPrivateDnsSettings: () -> Unit,
    onOpenAlwaysOnVpn: () -> Unit,
    onOpenAccessibilitySettings: () -> Unit,
    onBlockAuditApp: (String) -> Unit,
    onLockAuditApp: (String) -> Unit,
    onOpenToolsSubTab: (Int) -> Unit,
    onTogglePaymentShield: () -> Unit,
    onHardenAllStacks: () -> Unit,
    onUpdatePrefs: ((FirewallPreferences) -> FirewallPreferences) -> Unit,
    onSetDohProvider: (DohProvider, String) -> Unit,
    onAddDnsRule: (String, Boolean) -> Unit,
    onToggleDnsRule: (DnsBlocklistEntity, Boolean) -> Unit,
    onDeleteDnsRule: (String) -> Unit,
    onUpdateAppRule: (AppRuleEntity) -> Unit,
    onAcknowledgeAllThreats: () -> Unit,
    onClearThreats: () -> Unit,
    onEnableStrictZeroLogMode: (Boolean) -> Unit = {},
    onOpenLocationSettings: () -> Unit = {},
    pendingSinkholeCount: Int = 0,
    keyloggerRisks: List<KeyloggerRiskApp> = emptyList(),
    onSealAllSinkholes: () -> Unit = {},
    onScanAntiKeyloggers: () -> Unit = {},
    onOpenInputMethodSettings: () -> Unit = {},
    onSetBlockLogSharingForAll: (Boolean) -> Unit = {},
    onSetNoLogPolicyForAll: (Boolean) -> Unit = {},
    onBlockKeyloggerApp: (String) -> Unit = {},
    detectedVpns: List<com.example.data.model.DetectedVpnApp> = emptyList(),
    onBlockCompetingVpnApp: (String, Boolean) -> Unit = { _, _ -> },
    onBlockAllCompetingVpns: () -> Unit = {},
    onOpenSystemAppDetails: (String) -> Unit = {},
    onSetBlockOtherVpnForAll: (Boolean) -> Unit = {}
) {
    var activeTab by remember { mutableStateOf(ShieldTab.TRACKERS_DNS) }
    var customDomain by remember { mutableStateOf("") }
    var customDohInput by remember(prefs.customDohUrl) { mutableStateOf(prefs.customDohUrl) }
    var dohCategoryFilter by remember { mutableStateOf("All") }
    var proxyHostInput by remember(prefs.proxyHost) { mutableStateOf(prefs.proxyHost) }
    var proxyPortInput by remember(prefs.proxyPort) { mutableStateOf(prefs.proxyPort.toString()) }
    val tactical = LocalTacticalColors.current
    val context = LocalContext.current
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .testTag("shield_defense_screen")
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            ShieldTab.entries.forEach { tab ->
                FilterChip(
                    selected = activeTab == tab,
                    onClick = { activeTab = tab },
                    label = { Text(tab.label, style = MaterialTheme.typography.labelLarge) },
                    modifier = Modifier
                        .weight(1f)
                        .testTag("shield_tab_${tab.name.lowercase()}")
                )
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            when (activeTab) {
                ShieldTab.TRACKERS_DNS -> {
                    // Dedicated AdBlocker Engine Card (Auto-Block All Ads / Allow All Ads + Per-App Overrides)
                    item {
                        val manualAllowedApps = remember(appRules) { appRules.count { it.allowAdsOverride } }
                        ShieldSectionCard(
                            title = "DEDICATED ADBLOCKER ENGINE",
                            icon = Icons.Filled.GppBad,
                            accent = tactical.threat
                        ) {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = tactical.threat.copy(alpha = 0.13f),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(10.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column {
                                        Text("ADS BLOCKED (ON-DEVICE)", style = MaterialTheme.typography.labelSmall, color = tactical.threat)
                                        Text(adsBlocked.toString(), style = MaterialTheme.typography.headlineSmall)
                                    }
                                    TagBadge("$manualAllowedApps app override(s)", MaterialTheme.colorScheme.primary)
                                }
                            }
                            ShieldSwitchRow(
                                title = "Global AdBlocker (Auto-Block All Ads)",
                                subtitle = "Automatically sinkholes 45+ ad SDKs across all apps. You can still allow ads per-app in the Apps Matrix.",
                                checked = prefs.adBlockerGlobalEnabled,
                                leftLabel = "ALLOW ALL",
                                rightLabel = "BLOCK ALL",
                                leftHint = "All Ads ALLOWED globally · Click to auto-block all ads",
                                rightHint = "Auto-Blocking ALL Ads (Secured) · Click to allow ads",
                                onCheckedChange = { enabled ->
                                    onUpdatePrefs { p -> p.copy(adBlockerGlobalEnabled = enabled, categoryAdsEnabled = enabled) }
                                }
                            )
                            if (manualAllowedApps > 0) {
                                OutlinedButton(
                                    onClick = onClearAllAdsOverrides,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("Reset $manualAllowedApps Per-App Ad Exception(s) to Blocked")
                                }
                            }
                        }
                    }

                    item {
                        ShieldSectionCard(
                            title = "FOREGROUND & BACKGROUND TRACKER SHIELD",
                            icon = Icons.Filled.Shield,
                            accent = tactical.trackerAccent
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = tactical.trackerAccent.copy(alpha = 0.14f),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Column(Modifier.padding(10.dp)) {
                                        Text("BG TRACKERS BLOCKED", style = MaterialTheme.typography.labelSmall, color = tactical.trackerAccent)
                                        Text(bgTrackersBlocked.toString(), style = MaterialTheme.typography.headlineSmall)
                                    }
                                }
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Column(Modifier.padding(10.dp)) {
                                        Text("FG TRACKERS BLOCKED", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                                        Text(fgTrackersBlocked.toString(), style = MaterialTheme.typography.headlineSmall)
                                    }
                                }
                            }
                            Spacer(Modifier.height(8.dp))
                            ShieldSwitchRow(
                                title = "Block Background Trackers Globally",
                                subtitle = "Stops silent analytics, telemetry & ad beacons whenever apps are in background or screen-off",
                                checked = prefs.blockBackgroundTrackersGlobal,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockBackgroundTrackersGlobal = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block Foreground Trackers Globally",
                                subtitle = "Aggressively blocks tracker domains even while actively using apps",
                                checked = prefs.blockForegroundTrackersGlobal,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockForegroundTrackersGlobal = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Analytics & Tracker List",
                                subtitle = "Facebook Pixel, Mixpanel, AppsFlyer, Adjust, Segment, Amplitude",
                                checked = prefs.categoryTrackersEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(categoryTrackersEnabled = it) } }
                            )
                            ShieldSwitchRow(
                                title = "OEM & System Telemetry List",
                                subtitle = "Device diagnostic, vendor tracking & telemetry endpoints",
                                checked = prefs.categoryTelemetryEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(categoryTelemetryEnabled = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Malware & Phishing Sinkhole",
                                subtitle = "Drops known malicious and command-and-control domains",
                                checked = prefs.categoryMalwareEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(categoryMalwareEnabled = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Auto-Block BG Trackers When Strict Mode Active",
                                subtitle = "Automatically locks background trackers across apps whenever Lockdown, Zero-Trust, or Block-All is active",
                                checked = prefs.autoBlockBgTrackersWithStrictMode,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(autoBlockBgTrackersWithStrictMode = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Crypto-Miners Blocker",
                                subtitle = "Blocks hidden browser/SDK coin-mining pools",
                                checked = prefs.categoryCryptoEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(categoryCryptoEnabled = it) } }
                            )
                        }
                    }

                    // Payment Shield Quick Mode + Livestream Anti-Cut Card
                    item {
                        ShieldSectionCard(
                            title = "PAYMENT SHIELD QUICK MODE & LIVESTREAM KEEP-ALIVE",
                            icon = Icons.Filled.Lock,
                            accent = if (prefs.paymentShieldMode) tactical.safe else tactical.cyanAccent
                        ) {
                            ShieldSwitchRow(
                                title = "Quick Payment & Banking Shield",
                                subtitle = "Hardens UPI, banking & wallet apps against cleartext HTTP, QUIC bypasses, WebRTC leaks & background beacons",
                                checked = prefs.paymentShieldMode,
                                leftLabel = "STANDARD",
                                rightLabel = "HARDENED",
                                leftHint = "Standard rules · Click to engage Payment Shield",
                                rightHint = "Payment & Banking Apps HARDENED · Click to relax",
                                onCheckedChange = { onTogglePaymentShield() }
                            )
                            ShieldSwitchRow(
                                title = "Auto App-Lock for Payment Apps",
                                subtitle = "Requires PIN/Pattern/Biometric when Payment Shield is ON",
                                checked = prefs.paymentAutoAppLock,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(paymentAutoAppLock = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Livestream Anti-Cut Keep-Alive Guard",
                                subtitle = "Prevents high-bitrate livestreams (Papaya, Mango, Bigo, Happs, Tango, Chamet, Poppo, Mico, Uplive, Nimo, YouTube, Twitch, Kick, TikTok & custom live apps) from cutting out under burst limits",
                                checked = prefs.livestreamAntiCutEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(livestreamAntiCutEnabled = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Preserve Live Media Across Kill-Switch",
                                subtitle = "When Stream Hold is enabled on an app, live media stays up whether Kill-Switch is ON or OFF",
                                checked = prefs.streamHoldPreserveMediaOnKillSwitch,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(streamHoldPreserveMediaOnKillSwitch = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block Stream SDK Telemetry & Push/Overlay Hosts",
                                subtitle = "Sinkholes Agora/ZEGO/TRTC/Bigo analytics & optional push/control domains without touching video streams",
                                checked = prefs.streamBlockPushAndTelemetry,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(streamBlockPushAndTelemetry = it) } }
                            )
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = "Non-root boundary: Net FVP cannot modify third-party APKs or strip server-side encrypted TLS PIN-lock dialogs sent over the same socket as video.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(8.dp)
                                )
                            }
                        }
                    }

                    // Strict Zero-Log VPN & IP/Location Privacy Posture Card
                    item {
                        ShieldSectionCard(
                            title = "ZERO-LOG VPN, IP SHARING & LOCATION SHIELD",
                            icon = Icons.Filled.Shield,
                            accent = if (prefs.vpnStrictZeroLogMode) tactical.safe else tactical.cyanAccent
                        ) {
                            ShieldSwitchRow(
                                title = "Strict Zero-Log VPN Mode",
                                subtitle = "Stops writing packet logs to disk, wipes existing logs, and enforces audited zero-log DoH failover only (Mullvad / DNS0.eu / Quad9)",
                                checked = prefs.vpnStrictZeroLogMode,
                                leftLabel = "STANDARD",
                                rightLabel = "ZERO-LOG",
                                leftHint = "Local disk logs enabled · Click for Strict Zero-Log",
                                rightHint = "Strict Zero-Log ARMED · No packet logs saved",
                                onCheckedChange = onEnableStrictZeroLogMode
                            )
                            ShieldSwitchRow(
                                title = "Disable System OS PTR Lookups",
                                subtitle = "Prevents Android's default resolver from seeing reverse-DNS queries outside encrypted DoH",
                                checked = prefs.disableSystemPtrLookups,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(disableSystemPtrLookups = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block Plaintext UDP 53 DNS Fallback",
                                subtitle = "Stops DNS from falling back to unencrypted ISP port 53 if DoH blips",
                                checked = !prefs.allowPlaintextDnsFallback,
                                leftLabel = "ALLOW",
                                rightLabel = "BLOCKED",
                                leftHint = "Plaintext fallback allowed · Click to block",
                                rightHint = "Encrypted DoH ONLY · No plaintext fallback",
                                onCheckedChange = { block -> onUpdatePrefs { p -> p.copy(allowPlaintextDnsFallback = !block) } }
                            )
                            ShieldSwitchRow(
                                title = "Global IP-Sharing Blocker (STUN / WebRTC / ipify)",
                                subtitle = "Blocks STUN/TURN UDP ports and public IP lookup APIs across all apps",
                                checked = prefs.blockIpSharingGlobal,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockIpSharingGlobal = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Global Live / Precise Location Endpoint Shield",
                                subtitle = "Blocks A-GPS, cell-tower, and Geo-IP lookup servers across all apps",
                                checked = prefs.blockLocationEndpointsGlobal,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockLocationEndpointsGlobal = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Background Discovery Scanner (All Modes)",
                                subtitle = "Watches Open, Secure & Kill-Switch modes for new trackers, push/control hosts & rule changes",
                                checked = prefs.backgroundDiscoveryScanEnabled,
                                leftLabel = "OFF",
                                rightLabel = "ACTIVE",
                                leftHint = "Discovery scanner paused",
                                rightHint = "Scanning trackers & changes continuously",
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(backgroundDiscoveryScanEnabled = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Global Push Messaging Blocker",
                                subtitle = "Blocks FCM, OneSignal, MiPush, JPush, HMS, Braze & CleverTap push channels globally (override per app in App Matrix)",
                                checked = prefs.blockPushGlobal,
                                leftLabel = "OPEN",
                                rightLabel = "BLOCKED",
                                leftHint = "Push allowed unless blocked per app",
                                rightHint = "Push messaging blocked globally",
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockPushGlobal = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block Push / MQTT Ports (1883/8883/5228-5230)",
                                subtitle = "Seals persistent broker sockets used by push & remote room-control daemons",
                                checked = prefs.blockPushMqttPorts,
                                leftLabel = "OPEN",
                                rightLabel = "SEALED",
                                leftHint = "MQTT/push ports allowed",
                                rightHint = "MQTT/push ports blocked when push block is ON",
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockPushMqttPorts = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Global In-App Popup & Overlay Trigger Blocker",
                                subtitle = "Blocks known in-app messaging, popup banner & overlay signaling domains",
                                checked = prefs.blockOverlaySignalingGlobal,
                                leftLabel = "OPEN",
                                rightLabel = "BLOCKED",
                                leftHint = "In-app prompt domains open",
                                rightHint = "In-app prompt domains blocked globally",
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockOverlaySignalingGlobal = it) } }
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    onClick = { onSetDohProvider(DohProvider.MULLVAD_ADBLOCK, "") },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Use Mullvad Zero-Log", style = MaterialTheme.typography.labelSmall)
                                }
                                OutlinedButton(
                                    onClick = onOpenLocationSettings,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("OS Location Settings", style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }

                    // 17 Free Encrypted DoH Providers with Category Filter
                    item {
                        ShieldSectionCard(
                            title = "17 FREE ENCRYPTED DNS-OVER-HTTPS (DoH) CATALOG",
                            icon = Icons.Filled.Dns,
                            accent = MaterialTheme.colorScheme.primary
                        ) {
                            ShieldSwitchRow(
                                title = "Enable Encrypted DoH Forwarding",
                                subtitle = "Prevents ISP DNS hijacking and eavesdropping without Google dependencies",
                                checked = prefs.dohEnabled,
                                leftLabel = "PLAIN",
                                rightLabel = "SECURED",
                                leftHint = "Plain ISP DNS (Open) · Click to encrypt via DoH",
                                rightHint = "DoH Encrypted (Secured) · Click for plain DNS",
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(dohEnabled = it) } }
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                listOf("All", "Privacy", "AdBlock", "Security", "Family", "EU GDPR").forEach { cat ->
                                    FilterChip(
                                        selected = dohCategoryFilter == cat,
                                        onClick = { dohCategoryFilter = cat },
                                        label = { Text(cat, style = MaterialTheme.typography.labelSmall) }
                                    )
                                }
                            }
                            val visibleProviders = remember(dohCategoryFilter) {
                                DohProvider.entries.filter { p ->
                                    dohCategoryFilter == "All" || p.categoryTag == dohCategoryFilter || p == DohProvider.CUSTOM
                                }
                            }
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                visibleProviders.forEach { provider ->
                                    val selected = prefs.dohProvider == provider
                                    Surface(
                                        shape = RoundedCornerShape(12.dp),
                                        color = if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.16f)
                                        else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                        border = BorderStroke(
                                            1.dp,
                                            if (selected) MaterialTheme.colorScheme.primary else tactical.cardBorder
                                        ),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { onSetDohProvider(provider, customDohInput) }
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(10.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    Text(provider.displayName, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f, fill = false))
                                                    Spacer(Modifier.width(6.dp))
                                                    TagBadge(provider.categoryTag, MaterialTheme.colorScheme.primary)
                                                    if (provider.isStrictZeroLog) {
                                                        Spacer(Modifier.width(4.dp))
                                                        TagBadge("ZERO-LOG", tactical.safe)
                                                    }
                                                }
                                                Text(
                                                    text = provider.privacyNote,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = if (provider.isStrictZeroLog) tactical.safe else MaterialTheme.colorScheme.onSurfaceVariant,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                                if (provider.url.isNotBlank()) {
                                                    Text(provider.url, style = MonoTelemetryStyle, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                }
                                            }
                                            if (selected) {
                                                Icon(
                                                    Icons.Filled.CheckCircle,
                                                    contentDescription = "Selected DoH provider",
                                                    tint = MaterialTheme.colorScheme.primary
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                            if (prefs.dohProvider == DohProvider.CUSTOM) {
                                Spacer(Modifier.height(8.dp))
                                OutlinedTextField(
                                    value = customDohInput,
                                    onValueChange = { customDohInput = it },
                                    label = { Text("Custom DoH HTTPS URL") },
                                    singleLine = true,
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Spacer(Modifier.height(6.dp))
                                Button(
                                    onClick = { onSetDohProvider(DohProvider.CUSTOM, customDohInput) },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("Save Custom DoH URL")
                                }
                            }

                            Spacer(Modifier.height(8.dp))
                            OutlinedButton(
                                onClick = onRunDnsSelfTest,
                                enabled = !isRunningSelfTest,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("run_dns_selftest_button")
                            ) {
                                if (isRunningSelfTest) {
                                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                    Spacer(Modifier.width(8.dp))
                                    Text("Probing DoH & Tracker Sinkhole...")
                                } else {
                                    Icon(Icons.Filled.Speed, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(8.dp))
                                    Text("Run Live DoH & Sinkhole Self-Test")
                                }
                            }

                            if (dnsSelfTestResult != null) {
                                val ok = dnsSelfTestResult.dohReachable && dnsSelfTestResult.trackerSinkholeWorking
                                val resTint = if (ok) tactical.safe else tactical.warning
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = resTint.copy(alpha = 0.14f),
                                    border = BorderStroke(1.dp, resTint.copy(alpha = 0.45f)),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                        Text(
                                            text = dnsSelfTestResult.summary,
                                            style = MaterialTheme.typography.labelLarge,
                                            color = resTint
                                        )
                                        Text(
                                            text = "Provider: ${dnsSelfTestResult.providerName} · RTT: ${dnsSelfTestResult.dohLatencyMs}ms · Sinkhole: ${if (dnsSelfTestResult.trackerSinkholeWorking) "VERIFIED" else "CHECK"}",
                                            style = MonoTelemetryStyle,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // Upstream VPN / SOCKS5 / HTTP Proxy Chaining & External VPN Companions
                    item {
                        ShieldSectionCard(
                            title = "VPN EXPANSION & UPSTREAM SOCKS5 / HTTP PROXY CHAINING",
                            icon = Icons.Filled.VpnKey,
                            accent = MaterialTheme.colorScheme.secondary
                        ) {
                            Text(
                                text = "Android permits one active VPN tunnel at a time. Chain Net FVP Super with Tor (Orbot), WireGuard/Shadowsocks, or a custom SOCKS5/HTTP proxy so firewall + AdBlocker stay active alongside upstream anonymity:",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            ShieldSwitchRow(
                                title = "Enable Upstream Proxy Chaining",
                                subtitle = "Routes encrypted DoH (and Android 10+ HTTP proxy) through your upstream SOCKS5/HTTP tunnel",
                                checked = prefs.proxyChainEnabled,
                                leftLabel = "DIRECT",
                                rightLabel = "CHAINED",
                                leftHint = "Direct local firewall · Click to chain upstream proxy",
                                rightHint = "Upstream Proxy CHAINED · Click for direct mode",
                                onCheckedChange = { enabled -> onUpdatePrefs { it.copy(proxyChainEnabled = enabled) } }
                            )

                            Row(
                                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                OutlinedButton(
                                    onClick = {
                                        proxyHostInput = "127.0.0.1"
                                        proxyPortInput = "9050"
                                        onApplyProxyPreset("127.0.0.1", 9050, ProxyProtocol.SOCKS5)
                                    },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                ) { Text("Tor / Orbot (9050)", style = MaterialTheme.typography.labelSmall) }
                                OutlinedButton(
                                    onClick = {
                                        proxyHostInput = "127.0.0.1"
                                        proxyPortInput = "1080"
                                        onApplyProxyPreset("127.0.0.1", 1080, ProxyProtocol.SOCKS5)
                                    },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                ) { Text("SOCKS5 Local (1080)", style = MaterialTheme.typography.labelSmall) }
                                OutlinedButton(
                                    onClick = {
                                        proxyHostInput = "127.0.0.1"
                                        proxyPortInput = "8118"
                                        onApplyProxyPreset("127.0.0.1", 8118, ProxyProtocol.HTTP_CONNECT)
                                    },
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                ) { Text("HTTP Proxy (8118)", style = MaterialTheme.typography.labelSmall) }
                            }

                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                ProxyProtocol.entries.forEach { proto ->
                                    FilterChip(
                                        selected = prefs.proxyProtocol == proto,
                                        onClick = { onUpdatePrefs { it.copy(proxyProtocol = proto) } },
                                        label = { Text(proto.name, style = MaterialTheme.typography.labelSmall) }
                                    )
                                }
                            }

                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedTextField(
                                    value = proxyHostInput,
                                    onValueChange = { proxyHostInput = it },
                                    label = { Text("Proxy Host / IP") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1.7f)
                                )
                                OutlinedTextField(
                                    value = proxyPortInput,
                                    onValueChange = { if (it.length <= 5 && it.all(Char::isDigit)) proxyPortInput = it },
                                    label = { Text("Port") },
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                    singleLine = true,
                                    modifier = Modifier.weight(0.9f)
                                )
                            }

                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        val portNum = proxyPortInput.toIntOrNull()?.coerceIn(1, 65535) ?: 9050
                                        onUpdatePrefs { it.copy(proxyHost = proxyHostInput.trim(), proxyPort = portNum) }
                                    },
                                    modifier = Modifier.weight(1f)
                                ) { Text("Save Proxy") }
                                OutlinedButton(
                                    onClick = onTestProxyConnection,
                                    enabled = !isTestingProxy,
                                    modifier = Modifier.weight(1f).testTag("test_proxy_handshake_button")
                                ) {
                                    if (isTestingProxy) CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                                    else Text("Test Handshake")
                                }
                            }

                            if (proxyTestResult != null) {
                                val pTint = if (proxyTestResult.reachable) tactical.safe else tactical.threat
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = pTint.copy(alpha = 0.14f),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = proxyTestResult.summary,
                                        style = MonoTelemetryStyle,
                                        color = pTint,
                                        modifier = Modifier.padding(10.dp)
                                    )
                                }
                            }

                            if (installedVpnCompanions.isNotEmpty()) {
                                Text(
                                    text = "DETECTED VPN COMPANIONS (${installedVpnCompanions.size})",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                installedVpnCompanions.forEach { vpn ->
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text("${vpn.displayName}${if (vpn.supportsLocalSocks5) " (SOCKS5 :${vpn.defaultSocksPort})" else ""}", style = MaterialTheme.typography.bodySmall)
                                        if (vpn.supportsLocalSocks5) {
                                            OutlinedButton(
                                                onClick = {
                                                    proxyHostInput = "127.0.0.1"
                                                    proxyPortInput = vpn.defaultSocksPort.toString()
                                                    onApplyProxyPreset("127.0.0.1", vpn.defaultSocksPort, ProxyProtocol.SOCKS5)
                                                },
                                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                                modifier = Modifier.height(30.dp)
                                            ) { Text("Chain", style = MaterialTheme.typography.labelSmall) }
                                        }
                                    }
                                }
                            }
                            OutlinedButton(onClick = onOpenAlwaysOnVpn, modifier = Modifier.fillMaxWidth()) {
                                Text("Open Android System VPN Handoff Settings")
                            }
                        }
                    }

                    item {
                        ShieldSectionCard(
                            title = "CUSTOM DOMAIN, IP & CIDR SINKHOLE",
                            icon = Icons.Filled.Security,
                            accent = tactical.safe
                        ) {
                            OutlinedTextField(
                                value = customDomain,
                                onValueChange = { customDomain = it },
                                label = { Text("Domain, IP, or CIDR (e.g. 185.220.101.0/24)") },
                                singleLine = true,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("custom_dns_domain_input")
                            )
                            Spacer(Modifier.height(8.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Button(
                                    onClick = {
                                        if (customDomain.isNotBlank()) {
                                            onAddDnsRule(customDomain, false)
                                            customDomain = ""
                                        }
                                    },
                                    modifier = Modifier
                                        .weight(1f)
                                        .testTag("add_block_domain_button")
                                ) {
                                    Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Block Domain")
                                }
                                OutlinedButton(
                                    onClick = {
                                        if (customDomain.isNotBlank()) {
                                            onAddDnsRule(customDomain, true)
                                            customDomain = ""
                                        }
                                    },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Allow Exception")
                                }
                            }
                        }
                    }

                    items(dnsRules.take(60), key = { it.domain }) { rule ->
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = MaterialTheme.colorScheme.surface,
                            border = BorderStroke(1.dp, tactical.cardBorder),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(rule.domain, style = MonoTelemetryStyle)
                                    Text(
                                        text = when {
                                            rule.isAllowException && rule.isEnabled -> "ALLOW RULE ACTIVE · Click OFF to pause"
                                            rule.isAllowException -> "ALLOW RULE PAUSED · Click OPEN to enable"
                                            rule.isEnabled -> "${rule.category} · BLOCKED (Secured)"
                                            else -> "${rule.category} · PAUSED (Open)"
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = when {
                                            rule.isAllowException && rule.isEnabled -> tactical.safe
                                            rule.isEnabled -> tactical.threat
                                            else -> MaterialTheme.colorScheme.onSurfaceVariant
                                        }
                                    )
                                }
                                Spacer(Modifier.width(8.dp))
                                DualStatePillToggle(
                                    isRightSelected = rule.isEnabled,
                                    leftLabel = "OFF",
                                    rightLabel = if (rule.isAllowException) "OPEN" else "BLOCKED",
                                    leftColor = tactical.warning,
                                    rightColor = if (rule.isAllowException) tactical.safe else tactical.threat,
                                    leftIcon = Icons.Filled.LockOpen,
                                    rightIcon = Icons.Filled.Lock,
                                    hoverActionText = if (rule.isEnabled) "${rule.domain} rule active — Click to turn OFF" else "${rule.domain} rule OFF — Click to activate",
                                    onToggle = { onToggleDnsRule(rule, it) }
                                )
                                if (rule.isUserCustom) {
                                    IconButton(onClick = { onDeleteDnsRule(rule.domain) }) {
                                        Icon(Icons.Filled.Delete, contentDescription = "Delete custom domain")
                                    }
                                }
                            }
                        }
                    }
                }

                ShieldTab.NEARBY_LAN -> {
                    item {
                        ShieldSectionCard(
                            title = "NEARBY SERVICES & LOCAL LAN ISOLATION",
                            icon = Icons.Filled.Radar,
                            accent = tactical.nearbyAccent
                        ) {
                            Text(
                                text = "Nearby discovery drops logged: $nearbyBlocked",
                                style = MonoTelemetryStyle,
                                color = tactical.nearbyAccent
                            )
                            Spacer(Modifier.height(6.dp))
                            ShieldSwitchRow(
                                title = "Master Nearby / LAN Guard",
                                subtitle = "Intercepts local multicast & peer discovery probes inside the VPN TUN engine",
                                checked = prefs.blockNearbyLanGlobal,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockNearbyLanGlobal = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block mDNS / Bonjour (UDP 5353)",
                                subtitle = "Stops local device name broadcasting & service discovery",
                                checked = prefs.blockMdns,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockMdns = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block SSDP / UPnP (UDP 1900)",
                                subtitle = "Prevents router & smart-home device enumeration",
                                checked = prefs.blockSsdpUpnp,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockSsdpUpnp = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block NetBIOS & LLMNR (137-139, 5355)",
                                subtitle = "Mitigates local network credential spoofing & peer scans",
                                checked = prefs.blockNetbiosLlmnr,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockNetbiosLlmnr = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block Cast / AirPlay Discovery (8008-8009)",
                                subtitle = "Prevents apps from scanning nearby TVs & speakers",
                                checked = prefs.blockCastDiscovery,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockCastDiscovery = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Strict Private LAN Subnet Isolation",
                                subtitle = "Drops direct RFC1918 (192.168.x, 10.x, 172.16.x) peer traffic",
                                checked = prefs.blockPrivateLanSubnets,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockPrivateLanSubnets = it) } }
                            )
                        }
                    }

                    item {
                        Text(
                            text = "NEARBY HARDWARE PERMISSION AUDIT (${nearbyAuditApps.size} APPS)",
                            style = MaterialTheme.typography.labelMedium,
                            color = tactical.nearbyAccent
                        )
                    }

                    if (nearbyAuditApps.isEmpty()) {
                        item {
                            Text(
                                text = "No installed apps currently hold active Nearby/Bluetooth/Multicast permissions.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    } else {
                        items(nearbyAuditApps, key = { it.packageName }) { auditApp ->
                            val matchingRule = appRules.firstOrNull { it.packageName == auditApp.packageName }
                            Surface(
                                shape = RoundedCornerShape(16.dp),
                                color = MaterialTheme.colorScheme.surface,
                                border = BorderStroke(1.dp, tactical.cardBorder),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    AppIconBadge(auditApp.packageName, auditApp.isSystemApp)
                                    Spacer(Modifier.width(10.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            auditApp.appName,
                                            style = MaterialTheme.typography.titleSmall,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            auditApp.grantedPermissions.joinToString(" · "),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = tactical.warning,
                                            maxLines = 2
                                        )
                                    }
                                    if (matchingRule != null) {
                                        Spacer(Modifier.width(6.dp))
                                        DualStatePillToggle(
                                            isRightSelected = !matchingRule.allowLanNearby,
                                            leftLabel = "OPEN",
                                            rightLabel = "BLOCKED",
                                            leftColor = tactical.warning,
                                            rightColor = tactical.safe,
                                            leftIcon = Icons.Filled.LockOpen,
                                            rightIcon = Icons.Filled.Lock,
                                            hoverActionText = if (matchingRule.allowLanNearby) "Nearby is OPEN for ${auditApp.appName} — Click to block" else "Nearby is BLOCKED (Secured) for ${auditApp.appName} — Click to open",
                                            onToggle = { block ->
                                                onUpdateAppRule(matchingRule.copy(allowLanNearby = !block))
                                            }
                                        )
                                    }
                                    IconButton(
                                        onClick = {
                                            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                                data = Uri.fromParts("package", auditApp.packageName, null)
                                            }
                                            runCatching { context.startActivity(intent) }
                                        }
                                    ) {
                                        Icon(
                                            Icons.Filled.OpenInNew,
                                            contentDescription = "Open Android permission settings for ${auditApp.appName}"
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                ShieldTab.DDOS_THREATS -> {
                    item {
                        ShieldSectionCard(
                            title = "DDoS FLOOD & INTRUSION PREVENTION",
                            icon = Icons.Filled.Warning,
                            accent = tactical.threat
                        ) {
                            ShieldSwitchRow(
                                title = "DDoS & Packet-Flood Rate Limiter",
                                subtitle = "Automatically quarantines offending UIDs/hosts exceeding PPS burst threshold",
                                checked = prefs.ddosProtectionEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(ddosProtectionEnabled = it) } }
                            )
                            var sliderPps by remember(prefs.ddosPpsThreshold) {
                                mutableFloatStateOf(prefs.ddosPpsThreshold.toFloat())
                            }
                            Text(
                                text = "Flood Threshold: ${sliderPps.toInt()} packets / sec",
                                style = MonoTelemetryStyle,
                                color = MaterialTheme.colorScheme.primary
                            )
                            Slider(
                                value = sliderPps,
                                onValueChange = { value -> sliderPps = value },
                                onValueChangeFinished = {
                                    val committed = sliderPps.toInt()
                                    if (committed != prefs.ddosPpsThreshold) {
                                        onUpdatePrefs { p -> p.copy(ddosPpsThreshold = committed) }
                                    }
                                },
                                valueRange = 40f..500f,
                                steps = 22
                            )
                            ShieldSwitchRow(
                                title = "Port-Scan & SYN Burst Detector",
                                subtitle = "Flags and drops sequential multi-port SYN sweeps",
                                checked = prefs.portScanDetectionEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(portScanDetectionEnabled = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Unsecured Wi-Fi & Evil-Twin Monitor",
                                subtitle = "Alerts on open hotspots and unexpected BSSID spoofing changes",
                                checked = prefs.wifiEvilTwinMonitorEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(wifiEvilTwinMonitorEnabled = it) } }
                            )
                            ShieldSwitchRow(
                                title = "IPv6 Leak Protection",
                                subtitle = "Routes IPv6 through local TUN guard to stop dual-stack firewall bypasses",
                                checked = prefs.ipv6LeakProtection,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(ipv6LeakProtection = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Captive Portal Login Bypass",
                                subtitle = "Permits hotel/airport Wi-Fi sign-in portals without disabling shield",
                                checked = prefs.captivePortalBypass,
                                leftLabel = "BLOCKED",
                                rightLabel = "OPEN",
                                leftHint = "Portals BLOCKED (Strict) · Click to allow login",
                                rightHint = "Portals OPEN for sign-in · Click to block",
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(captivePortalBypass = it) } }
                            )
                        }
                    }

                    // Newly Found Sinkhole Seal Card
                    item {
                        ShieldSectionCard(
                            title = "SINKHOLE SECURITY & NEWLY FOUND SEAL",
                            icon = Icons.Filled.Dns,
                            accent = if (pendingSinkholeCount > 0) tactical.warning else tactical.safe
                        ) {
                            Text(
                                text = if (pendingSinkholeCount > 0) {
                                    "$pendingSinkholeCount newly discovered tracker, push/control, or log-sharing host(s) awaiting seal."
                                } else {
                                    "All discovered tracker & control hosts are sealed in your local DNS sinkhole."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = if (pendingSinkholeCount > 0) tactical.warning else tactical.safe
                            )
                            ShieldSwitchRow(
                                title = "Auto-Seal Newly Found Sinkhole Hosts",
                                subtitle = "Automatically promotes newly discovered high-confidence tracker & PIN/cut control hosts to the DNS sinkhole",
                                checked = prefs.sinkholeAutoSealEnabled,
                                leftLabel = "MANUAL",
                                rightLabel = "AUTO-SEAL",
                                leftHint = "Manual review before sealing · Click for auto-seal",
                                rightHint = "Auto-sealing newly found hosts · Click for manual",
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(sinkholeAutoSealEnabled = it) } }
                            )
                            Button(
                                onClick = onSealAllSinkholes,
                                enabled = pendingSinkholeCount > 0,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .testTag("shield_seal_sinkholes_button")
                            ) {
                                Text(
                                    if (pendingSinkholeCount > 0) "Seal All $pendingSinkholeCount Newly Found Host(s)"
                                    else "Sinkhole Sealed (0 Pending)"
                                )
                            }
                        }
                    }

                    // Anti-Keylogger Scanner Card
                    item {
                        ShieldSectionCard(
                            title = "ANTI-KEYLOGGER & INPUT SHIELD",
                            icon = Icons.Filled.Security,
                            accent = if (keyloggerRisks.isNotEmpty()) tactical.threat else tactical.safe
                        ) {
                            ShieldSwitchRow(
                                title = "Anti-Keylogger Active Monitoring",
                                subtitle = "Flags non-system Accessibility Services and 3rd-party keyboards with Internet permission",
                                checked = prefs.antiKeyloggerEnabled,
                                leftLabel = "OFF",
                                rightLabel = "ARMED",
                                leftHint = "Anti-keylogger check paused · Click to arm",
                                rightHint = "Monitoring key-capture risks · Click to pause",
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(antiKeyloggerEnabled = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Anti-Tapjacking Overlay Touch Guard",
                                subtitle = "Blocks full and partially obscured touch events from screen overlays inside Net FVP Super",
                                checked = prefs.antiTapjackingEnabled,
                                leftLabel = "OFF",
                                rightLabel = "ARMED",
                                leftHint = "Overlay touch filter paused · Click to arm",
                                rightHint = "Blocking obscured overlay taps · Click to pause",
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(antiTapjackingEnabled = it) } }
                            )
                            if (keyloggerRisks.isEmpty()) {
                                Text(
                                    text = "0 risky Accessibility key-filters or Internet-enabled 3rd-party keyboards found.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = tactical.safe
                                )
                            } else {
                                Text(
                                    text = "${keyloggerRisks.size} potential keylogger surface(s) detected:",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = tactical.threat
                                )
                                keyloggerRisks.take(8).forEach { risk ->
                                    val sevColor = when (risk.severity) {
                                        ThreatSeverity.CRITICAL, ThreatSeverity.HIGH -> tactical.threat
                                        ThreatSeverity.MEDIUM -> tactical.warning
                                        ThreatSeverity.LOW -> tactical.cyanAccent
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(10.dp),
                                        color = sevColor.copy(alpha = 0.12f),
                                        border = BorderStroke(0.8.dp, sevColor.copy(alpha = 0.45f)),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    text = risk.appName,
                                                    style = MaterialTheme.typography.labelLarge,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                                Text(
                                                    text = risk.reason,
                                                    style = MonoTelemetryStyle,
                                                    color = sevColor,
                                                    maxLines = 2,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                            }
                                            if (!risk.isSystemApp) {
                                                Spacer(Modifier.width(6.dp))
                                                OutlinedButton(
                                                    onClick = { onBlockKeyloggerApp(risk.packageName) },
                                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                    modifier = Modifier.heightIn(min = 48.dp)
                                                ) {
                                                    Text("Block Net", style = MaterialTheme.typography.labelSmall)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    onClick = onScanAntiKeyloggers,
                                    modifier = Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .testTag("shield_scan_keyloggers_button")
                                ) {
                                    Text("Scan Keyloggers", style = MaterialTheme.typography.labelSmall)
                                }
                                OutlinedButton(
                                    onClick = onOpenAccessibilitySettings,
                                    modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                                ) {
                                    Text("Accessibility", style = MaterialTheme.typography.labelSmall)
                                }
                                OutlinedButton(
                                    onClick = onOpenInputMethodSettings,
                                    modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                                ) {
                                    Text("Keyboards", style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }

                    // Global Log Sharing & No-Log Policy Card (All + System Apps)
                    item {
                        ShieldSectionCard(
                            title = "GLOBAL LOG SHARING & NO-LOG POLICY (ALL + SYSTEM)",
                            icon = Icons.Filled.Shield,
                            accent = if (prefs.blockLogSharingGlobal && prefs.noLogGlobalPolicy) tactical.safe else tactical.cyanAccent
                        ) {
                            ShieldSwitchRow(
                                title = "Block Log & Crash Sharing (All + System Apps)",
                                subtitle = "One-tap toggle to block Sentry, Crashlytics, Bugsnag, Datadog, Mixpanel & diagnostics uploads across every installed and system app",
                                checked = prefs.blockLogSharingGlobal,
                                leftLabel = "OPEN",
                                rightLabel = "BLOCKED",
                                leftHint = "Apps may upload crash/telemetry logs · Click to block all",
                                rightHint = "Log sharing BLOCKED for all apps · Click to open",
                                onCheckedChange = onSetBlockLogSharingForAll
                            )
                            ShieldSwitchRow(
                                title = "No-Log Policy (All + System Apps)",
                                subtitle = "Stops Net FVP Super from storing connection logs on disk for every installed and system app (individual overrides available in App Audit)",
                                checked = prefs.noLogGlobalPolicy,
                                leftLabel = "LOGGING",
                                rightLabel = "NO-LOG",
                                leftHint = "Local per-app audit logs active · Click for No-Log",
                                rightHint = "No-Log Policy ACTIVE across all apps · Click to resume",
                                onCheckedChange = onSetNoLogPolicyForAll
                            )
                        }
                    }

                    item {
                        ShieldSectionCard(
                            title = "PROTOCOL HARDENING & ANTI-BYPASS GUARDS",
                            icon = Icons.Filled.GppGood,
                            accent = MaterialTheme.colorScheme.primary
                        ) {
                            ShieldSwitchRow(
                                title = "Auto-Quarantine Newly Installed Apps",
                                subtitle = "Blocks fresh installs by default until you approve via notification or Matrix",
                                checked = prefs.quarantineNewInstalledApps,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(quarantineNewInstalledApps = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block External DoT Bypass (Port 853)",
                                subtitle = "Stops apps from bypassing your local DNS sinkhole via hardcoded DoT",
                                checked = prefs.blockDnsBypassPorts,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockDnsBypassPorts = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block High-Risk Exploit Ports",
                                subtitle = "Drops Telnet (23), RPC (135), SMB (445), RDP (3389), and VNC (5900)",
                                checked = prefs.blockDangerousPorts,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockDangerousPorts = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block Cleartext Unencrypted HTTP (Port 80)",
                                subtitle = "Forces HTTPS-only traffic (auto-relaxes on captive portals if bypass is ON)",
                                checked = prefs.blockPlaintextHttp,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockPlaintextHttp = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block QUIC / HTTP3 Bypass (UDP 443)",
                                subtitle = "Drops UDP 443 so Google/browsers cleanly fall back to inspectable TCP 443",
                                checked = prefs.blockQuicUdp443,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockQuicUdp443 = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Anti-DoH Canary & Public Resolver Shield",
                                subtitle = "Sinkholes DoH canary domains (use-application-dns.net) & blocks hardcoded 8.8.8.8/1.1.1.1 bypasses",
                                checked = prefs.blockDohCanaryAndResolvers,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockDohCanaryAndResolvers = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block STUN / WebRTC IP-Leaks & UDP Tunnels",
                                subtitle = "Drops UDP 3478/3479/5349/19302-19309 STUN/TURN channels abused for IP leaks & exfil",
                                checked = prefs.blockStunWebRtcLeaks,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockStunWebRtcLeaks = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block Cloud C2 Spyware Abuse (Telegram/Discord/Ngrok)",
                                subtitle = "Stops unauthorized non-messenger apps from exfiltrating data via Telegram Bot API, Discord webhooks, or ngrok",
                                checked = prefs.blockCloudC2Abuse,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockCloudC2Abuse = it) } }
                            )
                            ShieldSwitchRow(
                                title = "2G Downgrade & Stingray / IMSI-Catcher Guard",
                                subtitle = "Automatically drops risky unencrypted 2G cellular connections to stop fake cell tower attacks",
                                checked = prefs.block2gDowngradeGlobal,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(block2gDowngradeGlobal = it) } }
                            )
                            ShieldSwitchRow(
                                title = "IDN Homograph & Phishing TLD Guard (xn--)",
                                subtitle = "Blocks lookalike Punycode spoof domains and high-abuse phishing TLDs (.zip, .mov, .tk, .gq)",
                                checked = prefs.blockHomographPhishingDns,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(blockHomographPhishingDns = it) } }
                            )
                            ShieldSwitchRow(
                                title = "DNS Rebinding & Cloud IMDS SSRF Guard",
                                subtitle = "Sinkholes public domains resolving to private LAN/IPv4-mapped IPv6 ::ffff: & 169.254.169.254 metadata IPs",
                                checked = prefs.dnsRebindingGuardEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(dnsRebindingGuardEnabled = it) } }
                            )
                            ShieldSwitchRow(
                                title = "PHP / .NET / JNDI & Traversal Exploit Inspector",
                                subtitle = "Blocks php://filter, phar://, .NET ViewState gadgets, JNDI lookups, and ../ path traversal probes",
                                checked = prefs.exploitPayloadInspectionEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(exploitPayloadInspectionEnabled = it) } }
                            )
                            Spacer(Modifier.height(6.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_AV) },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("AV & Vuln Hub", style = MaterialTheme.typography.labelMedium)
                                }
                                Button(
                                    onClick = onHardenAllStacks,
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text("Harden All", style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                    }

                    // Anti-Auto-Disconnect & Task-Killer Radar Card
                    item {
                        ShieldSectionCard(
                            title = "ANTI-AUTO-DISCONNECT & VPN WATCHDOG",
                            icon = Icons.Filled.VpnKey,
                            accent = if (antiDisconnectKillers.isNotEmpty()) tactical.warning else tactical.safe
                        ) {
                            ShieldSwitchRow(
                                title = "Prevent Auto-Disconnect & Keep-Alive Watchdog",
                                subtitle = "Actively monitors Android VPN transport slot & screen-wake transitions against background killers",
                                checked = prefs.preventAutoDisconnect,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(preventAutoDisconnect = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Auto-Reconnect on Silent VPN Revoke",
                                subtitle = "Attempts automatic shield restoration if another app or system optimizer drops the tunnel",
                                checked = prefs.autoReconnectOnRevoke,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(autoReconnectOnRevoke = it) } }
                            )
                            ShieldSwitchRow(
                                title = "Block Other VPN Tunnels (Global)",
                                subtitle = "Drops WireGuard, OpenVPN, IPsec, Tor & SOCKS tunnel traffic for all apps except Net FVP Super",
                                checked = prefs.blockOtherVpnsGlobal,
                                onCheckedChange = { onSetBlockOtherVpnForAll(it) }
                            )
                            if (antiDisconnectKillers.isNotEmpty()) {
                                Text(
                                    text = "System Power Managers / Task Killers Detected (${antiDisconnectKillers.size}): ${antiDisconnectKillers.joinToString { it.second }}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = tactical.warning
                                )
                            } else {
                                Text(
                                    text = "0 known aggressive task-killer apps detected right now.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = tactical.safe
                                )
                            }
                            if (detectedVpns.isNotEmpty()) {
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = tactical.threat.copy(alpha = 0.08f),
                                    border = BorderStroke(1.dp, tactical.threat.copy(alpha = 0.35f)),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .testTag("shield_detected_vpns_card")
                                ) {
                                    Column(
                                        modifier = Modifier.padding(10.dp),
                                        verticalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        Text(
                                            text = "Detected System & Installed VPNs (${detectedVpns.size})",
                                            style = MaterialTheme.typography.labelLarge,
                                            color = tactical.threat
                                        )
                                        detectedVpns.forEach { vpn ->
                                            Surface(
                                                shape = RoundedCornerShape(10.dp),
                                                color = MaterialTheme.colorScheme.surface,
                                                border = BorderStroke(1.dp, tactical.cardBorder),
                                                modifier = Modifier.fillMaxWidth()
                                            ) {
                                                Column(
                                                    modifier = Modifier.padding(10.dp),
                                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                                ) {
                                                    Row(
                                                        verticalAlignment = Alignment.CenterVertically,
                                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                                    ) {
                                                        Text(
                                                            text = vpn.appName,
                                                            style = MaterialTheme.typography.titleSmall,
                                                            modifier = Modifier.weight(1f),
                                                            maxLines = 1,
                                                            overflow = TextOverflow.Ellipsis
                                                        )
                                                        if (vpn.isSystemApp || vpn.isPreconfiguredOem) {
                                                            TagBadge(
                                                                if (vpn.isPreconfiguredOem) "OEM SYS VPN" else "SYS VPN",
                                                                tactical.threat
                                                            )
                                                        } else {
                                                            TagBadge("USER VPN", tactical.warning)
                                                        }
                                                    }
                                                    Text(
                                                        text = "${vpn.packageName} · ${if (vpn.isNetworkBlocked) "NETWORK BLOCKED" else "ACTIVE RISK"}",
                                                        style = MonoTelemetryStyle,
                                                        color = if (vpn.isNetworkBlocked) tactical.safe else tactical.warning,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                    Row(
                                                        modifier = Modifier.fillMaxWidth(),
                                                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                                                    ) {
                                                        OutlinedButton(
                                                            onClick = { onBlockCompetingVpnApp(vpn.packageName, !vpn.isNetworkBlocked) },
                                                            modifier = Modifier
                                                                .weight(1f)
                                                                .heightIn(min = 48.dp)
                                                        ) {
                                                            Text(
                                                                if (vpn.isNetworkBlocked) "Allow Net" else "Block Net",
                                                                style = MaterialTheme.typography.labelSmall
                                                            )
                                                        }
                                                        OutlinedButton(
                                                            onClick = { onOpenSystemAppDetails(vpn.packageName) },
                                                            modifier = Modifier
                                                                .weight(1f)
                                                                .heightIn(min = 48.dp)
                                                        ) {
                                                            Text("App Info / Disable", style = MaterialTheme.typography.labelSmall)
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Button(
                                            onClick = onBlockAllCompetingVpns,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .heightIn(min = 48.dp)
                                                .testTag("shield_block_all_competing_vpns")
                                        ) {
                                            Text("Block All Competing VPNs (${detectedVpns.size})")
                                        }
                                    }
                                }
                            } else {
                                Text(
                                    text = "0 competing system or installed VPN services detected.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = tactical.safe
                                )
                            }
                            Text(
                                text = "Honest OS limit: Pre-configured OEM/system VPNs can only be fully locked out from taking Android's single VPN slot by enabling 'Always-On VPN' + 'Block connections without VPN' in Android Settings or disabling the system VPN app in App Info. Non-root apps cannot override Android kernel VPN revocation.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            OutlinedButton(
                                onClick = onOpenAlwaysOnVpn,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                            ) {
                                Text("Lock Always-On VPN in Android Settings")
                            }
                        }
                    }

                    item {
                        ShieldSectionCard(
                            title = "DEVICE & SPYWARE INTEGRITY AUDITOR",
                            icon = Icons.Filled.Security,
                            accent = if (deviceSecurityAudit.highRiskFindingCount > 0) tactical.threat else tactical.safe
                        ) {
                            IntegrityAuditRow(
                                label = "Android Private DNS Bypass",
                                status = if (deviceSecurityAudit.isPrivateDnsActive) {
                                    "ACTIVE (${deviceSecurityAudit.privateDnsServerName.ifBlank { "Auto" }})"
                                } else {
                                    "OFF (Firewall In Control)"
                                },
                                isSafe = !deviceSecurityAudit.isPrivateDnsActive,
                                actionLabel = if (deviceSecurityAudit.isPrivateDnsActive) "Fix" else null,
                                onAction = onOpenPrivateDnsSettings
                            )
                            IntegrityAuditRow(
                                label = "System HTTP / MITM Proxy",
                                status = if (deviceSecurityAudit.activeHttpProxy.isNotBlank()) {
                                    "PROXY: ${deviceSecurityAudit.activeHttpProxy}"
                                } else {
                                    "NONE (Direct)"
                                },
                                isSafe = deviceSecurityAudit.activeHttpProxy.isBlank()
                            )
                            IntegrityAuditRow(
                                label = "User-Installed MITM CA Certificates",
                                status = if (deviceSecurityAudit.userCaCertificates.isNotEmpty()) {
                                    "${deviceSecurityAudit.userCaCertificates.size} INSTALLED"
                                } else {
                                    "0 (Clean)"
                                },
                                isSafe = deviceSecurityAudit.userCaCertificates.isEmpty()
                            )
                            if (deviceSecurityAudit.userCaCertificates.isNotEmpty()) {
                                Text(
                                    text = "User CAs: ${deviceSecurityAudit.userCaCertificates.take(4).joinToString(", ")}",
                                    style = MonoTelemetryStyle,
                                    color = tactical.threat
                                )
                            }
                            IntegrityAuditRow(
                                label = "Root / Magisk / Frida / Debugger",
                                status = when {
                                    deviceSecurityAudit.isFridaSuspected -> "HOOK/FRIDA DETECTED"
                                    deviceSecurityAudit.isDebuggerAttached -> "DEBUGGER ATTACHED"
                                    deviceSecurityAudit.isRootSuspected -> "ROOT DETECTED (${deviceSecurityAudit.rootIndicators.size})"
                                    else -> "CLEAN"
                                },
                                isSafe = !deviceSecurityAudit.isRootSuspected &&
                                    !deviceSecurityAudit.isDebuggerAttached &&
                                    !deviceSecurityAudit.isFridaSuspected
                            )
                            IntegrityAuditRow(
                                label = "Active Device Admins",
                                status = if (deviceSecurityAudit.activeDeviceAdmins.isEmpty()) "0"
                                else "${deviceSecurityAudit.activeDeviceAdmins.size} active",
                                isSafe = deviceSecurityAudit.activeDeviceAdmins.isEmpty()
                            )
                            val riskyAccessibility = deviceSecurityAudit.accessibilityServices.filter {
                                !it.isSystemApp && (it.canReadScreen || it.canFilterKeys)
                            }
                            IntegrityAuditRow(
                                label = "Accessibility Spyware Services",
                                status = if (riskyAccessibility.isNotEmpty()) {
                                    "${riskyAccessibility.size} HIGH-RISK ACTIVE"
                                } else {
                                    "${deviceSecurityAudit.accessibilityServices.size} enabled (0 risky)"
                                },
                                isSafe = riskyAccessibility.isEmpty(),
                                actionLabel = "Inspect",
                                onAction = onOpenAccessibilitySettings
                            )

                            deviceSecurityAudit.accessibilityServices.take(5).forEach { entry ->
                                val risky = !entry.isSystemApp && (entry.canReadScreen || entry.canFilterKeys)
                                val caps = buildList {
                                    if (entry.canReadScreen) add("READ SCREEN")
                                    if (entry.canFilterKeys) add("KEY EVENTS")
                                    if (entry.isSystemApp) add("SYSTEM")
                                }.joinToString(" · ")
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = (if (risky) tactical.threat else MaterialTheme.colorScheme.surfaceVariant).copy(alpha = if (risky) 0.14f else 0.4f),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = entry.appName,
                                                style = MaterialTheme.typography.labelLarge,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            Text(
                                                text = "${entry.packageName} · ${caps.ifBlank { "Standard" }}",
                                                style = MonoTelemetryStyle,
                                                color = if (risky) tactical.threat else MaterialTheme.colorScheme.onSurfaceVariant,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                        if (!entry.isSystemApp) {
                                            Spacer(Modifier.width(6.dp))
                                            OutlinedButton(
                                                onClick = { onBlockAuditApp(entry.packageName) },
                                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                                modifier = Modifier.height(30.dp)
                                            ) {
                                                Text("Block Net", style = MaterialTheme.typography.labelSmall)
                                            }
                                        }
                                    }
                                }
                            }

                            if (deviceSecurityAudit.sideloadAndRiskApps.isNotEmpty()) {
                                Text(
                                    text = "SIDELOADED & STALKERWARE RISK RADAR (${deviceSecurityAudit.sideloadAndRiskApps.size})",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = tactical.threat
                                )
                                deviceSecurityAudit.sideloadAndRiskApps.take(6).forEach { risk ->
                                    Surface(
                                        shape = RoundedCornerShape(10.dp),
                                        color = tactical.threat.copy(alpha = 0.12f),
                                        border = BorderStroke(0.8.dp, tactical.threat.copy(alpha = 0.45f)),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                Text(risk.appName, style = MaterialTheme.typography.labelLarge, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                TagBadge(risk.riskLevel.name, tactical.threat)
                                            }
                                            Text("${risk.installerLabel} · ${risk.riskReasons.joinToString(" · ")}", style = MonoTelemetryStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                OutlinedButton(
                                                    onClick = { onBlockAuditApp(risk.packageName) },
                                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                                    modifier = Modifier.height(30.dp)
                                                ) { Text("Block Net", style = MaterialTheme.typography.labelSmall) }
                                                OutlinedButton(
                                                    onClick = { onLockAuditApp(risk.packageName) },
                                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                                    modifier = Modifier.height(30.dp)
                                                ) { Text("App Lock", style = MaterialTheme.typography.labelSmall) }
                                                OutlinedButton(
                                                    onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_UNINSTALLER) },
                                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                                    modifier = Modifier.height(30.dp)
                                                ) { Text("Uninstall", style = MaterialTheme.typography.labelSmall) }
                                            }
                                        }
                                    }
                                }
                            }

                            Spacer(Modifier.height(4.dp))
                            OutlinedButton(
                                onClick = onRescanSecurityAudit,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("rescan_device_integrity_button")
                            ) {
                                Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("Re-Scan Device & Spyware Integrity")
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_APPLOCK) }, modifier = Modifier.weight(1f)) {
                                    Text("App Lock", style = MaterialTheme.typography.labelSmall)
                                }
                                OutlinedButton(onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_CLEANER) }, modifier = Modifier.weight(1f)) {
                                    Text("Cleaner", style = MaterialTheme.typography.labelSmall)
                                }
                                OutlinedButton(onClick = { onOpenToolsSubTab(TOOLS_SUBTAB_UNINSTALLER) }, modifier = Modifier.weight(1f)) {
                                    Text("Uninstall", style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }

                    item {
                        ShieldSectionCard(
                            title = "SCHEDULED NIGHT LOCKDOWN",
                            icon = Icons.Filled.Bedtime,
                            accent = tactical.trackerAccent
                        ) {
                            ShieldSwitchRow(
                                title = "Enable Night Lockdown Guard",
                                subtitle = "Automatically clamps non-whitelisted background & screen-off traffic overnight",
                                checked = prefs.nightScheduleEnabled,
                                onCheckedChange = { onUpdatePrefs { p -> p.copy(nightScheduleEnabled = it) } }
                            )
                            if (prefs.nightScheduleEnabled) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    OutlinedButton(
                                        onClick = {
                                            val nextStart = (prefs.nightStartHour + 1) % 24
                                            onUpdatePrefs { p -> p.copy(nightStartHour = nextStart) }
                                        },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text(
                                            text = "Start: %02d:00".format(prefs.nightStartHour),
                                            style = MonoTelemetryStyle
                                        )
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            val nextEnd = (prefs.nightEndHour + 1) % 24
                                            onUpdatePrefs { p -> p.copy(nightEndHour = nextEnd) }
                                        },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text(
                                            text = "End: %02d:00".format(prefs.nightEndHour),
                                            style = MonoTelemetryStyle
                                        )
                                    }
                                }
                            }
                        }
                    }

                    item {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "THREAT & INTRUSION EVENTS (${threats.size})",
                                style = MaterialTheme.typography.labelMedium,
                                color = tactical.threat
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    onClick = onAcknowledgeAllThreats,
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                ) {
                                    Text("Ack All", style = MaterialTheme.typography.labelSmall)
                                }
                                OutlinedButton(
                                    onClick = onClearThreats,
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                ) {
                                    Text("Clear", style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }

                    if (threats.isEmpty()) {
                        item {
                            Surface(
                                shape = RoundedCornerShape(16.dp),
                                color = tactical.safe.copy(alpha = 0.10f),
                                border = BorderStroke(1.dp, tactical.safe.copy(alpha = 0.35f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(16.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = tactical.safe)
                                    Spacer(Modifier.width(12.dp))
                                    Text(
                                        text = "Perimeter Clean · No DDoS floods, port scans, or Evil-Twin anomalies detected.",
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                }
                            }
                        }
                    } else {
                        items(threats, key = { it.id }) { event ->
                            val sevColor = when (event.severity) {
                                ThreatSeverity.CRITICAL.name -> tactical.threat
                                ThreatSeverity.HIGH.name -> tactical.warning
                                else -> MaterialTheme.colorScheme.primary
                            }
                            Card(
                                shape = RoundedCornerShape(14.dp),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                                border = BorderStroke(1.dp, sevColor.copy(alpha = 0.45f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(
                                            event.title,
                                            style = MaterialTheme.typography.titleSmall,
                                            color = sevColor,
                                            modifier = Modifier.weight(1f)
                                        )
                                        TagBadge(event.severity, sevColor)
                                    }
                                    Text(event.description, style = MaterialTheme.typography.bodySmall)
                                    Text(
                                        text = "${timeFormatter.format(Date(event.timestampMs))} · Action: ${event.actionTaken}",
                                        style = MonoTelemetryStyle,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

@Composable
private fun ShieldSectionCard(
    title: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    accent: androidx.compose.ui.graphics.Color,
    content: @Composable () -> Unit
) {
    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, LocalTacticalColors.current.cardBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(title, style = MaterialTheme.typography.labelMedium, color = accent)
            }
            content()
        }
    }
}

@Composable
private fun ShieldSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    leftLabel: String = "OPEN",
    rightLabel: String = "BLOCKED",
    leftHint: String = "Currently OPEN (Unprotected) · Click to block",
    rightHint: String = "Currently BLOCKED (Secured) · Click to open",
    onCheckedChange: (Boolean) -> Unit
) {
    val tactical = LocalTacticalColors.current
    TacticalSwitchRow(
        title = title,
        subtitle = subtitle,
        isRightSelected = checked,
        leftLabel = leftLabel,
        rightLabel = rightLabel,
        leftColor = tactical.warning,
        rightColor = tactical.safe,
        leftStatusHint = leftHint,
        rightStatusHint = rightHint,
        onToggle = onCheckedChange
    )
}

@Composable
private fun IntegrityAuditRow(
    label: String,
    status: String,
    isSafe: Boolean,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null
) {
    val tactical = LocalTacticalColors.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = status,
                style = MonoTelemetryStyle,
                color = if (isSafe) tactical.safe else tactical.threat
            )
        }
        if (actionLabel != null && onAction != null) {
            Spacer(Modifier.width(8.dp))
            OutlinedButton(
                onClick = onAction,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                modifier = Modifier.height(30.dp)
            ) {
                Text(actionLabel, style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}
