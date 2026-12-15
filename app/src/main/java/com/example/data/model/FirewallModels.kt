package com.example.data.model

enum class EngineMode(val title: String, val subtitle: String) {
    HYBRID_TUN(
        "Hybrid TUN + DoH DNS",
        "Inspects DNS/SNI, enforces AdBlock/tracker/nearby/DDoS rules, forwards via DoH"
    ),
    SINKHOLE_FAST(
        "Zero-Latency Sinkhole",
        "Routes only blocked apps to sinkhole for native speed & lowest battery"
    ),
    FULL_PCAP(
        "Full Packet Capture",
        "Captures headers & flows into PCAP/JSON ring buffer for deep inspection"
    )
}

enum class FirewallPosture(val title: String, val subtitle: String) {
    SMART_ALLOWLIST(
        "Smart Allowlist",
        "Allows normal apps while auto-blocking ads, trackers, threats & DDoS bursts"
    ),
    ZERO_TRUST(
        "Strict Zero-Trust",
        "Blocks every unconfigured app until explicitly allowed"
    ),
    INTERACTIVE_ALERT(
        "Interactive Alerts",
        "Notifies with Allow/Block quick actions when new apps connect"
    )
}

enum class TacticalProfile(val title: String, val subtitle: String) {
    BALANCED(
        "Balanced Guard",
        "Smart Allowlist, AdBlocker + BG trackers blocked, DoH & Nearby isolated"
    ),
    AD_FREE_PRIVACY(
        "Ad-Free Privacy",
        "Auto-block all ads & trackers via AdGuard/Mullvad DoH with anti-telemetry"
    ),
    PUBLIC_WIFI_FORTRESS(
        "Public Wi-Fi Fortress",
        "Strict Nearby/LAN isolation, block cleartext HTTP, DoH, Evil-Twin & DDoS"
    ),
    DUAL_SIM_SAVER(
        "Dual-SIM Data Saver",
        "BG trackers blocked, Night Lockdown on, Roaming & 2G guarded"
    ),
    PARANOID_ZERO_TRUST(
        "Paranoid Zero-Trust",
        "Zero-Trust default block, FG+BG trackers, strict 60 PPS DDoS, Full PCAP"
    )
}

enum class AppThemeOption(val displayName: String, val subtitle: String, val isDark: Boolean) {
    OBSIDIAN_CYBER("Obsidian Cyber", "Electric cyan & emerald on deep obsidian", true),
    EMERALD_TERMINAL("Emerald Terminal", "Phosphor SOC green on dark console", true),
    COBALT_TACTICAL("Cobalt Tactical", "Tactical azure & amber on naval slate", true),
    CRIMSON_ALERT("Crimson Alert", "High-contrast radar red on dark ops", true),
    OLED_STEALTH("OLED Stealth", "True #000000 pitch black for max battery", true),
    CRISP_DAYLIGHT("Crisp Daylight", "High-legibility technical light mode", false),
    ARCTIC_FROST("Arctic Frost", "Crisp glacier blue & teal on icy white", false),
    WARM_DAYLIGHT_PAPER("Warm Daylight Paper", "Editorial ivory parchment & warm terracotta", false),
    CLINICAL_MINT_WHITE("Clinical Mint White", "Ultra-clean sterile mint & clinical emerald", false),
    SOFT_LAVENDER_STUDIO("Soft Lavender Studio", "Studio lavender mist with royal indigo", false)
}

enum class DohProvider(
    val displayName: String,
    val url: String,
    val bootstrapIp: String,
    val categoryTag: String
) {
    CLOUDFLARE("Cloudflare 1.1.1.1", "https://cloudflare-dns.com/dns-query", "1.1.1.1", "Privacy · Fast"),
    CLOUDFLARE_SECURITY("Cloudflare Security (Malware)", "https://security.cloudflare-dns.com/dns-query", "1.1.1.2", "Security"),
    CLOUDFLARE_FAMILY("Cloudflare Family Shield", "https://family.cloudflare-dns.com/dns-query", "1.1.1.3", "Family"),
    QUAD9("Quad9 Security 9.9.9.9", "https://dns.quad9.net/dns-query", "9.9.9.9", "Security · Swiss"),
    QUAD9_ECS("Quad9 Security + ECS", "https://dns11.quad9.net/dns-query", "9.9.9.11", "Security · CDN"),
    ADGUARD("AdGuard AdBlock DNS", "https://dns.adguard-dns.com/dns-query", "94.140.14.14", "AdBlock"),
    ADGUARD_FAMILY("AdGuard Family Shield", "https://family.adguard-dns.com/dns-query", "94.140.14.15", "AdBlock · Family"),
    MULLVAD_ADBLOCK("Mullvad AdBlock DNS", "https://adblock.dns.mullvad.net/dns-query", "194.242.2.3", "AdBlock · Zero-Log"),
    MULLVAD("Mullvad Base Privacy", "https://base.dns.mullvad.net/dns-query", "194.242.2.2", "Privacy · Zero-Log"),
    CONTROLD_MALWARE("Control D Malware (P1)", "https://freedns.controld.com/p1", "76.76.2.1", "Security"),
    CONTROLD_ADS("Control D Ads & Trackers (P2)", "https://freedns.controld.com/p2", "76.76.2.2", "AdBlock"),
    CONTROLD_SOCIAL("Control D Strict (P3)", "https://freedns.controld.com/p3", "76.76.2.3", "Strict · AdBlock"),
    DNS0_ZERO("DNS0.eu Zero (EU GDPR)", "https://zero.dns0.eu/dns-query", "193.110.81.9", "Security · EU"),
    LIBREDNS_NOADS("LibreDNS No-Ads", "https://doh.libredns.gr/noads", "116.202.176.26", "AdBlock · OSS"),
    CLEANBROWSING_SECURITY("CleanBrowsing Security", "https://doh.cleanbrowsing.org/doh/security-filter/", "185.228.168.9", "Security"),
    DNS_SB("DNS.SB Global Anycast", "https://doh.dns.sb/dns-query", "185.222.222.222", "Privacy · Fast"),
    CUSTOM("Custom DoH (NextDNS / RethinkDNS)", "", "1.1.1.1", "Custom")
}

enum class ProxyProtocol(val label: String) {
    SOCKS5("SOCKS5 (Tor / WireGuard / Shadowsocks)"),
    HTTP_CONNECT("HTTP / HTTPS Proxy")
}

enum class ActiveTransport {
    WIFI,
    CELLULAR,
    ETHERNET,
    OTHER,
    NONE
}

enum class CellularGen(val label: String) {
    GEN_2G("2G"),
    GEN_3G("3G"),
    GEN_4G("4G LTE"),
    GEN_5G("5G NR"),
    UNKNOWN("Cellular")
}

enum class SimSlot(val label: String) {
    SIM_1("SIM 1"),
    SIM_2("SIM 2 / eSIM"),
    UNKNOWN("SIM")
}

enum class AppExecutionState(val shortLabel: String) {
    FOREGROUND("FG"),
    BACKGROUND("BG"),
    SCREEN_OFF("OFF")
}

enum class AppRowLayoutMode(val label: String, val hint: String) {
    SINGLE_ROW_8_BIG("Big 8-Icon Row", "Single right-aligned row with bigger finger-friendly icons"),
    THUMB_4_PLUS_4("4+4 Thumb Mode", "4 extra-wide right-aligned icons + 1-tap expand for other 4"),
    DETAILED_CARD("Detailed Cards", "Full card with labeled rows, Apply Rules & Connections")
}

enum class PacketDecision(val label: String) {
    ALLOWED("ALLOWED"),
    BLOCKED("BLOCKED"),
    AD_BLOCKED("AD BLOCKED"),
    BG_TRACKER_BLOCKED("BG TRACKER"),
    FG_TRACKER_BLOCKED("FG TRACKER"),
    NEARBY_BLOCKED("NEARBY DROP"),
    SINKHOLED("DNS SINKHOLE"),
    RATE_LIMITED("DDOS LIMIT"),
    LOCKDOWN_BLOCKED("LOCKDOWN"),
    PORT_HARDENING_BLOCKED("PORT GUARD"),
    SCHEDULE_LOCKED("NIGHT GUARD"),
    ISOLATION_BLOCKED("ISOLATED")
}

enum class EndpointAction(val label: String) {
    ALLOW("Allow"),
    BLOCK("Block Always"),
    BLOCK_BACKGROUND_ONLY("Block in BG")
}

enum class BlocklistCategory(val displayName: String) {
    TRACKERS("Analytics & Trackers"),
    TELEMETRY("Device Telemetry"),
    ADS("Ad Networks"),
    MALWARE("Malware & Phishing"),
    CRYPTO_MINERS("Crypto-Miners"),
    CUSTOM("Custom User Rules")
}

enum class ThreatSeverity(val label: String) {
    LOW("LOW"),
    MEDIUM("MEDIUM"),
    HIGH("HIGH"),
    CRITICAL("CRITICAL")
}

data class ActiveNetworkState(
    val transport: ActiveTransport = ActiveTransport.NONE,
    val cellularGen: CellularGen = CellularGen.UNKNOWN,
    val simSlot: SimSlot = SimSlot.UNKNOWN,
    val carrierName: String = "",
    val isRoaming: Boolean = false,
    val isMetered: Boolean = false,
    val isCaptivePortal: Boolean = false,
    val isWifiUnsecured: Boolean = false,
    val wifiSsidOrSummary: String = "Offline",
    val wifiBssid: String = "",
    val isScreenOn: Boolean = true,
    val foregroundPackage: String? = null,
    val isPrivateDnsActive: Boolean = false,
    val privateDnsServerName: String = "",
    val activeHttpProxy: String = ""
) {
    val badgeLabel: String
        get() = when (transport) {
            ActiveTransport.WIFI -> buildString {
                append("Wi-Fi")
                if (isCaptivePortal) append(" · Portal")
                else if (isWifiUnsecured) append(" · Open!")
                else append(" · Secured")
            }
            ActiveTransport.CELLULAR -> buildString {
                if (simSlot != SimSlot.UNKNOWN) {
                    append(simSlot.label)
                    append(" · ")
                }
                append(cellularGen.label)
                if (carrierName.isNotBlank()) {
                    append(" (")
                    append(carrierName)
                    append(")")
                }
                if (isRoaming) append(" · Roaming")
            }
            ActiveTransport.ETHERNET -> "Ethernet · Wired"
            ActiveTransport.OTHER -> "Other / Tether"
            ActiveTransport.NONE -> "No Active Link"
        }
}

data class FirewallPreferences(
    val isFirewallEnabled: Boolean = false,
    val isLockdownMode: Boolean = false,
    val engineMode: EngineMode = EngineMode.HYBRID_TUN,
    val posture: FirewallPosture = FirewallPosture.SMART_ALLOWLIST,
    val activeProfile: TacticalProfile = TacticalProfile.BALANCED,
    val autoStartOnBoot: Boolean = true,
    val ipv6LeakProtection: Boolean = true,
    val captivePortalBypass: Boolean = true,
    // Global Multi-SIM & Mobile Network Locks + 2G Stingray Guard
    val lockAllMobileData: Boolean = false,
    val lockSim1Global: Boolean = false,
    val lockSim2Global: Boolean = false,
    val block2gDowngradeGlobal: Boolean = true,
    // Dedicated AdBlocker Master Engine
    val adBlockerGlobalEnabled: Boolean = true,
    // Tracker & Nearby Shields
    val blockBackgroundTrackersGlobal: Boolean = true,
    val blockForegroundTrackersGlobal: Boolean = false,
    val blockNearbyLanGlobal: Boolean = true,
    val blockMdns: Boolean = true,
    val blockSsdpUpnp: Boolean = true,
    val blockNetbiosLlmnr: Boolean = true,
    val blockCastDiscovery: Boolean = false,
    val blockPrivateLanSubnets: Boolean = false,
    // Protocol Hardening & Anti-Bypass Guards
    val blockPlaintextHttp: Boolean = false,
    val blockDnsBypassPorts: Boolean = true,
    val blockDangerousPorts: Boolean = true,
    val blockQuicUdp443: Boolean = true,
    val blockDohCanaryAndResolvers: Boolean = true,
    val blockStunWebRtcLeaks: Boolean = true,
    val blockCloudC2Abuse: Boolean = true,
    val blockHomographPhishingDns: Boolean = true,
    val quarantineNewInstalledApps: Boolean = true,
    // App Self-Hardening (Anti-Tapjacking Overlay & Opt-in Screenshot Protection)
    val antiTapjackingEnabled: Boolean = true,
    val screenPrivacyFlagSecure: Boolean = false,
    // Scheduled Night Lockdown (automatic overnight background/screen-off clamp)
    val nightScheduleEnabled: Boolean = false,
    val nightStartHour: Int = 23,
    val nightEndHour: Int = 7,
    // DDoS, Port-Scan & Wi-Fi Security
    val ddosProtectionEnabled: Boolean = true,
    val ddosPpsThreshold: Int = 180,
    val portScanDetectionEnabled: Boolean = true,
    val wifiEvilTwinMonitorEnabled: Boolean = true,
    // Encrypted DoH & Blocklist Categories
    val dohEnabled: Boolean = true,
    val dohProvider: DohProvider = DohProvider.CLOUDFLARE,
    val customDohUrl: String = "",
    val categoryTrackersEnabled: Boolean = true,
    val categoryTelemetryEnabled: Boolean = true,
    val categoryAdsEnabled: Boolean = true,
    val categoryMalwareEnabled: Boolean = true,
    val categoryCryptoEnabled: Boolean = true,
    // Upstream SOCKS5 / HTTP Proxy Chaining (NetGuard-style Tor / WireGuard / Custom proxy)
    val proxyChainEnabled: Boolean = false,
    val proxyProtocol: ProxyProtocol = ProxyProtocol.SOCKS5,
    val proxyHost: String = "127.0.0.1",
    val proxyPort: Int = 9050,
    val proxyUsername: String = "",
    val proxyPassword: String = "",
    val proxyBypassLocalLan: Boolean = true,
    // Compact App Matrix Density, Right-Aligned Layout Mode & Customizable Columns
    val compactAppListMode: Boolean = true,
    val appRowLayoutMode: AppRowLayoutMode = AppRowLayoutMode.SINGLE_ROW_8_BIG,
    val isSimpleUiMode: Boolean = false,
    val showColWifi: Boolean = true,
    val showColSim1: Boolean = true,
    val showColSim2: Boolean = true,
    val showColFg: Boolean = true,
    val showColBg: Boolean = true,
    val showColAds: Boolean = true,
    val showColLock: Boolean = true,
    val showColLockdown: Boolean = true,
    // Persistent App Isolation Box (Never Auto-Turns Off on App Switch)
    val isolatedPackages: Set<String> = emptySet(),
    val isolationStripAdsTrackers: Boolean = true,
    val isolationBlockBgAndLan: Boolean = true,
    val isolationBlockCleartextQuicStun: Boolean = true,
    val isolationAirGapOffline: Boolean = false,
    val isolationForceProxy: Boolean = false,
    val isolationWipeClipboardOnSwitch: Boolean = true,
    // Intelligent Storage (SSD) & Memory (RAM) Cleaner Auto-Scan
    val cleanerAutoScanOnOpen: Boolean = true,
    val cleanerDailyAutoCheckEnabled: Boolean = true,
    val lastCleanerScanMs: Long = 0L,
    // Appearance & Multi-Modal App Lock / Vault (Biometric + Pattern + PIN)
    val theme: AppThemeOption = AppThemeOption.OBSIDIAN_CYBER,
    val dynamicMaterialYou: Boolean = false,
    val appLockEngineEnabled: Boolean = false,
    val vaultUseBiometric: Boolean = true,
    val pinVaultEnabled: Boolean = false,
    val pinSalt: String = "",
    val pinHash: String = "",
    val vaultPatternEnabled: Boolean = false,
    val vaultPatternSalt: String = "",
    val vaultPatternHash: String = "",
    val vaultHidePatternLine: Boolean = false,
    val vaultAutoRelockSeconds: Int = 30,
    // Persisted SAF folder grants for Safe Deep Cleaner
    val cleanerTreeUris: Set<String> = emptySet()
) {
    val hasVaultLockConfigured: Boolean
        get() = (pinVaultEnabled && pinHash.isNotBlank()) ||
            (vaultPatternEnabled && vaultPatternHash.isNotBlank())

    fun computeSecurityScore(isVpnRunning: Boolean, isWifiUnsecured: Boolean): Int {
        var score = 0
        if (isVpnRunning) score += 20
        if (dohEnabled) score += 9
        if (adBlockerGlobalEnabled) score += 6
        if (blockBackgroundTrackersGlobal) score += 8
        if (blockNearbyLanGlobal && blockMdns && blockSsdpUpnp) score += 8
        if (ddosProtectionEnabled && portScanDetectionEnabled) score += 8
        if (ipv6LeakProtection) score += 6
        if (blockDnsBypassPorts && blockDangerousPorts) score += 6
        if (blockQuicUdp443 && blockDohCanaryAndResolvers) score += 6
        if (blockStunWebRtcLeaks && blockCloudC2Abuse) score += 6
        if (blockHomographPhishingDns && block2gDowngradeGlobal) score += 4
        if (antiTapjackingEnabled) score += 4
        if (autoStartOnBoot) score += 3
        if (quarantineNewInstalledApps) score += 3
        if (hasVaultLockConfigured || appLockEngineEnabled) score += 3
        if (isWifiUnsecured && !isLockdownMode) score = (score - 12).coerceAtLeast(0)
        return score.coerceIn(0, 100)
    }
}

data class NearbyAuditApp(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val grantedPermissions: List<String>,
    val isLanBlocked: Boolean
)

data class ThroughputPoint(
    val timestampMs: Long,
    val allowedKbps: Float,
    val blockedCount: Int
)

data class DnsSelfTestResult(
    val testedAtMs: Long,
    val dohReachable: Boolean,
    val dohLatencyMs: Long,
    val trackerSinkholeWorking: Boolean,
    val providerName: String,
    val summary: String
)

data class ProxyTestResult(
    val testedAtMs: Long = System.currentTimeMillis(),
    val reachable: Boolean,
    val latencyMs: Long,
    val protocolLabel: String,
    val summary: String
)

data class HostResolutionReport(
    val query: String,
    val resolvedIpv4s: List<String> = emptyList(),
    val resolvedIpv6s: List<String> = emptyList(),
    val reversePtrHost: String = "",
    val latencyMs: Long = 0L,
    val resolvedAtMs: Long = System.currentTimeMillis(),
    val summary: String = ""
)

data class AccessibilityAuditEntry(
    val packageName: String,
    val appName: String,
    val serviceName: String,
    val canReadScreen: Boolean,
    val canFilterKeys: Boolean,
    val isSystemApp: Boolean
)

enum class AppRiskLevel(val label: String) {
    LOW("Low"),
    MEDIUM("Review"),
    HIGH("High Risk")
}

data class SideloadRiskApp(
    val packageName: String,
    val appName: String,
    val installerLabel: String,
    val isSideloaded: Boolean,
    val riskLevel: AppRiskLevel,
    val riskReasons: List<String>
)

data class DeviceSecurityAuditReport(
    val scannedAtMs: Long = 0L,
    val isPrivateDnsActive: Boolean = false,
    val privateDnsServerName: String = "",
    val activeHttpProxy: String = "",
    val userCaCertificates: List<String> = emptyList(),
    val accessibilityServices: List<AccessibilityAuditEntry> = emptyList(),
    val activeDeviceAdmins: List<String> = emptyList(),
    val sideloadAndRiskApps: List<SideloadRiskApp> = emptyList(),
    val isRootSuspected: Boolean = false,
    val rootIndicators: List<String> = emptyList(),
    val isDebuggerAttached: Boolean = false,
    val isFridaSuspected: Boolean = false
) {
    val highRiskFindingCount: Int
        get() {
            var count = 0
            if (isPrivateDnsActive) count++
            if (activeHttpProxy.isNotBlank()) count++
            if (userCaCertificates.isNotEmpty()) count++
            count += accessibilityServices.count { !it.isSystemApp && (it.canReadScreen || it.canFilterKeys) }
            count += sideloadAndRiskApps.count { it.riskLevel == AppRiskLevel.HIGH }
            if (isRootSuspected) count++
            if (isDebuggerAttached) count++
            if (isFridaSuspected) count++
            return count
        }
}

enum class CleanerCategory(val displayName: String, val hint: String) {
    WHATSAPP("WhatsApp Media", "Voice notes, videos, images, stickers & sent copies"),
    SOCIAL_MEDIA("Social & Telegram", "Telegram, Instagram, Facebook & X media folders"),
    LARGE_FILES("Large Files (>10 MB)", "Heavy videos, archives & APKs taking space"),
    DUPLICATES("Exact Duplicates (SHA-256)", "Identical copies verified by content hash"),
    DOWNLOADS_TEMP("Downloads & Temp", "APKs, temp archives & old downloads"),
    OTHER("Other Selected Files", "Files inside your granted folders")
}

data class SafeCleanerFile(
    val uriString: String,
    val name: String,
    val relativePath: String,
    val sizeBytes: Long,
    val lastModifiedMs: Long,
    val mimeType: String,
    val category: CleanerCategory,
    val duplicateGroupHash: String = "",
    val isProtectedRecentOrDoc: Boolean = false
)

data class StorageOverview(
    val totalBytes: Long = 0L,
    val freeBytes: Long = 0L,
    val appOwnCacheBytes: Long = 0L
) {
    val usedBytes: Long get() = (totalBytes - freeBytes).coerceAtLeast(0L)
    val usedFraction: Float get() = if (totalBytes > 0L) (usedBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f) else 0f
    val usedPercent: Int get() = (usedFraction * 100f).toInt().coerceIn(0, 100)
}

data class UninstallAppInfo(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val isUpdatedSystemApp: Boolean,
    val isCriticalCoreSystem: Boolean,
    val versionName: String,
    val apkSizeBytes: Long,
    val installerLabel: String,
    val isSideloaded: Boolean,
    val riskLevel: AppRiskLevel,
    val riskSummary: String,
    val isNetworkBlocked: Boolean,
    val isAppLocked: Boolean
)

data class RamTelemetry(
    val totalRamBytes: Long = 0L,
    val availableRamBytes: Long = 0L,
    val lowMemoryThresholdBytes: Long = 0L,
    val isLowMemory: Boolean = false,
    val appPssBytes: Long = 0L
) {
    val usedRamBytes: Long get() = (totalRamBytes - availableRamBytes).coerceAtLeast(0L)
    val usedFraction: Float
        get() = if (totalRamBytes > 0L) (usedRamBytes.toFloat() / totalRamBytes.toFloat()).coerceIn(0f, 1f) else 0f
    val usedPercent: Int get() = (usedFraction * 100f).toInt().coerceIn(0, 100)
}

data class DeviceHealthSnapshot(
    val storage: StorageOverview = StorageOverview(),
    val ram: RamTelemetry = RamTelemetry(),
    val scannedFileCount: Int = 0,
    val safeCleanableCount: Int = 0,
    val safeCleanableBytes: Long = 0L,
    val duplicateCount: Int = 0,
    val lastScannedAtMs: Long = 0L,
    val isAutoScanCompleted: Boolean = false
) {
    val storageUsedPercent: Int get() = (storage.usedFraction * 100f).toInt().coerceIn(0, 100)

    val healthScore: Int
        get() {
            var score = 100
            if (ram.usedPercent >= 90) score -= 24
            else if (ram.usedPercent >= 80) score -= 14
            else if (ram.usedPercent >= 70) score -= 6
            if (ram.isLowMemory) score -= 10

            if (storageUsedPercent >= 92) score -= 24
            else if (storageUsedPercent >= 85) score -= 14
            else if (storageUsedPercent >= 75) score -= 6

            val cacheMb = storage.appOwnCacheBytes / (1024L * 1024L)
            if (cacheMb >= 50) score -= 8
            else if (cacheMb >= 10) score -= 4

            val junkMb = safeCleanableBytes / (1024L * 1024L)
            if (junkMb >= 500) score -= 14
            else if (junkMb >= 100) score -= 8
            else if (junkMb >= 25) score -= 4

            return score.coerceIn(15, 100)
        }
}

data class IsolatedWebTab(
    val id: String,
    val title: String,
    val url: String,
    val blockedTrackers: Int = 0,
    val createdAtMs: Long = System.currentTimeMillis()
)

