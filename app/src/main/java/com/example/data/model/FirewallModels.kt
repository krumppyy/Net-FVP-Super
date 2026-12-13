package com.example.data.model

enum class EngineMode(val title: String, val subtitle: String) {
    HYBRID_TUN(
        "Hybrid TUN + DoH DNS",
        "Inspects DNS/SNI, enforces tracker/nearby/DDoS rules, forwards via DoH"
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
        "Allows normal apps while auto-blocking trackers, threats & DDoS bursts"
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
        "Smart Allowlist, BG trackers blocked, DoH & Nearby mDNS/SSDP isolated"
    ),
    PUBLIC_WIFI_FORTRESS(
        "Public Wi-Fi Fortress",
        "Strict Nearby/LAN isolation, block cleartext HTTP, DoH, Evil-Twin & DDoS"
    ),
    DUAL_SIM_SAVER(
        "Dual-SIM Data Saver",
        "BG trackers blocked, Night Lockdown on, Roaming & 2G/3G guarded"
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
    CRISP_DAYLIGHT("Crisp Daylight", "High-legibility technical light mode", false)
}

enum class DohProvider(val displayName: String, val url: String, val bootstrapIp: String) {
    CLOUDFLARE("Cloudflare 1.1.1.1", "https://cloudflare-dns.com/dns-query", "1.1.1.1"),
    QUAD9("Quad9 Security 9.9.9.9", "https://dns.quad9.net/dns-query", "9.9.9.9"),
    ADGUARD("AdGuard DNS Shield", "https://dns.adguard-dns.com/dns-query", "94.140.14.14"),
    MULLVAD("Mullvad Privacy DNS", "https://dns.mullvad.net/dns-query", "194.242.2.2"),
    CUSTOM("Custom DoH Endpoint", "", "1.1.1.1")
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

enum class PacketDecision(val label: String) {
    ALLOWED("ALLOWED"),
    BLOCKED("BLOCKED"),
    BG_TRACKER_BLOCKED("BG TRACKER"),
    FG_TRACKER_BLOCKED("FG TRACKER"),
    NEARBY_BLOCKED("NEARBY DROP"),
    SINKHOLED("DNS SINKHOLE"),
    RATE_LIMITED("DDOS LIMIT"),
    LOCKDOWN_BLOCKED("LOCKDOWN"),
    PORT_HARDENING_BLOCKED("PORT GUARD"),
    SCHEDULE_LOCKED("NIGHT GUARD")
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
    val quarantineNewInstalledApps: Boolean = true,
    // App Self-Hardening (Anti-Tapjacking Overlay & Screenshot Protection)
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
    // Appearance & PIN Vault
    val theme: AppThemeOption = AppThemeOption.OBSIDIAN_CYBER,
    val dynamicMaterialYou: Boolean = false,
    val pinVaultEnabled: Boolean = false,
    val pinSalt: String = "",
    val pinHash: String = ""
) {
    fun computeSecurityScore(isVpnRunning: Boolean, isWifiUnsecured: Boolean): Int {
        var score = 0
        if (isVpnRunning) score += 22
        if (dohEnabled) score += 10
        if (blockBackgroundTrackersGlobal) score += 10
        if (blockNearbyLanGlobal && blockMdns && blockSsdpUpnp) score += 9
        if (ddosProtectionEnabled && portScanDetectionEnabled) score += 9
        if (ipv6LeakProtection) score += 7
        if (blockDnsBypassPorts && blockDangerousPorts) score += 7
        if (blockQuicUdp443 && blockDohCanaryAndResolvers) score += 7
        if (blockStunWebRtcLeaks && blockCloudC2Abuse) score += 6
        if (antiTapjackingEnabled) score += 4
        if (autoStartOnBoot) score += 3
        if (quarantineNewInstalledApps) score += 3
        if (pinVaultEnabled) score += 3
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

data class DeviceSecurityAuditReport(
    val scannedAtMs: Long = 0L,
    val isPrivateDnsActive: Boolean = false,
    val privateDnsServerName: String = "",
    val activeHttpProxy: String = "",
    val userCaCertificates: List<String> = emptyList(),
    val accessibilityServices: List<AccessibilityAuditEntry> = emptyList(),
    val activeDeviceAdmins: List<String> = emptyList(),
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
            if (isRootSuspected) count++
            if (isDebuggerAttached) count++
            if (isFridaSuspected) count++
            return count
        }
}
