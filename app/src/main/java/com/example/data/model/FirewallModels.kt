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
    ),
    ROOT_IPTABLES(
        "Root Hybrid + iptables",
        "Pairs local VPN filtering with an optional copyable iptables script for rooted devices"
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
    val categoryTag: String,
    val isStrictZeroLog: Boolean = false,
    val privacyNote: String = "Logs minimized per provider policy"
) {
    CLOUDFLARE(
        "Cloudflare 1.1.1.1",
        "https://cloudflare-dns.com/dns-query",
        "1.1.1.1",
        "Privacy · Fast",
        isStrictZeroLog = false,
        privacyNote = "Commercial US provider; purges logs after 24h (aggregated telemetry)"
    ),
    CLOUDFLARE_SECURITY(
        "Cloudflare Security (Malware)",
        "https://security.cloudflare-dns.com/dns-query",
        "1.1.1.2",
        "Security",
        isStrictZeroLog = false,
        privacyNote = "Commercial US provider; 24h purge + aggregated threat telemetry"
    ),
    CLOUDFLARE_FAMILY(
        "Cloudflare Family Shield",
        "https://family.cloudflare-dns.com/dns-query",
        "1.1.1.3",
        "Family",
        isStrictZeroLog = false,
        privacyNote = "Commercial US provider; 24h purge + family filter"
    ),
    QUAD9(
        "Quad9 Security 9.9.9.9",
        "https://dns.quad9.net/dns-query",
        "9.9.9.9",
        "Security · Swiss · Zero-Log",
        isStrictZeroLog = true,
        privacyNote = "Swiss non-profit; no client IP logging"
    ),
    QUAD9_ECS(
        "Quad9 Security + ECS",
        "https://dns11.quad9.net/dns-query",
        "9.9.9.11",
        "Security · CDN",
        isStrictZeroLog = false,
        privacyNote = "Sends truncated client subnet (ECS) to authoritative DNS"
    ),
    ADGUARD(
        "AdGuard AdBlock DNS",
        "https://dns.adguard-dns.com/dns-query",
        "94.140.14.14",
        "AdBlock",
        isStrictZeroLog = false,
        privacyNote = "Stores anonymized/aggregated stats for filter optimization"
    ),
    ADGUARD_FAMILY(
        "AdGuard Family Shield",
        "https://family.adguard-dns.com/dns-query",
        "94.140.14.15",
        "AdBlock · Family",
        isStrictZeroLog = false,
        privacyNote = "Stores anonymized/aggregated stats + family filter"
    ),
    MULLVAD_ADBLOCK(
        "Mullvad AdBlock DNS",
        "https://adblock.dns.mullvad.net/dns-query",
        "194.242.2.3",
        "AdBlock · Zero-Log",
        isStrictZeroLog = true,
        privacyNote = "Swedish audited zero-log resolver (no IP/query logs)"
    ),
    MULLVAD(
        "Mullvad Base Privacy",
        "https://base.dns.mullvad.net/dns-query",
        "194.242.2.2",
        "Privacy · Zero-Log",
        isStrictZeroLog = true,
        privacyNote = "Swedish audited zero-log resolver (no IP/query logs)"
    ),
    CONTROLD_MALWARE(
        "Control D Malware (P1)",
        "https://freedns.controld.com/p1",
        "76.76.2.1",
        "Security",
        isStrictZeroLog = false,
        privacyNote = "Commercial resolver; short-lived operational metrics"
    ),
    CONTROLD_ADS(
        "Control D Ads & Trackers (P2)",
        "https://freedns.controld.com/p2",
        "76.76.2.2",
        "AdBlock",
        isStrictZeroLog = false,
        privacyNote = "Commercial resolver; short-lived operational metrics"
    ),
    CONTROLD_SOCIAL(
        "Control D Strict (P3)",
        "https://freedns.controld.com/p3",
        "76.76.2.3",
        "Strict · AdBlock",
        isStrictZeroLog = false,
        privacyNote = "Commercial resolver; short-lived operational metrics"
    ),
    DNS0_ZERO(
        "DNS0.eu Zero (EU GDPR)",
        "https://zero.dns0.eu/dns-query",
        "193.110.81.9",
        "Security · EU · Zero-Log",
        isStrictZeroLog = true,
        privacyNote = "EU non-profit; GDPR zero-log strict threat filter"
    ),
    LIBREDNS_NOADS(
        "LibreDNS No-Ads",
        "https://doh.libredns.gr/noads",
        "116.202.176.26",
        "AdBlock · OSS · Zero-Log",
        isStrictZeroLog = true,
        privacyNote = "Open-source community zero-log resolver"
    ),
    CLEANBROWSING_SECURITY(
        "CleanBrowsing Security",
        "https://doh.cleanbrowsing.org/doh/security-filter/",
        "185.228.168.9",
        "Security",
        isStrictZeroLog = false,
        privacyNote = "Commercial US resolver; limited security logging"
    ),
    DNS_SB(
        "DNS.SB Global Anycast",
        "https://doh.dns.sb/dns-query",
        "185.222.222.222",
        "Privacy · Zero-Log",
        isStrictZeroLog = true,
        privacyNote = "No query or client IP logs retained"
    ),
    CUSTOM(
        "Custom DoH (NextDNS / RethinkDNS)",
        "",
        "194.242.2.2",
        "Custom",
        isStrictZeroLog = false,
        privacyNote = "Check your custom provider's logging policy"
    )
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
    ISOLATION_BLOCKED("ISOLATED"),
    IP_SHARING_BLOCKED("IP SHIELD"),
    LOCATION_BLOCKED("LOC SHIELD"),
    ESSENTIAL_ONLY_BLOCKED("ESSENTIAL"),
    PUSH_BLOCKED("PUSH BLOCK"),
    DIRECTION_BLOCKED("DIR BLOCK"),
    LOG_SHARE_BLOCKED("LOG BLOCK"),
    STREAM_CUT_BLOCKED("CUT BLOCK"),
    KEYLOGGER_BLOCKED("KEYLOG"),
    SHORT_CONN_BLOCKED("SHORT CONN"),
    PLAY_SERVICES_BLOCKED("GMS BLOCK"),
    OTHER_VPN_BLOCKED("OTHER VPN"),
    RAW_IP_BLOCKED("RAW IP"),
    CROSS_APP_BLOCKED("IPC BLOCK"),
    BLUR_OVERLAY_BLOCKED("BLUR/SCRIM"),
    VPN_KILLSWITCH_BLOCKED("VPN LOCK"),
    FINGERPRINT_BLOCKED("ANTI-FP"),
    AUTO_UPDATE_BLOCKED("NO UPDATE"),
    WEBRTC_BLOCKED("WEBRTC BLK"),
    SMTP_BLOCKED("SMTP BLK"),
    REMOTE_P2P_BLOCKED("NO P2P/RDP"),
    CLOUD_EXFIL_BLOCKED("NO EXFIL")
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
    val activeHttpProxy: String = "",
    val transportDetail: String = ""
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
            ActiveTransport.OTHER -> transportDetail.ifBlank { "Other / Tether" }
            ActiveTransport.NONE -> "No Active Link"
        }
}

data class FirewallPreferences(
    val isFirewallEnabled: Boolean = false,
    val isLockdownMode: Boolean = false,
    val networkOnlyMode: NetworkOnlyMode = NetworkOnlyMode.ALL_NETWORKS,
    val globalRulePrecedence: GlobalRulePrecedence = GlobalRulePrecedence.RESPECT_APP_RULES,
    val engineMode: EngineMode = EngineMode.HYBRID_TUN,
    val posture: FirewallPosture = FirewallPosture.SMART_ALLOWLIST,
    val activeProfile: TacticalProfile = TacticalProfile.BALANCED,
    val autoStartOnBoot: Boolean = true,
    val ipv6LeakProtection: Boolean = true,
    val captivePortalBypass: Boolean = true,
    // Global Multi-SIM & Mobile/Wi-Fi/Other Network Locks + 2G Stingray Guard
    val lockWifiGlobal: Boolean = false,
    val lockOtherNetworkGlobal: Boolean = false,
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
    val isSimpleUiMode: Boolean = true,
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
    val cleanerTreeUris: Set<String> = emptySet(),
    // Quick Payment Shield Mode (hardens UPI / Banking / Checkout apps)
    val paymentShieldMode: Boolean = false,
    val paymentAutoAppLock: Boolean = true,
    val paymentClipboardGuard: Boolean = true,
    // Livestream App Anti-Cut / Stream Keep-Alive Guard
    val livestreamAntiCutEnabled: Boolean = true,
    // Auto-Block Background Trackers automatically when Strict / Block mode is active
    val autoBlockBgTrackersWithStrictMode: Boolean = true,
    // Anti-Auto-Disconnect Protection (prevents other apps/VPNs/system optimizers from silently killing shield)
    val preventAutoDisconnect: Boolean = true,
    val autoReconnectOnRevoke: Boolean = true,
    // IPv4 / IPv6 / Browser / Network / PHP / .NET / Android Hardening Guards
    val dnsRebindingGuardEnabled: Boolean = true,
    val exploitPayloadInspectionEnabled: Boolean = true,
    // Granular Antivirus / Rootkit / Malware Scanner User Freedom Controls & Daily Cloud DB Sync
    val avScanInstalledApps: Boolean = true,
    val avScanHiddenApps: Boolean = true,
    val avScanRootkits: Boolean = true,
    val avScanNetworkCerts: Boolean = true,
    val avScanDownloadsFiles: Boolean = true,
    val avCloudAutoUpdateDaily: Boolean = true,
    val lastAvScanMs: Long = 0L,
    val lastAvCloudSyncMs: Long = 0L,
    val avCloudSignatureCount: Int = 0,
    val ignoredAvPackages: Set<String> = emptySet(),
    // Strict Zero-Log VPN & Metadata Leak Prevention
    val vpnStrictZeroLogMode: Boolean = false,
    val allowPlaintextDnsFallback: Boolean = false,
    val disableSystemPtrLookups: Boolean = true,
    // Global Push Messaging & In-App Overlay Signaling Blockers
    val blockPushGlobal: Boolean = false,
    val blockPushMqttPorts: Boolean = true,
    val blockOverlaySignalingGlobal: Boolean = false,
    // IP Sharing & Live/Precise Location Endpoint Blocking
    val blockIpSharingGlobal: Boolean = false,
    val blockLocationEndpointsGlobal: Boolean = false,
    // Always-On Background Discovery Scanner (Open, Secure & Kill-Switch modes)
    val backgroundDiscoveryScanEnabled: Boolean = true,
    // Livestream Stream-Hold & Lockdown Essential-Only controls
    val streamHoldPreserveMediaOnKillSwitch: Boolean = true,
    val streamBlockPushAndTelemetry: Boolean = true,
    val lockdownEssentialOnlyDefault: Boolean = true,
    // Persisted Isolation Box Session & WebRTC/Geo Hardening
    val isolationSessionActive: Boolean = false,
    val isolationBlockIpAndLocation: Boolean = true,
    // v9: Auto Intelligent Mode, Anti-Keylogger, Sinkhole Auto-Seal & Global Log/No-Log Policy
    val autoIntelligentMode: AutoIntelligentMode = AutoIntelligentMode.AUTO_ADAPT,
    val antiKeyloggerEnabled: Boolean = true,
    val sinkholeAutoSealEnabled: Boolean = true,
    val blockLogSharingGlobal: Boolean = false,
    val noLogGlobalPolicy: Boolean = false,
    val lastQuickScanMs: Long = 0L,
    // v10: Global block for other VPN protocols/endpoints (always excludes Net FVP Super itself)
    val blockOtherVpnsGlobal: Boolean = false,
    // v11: Global split-tunnel routing mode (false = all apps except bypassed; true = ONLY selected apps through VPN)
    val vpnOnlySelectedAppsMode: Boolean = false,
    // v14: Root vs Non-Root 1-button tuning & 1-click User Settings Snapshot
    val deviceRootMode: DeviceRootMode = DeviceRootMode.NON_ROOT_VPN,
    val hasSavedUserSnapshot: Boolean = false,
    val savedUserSnapshotMs: Long = 0L,
    // v22: Human-only VPN ON/OFF slider lock (blocks boot/watchdog/auto-reconnect/software toggles)
    val humanOnlyVpnControl: Boolean = true,
    val humanVpnTargetOn: Boolean = false,
    val lastHumanVpnToggleMs: Long = 0L,
    // v24: StreamHold 24x7 Hardened Shield Mode & Auto Watchdog
    val streamHoldShieldModeEnabled: Boolean = false,
    val streamHoldWatchdogEnabled: Boolean = true,
    val streamHoldSsdWriteGuardEnabled: Boolean = true,
    val streamHoldInsecurePortBlock: Boolean = true,
    val streamHoldAntiMiningEnabled: Boolean = true,
    val streamHoldAntiFtpHackEnabled: Boolean = true,
    val streamHoldAntiPopupEnabled: Boolean = true,
    val streamHoldAntiApiDisconnectEnabled: Boolean = true,
    val streamHoldAntiNetworkDropEnabled: Boolean = true,
    val streamHoldAutoAssignSecureVpn: Boolean = true,
    val streamHoldLastWatchdogScanMs: Long = 0L,
    val streamHoldLastSealedCount: Int = 0
) {
    val hasVaultLockConfigured: Boolean
        get() = (pinVaultEnabled && pinHash.isNotBlank()) ||
            (vaultPatternEnabled && vaultPatternHash.isNotBlank())

    fun isStrictBlockModeActive(): Boolean {
        return isLockdownMode ||
            posture == FirewallPosture.ZERO_TRUST ||
            lockAllMobileData ||
            (adBlockerGlobalEnabled && blockNearbyLanGlobal && blockDnsBypassPorts && blockDangerousPorts)
    }

    fun effectiveNetworkOnlyMode(): NetworkOnlyMode = when {
        networkOnlyMode != NetworkOnlyMode.ALL_NETWORKS -> networkOnlyMode
        isLockdownMode -> NetworkOnlyMode.LOCKDOWN
        else -> NetworkOnlyMode.ALL_NETWORKS
    }

    fun isEffectiveBgTrackersBlocked(): Boolean {
        return blockBackgroundTrackersGlobal ||
            (autoBlockBgTrackersWithStrictMode && isStrictBlockModeActive())
    }

    fun computeSecurityScore(isVpnRunning: Boolean, isWifiUnsecured: Boolean): Int {
        var score = 0
        if (isVpnRunning) score += 20
        if (dohEnabled) score += 8
        if (adBlockerGlobalEnabled) score += 6
        if (isEffectiveBgTrackersBlocked()) score += 8
        if (blockNearbyLanGlobal && blockMdns && blockSsdpUpnp) score += 8
        if (ddosProtectionEnabled && portScanDetectionEnabled) score += 7
        if (ipv6LeakProtection) score += 6
        if (blockDnsBypassPorts && blockDangerousPorts) score += 6
        if (blockQuicUdp443 && blockDohCanaryAndResolvers) score += 5
        if (blockStunWebRtcLeaks && blockCloudC2Abuse) score += 5
        if (blockHomographPhishingDns && block2gDowngradeGlobal) score += 4
        if (dnsRebindingGuardEnabled && exploitPayloadInspectionEnabled) score += 4
        if (antiTapjackingEnabled) score += 4
        if (autoStartOnBoot && preventAutoDisconnect) score += 3
        if (quarantineNewInstalledApps) score += 3
        if (hasVaultLockConfigured || appLockEngineEnabled) score += 3
        if (paymentShieldMode) score += 2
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
    THUMBNAILS_TEMP("Thumbnails & Temp", "Hidden .thumbnails, .Statuses, .trash, .tmp & log junk"),
    LARGE_FILES("Large Files (>10 MB)", "Heavy videos, archives & APKs taking space"),
    DUPLICATES("Exact Duplicates (SHA-256)", "Identical copies verified by content hash"),
    DOWNLOADS_TEMP("Downloads & APKs", "APKs, installers, archives & old downloads"),
    EMPTY_FOLDERS("Empty Folders", "Leftover 0-byte empty directories from uninstalled apps"),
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

data class AppStorageUsageInfo(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val appBytes: Long,
    val dataBytes: Long,
    val cacheBytes: Long
) {
    val totalBytes: Long get() = appBytes + dataBytes + cacheBytes
}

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

enum class AvModuleType(val label: String, val description: String) {
    INSTALLED_APPS("Malware & Spyware APKs", "Banking trojans, stalkerware triads, cleartext/debuggable APKs"),
    HIDDEN_APPS("Hidden-Icon & Sideloads", "Zero-launcher stealth apps & unknown-source installers"),
    ROOTKIT_HOOKS("Rootkit, Magisk & Hooks", "su/Magisk/KernelSU/APatch, Frida/LSPosed, SELinux & ADB checks"),
    NETWORK_MITM("Network MITM & Certs", "Rogue User CA certs, HTTP proxies, Private DNS overrides"),
    STORAGE_FILES("Downloaded Payloads", "Suspicious .apk/.sh/.dex/.exe files in granted folders")
}

data class AvThreatFinding(
    val id: String,
    val module: AvModuleType,
    val title: String,
    val packageNameOrTarget: String,
    val severity: ThreatSeverity,
    val summary: String,
    val recommendation: String,
    val isWhitelistable: Boolean = false,
    val isBlockableApp: Boolean = false
)

data class AvScanReport(
    val scannedAtMs: Long = 0L,
    val durationMs: Long = 0L,
    val appsScanned: Int = 0,
    val filesScanned: Int = 0,
    val modulesRun: Set<AvModuleType> = emptySet(),
    val findings: List<AvThreatFinding> = emptyList(),
    val summary: String = "Ready — choose your modules and run scan."
) {
    val criticalCount: Int get() = findings.count { it.severity == ThreatSeverity.CRITICAL }
    val highCount: Int get() = findings.count { it.severity == ThreatSeverity.HIGH }
}

data class CloudFeedStatus(
    val providerName: String,
    val feedType: String,
    val ok: Boolean,
    val entriesLoaded: Int,
    val detail: String
)

data class AvCloudSyncResult(
    val syncedAtMs: Long = 0L,
    val addedDomains: Int = 0,
    val addedHashes: Int = 0,
    val totalCloudSignatures: Int = 0,
    val success: Boolean = false,
    val summary: String = "",
    val feedStatuses: List<CloudFeedStatus> = emptyList()
)

data class VulnerabilityBrief(
    val stackName: String,
    val loopholeTitle: String,
    val attackMechanism: String,
    val defenseInNetFvp: String,
    val isMitigated: Boolean
)

enum class PermissionDomain(val label: String, val isSensitive: Boolean) {
    CAMERA_MIC("Camera & Mic", true),
    LOCATION("Location", true),
    SMS_CALL_LOG("SMS & Call Logs", true),
    CONTACTS_PHONE("Contacts & Phone", true),
    STORAGE_MEDIA("Files & Media", true),
    SENSORS_NEARBY("Nearby & Sensors", true),
    SPECIAL_ELEVATED("Special Privileges", true),
    NETWORK_IDENTITY("Network", false)
}

data class AppPermissionEntry(
    val permissionName: String,
    val shortLabel: String,
    val description: String,
    val domain: PermissionDomain,
    val isOsGranted: Boolean,
    val userAllowed: Boolean,
    val isDangerousOrSpecial: Boolean,
    val isSpecialAppOp: Boolean,
    val isVpnEnforceable: Boolean = false
) {
    val hasOsDrift: Boolean
        get() = isOsGranted && !userAllowed
}

enum class PermissionBulkPreset(val label: String, val description: String) {
    ALL_SENSITIVE("All Sensitive", "Cut all dangerous & special permissions"),
    TRACKERS_LOC_OVERLAY("Loc + Overlay", "Cut GPS/location, overlays & nearby scans"),
    PUSH_AND_BG("Push & BG", "Cut notifications, background data & push"),
    FULL_LOCKDOWN("Full Lockdown", "Cut sensitive permissions + block all internet")
}

data class AppPermissionProfile(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val isCriticalCoreOs: Boolean,
    val installerLabel: String,
    val isSideloaded: Boolean,
    val isNetworkBlocked: Boolean,
    val isAppLocked: Boolean,
    val privacyRiskScore: Int,
    val entries: List<AppPermissionEntry>
) {
    val osGrantedSensitiveCount: Int get() = entries.count { it.isDangerousOrSpecial && it.isOsGranted }
    val cutOffCount: Int get() = entries.count { !it.userAllowed }
    val driftExposedCount: Int get() = entries.count { it.hasOsDrift }
    val heldDomains: Set<PermissionDomain> get() = entries.filter { it.isDangerousOrSpecial }.mapTo(HashSet()) { it.domain }
}

enum class DiscoveryCategory(val label: String) {
    TRACKER("Tracker"),
    AD("Ad Network"),
    PUSH_CONTROL("Push / Control"),
    LOCATION("Location / Geo"),
    IP_SHARING("IP Sharing / STUN"),
    LIVESTREAM_TELEMETRY("Stream Telemetry"),
    SUSPICIOUS_PORT("Suspicious Port"),
    MODIFICATION("App / Rule Change")
}

enum class DiscoveryStatus(val label: String) {
    PENDING("New"),
    BLOCKED_APP("Blocked (App)"),
    BLOCKED_GLOBAL("Blocked (Global)"),
    TRUSTED("Allowed")
}

enum class SetupFlawSeverity(val label: String, val rank: Int) {
    CRITICAL("Critical", 0),
    WARNING("Warning", 1),
    TIP("Tip", 2)
}

enum class SetupFlawCategory(val label: String) {
    PROTECTION("Shield"),
    PRIVACY_LOGS("Zero-Log"),
    LEAK_GUARD("Leak Guard"),
    LIVESTREAM("Livestream"),
    ISOLATION("Isolation Box"),
    PERMISSIONS("Permissions"),
    ANTI_KILL("Anti-Kill"),
    MALWARE_DB("Malware DB")
}

enum class SetupFixAction {
    START_VPN,
    ENABLE_ZERO_LOG_VPN,
    SWITCH_ZERO_LOG_DOH,
    DISABLE_PLAINTEXT_DNS,
    DISABLE_SYSTEM_PTR,
    ENABLE_IP_SHARING_BLOCK,
    ENABLE_LOCATION_BLOCK,
    ENABLE_IPV6_QUIC_STUN_GUARD,
    ENABLE_STREAM_HOLD,
    FIX_STREAM_LOCKDOWN_CONFLICT,
    ARM_ISOLATION_BOX,
    ENABLE_ISOLATION_STRIP_ADS,
    ENABLE_ISOLATION_IP_LOC_BLOCK,
    ENABLE_CLOUD_AV_AUTO,
    SYNC_AV_CLOUD_NOW,
    APPLY_RULES_TO_BYPASSED_APPS,
    ENABLE_ANTI_DISCONNECT,
    ENABLE_DISCOVERY_SCANNER,
    OPEN_ALWAYS_ON_VPN,
    OPEN_PRIVATE_DNS_SETTINGS,
    OPEN_BATTERY_OPTIMIZATION,
    OPEN_USAGE_ACCESS,
    OPEN_LOCATION_SETTINGS,
    OPEN_PERMISSIONS_MANAGER,
    OPEN_APPS_MATRIX,
    OPEN_SETTINGS_VAULT,
    ENABLE_GLOBAL_PUSH_BLOCK,
    DISABLE_STREAM_OVERLAY_PERM,
    OPEN_ANTI_KILL_SETTINGS,
    SEAL_ALL_SINKHOLES,
    ENABLE_LOG_SHARING_BLOCK_ALL,
    ENABLE_ANTI_KEYLOGGER,
    ENABLE_ANTI_TAPJACK,
    ENABLE_ANTI_DDOS,
    ENABLE_AUTO_INTELLIGENT_MODE,
    OPEN_ACCESSIBILITY_SETTINGS,
    OPEN_INPUT_METHOD_SETTINGS
}

data class SetupFlawItem(
    val id: String,
    val title: String,
    val severity: SetupFlawSeverity,
    val category: SetupFlawCategory,
    val explanation: String,
    val howToFix: String,
    val fixLabel: String,
    val action: SetupFixAction,
    val isAutoFixable: Boolean,
    val targetPackage: String? = null
)

data class SetupSecurityScore(
    val score: Int = 100,
    val maxScore: Int = 100,
    val criticalCount: Int = 0,
    val warningCount: Int = 0,
    val tipCount: Int = 0,
    val gradeLabel: String = "A+",
    val nonRootCeilingNote: String = "Rootless Android caps OS-level toggles (revoking another app's permissions, disabling system Always-On UI, or stripping TLS commands inside a remote server's video socket)."
)

enum class AutoIntelligentMode(val label: String, val shortTag: String, val description: String) {
    MANUAL("Manual", "MAN", "Follow only your explicit toggles"),
    AUTO_ADAPT("Auto Adapt", "AUTO", "Automatically tightens payment, stream, sideload & offline rules"),
    PRIVACY_STRICT("Max Privacy", "PRIV", "Zero-Log, block log/IP/location sharing, strict trackers & push"),
    LIVESTREAM_FORTRESS("Stream Hold", "LIVE", "Preserves live video while blocking push, overlay, cut signals & telemetry"),
    BANKING_SHIELD("Payment Guard", "PAY", "Hardens UPI/banking apps, blocks cleartext/QUIC/STUN/overlay & tapjack"),
    GAMING_LOW_LATENCY("Low Latency", "GAME", "High DDoS ceiling, blocks ads/log-sharing & background noise"),
    BATTERY_SAVER("Battery Saver", "ECO", "Seals background data, push & screen-off trackers across apps"),
    ZERO_TRUST_MAX("Zero-Trust", "ZERO", "Lockdown kill-switch, sinkhole auto-seal, block log & data sharing"),
    APEX_ZERO_TRUST_STREAM(
        "Apex Zero-Trust",
        "APEX",
        "Zero-Trust + Zero-Log + Auto-Adapt + FG/BG tracker lock + Stream Hold + Anti-Disconnect + keeps your per-app permissions intact (Kill-Switch ON or OFF)"
    )
}

data class KeyloggerRiskApp(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val reason: String,
    val severity: ThreatSeverity,
    val isAccessibilityService: Boolean = false,
    val isCustomIme: Boolean = false,
    val hasOverlayRisk: Boolean = false
)

enum class AppAuditActionType {
    DISCONNECT_APP,
    BLOCK_OUTGOING,
    BLOCK_LOG_SHARING,
    ENABLE_NO_LOG,
    BLOCK_IP_SHARING,
    BLOCK_LOCATION,
    BLOCK_PUSH_BG,
    BLOCK_OVERLAY_TRIGGERS,
    ENABLE_STREAM_DEFENSE,
    OPEN_PERMISSIONS,
    BLOCK_SHORT_CONNECTIONS,
    BLOCK_WRITE_SETTINGS,
    BLOCK_OTHER_APP_ACCESS,
    BLOCK_ADS_APP,
    BLOCK_RAW_IP,
    BLOCK_BLUR_OVERLAY,
    BLOCK_PLAY_SERVICES,
    BLOCK_OTHER_VPN,
    ENABLE_PER_APP_VPN_KILLSWITCH,
    BLOCK_FINGERPRINTING,
    BLOCK_AUTO_UPDATES,
    BLOCK_WEBRTC_STUN,
    BLOCK_SMTP_RELAY,
    BLOCK_REMOTE_P2P,
    BLOCK_CLOUD_EXFIL
}

data class AppAuditSuggestion(
    val id: String,
    val title: String,
    val reason: String,
    val actionLabel: String,
    val actionType: AppAuditActionType,
    val severity: SetupFlawSeverity = SetupFlawSeverity.WARNING
)

data class PerAppAuditReport(
    val packageName: String,
    val onlineLogsCount: Int = 0,
    val offlineLogsCount: Int = 0,
    val blockedCount: Int = 0,
    val bytesOut: Long = 0L,
    val bytesIn: Long = 0L,
    val sharingTags: List<String> = emptyList(),
    val sensitivePermissionsCount: Int = 0,
    val riskScore: Int = 0,
    val suggestions: List<AppAuditSuggestion> = emptyList()
)

data class DetectedVpnApp(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val serviceClass: String = "",
    val isPreconfiguredOem: Boolean = false,
    val isNetworkBlocked: Boolean = false
)

enum class DeviceRootMode(val label: String, val subtitle: String) {
    NON_ROOT_VPN("Non-Root (VPN)", "Standard Android VpnService — safe on every phone"),
    ROOT_HYBRID("Rooted (Hybrid)", "Prepares iptables/AppOps root rules alongside VPN")
}

enum class SecurityRiskSeverity(val label: String, val priority: Int) {
    HIGH("HIGH RISK", 3),
    MEDIUM("MEDIUM RISK", 2),
    LOW("TIP", 1)
}

enum class SecurityFixAction {
    ENABLE_ADBLOCKER,
    ENABLE_BG_TRACKERS,
    ENABLE_IPV6_GUARD,
    ENABLE_DOH,
    ENABLE_ANTI_DISCONNECT,
    ENABLE_2G_GUARD,
    ENABLE_DNS_REBINDING,
    ENABLE_HOMOGRAPH_DNS,
    ENABLE_ANTI_TAPJACKING,
    ENABLE_ANTI_KEYLOGGER,
    ENABLE_DDOS_SHIELD,
    ENABLE_AUTO_BG_STRICT,
    ENABLE_DANGEROUS_PORTS,
    ENABLE_STUN_GUARD,
    ENABLE_PLAINTEXT_DNS_BLOCK
}

data class SecurityRiskWarning(
    val id: String,
    val title: String,
    val whatCouldGoWrong: String,
    val whatToDo: String,
    val severity: SecurityRiskSeverity,
    val fixAction: SecurityFixAction
)

data class AuditCategoryScore(
    val name: String,
    val score: Int,
    val maxScore: Int,
    val note: String
)

data class CompetitorComparison(
    val appName: String,
    val estimatedScore: Int,
    val strength: String,
    val limitation: String
)

data class TotalAuditReport(
    val totalScore: Int,
    val gradeLabel: String,
    val categories: List<AuditCategoryScore>,
    val activeWarningsCount: Int,
    val osLimitations: List<String>,
    val comparisons: List<CompetitorComparison>
)

enum class NetworkOnlyMode(val label: String, val shortLabel: String, val description: String) {
    ALL_NETWORKS("All Networks", "All", "Apps can use Wi-Fi, SIM 1, SIM 2, or Other per their rules"),
    WIFI_ONLY("Wi-Fi Only", "Wi-Fi Only", "Only Wi-Fi is allowed; Mobile & Other networks are blocked"),
    SIM1_ONLY("SIM 1 Only", "SIM 1", "Only SIM 1 is allowed; Wi-Fi, SIM 2 & Other are blocked"),
    SIM2_ONLY("SIM 2 Only", "SIM 2", "Only SIM 2 / eSIM is allowed; Wi-Fi, SIM 1 & Other are blocked"),
    MOBILE_ONLY("Mobile Only", "Mobile", "Only cellular data (SIM 1 / SIM 2) is allowed; Wi-Fi & Other blocked"),
    OTHER_ONLY("Other / Ethernet Only", "Other", "Only Ethernet / USB tether is allowed; Wi-Fi & Mobile blocked"),
    LOCKDOWN("Lockdown", "Lockdown", "Blocks all apps except those marked Allow in Lockdown")
}

enum class GlobalRulePrecedence(val label: String, val shortLabel: String, val description: String) {
    RESPECT_APP_RULES(
        "Respect App Rules",
        "Respect Rules",
        "Global mode filters the network/Lockdown, AND each app's own Wi-Fi/SIM/FG/BG/Push/Ads rules still apply inside it"
    ),
    GLOBAL_OVERRIDE(
        "Global Override",
        "Override",
        "Active global network mode or Lockdown strictly overrides individual app toggles"
    ),
    PER_APP_CHOICE(
        "Per-App Choice",
        "Per-App",
        "Each app chooses whether to obey global modes via its own 'Follow Global Mode' switch"
    )
}

