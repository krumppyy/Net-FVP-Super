package com.example.data.local

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.data.model.AppRowLayoutMode
import com.example.data.model.AppThemeOption
import com.example.data.model.AutoIntelligentMode
import com.example.data.model.DeviceRootMode
import com.example.data.model.DohProvider
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.data.model.GlobalRulePrecedence
import com.example.data.model.NetworkOnlyMode
import com.example.data.model.ProxyProtocol
import com.example.data.model.TacticalProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
import java.security.MessageDigest
import java.security.SecureRandom

private val Context.firewallDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "net_fvp_super_prefs"
)

class PreferencesRepository(private val context: Context) {

    private object Keys {
        val FIREWALL_ENABLED = booleanPreferencesKey("firewall_enabled")
        val LOCKDOWN_MODE = booleanPreferencesKey("lockdown_mode")
        val NETWORK_ONLY_MODE = stringPreferencesKey("network_only_mode")
        val GLOBAL_RULE_PRECEDENCE = stringPreferencesKey("global_rule_precedence")
        val ENGINE_MODE = stringPreferencesKey("engine_mode")
        val POSTURE = stringPreferencesKey("posture")
        val ACTIVE_PROFILE = stringPreferencesKey("active_profile")
        val AUTO_START_BOOT = booleanPreferencesKey("auto_start_boot")
        val IPV6_LEAK_GUARD = booleanPreferencesKey("ipv6_leak_guard")
        val CAPTIVE_PORTAL_BYPASS = booleanPreferencesKey("captive_portal_bypass")
        val LOCK_WIFI_GLOBAL = booleanPreferencesKey("lock_wifi_global")
        val LOCK_OTHER_NETWORK_GLOBAL = booleanPreferencesKey("lock_other_network_global")
        val LOCK_ALL_MOBILE = booleanPreferencesKey("lock_all_mobile")
        val LOCK_SIM1_GLOBAL = booleanPreferencesKey("lock_sim1_global")
        val LOCK_SIM2_GLOBAL = booleanPreferencesKey("lock_sim2_global")
        val BLOCK_2G_DOWNGRADE = booleanPreferencesKey("block_2g_downgrade")
        val ADBLOCKER_GLOBAL = booleanPreferencesKey("adblocker_global")
        val BLOCK_BG_TRACKERS = booleanPreferencesKey("block_bg_trackers")
        val BLOCK_FG_TRACKERS = booleanPreferencesKey("block_fg_trackers")
        val BLOCK_NEARBY_LAN = booleanPreferencesKey("block_nearby_lan")
        val BLOCK_MDNS = booleanPreferencesKey("block_mdns")
        val BLOCK_SSDP = booleanPreferencesKey("block_ssdp")
        val BLOCK_NETBIOS = booleanPreferencesKey("block_netbios")
        val BLOCK_CAST = booleanPreferencesKey("block_cast")
        val BLOCK_PRIVATE_LAN = booleanPreferencesKey("block_private_lan")
        val BLOCK_PLAINTEXT_HTTP = booleanPreferencesKey("block_plaintext_http")
        val BLOCK_DNS_BYPASS = booleanPreferencesKey("block_dns_bypass")
        val BLOCK_DANGEROUS_PORTS = booleanPreferencesKey("block_dangerous_ports")
        val BLOCK_QUIC_UDP_443 = booleanPreferencesKey("block_quic_udp_443")
        val BLOCK_DOH_CANARY_RESOLVERS = booleanPreferencesKey("block_doh_canary_resolvers")
        val BLOCK_STUN_WEBRTC = booleanPreferencesKey("block_stun_webrtc")
        val BLOCK_CLOUD_C2 = booleanPreferencesKey("block_cloud_c2")
        val BLOCK_HOMOGRAPH_DNS = booleanPreferencesKey("block_homograph_dns")
        val QUARANTINE_NEW_APPS = booleanPreferencesKey("quarantine_new_apps")
        val ANTI_TAPJACKING = booleanPreferencesKey("anti_tapjacking")
        val SCREEN_PRIVACY_SECURE = booleanPreferencesKey("screen_privacy_secure_opt_in")
        val NIGHT_SCHEDULE_ENABLED = booleanPreferencesKey("night_schedule_enabled")
        val NIGHT_START_HOUR = intPreferencesKey("night_start_hour")
        val NIGHT_END_HOUR = intPreferencesKey("night_end_hour")
        val DDOS_ENABLED = booleanPreferencesKey("ddos_enabled")
        val DDOS_PPS = intPreferencesKey("ddos_pps")
        val PORT_SCAN_ENABLED = booleanPreferencesKey("port_scan_enabled")
        val WIFI_EVIL_TWIN = booleanPreferencesKey("wifi_evil_twin")
        val DOH_ENABLED = booleanPreferencesKey("doh_enabled")
        val DOH_PROVIDER = stringPreferencesKey("doh_provider")
        val CUSTOM_DOH_URL = stringPreferencesKey("custom_doh_url")
        val CAT_TRACKERS = booleanPreferencesKey("cat_trackers")
        val CAT_TELEMETRY = booleanPreferencesKey("cat_telemetry")
        val CAT_ADS = booleanPreferencesKey("cat_ads")
        val CAT_MALWARE = booleanPreferencesKey("cat_malware")
        val CAT_CRYPTO = booleanPreferencesKey("cat_crypto")
        // Upstream Proxy Chaining
        val PROXY_CHAIN_ENABLED = booleanPreferencesKey("proxy_chain_enabled")
        val PROXY_PROTOCOL = stringPreferencesKey("proxy_protocol")
        val PROXY_HOST = stringPreferencesKey("proxy_host")
        val PROXY_PORT = intPreferencesKey("proxy_port")
        val PROXY_USERNAME = stringPreferencesKey("proxy_username")
        val PROXY_PASSWORD = stringPreferencesKey("proxy_password")
        val PROXY_BYPASS_LAN = booleanPreferencesKey("proxy_bypass_lan")
        // Compact Matrix UI Preferences
        val COMPACT_APP_LIST = booleanPreferencesKey("compact_app_list")
        val APP_ROW_LAYOUT_MODE = stringPreferencesKey("app_row_layout_mode")
        val SIMPLE_UI_MODE = booleanPreferencesKey("simple_ui_mode")
        val COL_WIFI = booleanPreferencesKey("col_wifi")
        val COL_SIM1 = booleanPreferencesKey("col_sim1")
        val COL_SIM2 = booleanPreferencesKey("col_sim2")
        val COL_FG = booleanPreferencesKey("col_fg")
        val COL_BG = booleanPreferencesKey("col_bg")
        val COL_ADS = booleanPreferencesKey("col_ads")
        val COL_LOCK = booleanPreferencesKey("col_lock")
        val COL_LOCKDOWN = booleanPreferencesKey("col_lockdown")
        // Persistent Isolation Box
        val ISOLATED_PACKAGES = stringSetPreferencesKey("isolated_packages")
        val ISOLATION_STRIP_ADS = booleanPreferencesKey("isolation_strip_ads")
        val ISOLATION_BLOCK_BG_LAN = booleanPreferencesKey("isolation_block_bg_lan")
        val ISOLATION_BLOCK_CLEARTEXT = booleanPreferencesKey("isolation_block_cleartext")
        val ISOLATION_AIRGAP = booleanPreferencesKey("isolation_airgap")
        val ISOLATION_FORCE_PROXY = booleanPreferencesKey("isolation_force_proxy")
        val ISOLATION_WIPE_CLIPBOARD = booleanPreferencesKey("isolation_wipe_clipboard")
        // Intelligent Cleaner Auto-Scan
        val CLEANER_AUTO_OPEN = booleanPreferencesKey("cleaner_auto_open")
        val CLEANER_DAILY_CHECK = booleanPreferencesKey("cleaner_daily_check")
        val LAST_CLEANER_SCAN_MS = longPreferencesKey("last_cleaner_scan_ms")
        // Theme & Multi-Modal Vault / App Lock
        val THEME = stringPreferencesKey("theme")
        val DYNAMIC_MATERIAL_YOU = booleanPreferencesKey("dynamic_material_you")
        val APP_LOCK_ENGINE = booleanPreferencesKey("app_lock_engine")
        val VAULT_BIOMETRIC = booleanPreferencesKey("vault_biometric")
        val PIN_ENABLED = booleanPreferencesKey("pin_enabled")
        val PIN_SALT = stringPreferencesKey("pin_salt")
        val PIN_HASH = stringPreferencesKey("pin_hash")
        val PATTERN_ENABLED = booleanPreferencesKey("pattern_enabled")
        val PATTERN_SALT = stringPreferencesKey("pattern_salt")
        val PATTERN_HASH = stringPreferencesKey("pattern_hash")
        val HIDE_PATTERN_LINE = booleanPreferencesKey("hide_pattern_line")
        val AUTO_RELOCK_SECS = intPreferencesKey("auto_relock_secs")
        // Safe Cleaner Persisted SAF URIs
        val CLEANER_TREE_URIS = stringSetPreferencesKey("cleaner_tree_uris")
        // Payment Shield, Livestream Anti-Cut, Coupled BG Tracker, Anti-Disconnect & Hardening
        val PAYMENT_SHIELD_MODE = booleanPreferencesKey("payment_shield_mode")
        val PAYMENT_AUTO_APPLOCK = booleanPreferencesKey("payment_auto_applock")
        val PAYMENT_CLIPBOARD_GUARD = booleanPreferencesKey("payment_clipboard_guard")
        val LIVESTREAM_ANTI_CUT = booleanPreferencesKey("livestream_anti_cut")
        val AUTO_BLOCK_BG_TRACKERS_STRICT = booleanPreferencesKey("auto_block_bg_trackers_strict")
        val PREVENT_AUTO_DISCONNECT = booleanPreferencesKey("prevent_auto_disconnect")
        val AUTO_RECONNECT_ON_REVOKE = booleanPreferencesKey("auto_reconnect_on_revoke")
        val DNS_REBINDING_GUARD = booleanPreferencesKey("dns_rebinding_guard")
        val EXPLOIT_PAYLOAD_INSPECTION = booleanPreferencesKey("exploit_payload_inspection")
        // Antivirus User-Controlled Modules & Daily Cloud DB Sync
        val AV_SCAN_INSTALLED = booleanPreferencesKey("av_scan_installed")
        val AV_SCAN_HIDDEN = booleanPreferencesKey("av_scan_hidden")
        val AV_SCAN_ROOTKITS = booleanPreferencesKey("av_scan_rootkits")
        val AV_SCAN_NETWORK_CERTS = booleanPreferencesKey("av_scan_network_certs")
        val AV_SCAN_DOWNLOADS = booleanPreferencesKey("av_scan_downloads")
        val AV_CLOUD_AUTO_DAILY = booleanPreferencesKey("av_cloud_auto_daily")
        val LAST_AV_SCAN_MS = longPreferencesKey("last_av_scan_ms")
        val LAST_AV_CLOUD_SYNC_MS = longPreferencesKey("last_av_cloud_sync_ms")
        val AV_CLOUD_SIG_COUNT = intPreferencesKey("av_cloud_sig_count")
        val IGNORED_AV_PACKAGES = stringSetPreferencesKey("ignored_av_packages")
        // Strict Zero-Log VPN, IP/Location Block, Discovery Scanner, Stream Hold & Isolation Session
        val VPN_STRICT_ZERO_LOG = booleanPreferencesKey("vpn_strict_zero_log")
        val ALLOW_PLAINTEXT_DNS_FALLBACK = booleanPreferencesKey("allow_plaintext_dns_fallback")
        val DISABLE_SYSTEM_PTR_LOOKUPS = booleanPreferencesKey("disable_system_ptr_lookups")
        val BLOCK_IP_SHARING_GLOBAL = booleanPreferencesKey("block_ip_sharing_global")
        val BLOCK_LOCATION_ENDPOINTS_GLOBAL = booleanPreferencesKey("block_location_endpoints_global")
        val BG_DISCOVERY_SCAN_ENABLED = booleanPreferencesKey("bg_discovery_scan_enabled")
        val STREAM_HOLD_PRESERVE_MEDIA = booleanPreferencesKey("stream_hold_preserve_media")
        val STREAM_BLOCK_PUSH_TELEMETRY = booleanPreferencesKey("stream_block_push_telemetry")
        val LOCKDOWN_ESSENTIAL_DEFAULT = booleanPreferencesKey("lockdown_essential_default")
        val ISOLATION_SESSION_ACTIVE = booleanPreferencesKey("isolation_session_active")
        val ISOLATION_BLOCK_IP_LOC = booleanPreferencesKey("isolation_block_ip_loc")
        val BLOCK_PUSH_GLOBAL = booleanPreferencesKey("block_push_global")
        val BLOCK_PUSH_MQTT_PORTS = booleanPreferencesKey("block_push_mqtt_ports")
        val BLOCK_OVERLAY_SIGNALING_GLOBAL = booleanPreferencesKey("block_overlay_signaling_global")
        val AUTO_INTELLIGENT_MODE = stringPreferencesKey("auto_intelligent_mode")
        val ANTI_KEYLOGGER_ENABLED = booleanPreferencesKey("anti_keylogger_enabled")
        val SINKHOLE_AUTO_SEAL = booleanPreferencesKey("sinkhole_auto_seal")
        val BLOCK_LOG_SHARING_GLOBAL = booleanPreferencesKey("block_log_sharing_global")
        val NO_LOG_GLOBAL_POLICY = booleanPreferencesKey("no_log_global_policy")
        val LAST_QUICK_SCAN_MS = longPreferencesKey("last_quick_scan_ms")
        val BLOCK_OTHER_VPNS_GLOBAL = booleanPreferencesKey("block_other_vpns_global")
        val VPN_ONLY_SELECTED_APPS_MODE = booleanPreferencesKey("vpn_only_selected_apps_mode")
        val DEVICE_ROOT_MODE = stringPreferencesKey("device_root_mode")
        val HAS_SAVED_USER_SNAPSHOT = booleanPreferencesKey("has_saved_user_snapshot")
        val SAVED_USER_SNAPSHOT_MS = longPreferencesKey("saved_user_snapshot_ms")
        val HUMAN_ONLY_VPN_CONTROL = booleanPreferencesKey("human_only_vpn_control")
        val HUMAN_VPN_TARGET_ON = booleanPreferencesKey("human_vpn_target_on")
        val LAST_HUMAN_VPN_TOGGLE_MS = longPreferencesKey("last_human_vpn_toggle_ms")
        val STREAMHOLD_SHIELD_MODE = booleanPreferencesKey("streamhold_shield_mode")
        val STREAMHOLD_WATCHDOG = booleanPreferencesKey("streamhold_watchdog")
        val STREAMHOLD_SSD_WRITE_GUARD = booleanPreferencesKey("streamhold_ssd_write_guard")
        val STREAMHOLD_INSECURE_PORT_BLOCK = booleanPreferencesKey("streamhold_insecure_port_block")
        val STREAMHOLD_ANTI_MINING = booleanPreferencesKey("streamhold_anti_mining")
        val STREAMHOLD_ANTI_FTP = booleanPreferencesKey("streamhold_anti_ftp")
        val STREAMHOLD_ANTI_POPUP = booleanPreferencesKey("streamhold_anti_popup")
        val STREAMHOLD_ANTI_API_DISCONNECT = booleanPreferencesKey("streamhold_anti_api_disconnect")
        val STREAMHOLD_ANTI_NET_DROP = booleanPreferencesKey("streamhold_anti_net_drop")
        val STREAMHOLD_AUTO_ASSIGN_VPN = booleanPreferencesKey("streamhold_auto_assign_vpn")
        val STREAMHOLD_LAST_SCAN_MS = longPreferencesKey("streamhold_last_scan_ms")
        val STREAMHOLD_LAST_SEALED_COUNT = intPreferencesKey("streamhold_last_sealed_count")
    }

    val preferencesFlow: Flow<FirewallPreferences> = context.firewallDataStore.data
        .catch { emit(emptyPreferences()) }
        .map(::mapPreferences)
        .flowOn(Dispatchers.IO)

    private fun mapPreferences(prefs: Preferences): FirewallPreferences = FirewallPreferences(
        isFirewallEnabled = prefs[Keys.FIREWALL_ENABLED] ?: false,
        isLockdownMode = prefs[Keys.LOCKDOWN_MODE] ?: false,
        networkOnlyMode = prefs[Keys.NETWORK_ONLY_MODE]?.let { runCatching { NetworkOnlyMode.valueOf(it) }.getOrNull() }
            ?: if (prefs[Keys.LOCKDOWN_MODE] == true) NetworkOnlyMode.LOCKDOWN else NetworkOnlyMode.ALL_NETWORKS,
        globalRulePrecedence = prefs[Keys.GLOBAL_RULE_PRECEDENCE]?.let { runCatching { GlobalRulePrecedence.valueOf(it) }.getOrNull() }
            ?: GlobalRulePrecedence.RESPECT_APP_RULES,
        engineMode = prefs[Keys.ENGINE_MODE]?.let { runCatching { EngineMode.valueOf(it) }.getOrNull() }
            ?: EngineMode.HYBRID_TUN,
        posture = prefs[Keys.POSTURE]?.let { runCatching { FirewallPosture.valueOf(it) }.getOrNull() }
            ?: FirewallPosture.SMART_ALLOWLIST,
        activeProfile = prefs[Keys.ACTIVE_PROFILE]?.let { runCatching { TacticalProfile.valueOf(it) }.getOrNull() }
            ?: TacticalProfile.BALANCED,
        autoStartOnBoot = prefs[Keys.AUTO_START_BOOT] ?: true,
        ipv6LeakProtection = prefs[Keys.IPV6_LEAK_GUARD] ?: true,
        captivePortalBypass = prefs[Keys.CAPTIVE_PORTAL_BYPASS] ?: true,
        lockWifiGlobal = prefs[Keys.LOCK_WIFI_GLOBAL] ?: false,
        lockOtherNetworkGlobal = prefs[Keys.LOCK_OTHER_NETWORK_GLOBAL] ?: false,
        lockAllMobileData = prefs[Keys.LOCK_ALL_MOBILE] ?: false,
        lockSim1Global = prefs[Keys.LOCK_SIM1_GLOBAL] ?: false,
        lockSim2Global = prefs[Keys.LOCK_SIM2_GLOBAL] ?: false,
        block2gDowngradeGlobal = prefs[Keys.BLOCK_2G_DOWNGRADE] ?: true,
        adBlockerGlobalEnabled = prefs[Keys.ADBLOCKER_GLOBAL] ?: true,
        blockBackgroundTrackersGlobal = prefs[Keys.BLOCK_BG_TRACKERS] ?: true,
        blockForegroundTrackersGlobal = prefs[Keys.BLOCK_FG_TRACKERS] ?: false,
        blockNearbyLanGlobal = prefs[Keys.BLOCK_NEARBY_LAN] ?: true,
        blockMdns = prefs[Keys.BLOCK_MDNS] ?: true,
        blockSsdpUpnp = prefs[Keys.BLOCK_SSDP] ?: true,
        blockNetbiosLlmnr = prefs[Keys.BLOCK_NETBIOS] ?: true,
        blockCastDiscovery = prefs[Keys.BLOCK_CAST] ?: false,
        blockPrivateLanSubnets = prefs[Keys.BLOCK_PRIVATE_LAN] ?: false,
        blockPlaintextHttp = prefs[Keys.BLOCK_PLAINTEXT_HTTP] ?: false,
        blockDnsBypassPorts = prefs[Keys.BLOCK_DNS_BYPASS] ?: true,
        blockDangerousPorts = prefs[Keys.BLOCK_DANGEROUS_PORTS] ?: true,
        blockQuicUdp443 = prefs[Keys.BLOCK_QUIC_UDP_443] ?: true,
        blockDohCanaryAndResolvers = prefs[Keys.BLOCK_DOH_CANARY_RESOLVERS] ?: true,
        blockStunWebRtcLeaks = prefs[Keys.BLOCK_STUN_WEBRTC] ?: true,
        blockCloudC2Abuse = prefs[Keys.BLOCK_CLOUD_C2] ?: true,
        blockHomographPhishingDns = prefs[Keys.BLOCK_HOMOGRAPH_DNS] ?: true,
        quarantineNewInstalledApps = prefs[Keys.QUARANTINE_NEW_APPS] ?: true,
        antiTapjackingEnabled = prefs[Keys.ANTI_TAPJACKING] ?: true,
        screenPrivacyFlagSecure = prefs[Keys.SCREEN_PRIVACY_SECURE] ?: false,
        nightScheduleEnabled = prefs[Keys.NIGHT_SCHEDULE_ENABLED] ?: false,
        nightStartHour = prefs[Keys.NIGHT_START_HOUR] ?: 23,
        nightEndHour = prefs[Keys.NIGHT_END_HOUR] ?: 7,
        ddosProtectionEnabled = prefs[Keys.DDOS_ENABLED] ?: true,
        ddosPpsThreshold = prefs[Keys.DDOS_PPS] ?: 180,
        portScanDetectionEnabled = prefs[Keys.PORT_SCAN_ENABLED] ?: true,
        wifiEvilTwinMonitorEnabled = prefs[Keys.WIFI_EVIL_TWIN] ?: true,
        dohEnabled = prefs[Keys.DOH_ENABLED] ?: true,
        dohProvider = prefs[Keys.DOH_PROVIDER]?.let { runCatching { DohProvider.valueOf(it) }.getOrNull() }
            ?: DohProvider.CLOUDFLARE,
        customDohUrl = prefs[Keys.CUSTOM_DOH_URL] ?: "",
        categoryTrackersEnabled = prefs[Keys.CAT_TRACKERS] ?: true,
        categoryTelemetryEnabled = prefs[Keys.CAT_TELEMETRY] ?: true,
        categoryAdsEnabled = prefs[Keys.CAT_ADS] ?: true,
        categoryMalwareEnabled = prefs[Keys.CAT_MALWARE] ?: true,
        categoryCryptoEnabled = prefs[Keys.CAT_CRYPTO] ?: true,
        proxyChainEnabled = prefs[Keys.PROXY_CHAIN_ENABLED] ?: false,
        proxyProtocol = prefs[Keys.PROXY_PROTOCOL]?.let { runCatching { ProxyProtocol.valueOf(it) }.getOrNull() }
            ?: ProxyProtocol.SOCKS5,
        proxyHost = prefs[Keys.PROXY_HOST] ?: "127.0.0.1",
        proxyPort = prefs[Keys.PROXY_PORT] ?: 9050,
        proxyUsername = prefs[Keys.PROXY_USERNAME] ?: "",
        proxyPassword = prefs[Keys.PROXY_PASSWORD] ?: "",
        proxyBypassLocalLan = prefs[Keys.PROXY_BYPASS_LAN] ?: true,
        compactAppListMode = prefs[Keys.COMPACT_APP_LIST] ?: true,
        appRowLayoutMode = prefs[Keys.APP_ROW_LAYOUT_MODE]?.let { runCatching { AppRowLayoutMode.valueOf(it) }.getOrNull() }
            ?: AppRowLayoutMode.SINGLE_ROW_8_BIG,
        isSimpleUiMode = prefs[Keys.SIMPLE_UI_MODE] ?: true,
        showColWifi = prefs[Keys.COL_WIFI] ?: true,
        showColSim1 = prefs[Keys.COL_SIM1] ?: true,
        showColSim2 = prefs[Keys.COL_SIM2] ?: true,
        showColFg = prefs[Keys.COL_FG] ?: true,
        showColBg = prefs[Keys.COL_BG] ?: true,
        showColAds = prefs[Keys.COL_ADS] ?: true,
        showColLock = prefs[Keys.COL_LOCK] ?: true,
        showColLockdown = prefs[Keys.COL_LOCKDOWN] ?: true,
        isolatedPackages = prefs[Keys.ISOLATED_PACKAGES] ?: emptySet(),
        isolationStripAdsTrackers = prefs[Keys.ISOLATION_STRIP_ADS] ?: true,
        isolationBlockBgAndLan = prefs[Keys.ISOLATION_BLOCK_BG_LAN] ?: true,
        isolationBlockCleartextQuicStun = prefs[Keys.ISOLATION_BLOCK_CLEARTEXT] ?: true,
        isolationAirGapOffline = prefs[Keys.ISOLATION_AIRGAP] ?: false,
        isolationForceProxy = prefs[Keys.ISOLATION_FORCE_PROXY] ?: false,
        isolationWipeClipboardOnSwitch = prefs[Keys.ISOLATION_WIPE_CLIPBOARD] ?: true,
        cleanerAutoScanOnOpen = prefs[Keys.CLEANER_AUTO_OPEN] ?: true,
        cleanerDailyAutoCheckEnabled = prefs[Keys.CLEANER_DAILY_CHECK] ?: true,
        lastCleanerScanMs = prefs[Keys.LAST_CLEANER_SCAN_MS] ?: 0L,
        theme = prefs[Keys.THEME]?.let { runCatching { AppThemeOption.valueOf(it) }.getOrNull() }
            ?: AppThemeOption.OBSIDIAN_CYBER,
        dynamicMaterialYou = prefs[Keys.DYNAMIC_MATERIAL_YOU] ?: false,
        appLockEngineEnabled = prefs[Keys.APP_LOCK_ENGINE] ?: false,
        vaultUseBiometric = prefs[Keys.VAULT_BIOMETRIC] ?: true,
        pinVaultEnabled = prefs[Keys.PIN_ENABLED] ?: false,
        pinSalt = prefs[Keys.PIN_SALT] ?: "",
        pinHash = prefs[Keys.PIN_HASH] ?: "",
        vaultPatternEnabled = prefs[Keys.PATTERN_ENABLED] ?: false,
        vaultPatternSalt = prefs[Keys.PATTERN_SALT] ?: "",
        vaultPatternHash = prefs[Keys.PATTERN_HASH] ?: "",
        vaultHidePatternLine = prefs[Keys.HIDE_PATTERN_LINE] ?: false,
        vaultAutoRelockSeconds = prefs[Keys.AUTO_RELOCK_SECS] ?: 30,
        cleanerTreeUris = prefs[Keys.CLEANER_TREE_URIS] ?: emptySet(),
        paymentShieldMode = prefs[Keys.PAYMENT_SHIELD_MODE] ?: false,
        paymentAutoAppLock = prefs[Keys.PAYMENT_AUTO_APPLOCK] ?: true,
        paymentClipboardGuard = prefs[Keys.PAYMENT_CLIPBOARD_GUARD] ?: true,
        livestreamAntiCutEnabled = prefs[Keys.LIVESTREAM_ANTI_CUT] ?: true,
        autoBlockBgTrackersWithStrictMode = prefs[Keys.AUTO_BLOCK_BG_TRACKERS_STRICT] ?: true,
        preventAutoDisconnect = prefs[Keys.PREVENT_AUTO_DISCONNECT] ?: true,
        autoReconnectOnRevoke = prefs[Keys.AUTO_RECONNECT_ON_REVOKE] ?: true,
        dnsRebindingGuardEnabled = prefs[Keys.DNS_REBINDING_GUARD] ?: true,
        exploitPayloadInspectionEnabled = prefs[Keys.EXPLOIT_PAYLOAD_INSPECTION] ?: true,
        avScanInstalledApps = prefs[Keys.AV_SCAN_INSTALLED] ?: true,
        avScanHiddenApps = prefs[Keys.AV_SCAN_HIDDEN] ?: true,
        avScanRootkits = prefs[Keys.AV_SCAN_ROOTKITS] ?: true,
        avScanNetworkCerts = prefs[Keys.AV_SCAN_NETWORK_CERTS] ?: true,
        avScanDownloadsFiles = prefs[Keys.AV_SCAN_DOWNLOADS] ?: true,
        avCloudAutoUpdateDaily = prefs[Keys.AV_CLOUD_AUTO_DAILY] ?: true,
        lastAvScanMs = prefs[Keys.LAST_AV_SCAN_MS] ?: 0L,
        lastAvCloudSyncMs = prefs[Keys.LAST_AV_CLOUD_SYNC_MS] ?: 0L,
        avCloudSignatureCount = prefs[Keys.AV_CLOUD_SIG_COUNT] ?: 0,
        ignoredAvPackages = prefs[Keys.IGNORED_AV_PACKAGES] ?: emptySet(),
        vpnStrictZeroLogMode = prefs[Keys.VPN_STRICT_ZERO_LOG] ?: false,
        allowPlaintextDnsFallback = prefs[Keys.ALLOW_PLAINTEXT_DNS_FALLBACK] ?: false,
        disableSystemPtrLookups = prefs[Keys.DISABLE_SYSTEM_PTR_LOOKUPS] ?: true,
        blockIpSharingGlobal = prefs[Keys.BLOCK_IP_SHARING_GLOBAL] ?: false,
        blockLocationEndpointsGlobal = prefs[Keys.BLOCK_LOCATION_ENDPOINTS_GLOBAL] ?: false,
        backgroundDiscoveryScanEnabled = prefs[Keys.BG_DISCOVERY_SCAN_ENABLED] ?: true,
        streamHoldPreserveMediaOnKillSwitch = prefs[Keys.STREAM_HOLD_PRESERVE_MEDIA] ?: true,
        streamBlockPushAndTelemetry = prefs[Keys.STREAM_BLOCK_PUSH_TELEMETRY] ?: true,
        lockdownEssentialOnlyDefault = prefs[Keys.LOCKDOWN_ESSENTIAL_DEFAULT] ?: true,
        isolationSessionActive = prefs[Keys.ISOLATION_SESSION_ACTIVE] ?: false,
        isolationBlockIpAndLocation = prefs[Keys.ISOLATION_BLOCK_IP_LOC] ?: true,
        blockPushGlobal = prefs[Keys.BLOCK_PUSH_GLOBAL] ?: false,
        blockPushMqttPorts = prefs[Keys.BLOCK_PUSH_MQTT_PORTS] ?: true,
        blockOverlaySignalingGlobal = prefs[Keys.BLOCK_OVERLAY_SIGNALING_GLOBAL] ?: false,
        autoIntelligentMode = prefs[Keys.AUTO_INTELLIGENT_MODE]?.let { runCatching { AutoIntelligentMode.valueOf(it) }.getOrNull() }
            ?: AutoIntelligentMode.AUTO_ADAPT,
        antiKeyloggerEnabled = prefs[Keys.ANTI_KEYLOGGER_ENABLED] ?: true,
        sinkholeAutoSealEnabled = prefs[Keys.SINKHOLE_AUTO_SEAL] ?: true,
        blockLogSharingGlobal = prefs[Keys.BLOCK_LOG_SHARING_GLOBAL] ?: false,
        noLogGlobalPolicy = prefs[Keys.NO_LOG_GLOBAL_POLICY] ?: false,
        lastQuickScanMs = prefs[Keys.LAST_QUICK_SCAN_MS] ?: 0L,
        blockOtherVpnsGlobal = prefs[Keys.BLOCK_OTHER_VPNS_GLOBAL] ?: false,
        vpnOnlySelectedAppsMode = prefs[Keys.VPN_ONLY_SELECTED_APPS_MODE] ?: false,
        deviceRootMode = prefs[Keys.DEVICE_ROOT_MODE]?.let { runCatching { DeviceRootMode.valueOf(it) }.getOrNull() }
            ?: DeviceRootMode.NON_ROOT_VPN,
        hasSavedUserSnapshot = prefs[Keys.HAS_SAVED_USER_SNAPSHOT] ?: false,
        savedUserSnapshotMs = prefs[Keys.SAVED_USER_SNAPSHOT_MS] ?: 0L,
        humanOnlyVpnControl = prefs[Keys.HUMAN_ONLY_VPN_CONTROL] ?: true,
        humanVpnTargetOn = prefs[Keys.HUMAN_VPN_TARGET_ON] ?: false,
        lastHumanVpnToggleMs = prefs[Keys.LAST_HUMAN_VPN_TOGGLE_MS] ?: 0L,
        streamHoldShieldModeEnabled = prefs[Keys.STREAMHOLD_SHIELD_MODE] ?: false,
        streamHoldWatchdogEnabled = prefs[Keys.STREAMHOLD_WATCHDOG] ?: true,
        streamHoldSsdWriteGuardEnabled = prefs[Keys.STREAMHOLD_SSD_WRITE_GUARD] ?: true,
        streamHoldInsecurePortBlock = prefs[Keys.STREAMHOLD_INSECURE_PORT_BLOCK] ?: true,
        streamHoldAntiMiningEnabled = prefs[Keys.STREAMHOLD_ANTI_MINING] ?: true,
        streamHoldAntiFtpHackEnabled = prefs[Keys.STREAMHOLD_ANTI_FTP] ?: true,
        streamHoldAntiPopupEnabled = prefs[Keys.STREAMHOLD_ANTI_POPUP] ?: true,
        streamHoldAntiApiDisconnectEnabled = prefs[Keys.STREAMHOLD_ANTI_API_DISCONNECT] ?: true,
        streamHoldAntiNetworkDropEnabled = prefs[Keys.STREAMHOLD_ANTI_NET_DROP] ?: true,
        streamHoldAutoAssignSecureVpn = prefs[Keys.STREAMHOLD_AUTO_ASSIGN_VPN] ?: true,
        streamHoldLastWatchdogScanMs = prefs[Keys.STREAMHOLD_LAST_SCAN_MS] ?: 0L,
        streamHoldLastSealedCount = prefs[Keys.STREAMHOLD_LAST_SEALED_COUNT] ?: 0
    )

    suspend fun getSnapshot(): FirewallPreferences = preferencesFlow.first()

    suspend fun update(transform: (FirewallPreferences) -> FirewallPreferences) {
        context.firewallDataStore.edit { prefs ->
            val current = mapPreferences(prefs)
            val updated = transform(current)
            prefs[Keys.FIREWALL_ENABLED] = updated.isFirewallEnabled
            prefs[Keys.LOCKDOWN_MODE] = updated.isLockdownMode
            prefs[Keys.NETWORK_ONLY_MODE] = updated.networkOnlyMode.name
            prefs[Keys.GLOBAL_RULE_PRECEDENCE] = updated.globalRulePrecedence.name
            prefs[Keys.ENGINE_MODE] = updated.engineMode.name
            prefs[Keys.POSTURE] = updated.posture.name
            prefs[Keys.ACTIVE_PROFILE] = updated.activeProfile.name
            prefs[Keys.AUTO_START_BOOT] = updated.autoStartOnBoot
            prefs[Keys.IPV6_LEAK_GUARD] = updated.ipv6LeakProtection
            prefs[Keys.CAPTIVE_PORTAL_BYPASS] = updated.captivePortalBypass
            prefs[Keys.LOCK_WIFI_GLOBAL] = updated.lockWifiGlobal
            prefs[Keys.LOCK_OTHER_NETWORK_GLOBAL] = updated.lockOtherNetworkGlobal
            prefs[Keys.LOCK_ALL_MOBILE] = updated.lockAllMobileData
            prefs[Keys.LOCK_SIM1_GLOBAL] = updated.lockSim1Global
            prefs[Keys.LOCK_SIM2_GLOBAL] = updated.lockSim2Global
            prefs[Keys.BLOCK_2G_DOWNGRADE] = updated.block2gDowngradeGlobal
            prefs[Keys.ADBLOCKER_GLOBAL] = updated.adBlockerGlobalEnabled
            prefs[Keys.BLOCK_BG_TRACKERS] = updated.blockBackgroundTrackersGlobal
            prefs[Keys.BLOCK_FG_TRACKERS] = updated.blockForegroundTrackersGlobal
            prefs[Keys.BLOCK_NEARBY_LAN] = updated.blockNearbyLanGlobal
            prefs[Keys.BLOCK_MDNS] = updated.blockMdns
            prefs[Keys.BLOCK_SSDP] = updated.blockSsdpUpnp
            prefs[Keys.BLOCK_NETBIOS] = updated.blockNetbiosLlmnr
            prefs[Keys.BLOCK_CAST] = updated.blockCastDiscovery
            prefs[Keys.BLOCK_PRIVATE_LAN] = updated.blockPrivateLanSubnets
            prefs[Keys.BLOCK_PLAINTEXT_HTTP] = updated.blockPlaintextHttp
            prefs[Keys.BLOCK_DNS_BYPASS] = updated.blockDnsBypassPorts
            prefs[Keys.BLOCK_DANGEROUS_PORTS] = updated.blockDangerousPorts
            prefs[Keys.BLOCK_QUIC_UDP_443] = updated.blockQuicUdp443
            prefs[Keys.BLOCK_DOH_CANARY_RESOLVERS] = updated.blockDohCanaryAndResolvers
            prefs[Keys.BLOCK_STUN_WEBRTC] = updated.blockStunWebRtcLeaks
            prefs[Keys.BLOCK_CLOUD_C2] = updated.blockCloudC2Abuse
            prefs[Keys.BLOCK_HOMOGRAPH_DNS] = updated.blockHomographPhishingDns
            prefs[Keys.QUARANTINE_NEW_APPS] = updated.quarantineNewInstalledApps
            prefs[Keys.ANTI_TAPJACKING] = updated.antiTapjackingEnabled
            prefs[Keys.SCREEN_PRIVACY_SECURE] = updated.screenPrivacyFlagSecure
            prefs[Keys.NIGHT_SCHEDULE_ENABLED] = updated.nightScheduleEnabled
            prefs[Keys.NIGHT_START_HOUR] = updated.nightStartHour
            prefs[Keys.NIGHT_END_HOUR] = updated.nightEndHour
            prefs[Keys.DDOS_ENABLED] = updated.ddosProtectionEnabled
            prefs[Keys.DDOS_PPS] = updated.ddosPpsThreshold
            prefs[Keys.PORT_SCAN_ENABLED] = updated.portScanDetectionEnabled
            prefs[Keys.WIFI_EVIL_TWIN] = updated.wifiEvilTwinMonitorEnabled
            prefs[Keys.DOH_ENABLED] = updated.dohEnabled
            prefs[Keys.DOH_PROVIDER] = updated.dohProvider.name
            prefs[Keys.CUSTOM_DOH_URL] = updated.customDohUrl
            prefs[Keys.CAT_TRACKERS] = updated.categoryTrackersEnabled
            prefs[Keys.CAT_TELEMETRY] = updated.categoryTelemetryEnabled
            prefs[Keys.CAT_ADS] = updated.categoryAdsEnabled
            prefs[Keys.CAT_MALWARE] = updated.categoryMalwareEnabled
            prefs[Keys.CAT_CRYPTO] = updated.categoryCryptoEnabled
            prefs[Keys.PROXY_CHAIN_ENABLED] = updated.proxyChainEnabled
            prefs[Keys.PROXY_PROTOCOL] = updated.proxyProtocol.name
            prefs[Keys.PROXY_HOST] = updated.proxyHost
            prefs[Keys.PROXY_PORT] = updated.proxyPort
            prefs[Keys.PROXY_USERNAME] = updated.proxyUsername
            prefs[Keys.PROXY_PASSWORD] = updated.proxyPassword
            prefs[Keys.PROXY_BYPASS_LAN] = updated.proxyBypassLocalLan
            prefs[Keys.COMPACT_APP_LIST] = updated.compactAppListMode
            prefs[Keys.APP_ROW_LAYOUT_MODE] = updated.appRowLayoutMode.name
            prefs[Keys.SIMPLE_UI_MODE] = updated.isSimpleUiMode
            prefs[Keys.COL_WIFI] = updated.showColWifi
            prefs[Keys.COL_SIM1] = updated.showColSim1
            prefs[Keys.COL_SIM2] = updated.showColSim2
            prefs[Keys.COL_FG] = updated.showColFg
            prefs[Keys.COL_BG] = updated.showColBg
            prefs[Keys.COL_ADS] = updated.showColAds
            prefs[Keys.COL_LOCK] = updated.showColLock
            prefs[Keys.COL_LOCKDOWN] = updated.showColLockdown
            prefs[Keys.ISOLATED_PACKAGES] = updated.isolatedPackages
            prefs[Keys.ISOLATION_STRIP_ADS] = updated.isolationStripAdsTrackers
            prefs[Keys.ISOLATION_BLOCK_BG_LAN] = updated.isolationBlockBgAndLan
            prefs[Keys.ISOLATION_BLOCK_CLEARTEXT] = updated.isolationBlockCleartextQuicStun
            prefs[Keys.ISOLATION_AIRGAP] = updated.isolationAirGapOffline
            prefs[Keys.ISOLATION_FORCE_PROXY] = updated.isolationForceProxy
            prefs[Keys.ISOLATION_WIPE_CLIPBOARD] = updated.isolationWipeClipboardOnSwitch
            prefs[Keys.CLEANER_AUTO_OPEN] = updated.cleanerAutoScanOnOpen
            prefs[Keys.CLEANER_DAILY_CHECK] = updated.cleanerDailyAutoCheckEnabled
            prefs[Keys.LAST_CLEANER_SCAN_MS] = updated.lastCleanerScanMs
            prefs[Keys.THEME] = updated.theme.name
            prefs[Keys.DYNAMIC_MATERIAL_YOU] = updated.dynamicMaterialYou
            prefs[Keys.APP_LOCK_ENGINE] = updated.appLockEngineEnabled
            prefs[Keys.VAULT_BIOMETRIC] = updated.vaultUseBiometric
            prefs[Keys.PIN_ENABLED] = updated.pinVaultEnabled
            prefs[Keys.PIN_SALT] = updated.pinSalt
            prefs[Keys.PIN_HASH] = updated.pinHash
            prefs[Keys.PATTERN_ENABLED] = updated.vaultPatternEnabled
            prefs[Keys.PATTERN_SALT] = updated.vaultPatternSalt
            prefs[Keys.PATTERN_HASH] = updated.vaultPatternHash
            prefs[Keys.HIDE_PATTERN_LINE] = updated.vaultHidePatternLine
            prefs[Keys.AUTO_RELOCK_SECS] = updated.vaultAutoRelockSeconds
            prefs[Keys.CLEANER_TREE_URIS] = updated.cleanerTreeUris
            prefs[Keys.PAYMENT_SHIELD_MODE] = updated.paymentShieldMode
            prefs[Keys.PAYMENT_AUTO_APPLOCK] = updated.paymentAutoAppLock
            prefs[Keys.PAYMENT_CLIPBOARD_GUARD] = updated.paymentClipboardGuard
            prefs[Keys.LIVESTREAM_ANTI_CUT] = updated.livestreamAntiCutEnabled
            prefs[Keys.AUTO_BLOCK_BG_TRACKERS_STRICT] = updated.autoBlockBgTrackersWithStrictMode
            prefs[Keys.PREVENT_AUTO_DISCONNECT] = updated.preventAutoDisconnect
            prefs[Keys.AUTO_RECONNECT_ON_REVOKE] = updated.autoReconnectOnRevoke
            prefs[Keys.DNS_REBINDING_GUARD] = updated.dnsRebindingGuardEnabled
            prefs[Keys.EXPLOIT_PAYLOAD_INSPECTION] = updated.exploitPayloadInspectionEnabled
            prefs[Keys.AV_SCAN_INSTALLED] = updated.avScanInstalledApps
            prefs[Keys.AV_SCAN_HIDDEN] = updated.avScanHiddenApps
            prefs[Keys.AV_SCAN_ROOTKITS] = updated.avScanRootkits
            prefs[Keys.AV_SCAN_NETWORK_CERTS] = updated.avScanNetworkCerts
            prefs[Keys.AV_SCAN_DOWNLOADS] = updated.avScanDownloadsFiles
            prefs[Keys.AV_CLOUD_AUTO_DAILY] = updated.avCloudAutoUpdateDaily
            prefs[Keys.LAST_AV_SCAN_MS] = updated.lastAvScanMs
            prefs[Keys.LAST_AV_CLOUD_SYNC_MS] = updated.lastAvCloudSyncMs
            prefs[Keys.AV_CLOUD_SIG_COUNT] = updated.avCloudSignatureCount
            prefs[Keys.IGNORED_AV_PACKAGES] = updated.ignoredAvPackages
            prefs[Keys.VPN_STRICT_ZERO_LOG] = updated.vpnStrictZeroLogMode
            prefs[Keys.ALLOW_PLAINTEXT_DNS_FALLBACK] = updated.allowPlaintextDnsFallback
            prefs[Keys.DISABLE_SYSTEM_PTR_LOOKUPS] = updated.disableSystemPtrLookups
            prefs[Keys.BLOCK_IP_SHARING_GLOBAL] = updated.blockIpSharingGlobal
            prefs[Keys.BLOCK_LOCATION_ENDPOINTS_GLOBAL] = updated.blockLocationEndpointsGlobal
            prefs[Keys.BG_DISCOVERY_SCAN_ENABLED] = updated.backgroundDiscoveryScanEnabled
            prefs[Keys.STREAM_HOLD_PRESERVE_MEDIA] = updated.streamHoldPreserveMediaOnKillSwitch
            prefs[Keys.STREAM_BLOCK_PUSH_TELEMETRY] = updated.streamBlockPushAndTelemetry
            prefs[Keys.LOCKDOWN_ESSENTIAL_DEFAULT] = updated.lockdownEssentialOnlyDefault
            prefs[Keys.ISOLATION_SESSION_ACTIVE] = updated.isolationSessionActive
            prefs[Keys.ISOLATION_BLOCK_IP_LOC] = updated.isolationBlockIpAndLocation
            prefs[Keys.BLOCK_PUSH_GLOBAL] = updated.blockPushGlobal
            prefs[Keys.BLOCK_PUSH_MQTT_PORTS] = updated.blockPushMqttPorts
            prefs[Keys.BLOCK_OVERLAY_SIGNALING_GLOBAL] = updated.blockOverlaySignalingGlobal
            prefs[Keys.AUTO_INTELLIGENT_MODE] = updated.autoIntelligentMode.name
            prefs[Keys.ANTI_KEYLOGGER_ENABLED] = updated.antiKeyloggerEnabled
            prefs[Keys.SINKHOLE_AUTO_SEAL] = updated.sinkholeAutoSealEnabled
            prefs[Keys.BLOCK_LOG_SHARING_GLOBAL] = updated.blockLogSharingGlobal
            prefs[Keys.NO_LOG_GLOBAL_POLICY] = updated.noLogGlobalPolicy
            prefs[Keys.LAST_QUICK_SCAN_MS] = updated.lastQuickScanMs
            prefs[Keys.BLOCK_OTHER_VPNS_GLOBAL] = updated.blockOtherVpnsGlobal
            prefs[Keys.VPN_ONLY_SELECTED_APPS_MODE] = updated.vpnOnlySelectedAppsMode
            prefs[Keys.DEVICE_ROOT_MODE] = updated.deviceRootMode.name
            prefs[Keys.HAS_SAVED_USER_SNAPSHOT] = updated.hasSavedUserSnapshot
            prefs[Keys.SAVED_USER_SNAPSHOT_MS] = updated.savedUserSnapshotMs
            prefs[Keys.HUMAN_ONLY_VPN_CONTROL] = updated.humanOnlyVpnControl
            prefs[Keys.HUMAN_VPN_TARGET_ON] = updated.humanVpnTargetOn
            prefs[Keys.LAST_HUMAN_VPN_TOGGLE_MS] = updated.lastHumanVpnToggleMs
            prefs[Keys.STREAMHOLD_SHIELD_MODE] = updated.streamHoldShieldModeEnabled
            prefs[Keys.STREAMHOLD_WATCHDOG] = updated.streamHoldWatchdogEnabled
            prefs[Keys.STREAMHOLD_SSD_WRITE_GUARD] = updated.streamHoldSsdWriteGuardEnabled
            prefs[Keys.STREAMHOLD_INSECURE_PORT_BLOCK] = updated.streamHoldInsecurePortBlock
            prefs[Keys.STREAMHOLD_ANTI_MINING] = updated.streamHoldAntiMiningEnabled
            prefs[Keys.STREAMHOLD_ANTI_FTP] = updated.streamHoldAntiFtpHackEnabled
            prefs[Keys.STREAMHOLD_ANTI_POPUP] = updated.streamHoldAntiPopupEnabled
            prefs[Keys.STREAMHOLD_ANTI_API_DISCONNECT] = updated.streamHoldAntiApiDisconnectEnabled
            prefs[Keys.STREAMHOLD_ANTI_NET_DROP] = updated.streamHoldAntiNetworkDropEnabled
            prefs[Keys.STREAMHOLD_AUTO_ASSIGN_VPN] = updated.streamHoldAutoAssignSecureVpn
            prefs[Keys.STREAMHOLD_LAST_SCAN_MS] = updated.streamHoldLastWatchdogScanMs
            prefs[Keys.STREAMHOLD_LAST_SEALED_COUNT] = updated.streamHoldLastSealedCount
        }
    }

    suspend fun setPin(pin: String) {
        val saltHex = randomSaltHex()
        val hashHex = com.example.vpn.SelfIntegrityShield.deriveSecretHashPbkdf2(saltHex, pin)
        update { it.copy(pinVaultEnabled = true, pinSalt = saltHex, pinHash = hashHex) }
    }

    suspend fun disablePin() {
        update { it.copy(pinVaultEnabled = false, pinSalt = "", pinHash = "") }
    }

    fun verifyPin(prefs: FirewallPreferences, candidatePin: String): Boolean {
        if (!prefs.pinVaultEnabled || prefs.pinHash.isBlank()) return false
        return com.example.vpn.SelfIntegrityShield.verifySecretConstantTime(
            prefs.pinSalt,
            candidatePin,
            prefs.pinHash
        )
    }

    suspend fun setPattern(nodes: List<Int>) {
        val normalized = nodes.joinToString("-")
        val saltHex = randomSaltHex()
        val hashHex = com.example.vpn.SelfIntegrityShield.deriveSecretHashPbkdf2(saltHex, normalized)
        update {
            it.copy(
                vaultPatternEnabled = true,
                vaultPatternSalt = saltHex,
                vaultPatternHash = hashHex
            )
        }
    }

    suspend fun disablePattern() {
        update { it.copy(vaultPatternEnabled = false, vaultPatternSalt = "", vaultPatternHash = "") }
    }

    fun verifyPattern(prefs: FirewallPreferences, candidateNodes: List<Int>): Boolean {
        if (!prefs.vaultPatternEnabled || prefs.vaultPatternHash.isBlank()) return false
        val normalized = candidateNodes.joinToString("-")
        return com.example.vpn.SelfIntegrityShield.verifySecretConstantTime(
            prefs.vaultPatternSalt,
            normalized,
            prefs.vaultPatternHash
        )
    }

    private fun randomSaltHex(): String {
        val saltBytes = ByteArray(16)
        SecureRandom().nextBytes(saltBytes)
        return saltBytes.joinToString("") { "%02x".format(it) }
    }
}
