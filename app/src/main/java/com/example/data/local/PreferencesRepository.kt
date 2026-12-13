package com.example.data.local

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.data.model.AppThemeOption
import com.example.data.model.DohProvider
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.data.model.TacticalProfile
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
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
        val ENGINE_MODE = stringPreferencesKey("engine_mode")
        val POSTURE = stringPreferencesKey("posture")
        val ACTIVE_PROFILE = stringPreferencesKey("active_profile")
        val AUTO_START_BOOT = booleanPreferencesKey("auto_start_boot")
        val IPV6_LEAK_GUARD = booleanPreferencesKey("ipv6_leak_guard")
        val CAPTIVE_PORTAL_BYPASS = booleanPreferencesKey("captive_portal_bypass")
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
        val THEME = stringPreferencesKey("theme")
        val DYNAMIC_MATERIAL_YOU = booleanPreferencesKey("dynamic_material_you")
        val PIN_ENABLED = booleanPreferencesKey("pin_enabled")
        val PIN_SALT = stringPreferencesKey("pin_salt")
        val PIN_HASH = stringPreferencesKey("pin_hash")
    }

    val preferencesFlow: Flow<FirewallPreferences> = context.firewallDataStore.data
        .catch { emit(emptyPreferences()) }
        .map(::mapPreferences)

    private fun mapPreferences(prefs: Preferences): FirewallPreferences = FirewallPreferences(
        isFirewallEnabled = prefs[Keys.FIREWALL_ENABLED] ?: false,
        isLockdownMode = prefs[Keys.LOCKDOWN_MODE] ?: false,
        engineMode = prefs[Keys.ENGINE_MODE]?.let { runCatching { EngineMode.valueOf(it) }.getOrNull() }
            ?: EngineMode.HYBRID_TUN,
        posture = prefs[Keys.POSTURE]?.let { runCatching { FirewallPosture.valueOf(it) }.getOrNull() }
            ?: FirewallPosture.SMART_ALLOWLIST,
        activeProfile = prefs[Keys.ACTIVE_PROFILE]?.let { runCatching { TacticalProfile.valueOf(it) }.getOrNull() }
            ?: TacticalProfile.BALANCED,
        autoStartOnBoot = prefs[Keys.AUTO_START_BOOT] ?: true,
        ipv6LeakProtection = prefs[Keys.IPV6_LEAK_GUARD] ?: true,
        captivePortalBypass = prefs[Keys.CAPTIVE_PORTAL_BYPASS] ?: true,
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
        theme = prefs[Keys.THEME]?.let { runCatching { AppThemeOption.valueOf(it) }.getOrNull() }
            ?: AppThemeOption.OBSIDIAN_CYBER,
        dynamicMaterialYou = prefs[Keys.DYNAMIC_MATERIAL_YOU] ?: false,
        pinVaultEnabled = prefs[Keys.PIN_ENABLED] ?: false,
        pinSalt = prefs[Keys.PIN_SALT] ?: "",
        pinHash = prefs[Keys.PIN_HASH] ?: ""
    )

    suspend fun getSnapshot(): FirewallPreferences = preferencesFlow.first()

    suspend fun update(transform: (FirewallPreferences) -> FirewallPreferences) {
        context.firewallDataStore.edit { prefs ->
            val current = mapPreferences(prefs)
            val updated = transform(current)
            prefs[Keys.FIREWALL_ENABLED] = updated.isFirewallEnabled
            prefs[Keys.LOCKDOWN_MODE] = updated.isLockdownMode
            prefs[Keys.ENGINE_MODE] = updated.engineMode.name
            prefs[Keys.POSTURE] = updated.posture.name
            prefs[Keys.ACTIVE_PROFILE] = updated.activeProfile.name
            prefs[Keys.AUTO_START_BOOT] = updated.autoStartOnBoot
            prefs[Keys.IPV6_LEAK_GUARD] = updated.ipv6LeakProtection
            prefs[Keys.CAPTIVE_PORTAL_BYPASS] = updated.captivePortalBypass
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
            prefs[Keys.THEME] = updated.theme.name
            prefs[Keys.DYNAMIC_MATERIAL_YOU] = updated.dynamicMaterialYou
            prefs[Keys.PIN_ENABLED] = updated.pinVaultEnabled
            prefs[Keys.PIN_SALT] = updated.pinSalt
            prefs[Keys.PIN_HASH] = updated.pinHash
        }
    }

    suspend fun setPin(pin: String) {
        val saltBytes = ByteArray(16)
        SecureRandom().nextBytes(saltBytes)
        val saltHex = saltBytes.joinToString("") { "%02x".format(it) }
        val hashHex = sha256Hex("$saltHex:$pin")
        update { it.copy(pinVaultEnabled = true, pinSalt = saltHex, pinHash = hashHex) }
    }

    suspend fun disablePin() {
        update { it.copy(pinVaultEnabled = false, pinSalt = "", pinHash = "") }
    }

    fun verifyPin(prefs: FirewallPreferences, candidatePin: String): Boolean {
        if (!prefs.pinVaultEnabled || prefs.pinHash.isBlank()) return true
        return sha256Hex("${prefs.pinSalt}:$candidatePin") == prefs.pinHash
    }

    private fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }
}
