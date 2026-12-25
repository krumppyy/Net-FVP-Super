package com.example.data.model

enum class ResetGroup {
    PAGE,
    FUNCTION
}

enum class ResetScope(
    val group: ResetGroup,
    val title: String,
    val description: String
) {
    // Per-page resets
    PAGE_HOME(
        group = ResetGroup.PAGE,
        title = "Home Page",
        description = "Resets Network Mode, rule precedence, Push Blocker, and AdBlocker quick switches. Keeps VPN ON/OFF untouched."
    ),
    PAGE_APPS(
        group = ResetGroup.PAGE,
        title = "Apps Page",
        description = "Resets all per-app network, push, ad, tracker, and Lockdown override rules to default Allow."
    ),
    PAGE_RULES(
        group = ResetGroup.PAGE,
        title = "Rules Page",
        description = "Resets Push Blocker, Ads/Trackers, DoH DNS, safety guards, and removes custom DNS entries."
    ),
    PAGE_ACTIVITY(
        group = ResetGroup.PAGE,
        title = "Activity Page",
        description = "Clears saved connection logs, threat alerts, and pending discovered tracker entries."
    ),
    PAGE_SETTINGS(
        group = ResetGroup.PAGE,
        title = "Settings Page",
        description = "Resets theme, display layout, root mode preference, proxy, and Human-Only VPN guard (keeps Vault PIN/Pattern & VPN ON/OFF)."
    ),

    // Per-function resets
    FN_NETWORK_MODE(
        group = ResetGroup.FUNCTION,
        title = "Network Mode & Locks",
        description = "Resets All/Wi-Fi/SIM1/SIM2/Mobile/Other/Lockdown mode, precedence, and global network locks."
    ),
    FN_PUSH_BLOCKER(
        group = ResetGroup.FUNCTION,
        title = "Push & Overlay Blocker",
        description = "Resets Global Push Blocker, MQTT port block, and in-app prompt/overlay blocker."
    ),
    FN_ADBLOCKER_DNS(
        group = ResetGroup.FUNCTION,
        title = "AdBlocker & DNS",
        description = "Resets AdBlocker, DoH DNS provider, custom DoH URL, and DNS blocklist categories."
    ),
    FN_TRACKERS(
        group = ResetGroup.FUNCTION,
        title = "Tracker Protection",
        description = "Resets background/foreground tracker blocking and strict-mode coupling."
    ),
    FN_PROTOCOL_HARDENING(
        group = ResetGroup.FUNCTION,
        title = "Protocol Hardening",
        description = "Resets IPv6 leak guard, HTTP/QUIC/DoH-bypass, DNS rebinding, exploit inspection, and LAN blocks."
    ),
    FN_PRIVACY_LEAKS(
        group = ResetGroup.FUNCTION,
        title = "Privacy, IP & Location",
        description = "Resets IP sharing, location endpoint blocking, WebRTC/STUN guard, log sharing, and no-log policy."
    ),
    FN_ISOLATION_BOX(
        group = ResetGroup.FUNCTION,
        title = "Isolation Box Settings",
        description = "Resets Isolation Box toggles (ads strip, BG/LAN block, cleartext/QUIC, air-gap, clipboard wipe)."
    ),
    FN_VPN_HUMAN_LOCK(
        group = ResetGroup.FUNCTION,
        title = "VPN Human-Only Control",
        description = "Re-enables Human-Only VPN slider lock and restores default anti-disconnect preferences."
    ),
    FN_PROXY_CHAIN(
        group = ResetGroup.FUNCTION,
        title = "Upstream Proxy",
        description = "Disables proxy chaining and resets host, port, protocol, and credentials."
    ),
    FN_THEME_UI(
        group = ResetGroup.FUNCTION,
        title = "Theme & Display",
        description = "Resets theme, Material You dynamic color, layout mode, and Simple Mode toggle."
    );

    companion object {
        val pages: List<ResetScope> = entries.filter { it.group == ResetGroup.PAGE }
        val functions: List<ResetScope> = entries.filter { it.group == ResetGroup.FUNCTION }
    }
}

/**
 * Pure default-reset helper for individual pages and functions.
 * Strictly preserves isFirewallEnabled, humanVpnTargetOn, lastHumanVpnToggleMs,
 * and Vault PIN/Pattern secrets so no reset can silently bypass security locks.
 */
object SettingsResetCatalog {

    fun resetPreferences(current: FirewallPreferences, scope: ResetScope): FirewallPreferences {
        val d = FirewallPreferences()
        val updated = when (scope) {
            ResetScope.PAGE_HOME -> current.copy(
                networkOnlyMode = d.networkOnlyMode,
                isLockdownMode = d.isLockdownMode,
                globalRulePrecedence = d.globalRulePrecedence,
                blockPushGlobal = d.blockPushGlobal,
                blockPushMqttPorts = d.blockPushMqttPorts,
                blockOverlaySignalingGlobal = d.blockOverlaySignalingGlobal,
                adBlockerGlobalEnabled = d.adBlockerGlobalEnabled,
                categoryAdsEnabled = d.categoryAdsEnabled
            )
            ResetScope.PAGE_APPS -> current // Handled in repository (resets AppRuleEntity rows)
            ResetScope.PAGE_ACTIVITY -> current // Handled in repository (clears logs/threats/discovered)
            ResetScope.PAGE_RULES -> current.copy(
                isLockdownMode = d.isLockdownMode,
                networkOnlyMode = d.networkOnlyMode,
                blockPushGlobal = d.blockPushGlobal,
                blockPushMqttPorts = d.blockPushMqttPorts,
                blockOverlaySignalingGlobal = d.blockOverlaySignalingGlobal,
                adBlockerGlobalEnabled = d.adBlockerGlobalEnabled,
                categoryAdsEnabled = d.categoryAdsEnabled,
                categoryTrackersEnabled = d.categoryTrackersEnabled,
                categoryTelemetryEnabled = d.categoryTelemetryEnabled,
                categoryMalwareEnabled = d.categoryMalwareEnabled,
                categoryCryptoEnabled = d.categoryCryptoEnabled,
                dohEnabled = d.dohEnabled,
                dohProvider = d.dohProvider,
                customDohUrl = d.customDohUrl,
                ipv6LeakProtection = d.ipv6LeakProtection,
                blockNearbyLanGlobal = d.blockNearbyLanGlobal,
                blockMdns = d.blockMdns,
                blockSsdpUpnp = d.blockSsdpUpnp,
                blockNetbiosLlmnr = d.blockNetbiosLlmnr,
                blockCastDiscovery = d.blockCastDiscovery,
                blockPrivateLanSubnets = d.blockPrivateLanSubnets,
                blockPlaintextHttp = d.blockPlaintextHttp,
                blockDnsBypassPorts = d.blockDnsBypassPorts,
                blockDangerousPorts = d.blockDangerousPorts,
                blockQuicUdp443 = d.blockQuicUdp443,
                blockDohCanaryAndResolvers = d.blockDohCanaryAndResolvers,
                blockStunWebRtcLeaks = d.blockStunWebRtcLeaks,
                blockCloudC2Abuse = d.blockCloudC2Abuse,
                blockHomographPhishingDns = d.blockHomographPhishingDns,
                dnsRebindingGuardEnabled = d.dnsRebindingGuardEnabled,
                exploitPayloadInspectionEnabled = d.exploitPayloadInspectionEnabled,
                blockIpSharingGlobal = d.blockIpSharingGlobal,
                blockLocationEndpointsGlobal = d.blockLocationEndpointsGlobal,
                blockLogSharingGlobal = d.blockLogSharingGlobal,
                noLogGlobalPolicy = d.noLogGlobalPolicy
            )
            ResetScope.PAGE_SETTINGS -> current.copy(
                theme = d.theme,
                dynamicMaterialYou = d.dynamicMaterialYou,
                compactAppListMode = d.compactAppListMode,
                appRowLayoutMode = d.appRowLayoutMode,
                isSimpleUiMode = d.isSimpleUiMode,
                engineMode = d.engineMode,
                posture = d.posture,
                activeProfile = d.activeProfile,
                autoStartOnBoot = d.autoStartOnBoot,
                humanOnlyVpnControl = d.humanOnlyVpnControl,
                preventAutoDisconnect = d.preventAutoDisconnect,
                autoReconnectOnRevoke = d.autoReconnectOnRevoke,
                antiTapjackingEnabled = d.antiTapjackingEnabled,
                screenPrivacyFlagSecure = d.screenPrivacyFlagSecure,
                proxyChainEnabled = d.proxyChainEnabled,
                proxyProtocol = d.proxyProtocol,
                proxyHost = d.proxyHost,
                proxyPort = d.proxyPort,
                proxyUsername = d.proxyUsername,
                proxyPassword = d.proxyPassword,
                proxyBypassLocalLan = d.proxyBypassLocalLan,
                deviceRootMode = d.deviceRootMode
            )
            ResetScope.FN_NETWORK_MODE -> current.copy(
                networkOnlyMode = d.networkOnlyMode,
                isLockdownMode = d.isLockdownMode,
                globalRulePrecedence = d.globalRulePrecedence,
                lockWifiGlobal = d.lockWifiGlobal,
                lockOtherNetworkGlobal = d.lockOtherNetworkGlobal,
                lockAllMobileData = d.lockAllMobileData,
                lockSim1Global = d.lockSim1Global,
                lockSim2Global = d.lockSim2Global,
                block2gDowngradeGlobal = d.block2gDowngradeGlobal,
                captivePortalBypass = d.captivePortalBypass
            )
            ResetScope.FN_PUSH_BLOCKER -> current.copy(
                blockPushGlobal = d.blockPushGlobal,
                blockPushMqttPorts = d.blockPushMqttPorts,
                blockOverlaySignalingGlobal = d.blockOverlaySignalingGlobal
            )
            ResetScope.FN_ADBLOCKER_DNS -> current.copy(
                adBlockerGlobalEnabled = d.adBlockerGlobalEnabled,
                categoryAdsEnabled = d.categoryAdsEnabled,
                categoryTrackersEnabled = d.categoryTrackersEnabled,
                categoryTelemetryEnabled = d.categoryTelemetryEnabled,
                categoryMalwareEnabled = d.categoryMalwareEnabled,
                categoryCryptoEnabled = d.categoryCryptoEnabled,
                dohEnabled = d.dohEnabled,
                dohProvider = d.dohProvider,
                customDohUrl = d.customDohUrl
            )
            ResetScope.FN_TRACKERS -> current.copy(
                blockBackgroundTrackersGlobal = d.blockBackgroundTrackersGlobal,
                blockForegroundTrackersGlobal = d.blockForegroundTrackersGlobal,
                autoBlockBgTrackersWithStrictMode = d.autoBlockBgTrackersWithStrictMode,
                categoryTrackersEnabled = d.categoryTrackersEnabled,
                categoryTelemetryEnabled = d.categoryTelemetryEnabled
            )
            ResetScope.FN_PROTOCOL_HARDENING -> current.copy(
                ipv6LeakProtection = d.ipv6LeakProtection,
                blockPlaintextHttp = d.blockPlaintextHttp,
                blockDnsBypassPorts = d.blockDnsBypassPorts,
                blockDangerousPorts = d.blockDangerousPorts,
                blockQuicUdp443 = d.blockQuicUdp443,
                blockDohCanaryAndResolvers = d.blockDohCanaryAndResolvers,
                blockCloudC2Abuse = d.blockCloudC2Abuse,
                blockHomographPhishingDns = d.blockHomographPhishingDns,
                dnsRebindingGuardEnabled = d.dnsRebindingGuardEnabled,
                exploitPayloadInspectionEnabled = d.exploitPayloadInspectionEnabled,
                blockNearbyLanGlobal = d.blockNearbyLanGlobal,
                blockMdns = d.blockMdns,
                blockSsdpUpnp = d.blockSsdpUpnp,
                blockNetbiosLlmnr = d.blockNetbiosLlmnr,
                blockCastDiscovery = d.blockCastDiscovery,
                blockPrivateLanSubnets = d.blockPrivateLanSubnets,
                ddosProtectionEnabled = d.ddosProtectionEnabled,
                ddosPpsThreshold = d.ddosPpsThreshold,
                portScanDetectionEnabled = d.portScanDetectionEnabled
            )
            ResetScope.FN_PRIVACY_LEAKS -> current.copy(
                blockIpSharingGlobal = d.blockIpSharingGlobal,
                blockLocationEndpointsGlobal = d.blockLocationEndpointsGlobal,
                blockStunWebRtcLeaks = d.blockStunWebRtcLeaks,
                blockLogSharingGlobal = d.blockLogSharingGlobal,
                noLogGlobalPolicy = d.noLogGlobalPolicy,
                vpnStrictZeroLogMode = d.vpnStrictZeroLogMode,
                disableSystemPtrLookups = d.disableSystemPtrLookups
            )
            ResetScope.FN_ISOLATION_BOX -> current.copy(
                isolationStripAdsTrackers = d.isolationStripAdsTrackers,
                isolationBlockBgAndLan = d.isolationBlockBgAndLan,
                isolationBlockCleartextQuicStun = d.isolationBlockCleartextQuicStun,
                isolationAirGapOffline = d.isolationAirGapOffline,
                isolationForceProxy = d.isolationForceProxy,
                isolationWipeClipboardOnSwitch = d.isolationWipeClipboardOnSwitch,
                isolationBlockIpAndLocation = d.isolationBlockIpAndLocation
            )
            ResetScope.FN_VPN_HUMAN_LOCK -> current.copy(
                humanOnlyVpnControl = d.humanOnlyVpnControl,
                autoStartOnBoot = d.autoStartOnBoot,
                preventAutoDisconnect = d.preventAutoDisconnect,
                autoReconnectOnRevoke = d.autoReconnectOnRevoke
            )
            ResetScope.FN_PROXY_CHAIN -> current.copy(
                proxyChainEnabled = d.proxyChainEnabled,
                proxyProtocol = d.proxyProtocol,
                proxyHost = d.proxyHost,
                proxyPort = d.proxyPort,
                proxyUsername = d.proxyUsername,
                proxyPassword = d.proxyPassword,
                proxyBypassLocalLan = d.proxyBypassLocalLan
            )
            ResetScope.FN_THEME_UI -> current.copy(
                theme = d.theme,
                dynamicMaterialYou = d.dynamicMaterialYou,
                compactAppListMode = d.compactAppListMode,
                appRowLayoutMode = d.appRowLayoutMode,
                isSimpleUiMode = d.isSimpleUiMode
            )
        }

        // Strict human-only VPN invariant: resets never toggle VPN ON or OFF
        return updated.copy(
            isFirewallEnabled = current.isFirewallEnabled,
            humanVpnTargetOn = current.humanVpnTargetOn,
            lastHumanVpnToggleMs = current.lastHumanVpnToggleMs
        )
    }
}
