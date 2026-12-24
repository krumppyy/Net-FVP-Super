package com.example.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.example.data.model.AppExecutionState
import com.example.data.model.BlocklistCategory
import com.example.data.model.EndpointAction
import com.example.data.model.PacketDecision
import com.example.data.model.ThreatSeverity

@Entity(tableName = "app_rules")
data class AppRuleEntity(
    @PrimaryKey val packageName: String,
    val uid: Int,
    val appName: String,
    val isSystemApp: Boolean,
    val hasInternetPermission: Boolean = true,
    val hasNearbyPermissions: Boolean = false,
    // Wireless, Multi-SIM & Other Network channels
    val allowWifi: Boolean = true,
    val allowSim1: Boolean = true,
    val allowSim2: Boolean = true,
    val allowOtherNetwork: Boolean = true,
    val allowRoaming: Boolean = false,
    // Cellular Generation channels (advanced radio guard)
    val allow2G: Boolean = true,
    val allow3G: Boolean = true,
    val allow4G: Boolean = true,
    val allow5G: Boolean = true,
    // App Activity & Foreground/Background Tracker channels
    val allowForeground: Boolean = true,
    val allowBackground: Boolean = true,
    val allowScreenOff: Boolean = true,
    val blockForegroundTrackers: Boolean = false,
    val blockBackgroundTrackers: Boolean = true,
    // Local Discovery / Nearby, NetGuard-style Apply Rules & Lockdown Overrides
    val allowLanNearby: Boolean = true,
    val applyRules: Boolean = true,
    val bypassLockdown: Boolean = false,
    // Granular FG / BG scope even when whitelisted during Lockdown Mode
    val lockdownAllowForeground: Boolean = true,
    val lockdownAllowBackground: Boolean = false,
    // Dedicated per-app AdBlocker override (true = manually allow ads for this app)
    val allowAdsOverride: Boolean = false,
    // Per-app App Lock enrollment (Biometric / Pattern / PIN)
    val isAppLocked: Boolean = false,
    // Livestream Anti-Cut exemption (prevents false DDoS/QUIC/STUN/BG drops on active streams)
    val isLivestreamSafe: Boolean = false,
    // Financial / UPI / Banking App quick-mode hardening marker
    val isPaymentApp: Boolean = false,
    // When whitelisted in Lockdown mode, restrict strictly to essential/core connections
    val lockdownEssentialOnly: Boolean = true,
    // Keep active livestream media plane alive across Kill-Switch ON/OFF while blocking trackers/push telemetry
    val streamHoldEnabled: Boolean = false,
    // Per-app IP sharing (STUN/TURN/WebRTC/IP-lookup) and live/precise location endpoint blocking
    val blockIpSharing: Boolean = false,
    val blockLocationSharing: Boolean = false,
    // Per-app Push Messaging & In-App Overlay/Prompt blockers (FG / BG / In-App)
    val blockPushForeground: Boolean = false,
    val blockPushBackground: Boolean = false,
    val blockPushInApp: Boolean = false,
    val blockOverlayTriggers: Boolean = false,
    // Livestream media-only hold: pins media stream sockets across toggles while blocking push/overlay/telemetry
    val streamMediaOnlyMode: Boolean = false,
    // v9: Per-app data direction blocks, no-log privacy policy & log/crash sharing blocker
    val blockIncomingData: Boolean = false,
    val blockOutgoingData: Boolean = false,
    val noLogPolicy: Boolean = false,
    val blockLogSharing: Boolean = false,
    // v9: User-assignable livestream controls (PIN-lock trigger, server-cut signaling, overlay trigger)
    val streamDisablePinLockTrigger: Boolean = false,
    val streamBlockServerCutSignals: Boolean = false,
    val streamBlockOverlayEnabled: Boolean = false,
    // v10: Extended per-app access, privacy & anti-VPN controls (for all system & installed apps)
    val blockShortConnections: Boolean = false,
    val blockWriteSettings: Boolean = false,
    val blockOtherAppAccess: Boolean = false,
    val blockAdsPerApp: Boolean = false,
    val blockDirectRawIp: Boolean = false,
    val blockBlurScreenOverlay: Boolean = false,
    val blockGooglePlayServices: Boolean = false,
    val blockOtherVpnAccess: Boolean = false,
    val blockCleartextHttpPerApp: Boolean = false,
    val blockQuicPerApp: Boolean = false,
    // v11: Individual per-app VPN routing & independent per-app Kill Switch (works with or without global Kill Switch)
    val routeThroughVpn: Boolean = true,
    val perAppKillSwitch: Boolean = false,
    // v11: Additional user-assignable per-app security features
    val blockTelemetryFingerprinting: Boolean = false,
    val blockAutoUpdateEndpoints: Boolean = false,
    val blockWebRtcStunTurn: Boolean = false,
    val blockSmtpMailRelay: Boolean = false,
    val blockRemoteDesktopP2p: Boolean = false,
    val blockCloudStorageExfil: Boolean = false,
    // v14: Separate per-app side-channel Anti-Kick and Anti-Block mechanisms
    val antiKickEnabled: Boolean = false,
    val antiBlockEnabled: Boolean = false,
    // v19: Controls whether this app obeys active global Network-Only / Lockdown modes in PER_APP_CHOICE precedence
    val followGlobalMode: Boolean = true,
    val isCustomConfigured: Boolean = false,
    // Real TrafficStats counters
    val bytesRx: Long = 0L,
    val bytesTx: Long = 0L,
    val blockedHits: Int = 0,
    val lastUpdatedMs: Long = System.currentTimeMillis()
) {
    val isAnyNetworkBlocked: Boolean
        get() = applyRules && (!allowWifi || !allowSim1 || !allowSim2 || !allowOtherNetwork ||
            !allow2G || !allow3G || !allow4G || !allow5G ||
            !allowForeground || !allowBackground || !allowScreenOff || !allowLanNearby)

    val isAllMobileAllowed: Boolean
        get() = allowSim1 && allowSim2 && allow2G && allow3G && allow4G && allow5G
}

@Entity(
    tableName = "endpoint_rules",
    indices = [Index(value = ["packageName", "hostOrIp", "port"], unique = true)]
)
data class EndpointRuleEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val packageName: String,
    val hostOrIp: String,
    val port: Int = 0,
    val action: String = EndpointAction.BLOCK.name,
    val createdAtMs: Long = System.currentTimeMillis()
)

@Entity(
    tableName = "connection_logs",
    indices = [
        Index(value = ["timestampMs"]),
        Index(value = ["packageName"]),
        Index(value = ["destIp"]),
        Index(value = ["decision"])
    ]
)
data class ConnectionLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestampMs: Long = System.currentTimeMillis(),
    val uid: Int,
    val packageName: String,
    val appName: String,
    val executionState: String = AppExecutionState.FOREGROUND.name,
    val transportLabel: String,
    val protocol: String,
    val sourceIp: String,
    val destIp: String,
    val destPort: Int,
    val resolvedDomain: String = "",
    val reverseResolvedHost: String = "",
    val resolutionSource: String = "",
    val decision: String = PacketDecision.ALLOWED.name,
    val reason: String = "",
    val bytesUp: Long = 0L,
    val bytesDown: Long = 0L,
    val isOnlineState: Boolean = true
)

@Entity(
    tableName = "threat_events",
    indices = [Index(value = ["timestampMs"])]
)
data class ThreatEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestampMs: Long = System.currentTimeMillis(),
    val title: String,
    val description: String,
    val sourceInfo: String,
    val category: String,
    val severity: String = ThreatSeverity.MEDIUM.name,
    val actionTaken: String,
    val acknowledged: Boolean = false
)

@Entity(tableName = "dns_blocklist")
data class DnsBlocklistEntity(
    @PrimaryKey val domain: String,
    val category: String = BlocklistCategory.TRACKERS.name,
    val isEnabled: Boolean = true,
    val isUserCustom: Boolean = false,
    val isAllowException: Boolean = false
)

@Entity(
    tableName = "vault_credentials",
    indices = [Index(value = ["updatedAtMs"])]
)
data class VaultCredentialEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val serviceName: String,
    val username: String,
    val encryptedPassword: String,
    val websiteOrApp: String = "",
    val encryptedNotes: String = "",
    val category: String = "General",
    val strengthScore: Int = 80,
    val isPinned: Boolean = false,
    val createdAtMs: Long = System.currentTimeMillis(),
    val updatedAtMs: Long = System.currentTimeMillis()
)

@Entity(
    tableName = "secure_notes",
    indices = [Index(value = ["updatedAtMs"])]
)
data class SecureNoteEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val title: String,
    val encryptedBody: String,
    val category: String = "Private",
    val isPinned: Boolean = false,
    val createdAtMs: Long = System.currentTimeMillis(),
    val updatedAtMs: Long = System.currentTimeMillis()
)

@Entity(
    tableName = "app_permission_policies",
    primaryKeys = ["packageName", "permissionName"],
    indices = [Index(value = ["packageName"])]
)
data class AppPermissionPolicyEntity(
    val packageName: String,
    val permissionName: String,
    val userAllowed: Boolean,
    val enforcedNetworkCut: Boolean = false,
    val updatedAtMs: Long = System.currentTimeMillis()
)

@Entity(
    tableName = "discovered_trackers",
    indices = [
        Index(value = ["packageName", "hostOrIp", "category"], unique = true),
        Index(value = ["lastSeenMs"]),
        Index(value = ["status"])
    ]
)
data class DiscoveredTrackerEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val packageName: String,
    val appName: String,
    val hostOrIp: String,
    val category: String,
    val modeSeen: String,
    val reason: String,
    val hitCount: Int = 1,
    val firstSeenMs: Long = System.currentTimeMillis(),
    val lastSeenMs: Long = System.currentTimeMillis(),
    val status: String = "PENDING"
)
