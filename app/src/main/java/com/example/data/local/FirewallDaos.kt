package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface AppRuleDao {
    @Query("SELECT * FROM app_rules ORDER BY isSystemApp ASC, appName COLLATE NOCASE ASC")
    fun observeAllRules(): Flow<List<AppRuleEntity>>

    @Query("SELECT * FROM app_rules")
    suspend fun getAllRulesSnapshot(): List<AppRuleEntity>

    @Query("SELECT * FROM app_rules WHERE packageName = :packageName LIMIT 1")
    fun observeRule(packageName: String): Flow<AppRuleEntity?>

    @Query("SELECT * FROM app_rules WHERE packageName = :packageName LIMIT 1")
    suspend fun getRule(packageName: String): AppRuleEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertRule(rule: AppRuleEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertRules(rules: List<AppRuleEntity>)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertMissingRules(rules: List<AppRuleEntity>)

    @Update
    suspend fun updateRule(rule: AppRuleEntity)

    @Query("UPDATE app_rules SET blockedHits = blockedHits + 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun incrementBlockedHits(packageName: String, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockedHits = blockedHits + :delta, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun incrementBlockedHitsBy(packageName: String, delta: Int, now: Long = System.currentTimeMillis())

    @Query("DELETE FROM app_rules WHERE packageName = :packageName")
    suspend fun deleteByPackage(packageName: String)

    @Query("UPDATE app_rules SET bytesRx = :rx, bytesTx = :tx WHERE packageName = :packageName")
    suspend fun updateTrafficStats(packageName: String, rx: Long, tx: Long)

    @Query("UPDATE app_rules SET allowWifi = :allow WHERE isSystemApp = :isSystem")
    suspend fun setWifiForGroup(isSystem: Boolean, allow: Boolean)

    @Query("UPDATE app_rules SET allowBackground = 0, allowScreenOff = 0, blockBackgroundTrackers = 1 WHERE isSystemApp = 0")
    suspend fun enforceForegroundOnlyForUserApps()

    @Query("UPDATE app_rules SET allowWifi = 0, allowSim1 = 0, allowSim2 = 0, allowOtherNetwork = 0, allowForeground = 0, allowBackground = 0, allowScreenOff = 0, allowLanNearby = 0, applyRules = 1, isCustomConfigured = 1 WHERE isSystemApp = 1")
    suspend fun blockAllSystemApps()

    @Query("UPDATE app_rules SET allowWifi = 0, allowSim1 = 0, allowSim2 = 0, allowOtherNetwork = 0, allowForeground = 0, allowBackground = 0, allowScreenOff = 0, allowLanNearby = 0, applyRules = 1, isCustomConfigured = 1 WHERE packageName != :selfPackage")
    suspend fun blockAllApps(selfPackage: String)

    @Query("UPDATE app_rules SET allowWifi = 0, allowSim1 = 0, allowSim2 = 0, allowOtherNetwork = 0, allowForeground = 0, allowBackground = 0, allowScreenOff = 0, allowLanNearby = 0, applyRules = 1, isCustomConfigured = 1 WHERE isSystemApp = 0 AND packageName != :selfPackage")
    suspend fun blockAllUserApps(selfPackage: String)

    @Query("UPDATE app_rules SET allowForeground = :allow, applyRules = 1, isCustomConfigured = 1 WHERE packageName != :selfPackage")
    suspend fun setForegroundForAll(allow: Boolean, selfPackage: String)

    @Query("UPDATE app_rules SET allowBackground = :allow, allowScreenOff = :allow, applyRules = 1, isCustomConfigured = 1 WHERE packageName != :selfPackage")
    suspend fun setBackgroundForAll(allow: Boolean, selfPackage: String)

    @Query("UPDATE app_rules SET allowSim1 = :allow, isCustomConfigured = 1 WHERE packageName != :selfPackage")
    suspend fun setSim1ForAll(allow: Boolean, selfPackage: String)

    @Query("UPDATE app_rules SET allowSim2 = :allow, isCustomConfigured = 1 WHERE packageName != :selfPackage")
    suspend fun setSim2ForAll(allow: Boolean, selfPackage: String)

    @Query("UPDATE app_rules SET allowSim1 = :allow, allowSim2 = :allow, isCustomConfigured = 1 WHERE packageName != :selfPackage")
    suspend fun setAllMobileForAll(allow: Boolean, selfPackage: String)

    @Query("UPDATE app_rules SET allowWifi = 1, allowSim1 = 1, allowSim2 = 1, allowOtherNetwork = 1, allow2G = 1, allow3G = 1, allow4G = 1, allow5G = 1, allowForeground = 1, allowBackground = 1, allowScreenOff = 1, allowLanNearby = 1, applyRules = 1")
    suspend fun resetAllToAllow()

    @Query("UPDATE app_rules SET bypassLockdown = :allow, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setLockdownBypass(packageName: String, allow: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET lockdownAllowForeground = :allowFg, lockdownAllowBackground = :allowBg, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setLockdownFgBg(packageName: String, allowFg: Boolean, allowBg: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET bypassLockdown = 0")
    suspend fun clearAllLockdownWhitelist()

    @Query("UPDATE app_rules SET applyRules = :apply, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setApplyRules(packageName: String, apply: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET allowAdsOverride = :allowAds, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setAllowAdsOverride(packageName: String, allowAds: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET allowAdsOverride = 0")
    suspend fun clearAllAdsOverrides()

    @Query("UPDATE app_rules SET isAppLocked = :locked, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setAppLocked(packageName: String, locked: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET isAppLocked = :locked WHERE isSystemApp = :isSystem AND packageName != :selfPackage")
    suspend fun setAppLockedForGroup(isSystem: Boolean, locked: Boolean, selfPackage: String)

    @Query("UPDATE app_rules SET isAppLocked = :locked WHERE packageName != :selfPackage")
    suspend fun setAppLockedForAll(locked: Boolean, selfPackage: String)

    @Query("UPDATE app_rules SET isLivestreamSafe = :streamSafe, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setLivestreamSafe(packageName: String, streamSafe: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET isPaymentApp = :isPayment, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setPaymentApp(packageName: String, isPayment: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockBackgroundTrackers = 1 WHERE packageName != :selfPackage AND (allowBackground = 0 OR allowScreenOff = 0)")
    suspend fun syncBgTrackersForBlockedApps(selfPackage: String)

    @Query("UPDATE app_rules SET lockdownEssentialOnly = :essentialOnly, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setLockdownEssentialOnly(packageName: String, essentialOnly: Boolean, now: Long = System.currentTimeMillis())

    @Query(
        """
        UPDATE app_rules
        SET bypassLockdown = 1,
            lockdownEssentialOnly = 1,
            lockdownAllowForeground = 1,
            lockdownAllowBackground = 0,
            blockBackgroundTrackers = 1,
            blockForegroundTrackers = 1,
            allowLanNearby = 0,
            blockIpSharing = 1,
            blockLocationSharing = 1,
            applyRules = 1,
            isCustomConfigured = 1,
            lastUpdatedMs = :now
        WHERE packageName = :packageName
        """
    )
    suspend fun allowAppInLockdownEssential(packageName: String, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET streamHoldEnabled = :enabled, isLivestreamSafe = CASE WHEN :enabled = 1 THEN 1 ELSE isLivestreamSafe END, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setStreamHold(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockIpSharing = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockIpSharing(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockLocationSharing = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockLocationSharing(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockPushForeground = :fg, blockPushBackground = :bg, blockPushInApp = :inApp, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setPushControls(packageName: String, fg: Boolean, bg: Boolean, inApp: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET followGlobalMode = :follow, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setFollowGlobalMode(packageName: String, follow: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockPushForeground = :blocked, blockPushBackground = :blocked, blockPushInApp = :blocked, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setPushAllForApp(packageName: String, blocked: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockOverlayTriggers = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockOverlayTriggers(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET streamMediaOnlyMode = :enabled, streamHoldEnabled = CASE WHEN :enabled = 1 THEN 1 ELSE streamHoldEnabled END, isLivestreamSafe = CASE WHEN :enabled = 1 THEN 1 ELSE isLivestreamSafe END, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setStreamMediaOnlyMode(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET applyRules = 1, lastUpdatedMs = :now WHERE applyRules = 0 AND packageName != :selfPackage")
    suspend fun applyRulesToAllBypassed(selfPackage: String, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockIncomingData = :blockIn, blockOutgoingData = :blockOut, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setDataDirectionBlock(packageName: String, blockIn: Boolean, blockOut: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET noLogPolicy = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setNoLogPolicy(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET noLogPolicy = :enabled, lastUpdatedMs = :now WHERE packageName != :selfPackage")
    suspend fun setNoLogPolicyForAll(enabled: Boolean, selfPackage: String, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockLogSharing = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockLogSharing(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockLogSharing = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName != :selfPackage")
    suspend fun setBlockLogSharingForAll(enabled: Boolean, selfPackage: String, now: Long = System.currentTimeMillis())

    @Query(
        """
        UPDATE app_rules
        SET streamDisablePinLockTrigger = :disablePin,
            streamBlockServerCutSignals = :blockCut,
            streamBlockOverlayEnabled = :blockOverlay,
            blockOverlayTriggers = :blockOverlay,
            isLivestreamSafe = CASE WHEN (:disablePin = 1 OR :blockCut = 1 OR :blockOverlay = 1) THEN 1 ELSE isLivestreamSafe END,
            isCustomConfigured = 1,
            lastUpdatedMs = :now
        WHERE packageName = :packageName
        """
    )
    suspend fun setStreamDefenseControls(
        packageName: String,
        disablePin: Boolean,
        blockCut: Boolean,
        blockOverlay: Boolean,
        now: Long = System.currentTimeMillis()
    )

    @Query("UPDATE app_rules SET blockShortConnections = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockShortConnections(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockWriteSettings = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockWriteSettings(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockOtherAppAccess = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockOtherAppAccess(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockAdsPerApp = :blockAds, allowAdsOverride = CASE WHEN :blockAds = 1 THEN 0 ELSE allowAdsOverride END, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockAdsPerApp(packageName: String, blockAds: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockDirectRawIp = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockDirectRawIp(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockBlurScreenOverlay = :enabled, blockOverlayTriggers = CASE WHEN :enabled = 1 THEN 1 ELSE blockOverlayTriggers END, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockBlurScreenOverlay(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockGooglePlayServices = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockGooglePlayServices(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockOtherVpnAccess = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName AND packageName != :selfPackage")
    suspend fun setBlockOtherVpnAccess(packageName: String, enabled: Boolean, selfPackage: String, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockOtherVpnAccess = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName != :selfPackage")
    suspend fun setBlockOtherVpnForAll(enabled: Boolean, selfPackage: String, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockCleartextHttpPerApp = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockCleartextHttpPerApp(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockQuicPerApp = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockQuicPerApp(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET routeThroughVpn = :routeVpn, perAppKillSwitch = CASE WHEN :routeVpn = 0 THEN 0 ELSE perAppKillSwitch END, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setRouteThroughVpn(packageName: String, routeVpn: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET perAppKillSwitch = :enabled, routeThroughVpn = CASE WHEN :enabled = 1 THEN 1 ELSE routeThroughVpn END, applyRules = CASE WHEN :enabled = 1 THEN 1 ELSE applyRules END, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setPerAppKillSwitch(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET routeThroughVpn = :routeVpn, perAppKillSwitch = CASE WHEN :routeVpn = 0 THEN 0 ELSE perAppKillSwitch END, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName != :selfPackage")
    suspend fun setRouteThroughVpnForAll(routeVpn: Boolean, selfPackage: String, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET perAppKillSwitch = :enabled, routeThroughVpn = CASE WHEN :enabled = 1 THEN 1 ELSE routeThroughVpn END, applyRules = CASE WHEN :enabled = 1 THEN 1 ELSE applyRules END, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName != :selfPackage")
    suspend fun setPerAppKillSwitchForAll(enabled: Boolean, selfPackage: String, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockTelemetryFingerprinting = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockTelemetryFingerprinting(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockAutoUpdateEndpoints = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockAutoUpdateEndpoints(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockWebRtcStunTurn = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockWebRtcStunTurn(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockSmtpMailRelay = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockSmtpMailRelay(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockRemoteDesktopP2p = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockRemoteDesktopP2p(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET blockCloudStorageExfil = :enabled, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setBlockCloudStorageExfil(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET antiKickEnabled = :enabled, isLivestreamSafe = CASE WHEN :enabled = 1 THEN 1 ELSE isLivestreamSafe END, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setAntiKick(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())

    @Query("UPDATE app_rules SET antiBlockEnabled = :enabled, isLivestreamSafe = CASE WHEN :enabled = 1 THEN 1 ELSE isLivestreamSafe END, isCustomConfigured = 1, lastUpdatedMs = :now WHERE packageName = :packageName")
    suspend fun setAntiBlock(packageName: String, enabled: Boolean, now: Long = System.currentTimeMillis())
}

@Dao
interface EndpointRuleDao {
    @Query("SELECT * FROM endpoint_rules ORDER BY createdAtMs DESC")
    fun observeAllEndpoints(): Flow<List<EndpointRuleEntity>>

    @Query("SELECT * FROM endpoint_rules WHERE packageName = :packageName ORDER BY createdAtMs DESC")
    fun observeEndpointsForApp(packageName: String): Flow<List<EndpointRuleEntity>>

    @Query("SELECT * FROM endpoint_rules")
    suspend fun getAllSnapshot(): List<EndpointRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertEndpoint(rule: EndpointRuleEntity)

    @Query("DELETE FROM endpoint_rules WHERE id = :id")
    suspend fun deleteEndpoint(id: Long)

    @Query("DELETE FROM endpoint_rules WHERE packageName = :packageName AND hostOrIp = :hostOrIp AND port = :port")
    suspend fun deleteMatching(packageName: String, hostOrIp: String, port: Int)

    @Query("DELETE FROM endpoint_rules WHERE packageName = :packageName")
    suspend fun deleteForPackage(packageName: String)

    @Query("DELETE FROM endpoint_rules")
    suspend fun clearAll()
}

@Dao
interface ConnectionLogDao {
    @Query("SELECT * FROM connection_logs ORDER BY timestampMs DESC LIMIT 400")
    fun observeRecentLogs(): Flow<List<ConnectionLogEntity>>

    @Query("SELECT * FROM connection_logs WHERE packageName = :packageName ORDER BY timestampMs DESC LIMIT 250")
    fun observeLogsForApp(packageName: String): Flow<List<ConnectionLogEntity>>

    @Query("UPDATE connection_logs SET reverseResolvedHost = :reverseHost, resolutionSource = CASE WHEN resolutionSource = '' THEN :source ELSE resolutionSource END WHERE destIp = :destIp")
    suspend fun updateReverseHostForIp(destIp: String, reverseHost: String, source: String = "PTR rDNS")

    @Query("DELETE FROM connection_logs WHERE packageName = :packageName")
    suspend fun clearLogsForApp(packageName: String)

    @Query("SELECT * FROM connection_logs ORDER BY timestampMs DESC LIMIT 1000")
    suspend fun getExportSnapshot(): List<ConnectionLogEntity>

    @Query("SELECT COUNT(*) FROM connection_logs WHERE decision != 'ALLOWED'")
    fun observeBlockedTotal(): Flow<Int>

    @Query("SELECT COUNT(*) FROM connection_logs WHERE decision = 'AD_BLOCKED'")
    fun observeAdsBlocked(): Flow<Int>

    @Query("SELECT COUNT(*) FROM connection_logs WHERE decision = 'BG_TRACKER_BLOCKED'")
    fun observeBgTrackersBlocked(): Flow<Int>

    @Query("SELECT COUNT(*) FROM connection_logs WHERE decision = 'FG_TRACKER_BLOCKED'")
    fun observeFgTrackersBlocked(): Flow<Int>

    @Query("SELECT COUNT(*) FROM connection_logs WHERE decision = 'NEARBY_BLOCKED'")
    fun observeNearbyBlocked(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertLog(log: ConnectionLogEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertLogs(logs: List<ConnectionLogEntity>)

    @Query("DELETE FROM connection_logs WHERE id NOT IN (SELECT id FROM connection_logs ORDER BY timestampMs DESC LIMIT 1500)")
    suspend fun pruneOldLogs()

    @Query("DELETE FROM connection_logs")
    suspend fun clearLogs()
}

@Dao
interface ThreatEventDao {
    @Query("SELECT * FROM threat_events ORDER BY timestampMs DESC LIMIT 200")
    fun observeThreats(): Flow<List<ThreatEventEntity>>

    @Query("SELECT COUNT(*) FROM threat_events WHERE acknowledged = 0")
    fun observeActiveThreatCount(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertThreat(event: ThreatEventEntity)

    @Query("UPDATE threat_events SET acknowledged = 1 WHERE id = :id")
    suspend fun acknowledgeThreat(id: Long)

    @Query("UPDATE threat_events SET acknowledged = 1")
    suspend fun acknowledgeAll()

    @Query("DELETE FROM threat_events")
    suspend fun clearThreats()
}

@Dao
interface DnsBlocklistDao {
    @Query("SELECT * FROM dns_blocklist ORDER BY isUserCustom DESC, domain ASC")
    fun observeAll(): Flow<List<DnsBlocklistEntity>>

    @Query("SELECT * FROM dns_blocklist WHERE isEnabled = 1")
    suspend fun getEnabledSnapshot(): List<DnsBlocklistEntity>

    @Query("SELECT COUNT(*) FROM dns_blocklist WHERE isEnabled = 1 AND isAllowException = 0")
    fun observeActiveBlockedDomainCount(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entry: DnsBlocklistEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAll(entries: List<DnsBlocklistEntity>)

    @Query("DELETE FROM dns_blocklist WHERE domain = :domain")
    suspend fun deleteDomain(domain: String)

    @Query("DELETE FROM dns_blocklist WHERE isUserCustom = 1")
    suspend fun deleteCustomRules()

    @Query("SELECT COUNT(*) FROM dns_blocklist WHERE category = :category AND isEnabled = 1 AND isAllowException = 0")
    suspend fun countEnabledByCategory(category: String): Int
}

@Dao
interface VaultCredentialDao {
    @Query("SELECT * FROM vault_credentials ORDER BY isPinned DESC, updatedAtMs DESC")
    fun observeAll(): Flow<List<VaultCredentialEntity>>

    @Query("SELECT * FROM vault_credentials ORDER BY isPinned DESC, updatedAtMs DESC")
    suspend fun getAllSnapshot(): List<VaultCredentialEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entry: VaultCredentialEntity): Long

    @Query("DELETE FROM vault_credentials WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM vault_credentials")
    suspend fun clearAll()
}

@Dao
interface SecureNoteDao {
    @Query("SELECT * FROM secure_notes ORDER BY isPinned DESC, updatedAtMs DESC")
    fun observeAll(): Flow<List<SecureNoteEntity>>

    @Query("SELECT * FROM secure_notes ORDER BY isPinned DESC, updatedAtMs DESC")
    suspend fun getAllSnapshot(): List<SecureNoteEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(note: SecureNoteEntity): Long

    @Query("DELETE FROM secure_notes WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM secure_notes")
    suspend fun clearAll()
}

@Dao
interface AppPermissionPolicyDao {
    @Query("SELECT * FROM app_permission_policies")
    fun observeAll(): Flow<List<AppPermissionPolicyEntity>>

    @Query("SELECT * FROM app_permission_policies")
    suspend fun getAllSnapshot(): List<AppPermissionPolicyEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(policy: AppPermissionPolicyEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(policies: List<AppPermissionPolicyEntity>)

    @Query("DELETE FROM app_permission_policies WHERE packageName = :packageName")
    suspend fun deleteForPackage(packageName: String)

    @Query("DELETE FROM app_permission_policies")
    suspend fun clearAll()
}

@Dao
interface DiscoveredTrackerDao {
    @Query("SELECT * FROM discovered_trackers ORDER BY lastSeenMs DESC LIMIT 300")
    fun observeAll(): Flow<List<DiscoveredTrackerEntity>>

    @Query("SELECT COUNT(*) FROM discovered_trackers WHERE status = 'PENDING'")
    fun observePendingCount(): Flow<Int>

    @Query("SELECT * FROM discovered_trackers WHERE packageName = :packageName AND hostOrIp = :hostOrIp AND category = :category LIMIT 1")
    suspend fun findExisting(packageName: String, hostOrIp: String, category: String): DiscoveredTrackerEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entry: DiscoveredTrackerEntity)

    @Query("UPDATE discovered_trackers SET hitCount = hitCount + :delta, lastSeenMs = :now, modeSeen = :modeSeen WHERE id = :id")
    suspend fun bumpHit(id: Long, delta: Int, now: Long, modeSeen: String)

    @Query("UPDATE discovered_trackers SET status = :status WHERE id = :id")
    suspend fun updateStatus(id: Long, status: String)

    @Query("UPDATE discovered_trackers SET status = 'BLOCKED_GLOBAL' WHERE LOWER(hostOrIp) = LOWER(:hostOrIp)")
    suspend fun markHostBlockedGlobally(hostOrIp: String)

    @Query("DELETE FROM discovered_trackers WHERE id NOT IN (SELECT id FROM discovered_trackers ORDER BY lastSeenMs DESC LIMIT 500)")
    suspend fun pruneOld()

    @Query("DELETE FROM discovered_trackers")
    suspend fun clearAll()
}
