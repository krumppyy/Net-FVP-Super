package com.example.data.repository

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.TrafficStats
import android.net.Uri
import android.os.Build
import com.example.data.local.AppPermissionPolicyEntity
import com.example.data.local.AppRuleEntity
import com.example.data.local.ConnectionLogEntity
import com.example.data.local.DiscoveredTrackerEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.local.NetFvpDatabase
import com.example.data.local.PreferencesRepository
import com.example.data.local.SecureNoteEntity
import com.example.data.local.ThreatEventEntity
import com.example.data.local.VaultCredentialEntity
import com.example.data.local.VaultCrypto
import com.example.data.model.AppRowLayoutMode
import com.example.data.model.AppThemeOption
import com.example.data.model.BlocklistCategory
import com.example.data.model.DnsSelfTestResult
import com.example.data.model.DohProvider
import com.example.data.model.EndpointAction
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPosture
import com.example.data.model.HostResolutionReport
import com.example.data.model.NearbyAuditApp
import com.example.data.model.ProxyProtocol
import com.example.data.model.TacticalProfile
import com.example.data.model.ThreatSeverity
import com.example.isolation.IsolationBoxRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.TimeUnit

class FirewallRepository(
    private val context: Context,
    private val database: NetFvpDatabase,
    val preferences: PreferencesRepository
) {
    private val appRuleDao = database.appRuleDao()
    private val endpointRuleDao = database.endpointRuleDao()
    private val connectionLogDao = database.connectionLogDao()
    private val threatEventDao = database.threatEventDao()
    private val dnsBlocklistDao = database.dnsBlocklistDao()
    private val vaultCredentialDao = database.vaultCredentialDao()
    private val secureNoteDao = database.secureNoteDao()
    private val appPermissionPolicyDao = database.appPermissionPolicyDao()
    private val discoveredTrackerDao = database.discoveredTrackerDao()
    private val logsSinceLastPrune = java.util.concurrent.atomic.AtomicInteger(0)

    private val selfTestHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .build()
    }

    val appRulesFlow: Flow<List<AppRuleEntity>> = appRuleDao.observeAllRules()
    val allEndpointsFlow: Flow<List<EndpointRuleEntity>> = endpointRuleDao.observeAllEndpoints()
    val recentLogsFlow: Flow<List<ConnectionLogEntity>> = connectionLogDao.observeRecentLogs()
    val threatsFlow: Flow<List<ThreatEventEntity>> = threatEventDao.observeThreats()
    val dnsBlocklistFlow: Flow<List<DnsBlocklistEntity>> = dnsBlocklistDao.observeAll()
    val vaultCredentialsFlow: Flow<List<VaultCredentialEntity>> = vaultCredentialDao.observeAll()
    val secureNotesFlow: Flow<List<SecureNoteEntity>> = secureNoteDao.observeAll()
    val appPermissionPoliciesFlow: Flow<List<AppPermissionPolicyEntity>> = appPermissionPolicyDao.observeAll()
    val discoveredTrackersFlow: Flow<List<DiscoveredTrackerEntity>> = discoveredTrackerDao.observeAll()
    val pendingDiscoveredCountFlow: Flow<Int> = discoveredTrackerDao.observePendingCount()

    val blockedTotalFlow: Flow<Int> = connectionLogDao.observeBlockedTotal()
    val adsBlockedFlow: Flow<Int> = connectionLogDao.observeAdsBlocked()
    val bgTrackersBlockedFlow: Flow<Int> = connectionLogDao.observeBgTrackersBlocked()
    val fgTrackersBlockedFlow: Flow<Int> = connectionLogDao.observeFgTrackersBlocked()
    val nearbyBlockedFlow: Flow<Int> = connectionLogDao.observeNearbyBlocked()
    val activeThreatCountFlow: Flow<Int> = threatEventDao.observeActiveThreatCount()
    val activeBlocklistCountFlow: Flow<Int> = dnsBlocklistDao.observeActiveBlockedDomainCount()

    fun observeAppRule(packageName: String): Flow<AppRuleEntity?> = appRuleDao.observeRule(packageName)
    fun observeEndpointsForApp(packageName: String): Flow<List<EndpointRuleEntity>> =
        endpointRuleDao.observeEndpointsForApp(packageName)
    fun observeLogsForApp(packageName: String): Flow<List<ConnectionLogEntity>> =
        connectionLogDao.observeLogsForApp(packageName)

    /**
     * Single-pass startup sync & Nearby permission audit.
     * Avoids opening ApkAssets for RRO resource overlays and avoids redundant label lookups
     * or per-row SQLite commits, eliminating startup jank and Logcat ApkAssets warnings.
     */
    suspend fun initializeSeedAndSyncApps(): List<NearbyAuditApp> = withContext(Dispatchers.IO) {
        dnsBlocklistDao.insertAll(NetFvpDatabase.defaultSeedBlocklist)
        syncInstalledAppsAndAuditNearby()
    }

    suspend fun syncInstalledAppsAndAuditNearby(): List<NearbyAuditApp> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val packages = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            }
        }.getOrElse { emptyList() }

        // Resolve launcher-visible packages once so hidden system providers/overlays don't open ApkAssets handles
        val launcherPackages: Set<String> = runCatching {
            val launcherIntent = android.content.Intent(android.content.Intent.ACTION_MAIN).apply {
                addCategory(android.content.Intent.CATEGORY_LAUNCHER)
            }
            val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(launcherIntent, 0)
            }
            resolved.mapNotNullTo(HashSet(resolved.size)) { it.activityInfo?.packageName }
        }.getOrElse { emptySet() }

        val existingMap = appRuleDao.getAllRulesSnapshot().associateBy { it.packageName }
        val prefs = preferences.getSnapshot()
        val defaultAllow = prefs.posture != FirewallPosture.ZERO_TRUST

        val rulesToUpsert = mutableListOf<AppRuleEntity>()
        val nearbyAuditList = mutableListOf<NearbyAuditApp>()

        for (pkgInfo in packages) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            val pkgName = pkgInfo.packageName
            if (pkgName == context.packageName) continue

            // Skip pure static RRO resource overlays that have no network or nearby permissions
            val req = pkgInfo.requestedPermissions
            val hasInternet = req?.any { it == Manifest.permission.INTERNET } == true
            val grantedNearby = extractGrantedNearbyPermissions(pkgInfo)
            val hasNearby = grantedNearby.isNotEmpty() || (req?.any { it in NEARBY_PERMISSION_SET } == true)

            val isOverlayStub = !hasInternet && !hasNearby && (
                pkgName.contains(".overlay", ignoreCase = true) ||
                    pkgName.contains("auto_generated_rro", ignoreCase = true) ||
                    (appInfo.flags and ApplicationInfo.FLAG_HAS_CODE) == 0
                )
            if (isOverlayStub) continue

            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val rx = TrafficStats.getUidRxBytes(appInfo.uid).coerceAtLeast(0L)
            val tx = TrafficStats.getUidTxBytes(appInfo.uid).coerceAtLeast(0L)

            val existing = existingMap[pkgName]
            // Avoid opening ApkAssets handles for hidden non-launcher system services/providers
            val shouldLoadApkLabel = !isSystem || pkgName in launcherPackages
            val label = existing?.appName?.takeIf { it.isNotBlank() }
                ?: appInfo.nonLocalizedLabel?.toString()?.takeIf { it.isNotBlank() }
                ?: if (shouldLoadApkLabel) {
                    runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrElse { formatFallbackLabel(pkgName) }
                } else {
                    formatFallbackLabel(pkgName)
                }

            val detectedPayment = isKnownPaymentPackage(pkgName, label)
            val detectedStream = isKnownLivestreamPackage(pkgName, label)
            val resolvedRule = if (existing == null) {
                AppRuleEntity(
                    packageName = pkgName,
                    uid = appInfo.uid,
                    appName = label,
                    isSystemApp = isSystem,
                    hasInternetPermission = hasInternet,
                    hasNearbyPermissions = hasNearby,
                    allowWifi = defaultAllow,
                    allowSim1 = defaultAllow,
                    allowSim2 = defaultAllow,
                    allowOtherNetwork = defaultAllow,
                    allowRoaming = false,
                    allow2G = defaultAllow,
                    allow3G = defaultAllow,
                    allow4G = defaultAllow,
                    allow5G = defaultAllow,
                    allowForeground = defaultAllow,
                    allowBackground = defaultAllow,
                    allowScreenOff = defaultAllow,
                    blockForegroundTrackers = prefs.blockForegroundTrackersGlobal,
                    blockBackgroundTrackers = true,
                    allowLanNearby = !prefs.blockNearbyLanGlobal,
                    bypassLockdown = false,
                    isLivestreamSafe = detectedStream,
                    streamHoldEnabled = detectedStream && prefs.streamHoldPreserveMediaOnKillSwitch,
                    streamDisablePinLockTrigger = detectedStream,
                    streamBlockServerCutSignals = detectedStream,
                    streamBlockOverlayEnabled = detectedStream,
                    isPaymentApp = detectedPayment,
                    isCustomConfigured = false,
                    bytesRx = rx,
                    bytesTx = tx
                ).also { rulesToUpsert.add(it) }
            } else {
                val autoTagPay = !existing.isCustomConfigured && !existing.isPaymentApp && detectedPayment
                val autoTagStream = !existing.isCustomConfigured && !existing.isLivestreamSafe && detectedStream
                val autoArmStreamHold = !existing.isCustomConfigured && (existing.isLivestreamSafe || autoTagStream) &&
                    !existing.streamHoldEnabled && prefs.streamHoldPreserveMediaOnKillSwitch
                val changed = existing.uid != appInfo.uid ||
                    existing.bytesRx != rx ||
                    existing.bytesTx != tx ||
                    existing.hasNearbyPermissions != hasNearby ||
                    existing.hasInternetPermission != hasInternet ||
                    autoTagPay ||
                    autoTagStream ||
                    autoArmStreamHold
                if (changed) {
                    existing.copy(
                        uid = appInfo.uid,
                        hasInternetPermission = hasInternet,
                        hasNearbyPermissions = hasNearby,
                        isPaymentApp = existing.isPaymentApp || autoTagPay,
                        isLivestreamSafe = existing.isLivestreamSafe || autoTagStream,
                        streamHoldEnabled = existing.streamHoldEnabled || autoArmStreamHold,
                        streamDisablePinLockTrigger = existing.streamDisablePinLockTrigger || autoTagStream || autoArmStreamHold,
                        streamBlockServerCutSignals = existing.streamBlockServerCutSignals || autoTagStream || autoArmStreamHold,
                        streamBlockOverlayEnabled = existing.streamBlockOverlayEnabled || autoTagStream || autoArmStreamHold,
                        bytesRx = rx,
                        bytesTx = tx
                    ).also { rulesToUpsert.add(it) }
                } else {
                    existing
                }
            }

            if (grantedNearby.isNotEmpty()) {
                nearbyAuditList.add(
                    NearbyAuditApp(
                        packageName = pkgName,
                        appName = label,
                        isSystemApp = isSystem,
                        grantedPermissions = grantedNearby.distinct(),
                        isLanBlocked = !resolvedRule.allowLanNearby
                    )
                )
            }
        }

        if (rulesToUpsert.isNotEmpty()) {
            appRuleDao.upsertRules(rulesToUpsert)
        }

        // Remove stale rules and ghost Isolation Box entries for uninstalled packages
        if (packages.isNotEmpty()) {
            val installedSet = packages.mapTo(HashSet(packages.size)) { it.packageName }
            for (pkg in existingMap.keys) {
                if (pkg !in installedSet) {
                    appRuleDao.deleteByPackage(pkg)
                    endpointRuleDao.deleteForPackage(pkg)
                }
            }
            val cleanedIsolated = prefs.isolatedPackages.filterTo(HashSet()) { it in installedSet }
            if (cleanedIsolated.size != prefs.isolatedPackages.size) {
                preferences.update { it.copy(isolatedPackages = cleanedIsolated) }
                com.example.isolation.IsolationBoxRuntime.syncIsolatedPackages(context, cleanedIsolated)
            }
        }

        nearbyAuditList.sortedWith(compareBy<NearbyAuditApp> { it.isSystemApp }.thenBy { it.appName.lowercase() })
    }

    private fun formatFallbackLabel(pkgName: String): String {
        val tail = pkgName.substringAfterLast('.')
            .replace('_', ' ')
            .replace('-', ' ')
            .trim()
        if (tail.isBlank()) return pkgName
        return tail.split(' ')
            .filter { it.isNotBlank() }
            .joinToString(" ") { part ->
                part.replaceFirstChar { if (it.isLowerCase()) it.titlecase() else it.toString() }
            }
    }

    /**
     * Fast, zero-ApkAssets TrafficStats refresh for live per-app RX/TX counters.
     */
    suspend fun refreshTrafficStatsOnly() = withContext(Dispatchers.IO) {
        val current = appRuleDao.getAllRulesSnapshot()
        val updated = mutableListOf<AppRuleEntity>()
        for (rule in current) {
            val rx = TrafficStats.getUidRxBytes(rule.uid).coerceAtLeast(0L)
            val tx = TrafficStats.getUidTxBytes(rule.uid).coerceAtLeast(0L)
            if (rx != rule.bytesRx || tx != rule.bytesTx) {
                updated.add(rule.copy(bytesRx = rx, bytesTx = tx))
            }
        }
        if (updated.isNotEmpty()) {
            appRuleDao.upsertRules(updated)
        }
    }

    /**
     * Captures a newly installed package immediately and quarantines it if configured.
     */
    suspend fun handleNewlyInstalledPackage(packageName: String): AppRuleEntity? = withContext(Dispatchers.IO) {
        if (packageName == context.packageName) return@withContext null
        val pm = context.packageManager
        val pkgInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
            }
        }.getOrNull() ?: return@withContext null

        val appInfo = pkgInfo.applicationInfo ?: return@withContext null
        val prefs = preferences.getSnapshot()
        val quarantine = prefs.quarantineNewInstalledApps || prefs.posture == FirewallPosture.ZERO_TRUST
        val allow = !quarantine
        val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrElse { packageName }
        val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0

        val entity = AppRuleEntity(
            packageName = packageName,
            uid = appInfo.uid,
            appName = label,
            isSystemApp = isSystem,
            hasInternetPermission = pkgInfo.requestedPermissions?.contains(Manifest.permission.INTERNET) == true,
            hasNearbyPermissions = extractGrantedNearbyPermissions(pkgInfo).isNotEmpty(),
            allowWifi = allow,
            allowSim1 = allow,
            allowSim2 = allow,
            allowOtherNetwork = allow,
            allowRoaming = false,
            allow2G = allow,
            allow3G = allow,
            allow4G = allow,
            allow5G = allow,
            allowForeground = allow,
            allowBackground = allow,
            allowScreenOff = allow,
            blockForegroundTrackers = prefs.blockForegroundTrackersGlobal,
            blockBackgroundTrackers = true,
            allowLanNearby = if (quarantine) false else !prefs.blockNearbyLanGlobal,
            bypassLockdown = false,
            isLivestreamSafe = isKnownLivestreamPackage(packageName, label),
            isPaymentApp = isKnownPaymentPackage(packageName, label),
            isCustomConfigured = quarantine
        )
        appRuleDao.upsertRule(entity)
        if (quarantine) {
            threatEventDao.insertThreat(
                ThreatEventEntity(
                    title = "New App Quarantined: $label",
                    description = "$packageName was automatically blocked on all networks upon installation until approved.",
                    sourceInfo = packageName,
                    category = "NEW_APP_QUARANTINE",
                    severity = ThreatSeverity.MEDIUM.name,
                    actionTaken = "Auto-Quarantined"
                )
            )
        }
        entity
    }

    suspend fun handleUninstalledPackage(packageName: String) = withContext(Dispatchers.IO) {
        appRuleDao.deleteByPackage(packageName)
        endpointRuleDao.deleteForPackage(packageName)
        val prefs = preferences.getSnapshot()
        if (packageName in prefs.isolatedPackages) {
            val cleaned = prefs.isolatedPackages - packageName
            preferences.update { it.copy(isolatedPackages = cleaned) }
            IsolationBoxRuntime.syncIsolatedPackages(context, cleaned)
        }
    }

    suspend fun bulkBlockAllApps() = withContext(Dispatchers.IO) {
        appRuleDao.blockAllApps(context.packageName)
        if (preferences.getSnapshot().autoBlockBgTrackersWithStrictMode) {
            appRuleDao.syncBgTrackersForBlockedApps(context.packageName)
            preferences.update { it.copy(blockBackgroundTrackersGlobal = true) }
        }
    }

    suspend fun bulkBlockUserApps() = withContext(Dispatchers.IO) {
        appRuleDao.blockAllUserApps(context.packageName)
        if (preferences.getSnapshot().autoBlockBgTrackersWithStrictMode) {
            appRuleDao.syncBgTrackersForBlockedApps(context.packageName)
        }
    }

    suspend fun bulkSetForegroundForAll(allow: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setForegroundForAll(allow, context.packageName)
    }

    suspend fun bulkSetBackgroundForAll(allow: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setBackgroundForAll(allow, context.packageName)
        if (!allow && preferences.getSnapshot().autoBlockBgTrackersWithStrictMode) {
            appRuleDao.syncBgTrackersForBlockedApps(context.packageName)
            preferences.update { it.copy(blockBackgroundTrackersGlobal = true) }
        }
    }

    suspend fun bulkSetSim1(allow: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setSim1ForAll(allow, context.packageName)
        preferences.update { it.copy(lockSim1Global = !allow) }
    }

    suspend fun bulkSetSim2(allow: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setSim2ForAll(allow, context.packageName)
        preferences.update { it.copy(lockSim2Global = !allow) }
    }

    suspend fun bulkSetAllMobile(allow: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setAllMobileForAll(allow, context.packageName)
        preferences.update { it.copy(lockAllMobileData = !allow, lockSim1Global = !allow, lockSim2Global = !allow) }
    }

    suspend fun setAllowAdsOverride(packageName: String, allowAds: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setAllowAdsOverride(packageName, allowAds)
    }

    suspend fun clearAllAdsOverrides() = withContext(Dispatchers.IO) {
        appRuleDao.clearAllAdsOverrides()
    }

    suspend fun setLockdownFgBg(packageName: String, allowFg: Boolean, allowBg: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setLockdownFgBg(packageName, allowFg, allowBg)
    }

    suspend fun setAppLocked(packageName: String, locked: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setAppLocked(packageName, locked)
    }

    suspend fun setAppLockedForGroup(isSystem: Boolean, locked: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setAppLockedForGroup(isSystem, locked, context.packageName)
    }

    suspend fun setAppLockedForAll(locked: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setAppLockedForAll(locked, context.packageName)
    }

    suspend fun setLivestreamSafe(packageName: String, streamSafe: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setLivestreamSafe(packageName, streamSafe)
    }

    suspend fun setPaymentApp(packageName: String, isPayment: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setPaymentApp(packageName, isPayment)
    }

    suspend fun syncCoupledBackgroundTrackersIfEnabled() = withContext(Dispatchers.IO) {
        val prefs = preferences.getSnapshot()
        if (prefs.autoBlockBgTrackersWithStrictMode) {
            appRuleDao.syncBgTrackersForBlockedApps(context.packageName)
            if (prefs.isStrictBlockModeActive() && !prefs.blockBackgroundTrackersGlobal) {
                preferences.update { it.copy(blockBackgroundTrackersGlobal = true) }
            }
        }
    }

    suspend fun syncCloudThreatDb(): com.example.data.model.AvCloudSyncResult =
        com.example.vpn.CloudThreatUpdater.syncDailyThreatFeed(context, dnsBlocklistDao)

    suspend fun getMalwareDomainsSnapshot(): Set<String> = withContext(Dispatchers.IO) {
        dnsBlocklistDao.getEnabledSnapshot()
            .filter { it.category == BlocklistCategory.MALWARE.name && !it.isAllowException }
            .mapTo(HashSet()) { it.domain.lowercase() }
    }

    suspend fun getRecentDomainsByPackageSnapshot(): Map<String, Set<String>> = withContext(Dispatchers.IO) {
        connectionLogDao.getExportSnapshot()
            .groupBy { it.packageName }
            .mapValues { (_, list) ->
                list.mapNotNullTo(HashSet()) { log ->
                    log.resolvedDomain.ifBlank { log.reverseResolvedHost }.takeIf { it.isNotBlank() }?.lowercase()
                }
            }
    }

    suspend fun getPermissionPoliciesSnapshot(): List<AppPermissionPolicyEntity> = withContext(Dispatchers.IO) {
        appPermissionPolicyDao.getAllSnapshot()
    }

    suspend fun setAppPermissionPolicy(
        packageName: String,
        permissionName: String,
        allowed: Boolean
    ): Unit = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        appPermissionPolicyDao.upsert(
            AppPermissionPolicyEntity(
                packageName = packageName,
                permissionName = permissionName,
                userAllowed = allowed,
                enforcedNetworkCut = !allowed,
                updatedAtMs = now
            )
        )
        val existingRule = appRuleDao.getRule(packageName) ?: return@withContext
        when {
            permissionName == Manifest.permission.INTERNET -> {
                appRuleDao.upsertRule(
                    existingRule.copy(
                        allowWifi = allowed,
                        allowSim1 = allowed,
                        allowSim2 = allowed,
                        allowOtherNetwork = allowed,
                        allowForeground = allowed,
                        allowBackground = allowed,
                        applyRules = true,
                        isCustomConfigured = true,
                        lastUpdatedMs = now
                    )
                )
            }
            !allowed && (permissionName == "android.permission.ACCESS_FINE_LOCATION" ||
                permissionName == "android.permission.ACCESS_COARSE_LOCATION" ||
                permissionName == "android.permission.ACCESS_BACKGROUND_LOCATION") -> {
                appRuleDao.upsertRule(
                    existingRule.copy(
                        blockLocationSharing = true,
                        blockIpSharing = true,
                        allowBackground = false,
                        blockBackgroundTrackers = true,
                        applyRules = true,
                        isCustomConfigured = true,
                        lastUpdatedMs = now
                    )
                )
            }
            !allowed && (permissionName == "android.permission.NEARBY_WIFI_DEVICES" ||
                permissionName == "android.permission.BLUETOOTH_SCAN") -> {
                appRuleDao.upsertRule(
                    existingRule.copy(
                        allowLanNearby = false,
                        applyRules = true,
                        isCustomConfigured = true,
                        lastUpdatedMs = now
                    )
                )
            }
            !allowed -> {
                // Seal background exfiltration & background trackers immediately when sensitive permission is cut off
                appRuleDao.upsertRule(
                    existingRule.copy(
                        allowBackground = false,
                        allowScreenOff = false,
                        blockBackgroundTrackers = true,
                        applyRules = true,
                        isCustomConfigured = true,
                        lastUpdatedMs = now
                    )
                )
            }
        }
    }

    suspend fun setLockdownEssentialOnly(packageName: String, essentialOnly: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setLockdownEssentialOnly(packageName, essentialOnly)
    }

    suspend fun allowAppInLockdownEssential(packageName: String) = withContext(Dispatchers.IO) {
        appRuleDao.allowAppInLockdownEssential(packageName)
    }

    suspend fun setStreamHold(packageName: String, enabled: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setStreamHold(packageName, enabled)
    }

    suspend fun enableStreamHoldForAllLivestreamApps(): Int = withContext(Dispatchers.IO) {
        val allRules = appRuleDao.getAllRulesSnapshot()
        val targets = allRules.filter { rule ->
            val matchesStream = rule.isLivestreamSafe || isKnownLivestreamPackage(rule.packageName, rule.appName)
            matchesStream && (
                !rule.streamHoldEnabled ||
                    !rule.streamDisablePinLockTrigger ||
                    !rule.streamBlockServerCutSignals ||
                    !rule.streamBlockOverlayEnabled
                )
        }
        val now = System.currentTimeMillis()
        targets.forEach { rule ->
            appRuleDao.upsertRule(
                rule.copy(
                    isLivestreamSafe = true,
                    streamHoldEnabled = true,
                    streamDisablePinLockTrigger = true,
                    streamBlockServerCutSignals = true,
                    streamBlockOverlayEnabled = true,
                    blockOverlayTriggers = true,
                    lastUpdatedMs = now
                )
            )
        }
        targets.size
    }

    suspend fun setBlockIpSharing(packageName: String, enabled: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setBlockIpSharing(packageName, enabled)
    }

    suspend fun setBlockLocationSharing(packageName: String, enabled: Boolean) = withContext(Dispatchers.IO) {
        appRuleDao.setBlockLocationSharing(packageName, enabled)
    }

    suspend fun applyRulesToAllBypassed() = withContext(Dispatchers.IO) {
        appRuleDao.applyRulesToAllBypassed(context.packageName)
    }

    suspend fun recordDiscoveredHit(hit: com.example.vpn.DiscoveryHit) = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val existing = discoveredTrackerDao.findExisting(hit.packageName, hit.hostOrIp, hit.category.name)
        if (existing != null) {
            discoveredTrackerDao.bumpHit(existing.id, 1, now, hit.modeSeen)
        } else {
            discoveredTrackerDao.upsert(
                DiscoveredTrackerEntity(
                    packageName = hit.packageName,
                    appName = hit.appName,
                    hostOrIp = hit.hostOrIp,
                    category = hit.category.name,
                    modeSeen = hit.modeSeen,
                    reason = hit.reason,
                    hitCount = 1,
                    firstSeenMs = now,
                    lastSeenMs = now,
                    status = "PENDING"
                )
            )
            discoveredTrackerDao.pruneOld()
        }
    }

    suspend fun recordModificationFindings(findings: List<DiscoveredTrackerEntity>) = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        findings.forEach { item ->
            val existing = discoveredTrackerDao.findExisting(item.packageName, item.hostOrIp, item.category)
            if (existing != null) {
                discoveredTrackerDao.bumpHit(existing.id, 1, now, item.modeSeen)
            } else {
                discoveredTrackerDao.upsert(item)
            }
        }
        discoveredTrackerDao.pruneOld()
    }

    suspend fun blockDiscoveredForApp(item: DiscoveredTrackerEntity) = withContext(Dispatchers.IO) {
        if (item.hostOrIp.startsWith("rule:apply_rules_off")) {
            appRuleDao.setApplyRules(item.packageName, true)
        } else if (!item.hostOrIp.startsWith("perm:")) {
            val cleanHost = item.hostOrIp.substringBefore(':')
            val port = item.hostOrIp.substringAfter(':', "").toIntOrNull() ?: 0
            upsertEndpointRule(item.packageName, cleanHost, port, EndpointAction.BLOCK)
        }
        discoveredTrackerDao.updateStatus(item.id, "BLOCKED_APP")
    }

    suspend fun blockDiscoveredGlobally(item: DiscoveredTrackerEntity) = withContext(Dispatchers.IO) {
        if (!item.hostOrIp.startsWith("rule:") && !item.hostOrIp.startsWith("perm:")) {
            val cleanHost = item.hostOrIp.substringBefore(':')
            val cat = when (item.category) {
                "AD" -> BlocklistCategory.ADS
                "LIVESTREAM_TELEMETRY", "PUSH_CONTROL" -> BlocklistCategory.TELEMETRY
                else -> BlocklistCategory.TRACKERS
            }
            upsertDnsRule(cleanHost, cat, isAllowException = false)
            discoveredTrackerDao.markHostBlockedGlobally(item.hostOrIp)
        } else {
            discoveredTrackerDao.updateStatus(item.id, "BLOCKED_GLOBAL")
        }
    }

    suspend fun trustDiscoveredItem(item: DiscoveredTrackerEntity) = withContext(Dispatchers.IO) {
        discoveredTrackerDao.updateStatus(item.id, "TRUSTED")
    }

    suspend fun clearDiscoveredTrackers() = withContext(Dispatchers.IO) {
        discoveredTrackerDao.clearAll()
    }

    suspend fun setPushControls(packageName: String, fg: Boolean, bg: Boolean, inApp: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setPushControls(packageName, fg, bg, inApp)
        }

    suspend fun setBlockOverlayTriggers(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockOverlayTriggers(packageName, enabled)
        }

    suspend fun setStreamMediaOnlyMode(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setStreamMediaOnlyMode(packageName, enabled)
        }

    suspend fun setDataDirectionBlock(packageName: String, blockIn: Boolean, blockOut: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setDataDirectionBlock(packageName, blockIn, blockOut)
        }

    suspend fun setNoLogPolicy(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setNoLogPolicy(packageName, enabled)
            if (enabled) connectionLogDao.clearLogsForApp(packageName)
        }

    suspend fun setNoLogPolicyForAll(enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setNoLogPolicyForAll(enabled, context.packageName)
            if (enabled) connectionLogDao.clearLogs()
        }

    suspend fun setBlockLogSharing(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockLogSharing(packageName, enabled)
        }

    suspend fun setBlockLogSharingForAll(enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockLogSharingForAll(enabled, context.packageName)
        }

    suspend fun setStreamDefenseControls(
        packageName: String,
        disablePin: Boolean,
        blockCut: Boolean,
        blockOverlay: Boolean
    ) = withContext(Dispatchers.IO) {
        appRuleDao.setStreamDefenseControls(packageName, disablePin, blockCut, blockOverlay)
    }

    suspend fun setBlockShortConnections(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockShortConnections(packageName, enabled)
        }

    suspend fun setBlockWriteSettings(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockWriteSettings(packageName, enabled)
        }

    suspend fun setBlockOtherAppAccess(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockOtherAppAccess(packageName, enabled)
        }

    suspend fun setBlockAdsPerApp(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockAdsPerApp(packageName, enabled)
        }

    suspend fun setBlockDirectRawIp(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockDirectRawIp(packageName, enabled)
        }

    suspend fun setBlockBlurScreenOverlay(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockBlurScreenOverlay(packageName, enabled)
        }

    suspend fun setBlockGooglePlayServices(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockGooglePlayServices(packageName, enabled)
        }

    suspend fun setBlockOtherVpnAccess(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockOtherVpnAccess(packageName, enabled, context.packageName)
        }

    suspend fun setBlockOtherVpnForAll(enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockOtherVpnForAll(enabled, context.packageName)
        }

    suspend fun setBlockCleartextHttpPerApp(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockCleartextHttpPerApp(packageName, enabled)
        }

    suspend fun setBlockQuicPerApp(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockQuicPerApp(packageName, enabled)
        }

    suspend fun setRouteThroughVpn(packageName: String, routeVpn: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setRouteThroughVpn(packageName, routeVpn)
        }

    suspend fun setPerAppKillSwitch(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setPerAppKillSwitch(packageName, enabled)
        }

    suspend fun setRouteThroughVpnForAll(routeVpn: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setRouteThroughVpnForAll(routeVpn, context.packageName)
        }

    suspend fun setPerAppKillSwitchForAll(enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setPerAppKillSwitchForAll(enabled, context.packageName)
        }

    suspend fun setBlockTelemetryFingerprinting(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockTelemetryFingerprinting(packageName, enabled)
        }

    suspend fun setBlockAutoUpdateEndpoints(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockAutoUpdateEndpoints(packageName, enabled)
        }

    suspend fun setBlockWebRtcStunTurn(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockWebRtcStunTurn(packageName, enabled)
        }

    suspend fun setBlockSmtpMailRelay(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockSmtpMailRelay(packageName, enabled)
        }

    suspend fun setBlockRemoteDesktopP2p(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockRemoteDesktopP2p(packageName, enabled)
        }

    suspend fun setBlockCloudStorageExfil(packageName: String, enabled: Boolean) =
        withContext(Dispatchers.IO) {
            appRuleDao.setBlockCloudStorageExfil(packageName, enabled)
        }

    suspend fun sealAllPendingSinkholes(items: List<DiscoveredTrackerEntity>): Int =
        withContext(Dispatchers.IO) {
            var sealed = 0
            for (item in items) {
                if (item.status == "PENDING" && !item.hostOrIp.startsWith("rule:") && !item.hostOrIp.startsWith("perm:")) {
                    val cleanHost = item.hostOrIp.substringBefore(':')
                    if (cleanHost.isNotBlank()) {
                        val cat = when (item.category) {
                            "AD" -> BlocklistCategory.ADS
                            "LIVESTREAM_TELEMETRY", "PUSH_CONTROL" -> BlocklistCategory.TELEMETRY
                            else -> BlocklistCategory.TRACKERS
                        }
                        upsertDnsRule(cleanHost, cat, isAllowException = false)
                        discoveredTrackerDao.markHostBlockedGlobally(item.hostOrIp)
                        sealed++
                    }
                }
            }
            sealed
        }

    suspend fun cutOffAllPermissionsForSingleApp(
        profile: com.example.data.model.AppPermissionProfile,
        lockFullInternet: Boolean = false
    ) = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val policies = profile.entries
            .filter { it.isDangerousOrSpecial || (lockFullInternet && it.permissionName == Manifest.permission.INTERNET) }
            .map { entry ->
                AppPermissionPolicyEntity(
                    packageName = profile.packageName,
                    permissionName = entry.permissionName,
                    userAllowed = false,
                    enforcedNetworkCut = true,
                    updatedAtMs = now
                )
            }
        if (policies.isNotEmpty()) {
            appPermissionPolicyDao.upsertAll(policies)
        }
        val existingRule = appRuleDao.getRule(profile.packageName) ?: return@withContext
        appRuleDao.upsertRule(
            if (lockFullInternet) {
                existingRule.copy(
                    allowWifi = false,
                    allowSim1 = false,
                    allowSim2 = false,
                    allowOtherNetwork = false,
                    allowForeground = false,
                    allowBackground = false,
                    allowScreenOff = false,
                    allowLanNearby = false,
                    blockBackgroundTrackers = true,
                    applyRules = true,
                    isCustomConfigured = true,
                    lastUpdatedMs = now
                )
            } else {
                existingRule.copy(
                    allowBackground = false,
                    allowScreenOff = false,
                    allowLanNearby = false,
                    blockBackgroundTrackers = true,
                    applyRules = true,
                    isCustomConfigured = true,
                    lastUpdatedMs = now
                )
            }
        )
    }

    suspend fun cutOffAllPermissionsBulk(
        profiles: List<com.example.data.model.AppPermissionProfile>,
        lockFullInternet: Boolean = false
    ): Int = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val policies = ArrayList<AppPermissionPolicyEntity>()
        val existingRulesMap = appRuleDao.getAllRulesSnapshot().associateBy { it.packageName }
        val updatedRules = ArrayList<AppRuleEntity>()
        var affectedApps = 0

        for (profile in profiles) {
            if (profile.isCriticalCoreOs) continue
            val targets = profile.entries.filter {
                it.isDangerousOrSpecial || (lockFullInternet && it.permissionName == Manifest.permission.INTERNET)
            }
            if (targets.isEmpty() && !lockFullInternet) continue
            affectedApps++
            targets.forEach { entry ->
                policies.add(
                    AppPermissionPolicyEntity(
                        packageName = profile.packageName,
                        permissionName = entry.permissionName,
                        userAllowed = false,
                        enforcedNetworkCut = true,
                        updatedAtMs = now
                    )
                )
            }
            val rule = existingRulesMap[profile.packageName] ?: continue
            updatedRules.add(
                if (lockFullInternet) {
                    rule.copy(
                        allowWifi = false,
                        allowSim1 = false,
                        allowSim2 = false,
                        allowOtherNetwork = false,
                        allowForeground = false,
                        allowBackground = false,
                        allowScreenOff = false,
                        allowLanNearby = false,
                        blockBackgroundTrackers = true,
                        applyRules = true,
                        isCustomConfigured = true,
                        lastUpdatedMs = now
                    )
                } else {
                    rule.copy(
                        allowBackground = false,
                        allowScreenOff = false,
                        allowLanNearby = false,
                        blockBackgroundTrackers = true,
                        applyRules = true,
                        isCustomConfigured = true,
                        lastUpdatedMs = now
                    )
                }
            )
        }
        policies.chunked(500).forEach { appPermissionPolicyDao.upsertAll(it) }
        if (updatedRules.isNotEmpty()) {
            appRuleDao.upsertRules(updatedRules)
        }
        affectedApps
    }

    suspend fun cutOffPermissionsWithPreset(
        profiles: List<com.example.data.model.AppPermissionProfile>,
        preset: com.example.data.model.PermissionBulkPreset
    ): Int = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val policies = ArrayList<AppPermissionPolicyEntity>()
        val existingRulesMap = appRuleDao.getAllRulesSnapshot().associateBy { it.packageName }
        val updatedRules = ArrayList<AppRuleEntity>()
        var affectedApps = 0

        for (profile in profiles) {
            if (profile.isCriticalCoreOs) continue
            val targets = when (preset) {
                com.example.data.model.PermissionBulkPreset.ALL_SENSITIVE ->
                    profile.entries.filter { it.isDangerousOrSpecial }
                com.example.data.model.PermissionBulkPreset.TRACKERS_LOC_OVERLAY ->
                    profile.entries.filter {
                        it.domain == com.example.data.model.PermissionDomain.LOCATION ||
                            it.domain == com.example.data.model.PermissionDomain.SENSORS_NEARBY ||
                            it.permissionName == Manifest.permission.SYSTEM_ALERT_WINDOW
                    }
                com.example.data.model.PermissionBulkPreset.PUSH_AND_BG ->
                    profile.entries.filter { it.permissionName == "android.permission.POST_NOTIFICATIONS" }
                com.example.data.model.PermissionBulkPreset.FULL_LOCKDOWN ->
                    profile.entries.filter { it.isDangerousOrSpecial || it.permissionName == Manifest.permission.INTERNET }
            }
            if (targets.isEmpty() && preset != com.example.data.model.PermissionBulkPreset.FULL_LOCKDOWN &&
                preset != com.example.data.model.PermissionBulkPreset.PUSH_AND_BG
            ) continue
            affectedApps++
            targets.forEach { entry ->
                policies.add(
                    AppPermissionPolicyEntity(
                        packageName = profile.packageName,
                        permissionName = entry.permissionName,
                        userAllowed = false,
                        enforcedNetworkCut = true,
                        updatedAtMs = now
                    )
                )
            }
            val rule = existingRulesMap[profile.packageName] ?: continue
            val nextRule = when (preset) {
                com.example.data.model.PermissionBulkPreset.ALL_SENSITIVE -> rule.copy(
                    allowBackground = false,
                    allowScreenOff = false,
                    allowLanNearby = false,
                    blockBackgroundTrackers = true,
                    applyRules = true,
                    isCustomConfigured = true,
                    lastUpdatedMs = now
                )
                com.example.data.model.PermissionBulkPreset.TRACKERS_LOC_OVERLAY -> rule.copy(
                    blockLocationSharing = true,
                    blockIpSharing = true,
                    allowLanNearby = false,
                    blockOverlayTriggers = true,
                    blockBackgroundTrackers = true,
                    applyRules = true,
                    isCustomConfigured = true,
                    lastUpdatedMs = now
                )
                com.example.data.model.PermissionBulkPreset.PUSH_AND_BG -> rule.copy(
                    allowBackground = false,
                    allowScreenOff = false,
                    blockPushForeground = true,
                    blockPushBackground = true,
                    blockPushInApp = true,
                    blockOverlayTriggers = true,
                    blockBackgroundTrackers = true,
                    applyRules = true,
                    isCustomConfigured = true,
                    lastUpdatedMs = now
                )
                com.example.data.model.PermissionBulkPreset.FULL_LOCKDOWN -> rule.copy(
                    allowWifi = false,
                    allowSim1 = false,
                    allowSim2 = false,
                    allowOtherNetwork = false,
                    allowForeground = false,
                    allowBackground = false,
                    allowScreenOff = false,
                    allowLanNearby = false,
                    blockPushForeground = true,
                    blockPushBackground = true,
                    blockPushInApp = true,
                    blockOverlayTriggers = true,
                    blockBackgroundTrackers = true,
                    applyRules = true,
                    isCustomConfigured = true,
                    lastUpdatedMs = now
                )
            }
            updatedRules.add(nextRule)
        }
        policies.chunked(500).forEach { appPermissionPolicyDao.upsertAll(it) }
        if (updatedRules.isNotEmpty()) {
            appRuleDao.upsertRules(updatedRules)
        }
        affectedApps
    }

    suspend fun restorePermissionPolicies(packageName: String? = null) = withContext(Dispatchers.IO) {
        if (packageName == null) {
            appPermissionPolicyDao.clearAll()
        } else {
            appPermissionPolicyDao.deleteForPackage(packageName)
        }
    }

    // Encrypted Password Manager & Secure Notepad
    suspend fun saveVaultCredential(
        id: Long = 0L,
        serviceName: String,
        username: String,
        rawPassword: String,
        websiteOrApp: String = "",
        rawNotes: String = "",
        category: String = "General",
        isPinned: Boolean = false
    ): Long = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val strength = VaultCrypto.evaluatePasswordStrength(rawPassword)
        val existingCreated = if (id > 0L) {
            vaultCredentialDao.getAllSnapshot().firstOrNull { it.id == id }?.createdAtMs ?: now
        } else now
        vaultCredentialDao.upsert(
            VaultCredentialEntity(
                id = id,
                serviceName = serviceName.trim(),
                username = username.trim(),
                encryptedPassword = VaultCrypto.encrypt(rawPassword),
                websiteOrApp = websiteOrApp.trim(),
                encryptedNotes = if (rawNotes.isBlank()) "" else VaultCrypto.encrypt(rawNotes.trim()),
                category = category.ifBlank { "General" },
                strengthScore = strength,
                isPinned = isPinned,
                createdAtMs = existingCreated,
                updatedAtMs = now
            )
        )
    }

    suspend fun deleteVaultCredential(id: Long) = withContext(Dispatchers.IO) {
        vaultCredentialDao.deleteById(id)
    }

    suspend fun togglePinVaultCredential(entry: VaultCredentialEntity) = withContext(Dispatchers.IO) {
        vaultCredentialDao.upsert(entry.copy(isPinned = !entry.isPinned, updatedAtMs = System.currentTimeMillis()))
    }

    suspend fun saveSecureNote(
        id: Long = 0L,
        title: String,
        rawBody: String,
        category: String = "Private",
        isPinned: Boolean = false
    ): Long = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val existingCreated = if (id > 0L) {
            secureNoteDao.getAllSnapshot().firstOrNull { it.id == id }?.createdAtMs ?: now
        } else now
        secureNoteDao.upsert(
            SecureNoteEntity(
                id = id,
                title = title.trim(),
                encryptedBody = VaultCrypto.encrypt(rawBody),
                category = category.ifBlank { "Private" },
                isPinned = isPinned,
                createdAtMs = existingCreated,
                updatedAtMs = now
            )
        )
    }

    suspend fun deleteSecureNote(id: Long) = withContext(Dispatchers.IO) {
        secureNoteDao.deleteById(id)
    }

    suspend fun togglePinSecureNote(note: SecureNoteEntity) = withContext(Dispatchers.IO) {
        secureNoteDao.upsert(note.copy(isPinned = !note.isPinned, updatedAtMs = System.currentTimeMillis()))
    }

    suspend fun applyTacticalProfile(profile: TacticalProfile) = withContext(Dispatchers.IO) {
        when (profile) {
            TacticalProfile.BALANCED -> {
                preferences.update {
                    it.copy(
                        activeProfile = profile,
                        posture = FirewallPosture.SMART_ALLOWLIST,
                        engineMode = EngineMode.HYBRID_TUN,
                        isLockdownMode = false,
                        dohEnabled = true,
                        blockBackgroundTrackersGlobal = true,
                        blockForegroundTrackersGlobal = false,
                        blockNearbyLanGlobal = true,
                        blockMdns = true,
                        blockSsdpUpnp = true,
                        blockNetbiosLlmnr = true,
                        blockPrivateLanSubnets = false,
                        blockPlaintextHttp = false,
                        blockDnsBypassPorts = true,
                        blockDangerousPorts = true,
                        blockQuicUdp443 = true,
                        blockDohCanaryAndResolvers = true,
                        blockStunWebRtcLeaks = true,
                        blockCloudC2Abuse = true,
                        blockHomographPhishingDns = true,
                        adBlockerGlobalEnabled = true,
                        quarantineNewInstalledApps = false,
                        portScanDetectionEnabled = true,
                        ddosProtectionEnabled = true,
                        ddosPpsThreshold = 180,
                        nightScheduleEnabled = false
                    )
                }
            }
            TacticalProfile.AD_FREE_PRIVACY -> {
                preferences.update {
                    it.copy(
                        activeProfile = profile,
                        posture = FirewallPosture.SMART_ALLOWLIST,
                        engineMode = EngineMode.HYBRID_TUN,
                        isLockdownMode = false,
                        dohEnabled = true,
                        dohProvider = DohProvider.ADGUARD,
                        adBlockerGlobalEnabled = true,
                        categoryAdsEnabled = true,
                        categoryTrackersEnabled = true,
                        categoryTelemetryEnabled = true,
                        blockBackgroundTrackersGlobal = true,
                        blockForegroundTrackersGlobal = true,
                        blockQuicUdp443 = true,
                        blockDohCanaryAndResolvers = true,
                        blockHomographPhishingDns = true
                    )
                }
            }
            TacticalProfile.PUBLIC_WIFI_FORTRESS -> {
                preferences.update {
                    it.copy(
                        activeProfile = profile,
                        posture = FirewallPosture.INTERACTIVE_ALERT,
                        engineMode = EngineMode.HYBRID_TUN,
                        isLockdownMode = false,
                        dohEnabled = true,
                        ipv6LeakProtection = true,
                        blockBackgroundTrackersGlobal = true,
                        blockForegroundTrackersGlobal = true,
                        blockNearbyLanGlobal = true,
                        blockMdns = true,
                        blockSsdpUpnp = true,
                        blockNetbiosLlmnr = true,
                        blockCastDiscovery = true,
                        blockPrivateLanSubnets = true,
                        blockPlaintextHttp = true,
                        blockDnsBypassPorts = true,
                        blockDangerousPorts = true,
                        blockQuicUdp443 = true,
                        blockDohCanaryAndResolvers = true,
                        blockStunWebRtcLeaks = true,
                        blockCloudC2Abuse = true,
                        wifiEvilTwinMonitorEnabled = true,
                        ddosProtectionEnabled = true,
                        ddosPpsThreshold = 100
                    )
                }
            }
            TacticalProfile.DUAL_SIM_SAVER -> {
                preferences.update {
                    it.copy(
                        activeProfile = profile,
                        posture = FirewallPosture.SMART_ALLOWLIST,
                        engineMode = EngineMode.SINKHOLE_FAST,
                        isLockdownMode = false,
                        blockBackgroundTrackersGlobal = true,
                        nightScheduleEnabled = true,
                        nightStartHour = 23,
                        nightEndHour = 7
                    )
                }
                appRuleDao.enforceForegroundOnlyForUserApps()
            }
            TacticalProfile.PARANOID_ZERO_TRUST -> {
                preferences.update {
                    it.copy(
                        activeProfile = profile,
                        posture = FirewallPosture.ZERO_TRUST,
                        engineMode = EngineMode.HYBRID_TUN,
                        dohEnabled = true,
                        ipv6LeakProtection = true,
                        vpnStrictZeroLogMode = true,
                        noLogGlobalPolicy = true,
                        blockLogSharingGlobal = true,
                        blockBackgroundTrackersGlobal = true,
                        blockForegroundTrackersGlobal = true,
                        autoBlockBgTrackersWithStrictMode = true,
                        blockNearbyLanGlobal = true,
                        blockMdns = true,
                        blockSsdpUpnp = true,
                        blockNetbiosLlmnr = true,
                        blockCastDiscovery = true,
                        blockPrivateLanSubnets = true,
                        blockPlaintextHttp = true,
                        blockDnsBypassPorts = true,
                        blockDangerousPorts = true,
                        blockQuicUdp443 = true,
                        blockDohCanaryAndResolvers = true,
                        blockStunWebRtcLeaks = true,
                        blockCloudC2Abuse = true,
                        blockHomographPhishingDns = true,
                        blockIpSharingGlobal = true,
                        blockLocationEndpointsGlobal = true,
                        blockOverlaySignalingGlobal = true,
                        antiTapjackingEnabled = true,
                        antiKeyloggerEnabled = true,
                        livestreamAntiCutEnabled = true,
                        streamHoldPreserveMediaOnKillSwitch = true,
                        streamBlockPushAndTelemetry = true,
                        preventAutoDisconnect = true,
                        autoReconnectOnRevoke = true,
                        backgroundDiscoveryScanEnabled = true,
                        quarantineNewInstalledApps = true,
                        ddosProtectionEnabled = true,
                        ddosPpsThreshold = 180,
                        portScanDetectionEnabled = true,
                        nightScheduleEnabled = true
                    )
                }
                // Intentionally do NOT call blockAllSystemApps() — killing core system networking breaks all apps!
                // Also preserve user-configured permissions & rules; only arm Stream Hold on livestream apps.
                enableStreamHoldForAllLivestreamApps()
            }
        }
    }

    /**
     * Executes a real encrypted DNS-over-HTTPS probe against the configured upstream
     * and validates the local tracker sinkhole ruleset.
     */
    suspend fun runDnsSelfTest(): DnsSelfTestResult = withContext(Dispatchers.IO) {
        val prefs = preferences.getSnapshot()
        val dohUrl = if (prefs.dohProvider == DohProvider.CUSTOM) {
            prefs.customDohUrl.ifBlank { DohProvider.CLOUDFLARE.url }
        } else {
            prefs.dohProvider.url
        }

        // Standard minimal RFC 1035 DNS query for "example.com" (Type A, Class IN)
        val exampleQuery = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
            'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00, 0x00, 0x01, 0x00, 0x01
        )

        val startMs = System.currentTimeMillis()
        val dohOk = runCatching {
            val req = Request.Builder()
                .url(dohUrl)
                .header("Accept", "application/dns-message")
                .post(exampleQuery.toRequestBody("application/dns-message".toMediaType()))
                .build()
            selfTestHttpClient.newCall(req).execute().use { resp ->
                resp.isSuccessful && (resp.body?.bytes()?.size ?: 0) >= 12
            }
        }.getOrDefault(false)
        val latency = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)

        val blocklist = dnsBlocklistDao.getEnabledSnapshot()
        val sinkholeHasTracker = blocklist.any {
            !it.isAllowException && it.domain.equals("analytics.google.com", ignoreCase = true)
        } && (prefs.blockBackgroundTrackersGlobal || prefs.blockForegroundTrackersGlobal)

        val summary = buildString {
            append(if (dohOk) "DoH OK (${latency}ms)" else "DoH unreachable (offline/blocked)")
            append(" · ")
            append(if (sinkholeHasTracker) "Tracker Sinkhole VERIFIED" else "Tracker Sinkhole disabled")
        }

        DnsSelfTestResult(
            testedAtMs = System.currentTimeMillis(),
            dohReachable = dohOk,
            dohLatencyMs = latency,
            trackerSinkholeWorking = sinkholeHasTracker,
            providerName = prefs.dohProvider.displayName,
            summary = summary
        )
    }

    suspend fun getAllRulesSnapshot(): List<AppRuleEntity> = appRuleDao.getAllRulesSnapshot()
    suspend fun getRule(packageName: String): AppRuleEntity? = appRuleDao.getRule(packageName)
    suspend fun getAllEndpointsSnapshot(): List<EndpointRuleEntity> = endpointRuleDao.getAllSnapshot()
    suspend fun getEnabledBlocklistSnapshot(): List<DnsBlocklistEntity> = dnsBlocklistDao.getEnabledSnapshot()

    suspend fun upsertAppRule(rule: AppRuleEntity) {
        val prefs = preferences.getSnapshot()
        val autoBgTracker = if (prefs.autoBlockBgTrackersWithStrictMode &&
            (!rule.allowBackground || !rule.allowScreenOff || rule.isAnyNetworkBlocked)
        ) {
            true
        } else {
            rule.blockBackgroundTrackers
        }
        appRuleDao.upsertRule(
            rule.copy(
                blockBackgroundTrackers = autoBgTracker,
                isCustomConfigured = true,
                lastUpdatedMs = System.currentTimeMillis()
            )
        )
    }

    suspend fun upsertAppRulesBatch(rules: List<AppRuleEntity>) = withContext(Dispatchers.IO) {
        if (rules.isNotEmpty()) {
            appRuleDao.upsertRules(rules)
        }
    }

    suspend fun quickSetAppAllow(packageName: String, allow: Boolean) {
        val current = appRuleDao.getRule(packageName) ?: return
        val prefs = preferences.getSnapshot()
        appRuleDao.upsertRule(
            current.copy(
                applyRules = true,
                allowWifi = allow,
                allowSim1 = allow,
                allowSim2 = allow,
                allowOtherNetwork = allow,
                allowRoaming = if (allow) current.allowRoaming else false,
                allow2G = allow,
                allow3G = allow,
                allow4G = allow,
                allow5G = allow,
                allowForeground = allow,
                allowBackground = allow,
                allowScreenOff = allow,
                allowLanNearby = if (allow) !prefs.blockNearbyLanGlobal else false,
                bypassLockdown = if (allow) current.bypassLockdown else false,
                blockBackgroundTrackers = if (!allow && prefs.autoBlockBgTrackersWithStrictMode) true else current.blockBackgroundTrackers,
                isCustomConfigured = true,
                lastUpdatedMs = System.currentTimeMillis()
            )
        )
    }

    suspend fun bulkBlockSystemApps() = withContext(Dispatchers.IO) {
        appRuleDao.blockAllSystemApps()
        if (preferences.getSnapshot().autoBlockBgTrackersWithStrictMode) {
            appRuleDao.syncBgTrackersForBlockedApps(context.packageName)
        }
    }
    suspend fun bulkForegroundOnlyUserApps() = appRuleDao.enforceForegroundOnlyForUserApps()
    suspend fun bulkResetAllAllow() = appRuleDao.resetAllToAllow()

    suspend fun setLockdownBypass(packageName: String, allowInLockdown: Boolean) {
        appRuleDao.setLockdownBypass(packageName, allowInLockdown)
    }

    suspend fun clearAllLockdownWhitelist() = appRuleDao.clearAllLockdownWhitelist()

    suspend fun setApplyRules(packageName: String, apply: Boolean) {
        appRuleDao.setApplyRules(packageName, apply)
    }

    suspend fun resetSingleAppRules(packageName: String) {
        val current = appRuleDao.getRule(packageName) ?: return
        appRuleDao.upsertRule(
            current.copy(
                allowWifi = true,
                allowSim1 = true,
                allowSim2 = true,
                allowOtherNetwork = true,
                allowRoaming = false,
                allow2G = true,
                allow3G = true,
                allow4G = true,
                allow5G = true,
                allowForeground = true,
                allowBackground = true,
                allowScreenOff = true,
                blockForegroundTrackers = false,
                blockBackgroundTrackers = true,
                allowLanNearby = true,
                applyRules = true,
                bypassLockdown = false,
                lockdownAllowForeground = true,
                lockdownAllowBackground = false,
                allowAdsOverride = false,
                isCustomConfigured = false,
                lastUpdatedMs = System.currentTimeMillis()
            )
        )
    }

    suspend fun upsertEndpointRule(
        packageName: String,
        hostOrIp: String,
        port: Int = 0,
        action: EndpointAction
    ) {
        val normalizedHost = hostOrIp.trim().lowercase()
        if (normalizedHost.isEmpty()) return
        endpointRuleDao.deleteMatching(packageName, normalizedHost, port)
        endpointRuleDao.upsertEndpoint(
            EndpointRuleEntity(
                packageName = packageName,
                hostOrIp = normalizedHost,
                port = port,
                action = action.name
            )
        )
    }

    suspend fun deleteEndpointRule(id: Long) = endpointRuleDao.deleteEndpoint(id)

    suspend fun recordConnectionLog(log: ConnectionLogEntity) {
        recordConnectionLogsBatch(listOf(log))
    }

    suspend fun recordConnectionLogsBatch(logs: List<ConnectionLogEntity>) = withContext(Dispatchers.IO) {
        if (logs.isEmpty()) return@withContext
        connectionLogDao.insertLogs(logs)
        val now = System.currentTimeMillis()
        val blockedByPkg = HashMap<String, Int>()
        for (log in logs) {
            if (log.decision != com.example.data.model.PacketDecision.ALLOWED.name) {
                blockedByPkg[log.packageName] = (blockedByPkg[log.packageName] ?: 0) + 1
            }
        }
        for ((pkg, delta) in blockedByPkg) {
            appRuleDao.incrementBlockedHitsBy(pkg, delta, now)
        }
        if (logsSinceLastPrune.addAndGet(logs.size) >= 100) {
            logsSinceLastPrune.set(0)
            connectionLogDao.pruneOldLogs()
        }
    }

    suspend fun updateReverseHostForIp(destIp: String, reverseHost: String) {
        connectionLogDao.updateReverseHostForIp(destIp, reverseHost)
    }

    suspend fun clearLogsForApp(packageName: String) = connectionLogDao.clearLogsForApp(packageName)

    suspend fun clearConnectionLogs() = connectionLogDao.clearLogs()

    /**
     * Performs a live Forward DNS (A/AAAA) AND Reverse DNS (PTR) re-resolution for any
     * domain or IP observed in an app's connection log, updating stored PTR hostnames in Room.
     */
    suspend fun reResolveHostOrIp(domain: String, destIp: String): HostResolutionReport = withContext(Dispatchers.IO) {
        val query = domain.ifBlank { destIp }.trim().lowercase()
        val startMs = System.currentTimeMillis()

        val allIps = if (domain.isNotBlank()) {
            runCatching {
                InetAddress.getAllByName(domain).mapNotNull { it.hostAddress }.distinct()
            }.getOrElse { emptyList() }
        } else {
            listOfNotNull(destIp.takeIf { it.isNotBlank() })
        }
        val ipv4s = allIps.filter { !it.contains(":") }
        val ipv6s = allIps.filter { it.contains(":") }

        val ipForPtr = destIp.ifBlank { ipv4s.firstOrNull() ?: ipv6s.firstOrNull().orEmpty() }
        val ptrHost = if (ipForPtr.isNotBlank()) {
            runCatching {
                val host = InetAddress.getByName(ipForPtr).canonicalHostName
                if (host.isNotBlank() && host != ipForPtr) host.lowercase() else ""
            }.getOrDefault("")
        } else ""

        if (ptrHost.isNotBlank() && ipForPtr.isNotBlank()) {
            connectionLogDao.updateReverseHostForIp(ipForPtr, ptrHost, "PTR Re-Resolved")
        }

        val latency = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)
        val summary = buildString {
            append("IPv4: ")
            append(if (ipv4s.isNotEmpty()) ipv4s.take(2).joinToString(", ") else "none")
            if (ipv6s.isNotEmpty()) {
                append(" · IPv6: ${ipv6s.first()}")
            }
            append(" · ")
            append(if (ptrHost.isNotBlank()) "rDNS: $ptrHost" else "No PTR")
        }

        HostResolutionReport(
            query = query,
            resolvedIpv4s = ipv4s,
            resolvedIpv6s = ipv6s,
            reversePtrHost = ptrHost,
            latencyMs = latency,
            summary = summary
        )
    }

    suspend fun recordThreat(event: ThreatEventEntity) = threatEventDao.insertThreat(event)
    suspend fun acknowledgeThreat(id: Long) = threatEventDao.acknowledgeThreat(id)
    suspend fun acknowledgeAllThreats() = threatEventDao.acknowledgeAll()
    suspend fun clearThreats() = threatEventDao.clearThreats()

    suspend fun upsertDnsRule(
        domain: String,
        category: BlocklistCategory = BlocklistCategory.CUSTOM,
        isAllowException: Boolean = false
    ) {
        val cleaned = domain.trim().lowercase()
            .removePrefix("https://")
            .removePrefix("http://")
        // Preserve both IPv4 (/0..32) and IPv6 (/0..128) CIDR suffixes while stripping URL paths like example.com/ads
        val isCidr = com.example.vpn.PacketInspector.isValidIpCidr(cleaned)
        val normalized = if (isCidr) cleaned else cleaned.substringBefore("/")
        if (normalized.isBlank()) return
        dnsBlocklistDao.upsert(
            DnsBlocklistEntity(
                domain = normalized,
                category = category.name,
                isEnabled = true,
                isUserCustom = true,
                isAllowException = isAllowException
            )
        )
    }

    suspend fun toggleDnsRule(entry: DnsBlocklistEntity, enabled: Boolean) {
        dnsBlocklistDao.upsert(entry.copy(isEnabled = enabled))
    }

    suspend fun deleteDnsRule(domain: String) = dnsBlocklistDao.deleteDomain(domain)

    suspend fun exportBackupJson(uri: Uri): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val prefs = preferences.getSnapshot()
            val rules = appRuleDao.getAllRulesSnapshot()
            val endpoints = endpointRuleDao.getAllSnapshot()
            val dnsRules = dnsBlocklistDao.getEnabledSnapshot().filter { it.isUserCustom }

            val root = JSONObject().apply {
                put("format", "net_fvp_super_backup_v3")
                put("exportedAtMs", System.currentTimeMillis())
                put("preferences", JSONObject().apply {
                    put("engineMode", prefs.engineMode.name)
                    put("posture", prefs.posture.name)
                    put("activeProfile", prefs.activeProfile.name)
                    put("isLockdownMode", prefs.isLockdownMode)
                    put("autoStartOnBoot", prefs.autoStartOnBoot)
                    put("ipv6LeakProtection", prefs.ipv6LeakProtection)
                    put("captivePortalBypass", prefs.captivePortalBypass)
                    put("lockAllMobileData", prefs.lockAllMobileData)
                    put("lockSim1Global", prefs.lockSim1Global)
                    put("lockSim2Global", prefs.lockSim2Global)
                    put("block2gDowngradeGlobal", prefs.block2gDowngradeGlobal)
                    put("adBlockerGlobalEnabled", prefs.adBlockerGlobalEnabled)
                    put("blockHomographPhishingDns", prefs.blockHomographPhishingDns)
                    put("proxyChainEnabled", prefs.proxyChainEnabled)
                    put("proxyProtocol", prefs.proxyProtocol.name)
                    put("proxyHost", prefs.proxyHost)
                    put("proxyPort", prefs.proxyPort)
                    put("proxyBypassLocalLan", prefs.proxyBypassLocalLan)
                    put("blockBackgroundTrackersGlobal", prefs.blockBackgroundTrackersGlobal)
                    put("blockForegroundTrackersGlobal", prefs.blockForegroundTrackersGlobal)
                    put("blockNearbyLanGlobal", prefs.blockNearbyLanGlobal)
                    put("blockMdns", prefs.blockMdns)
                    put("blockSsdpUpnp", prefs.blockSsdpUpnp)
                    put("blockNetbiosLlmnr", prefs.blockNetbiosLlmnr)
                    put("blockCastDiscovery", prefs.blockCastDiscovery)
                    put("blockPrivateLanSubnets", prefs.blockPrivateLanSubnets)
                    put("blockPlaintextHttp", prefs.blockPlaintextHttp)
                    put("blockDnsBypassPorts", prefs.blockDnsBypassPorts)
                    put("blockDangerousPorts", prefs.blockDangerousPorts)
                    put("blockQuicUdp443", prefs.blockQuicUdp443)
                    put("blockDohCanaryAndResolvers", prefs.blockDohCanaryAndResolvers)
                    put("blockStunWebRtcLeaks", prefs.blockStunWebRtcLeaks)
                    put("blockCloudC2Abuse", prefs.blockCloudC2Abuse)
                    put("antiTapjackingEnabled", prefs.antiTapjackingEnabled)
                    put("screenPrivacyFlagSecure", prefs.screenPrivacyFlagSecure)
                    put("quarantineNewInstalledApps", prefs.quarantineNewInstalledApps)
                    put("nightScheduleEnabled", prefs.nightScheduleEnabled)
                    put("nightStartHour", prefs.nightStartHour)
                    put("nightEndHour", prefs.nightEndHour)
                    put("ddosProtectionEnabled", prefs.ddosProtectionEnabled)
                    put("ddosPpsThreshold", prefs.ddosPpsThreshold)
                    put("portScanDetectionEnabled", prefs.portScanDetectionEnabled)
                    put("wifiEvilTwinMonitorEnabled", prefs.wifiEvilTwinMonitorEnabled)
                    put("dohEnabled", prefs.dohEnabled)
                    put("dohProvider", prefs.dohProvider.name)
                    put("customDohUrl", prefs.customDohUrl)
                    put("categoryTrackersEnabled", prefs.categoryTrackersEnabled)
                    put("categoryTelemetryEnabled", prefs.categoryTelemetryEnabled)
                    put("categoryAdsEnabled", prefs.categoryAdsEnabled)
                    put("categoryMalwareEnabled", prefs.categoryMalwareEnabled)
                    put("categoryCryptoEnabled", prefs.categoryCryptoEnabled)
                    put("appRowLayoutMode", prefs.appRowLayoutMode.name)
                    put("isSimpleUiMode", prefs.isSimpleUiMode)
                    put("isolatedPackages", JSONArray().apply { prefs.isolatedPackages.forEach { put(it) } })
                    put("isolationStripAdsTrackers", prefs.isolationStripAdsTrackers)
                    put("isolationBlockBgAndLan", prefs.isolationBlockBgAndLan)
                    put("isolationBlockCleartextQuicStun", prefs.isolationBlockCleartextQuicStun)
                    put("isolationAirGapOffline", prefs.isolationAirGapOffline)
                    put("isolationWipeClipboardOnSwitch", prefs.isolationWipeClipboardOnSwitch)
                    put("cleanerAutoScanOnOpen", prefs.cleanerAutoScanOnOpen)
                    put("cleanerDailyAutoCheckEnabled", prefs.cleanerDailyAutoCheckEnabled)
                    put("theme", prefs.theme.name)
                    put("dynamicMaterialYou", prefs.dynamicMaterialYou)
                })
                put("appRules", JSONArray().apply {
                    rules.forEach { r ->
                        put(JSONObject().apply {
                            put("packageName", r.packageName)
                            put("allowWifi", r.allowWifi)
                            put("allowSim1", r.allowSim1)
                            put("allowSim2", r.allowSim2)
                            put("allowOtherNetwork", r.allowOtherNetwork)
                            put("allowRoaming", r.allowRoaming)
                            put("allow2G", r.allow2G)
                            put("allow3G", r.allow3G)
                            put("allow4G", r.allow4G)
                            put("allow5G", r.allow5G)
                            put("allowForeground", r.allowForeground)
                            put("allowBackground", r.allowBackground)
                            put("allowScreenOff", r.allowScreenOff)
                            put("blockForegroundTrackers", r.blockForegroundTrackers)
                            put("blockBackgroundTrackers", r.blockBackgroundTrackers)
                            put("allowLanNearby", r.allowLanNearby)
                            put("applyRules", r.applyRules)
                            put("bypassLockdown", r.bypassLockdown)
                            put("lockdownAllowForeground", r.lockdownAllowForeground)
                            put("lockdownAllowBackground", r.lockdownAllowBackground)
                            put("allowAdsOverride", r.allowAdsOverride)
                            put("isAppLocked", r.isAppLocked)
                            put("isCustomConfigured", r.isCustomConfigured)
                        })
                    }
                })
                put("endpointRules", JSONArray().apply {
                    endpoints.forEach { e ->
                        put(JSONObject().apply {
                            put("packageName", e.packageName)
                            put("hostOrIp", e.hostOrIp)
                            put("port", e.port)
                            put("action", e.action)
                        })
                    }
                })
                put("customDnsRules", JSONArray().apply {
                    dnsRules.forEach { d ->
                        put(JSONObject().apply {
                            put("domain", d.domain)
                            put("category", d.category)
                            put("isAllowException", d.isAllowException)
                        })
                    }
                })
            }

            context.contentResolver.openOutputStream(uri)?.use { out ->
                out.write(root.toString(2).toByteArray(Charsets.UTF_8))
            } ?: error("Unable to open destination file")
            rules.size + endpoints.size + dnsRules.size
        }
    }

    suspend fun importBackupJson(uri: Uri): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val content = context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                ?: error("Unable to open backup file")
            val root = JSONObject(content)
            require(root.optString("format").startsWith("net_fvp_super_backup")) {
                "Unsupported backup format"
            }

            val existingRules = appRuleDao.getAllRulesSnapshot().associateBy { it.packageName }
            root.optJSONObject("preferences")?.let { p ->
                val restoredIsolated = p.optJSONArray("isolatedPackages")?.let { arr ->
                    buildSet {
                        for (i in 0 until arr.length()) {
                            val pkg = arr.optString(i).trim()
                            if (pkg.isNotBlank() && pkg in existingRules) add(pkg)
                        }
                    }
                }
                preferences.update { cur ->
                    cur.copy(
                        engineMode = runCatching { EngineMode.valueOf(p.optString("engineMode")) }
                            .getOrDefault(cur.engineMode),
                        posture = runCatching { FirewallPosture.valueOf(p.optString("posture")) }
                            .getOrDefault(cur.posture),
                        activeProfile = runCatching { TacticalProfile.valueOf(p.optString("activeProfile")) }
                            .getOrDefault(cur.activeProfile),
                        isLockdownMode = p.optBoolean("isLockdownMode", cur.isLockdownMode),
                        autoStartOnBoot = p.optBoolean("autoStartOnBoot", cur.autoStartOnBoot),
                        ipv6LeakProtection = p.optBoolean("ipv6LeakProtection", cur.ipv6LeakProtection),
                        captivePortalBypass = p.optBoolean("captivePortalBypass", cur.captivePortalBypass),
                        lockAllMobileData = p.optBoolean("lockAllMobileData", cur.lockAllMobileData),
                        lockSim1Global = p.optBoolean("lockSim1Global", cur.lockSim1Global),
                        lockSim2Global = p.optBoolean("lockSim2Global", cur.lockSim2Global),
                        block2gDowngradeGlobal = p.optBoolean("block2gDowngradeGlobal", cur.block2gDowngradeGlobal),
                        adBlockerGlobalEnabled = p.optBoolean("adBlockerGlobalEnabled", cur.adBlockerGlobalEnabled),
                        blockHomographPhishingDns = p.optBoolean("blockHomographPhishingDns", cur.blockHomographPhishingDns),
                        proxyChainEnabled = p.optBoolean("proxyChainEnabled", cur.proxyChainEnabled),
                        proxyProtocol = runCatching { ProxyProtocol.valueOf(p.optString("proxyProtocol")) }
                            .getOrDefault(cur.proxyProtocol),
                        proxyHost = p.optString("proxyHost", cur.proxyHost),
                        proxyPort = p.optInt("proxyPort", cur.proxyPort).coerceIn(1, 65535),
                        proxyBypassLocalLan = p.optBoolean("proxyBypassLocalLan", cur.proxyBypassLocalLan),
                        blockBackgroundTrackersGlobal = p.optBoolean("blockBackgroundTrackersGlobal", cur.blockBackgroundTrackersGlobal),
                        blockForegroundTrackersGlobal = p.optBoolean("blockForegroundTrackersGlobal", cur.blockForegroundTrackersGlobal),
                        blockNearbyLanGlobal = p.optBoolean("blockNearbyLanGlobal", cur.blockNearbyLanGlobal),
                        blockMdns = p.optBoolean("blockMdns", cur.blockMdns),
                        blockSsdpUpnp = p.optBoolean("blockSsdpUpnp", cur.blockSsdpUpnp),
                        blockNetbiosLlmnr = p.optBoolean("blockNetbiosLlmnr", cur.blockNetbiosLlmnr),
                        blockCastDiscovery = p.optBoolean("blockCastDiscovery", cur.blockCastDiscovery),
                        blockPrivateLanSubnets = p.optBoolean("blockPrivateLanSubnets", cur.blockPrivateLanSubnets),
                        blockPlaintextHttp = p.optBoolean("blockPlaintextHttp", cur.blockPlaintextHttp),
                        blockDnsBypassPorts = p.optBoolean("blockDnsBypassPorts", cur.blockDnsBypassPorts),
                        blockDangerousPorts = p.optBoolean("blockDangerousPorts", cur.blockDangerousPorts),
                        blockQuicUdp443 = p.optBoolean("blockQuicUdp443", cur.blockQuicUdp443),
                        blockDohCanaryAndResolvers = p.optBoolean("blockDohCanaryAndResolvers", cur.blockDohCanaryAndResolvers),
                        blockStunWebRtcLeaks = p.optBoolean("blockStunWebRtcLeaks", cur.blockStunWebRtcLeaks),
                        blockCloudC2Abuse = p.optBoolean("blockCloudC2Abuse", cur.blockCloudC2Abuse),
                        antiTapjackingEnabled = p.optBoolean("antiTapjackingEnabled", cur.antiTapjackingEnabled),
                        screenPrivacyFlagSecure = p.optBoolean("screenPrivacyFlagSecure", cur.screenPrivacyFlagSecure),
                        quarantineNewInstalledApps = p.optBoolean("quarantineNewInstalledApps", cur.quarantineNewInstalledApps),
                        nightScheduleEnabled = p.optBoolean("nightScheduleEnabled", cur.nightScheduleEnabled),
                        nightStartHour = p.optInt("nightStartHour", cur.nightStartHour),
                        nightEndHour = p.optInt("nightEndHour", cur.nightEndHour),
                        ddosProtectionEnabled = p.optBoolean("ddosProtectionEnabled", cur.ddosProtectionEnabled),
                        ddosPpsThreshold = p.optInt("ddosPpsThreshold", cur.ddosPpsThreshold),
                        portScanDetectionEnabled = p.optBoolean("portScanDetectionEnabled", cur.portScanDetectionEnabled),
                        wifiEvilTwinMonitorEnabled = p.optBoolean("wifiEvilTwinMonitorEnabled", cur.wifiEvilTwinMonitorEnabled),
                        dohEnabled = p.optBoolean("dohEnabled", cur.dohEnabled),
                        dohProvider = runCatching { DohProvider.valueOf(p.optString("dohProvider")) }
                            .getOrDefault(cur.dohProvider),
                        customDohUrl = p.optString("customDohUrl", cur.customDohUrl),
                        categoryTrackersEnabled = p.optBoolean("categoryTrackersEnabled", cur.categoryTrackersEnabled),
                        categoryTelemetryEnabled = p.optBoolean("categoryTelemetryEnabled", cur.categoryTelemetryEnabled),
                        categoryAdsEnabled = p.optBoolean("categoryAdsEnabled", cur.categoryAdsEnabled),
                        categoryMalwareEnabled = p.optBoolean("categoryMalwareEnabled", cur.categoryMalwareEnabled),
                        categoryCryptoEnabled = p.optBoolean("categoryCryptoEnabled", cur.categoryCryptoEnabled),
                        appRowLayoutMode = runCatching { AppRowLayoutMode.valueOf(p.optString("appRowLayoutMode")) }
                            .getOrDefault(cur.appRowLayoutMode),
                        isSimpleUiMode = p.optBoolean("isSimpleUiMode", cur.isSimpleUiMode),
                        isolatedPackages = restoredIsolated ?: cur.isolatedPackages,
                        isolationStripAdsTrackers = p.optBoolean("isolationStripAdsTrackers", cur.isolationStripAdsTrackers),
                        isolationBlockBgAndLan = p.optBoolean("isolationBlockBgAndLan", cur.isolationBlockBgAndLan),
                        isolationBlockCleartextQuicStun = p.optBoolean("isolationBlockCleartextQuicStun", cur.isolationBlockCleartextQuicStun),
                        isolationAirGapOffline = p.optBoolean("isolationAirGapOffline", cur.isolationAirGapOffline),
                        isolationWipeClipboardOnSwitch = p.optBoolean("isolationWipeClipboardOnSwitch", cur.isolationWipeClipboardOnSwitch),
                        cleanerAutoScanOnOpen = p.optBoolean("cleanerAutoScanOnOpen", cur.cleanerAutoScanOnOpen),
                        cleanerDailyAutoCheckEnabled = p.optBoolean("cleanerDailyAutoCheckEnabled", cur.cleanerDailyAutoCheckEnabled),
                        theme = runCatching { AppThemeOption.valueOf(p.optString("theme")) }
                            .getOrDefault(cur.theme),
                        dynamicMaterialYou = p.optBoolean("dynamicMaterialYou", cur.dynamicMaterialYou)
                    )
                }
                if (restoredIsolated != null) {
                    IsolationBoxRuntime.syncIsolatedPackages(context, restoredIsolated)
                }
            }

            var importedCount = 0
            val batchRules = mutableListOf<AppRuleEntity>()
            val appRulesArr = root.optJSONArray("appRules")
            if (appRulesArr != null) {
                for (i in 0 until appRulesArr.length()) {
                    val obj = appRulesArr.getJSONObject(i)
                    val pkg = obj.optString("packageName")
                    val base = existingRules[pkg] ?: continue
                    batchRules.add(
                        base.copy(
                            allowWifi = obj.optBoolean("allowWifi", base.allowWifi),
                            allowSim1 = obj.optBoolean("allowSim1", base.allowSim1),
                            allowSim2 = obj.optBoolean("allowSim2", base.allowSim2),
                            allowOtherNetwork = obj.optBoolean("allowOtherNetwork", base.allowOtherNetwork),
                            allowRoaming = obj.optBoolean("allowRoaming", base.allowRoaming),
                            allow2G = obj.optBoolean("allow2G", base.allow2G),
                            allow3G = obj.optBoolean("allow3G", base.allow3G),
                            allow4G = obj.optBoolean("allow4G", base.allow4G),
                            allow5G = obj.optBoolean("allow5G", base.allow5G),
                            allowForeground = obj.optBoolean("allowForeground", base.allowForeground),
                            allowBackground = obj.optBoolean("allowBackground", base.allowBackground),
                            allowScreenOff = obj.optBoolean("allowScreenOff", base.allowScreenOff),
                            blockForegroundTrackers = obj.optBoolean("blockForegroundTrackers", base.blockForegroundTrackers),
                            blockBackgroundTrackers = obj.optBoolean("blockBackgroundTrackers", base.blockBackgroundTrackers),
                            allowLanNearby = obj.optBoolean("allowLanNearby", base.allowLanNearby),
                            applyRules = obj.optBoolean("applyRules", base.applyRules),
                            bypassLockdown = obj.optBoolean("bypassLockdown", base.bypassLockdown),
                            lockdownAllowForeground = obj.optBoolean("lockdownAllowForeground", base.lockdownAllowForeground),
                            lockdownAllowBackground = obj.optBoolean("lockdownAllowBackground", base.lockdownAllowBackground),
                            allowAdsOverride = obj.optBoolean("allowAdsOverride", base.allowAdsOverride),
                            isAppLocked = obj.optBoolean("isAppLocked", base.isAppLocked),
                            isCustomConfigured = obj.optBoolean("isCustomConfigured", true)
                        )
                    )
                    importedCount++
                }
            }
            if (batchRules.isNotEmpty()) appRuleDao.upsertRules(batchRules)

            val endpointsArr = root.optJSONArray("endpointRules")
            if (endpointsArr != null) {
                for (i in 0 until endpointsArr.length()) {
                    val obj = endpointsArr.getJSONObject(i)
                    val pkg = obj.optString("packageName").trim()
                    val host = obj.optString("hostOrIp").trim().lowercase()
                    if (pkg.isBlank() || host.isBlank()) continue
                    val port = obj.optInt("port", 0).coerceIn(0, 65535)
                    val action = runCatching { EndpointAction.valueOf(obj.optString("action")) }
                        .getOrDefault(EndpointAction.BLOCK)
                    endpointRuleDao.deleteMatching(pkg, host, port)
                    endpointRuleDao.upsertEndpoint(
                        EndpointRuleEntity(
                            packageName = pkg,
                            hostOrIp = host,
                            port = port,
                            action = action.name
                        )
                    )
                    importedCount++
                }
            }

            val dnsArr = root.optJSONArray("customDnsRules")
            if (dnsArr != null) {
                for (i in 0 until dnsArr.length()) {
                    val obj = dnsArr.getJSONObject(i)
                    val dom = obj.optString("domain").trim().lowercase()
                    if (dom.isBlank()) continue
                    dnsBlocklistDao.upsert(
                        DnsBlocklistEntity(
                            domain = dom,
                            category = obj.optString("category", BlocklistCategory.CUSTOM.name),
                            isEnabled = true,
                            isUserCustom = true,
                            isAllowException = obj.optBoolean("isAllowException", false)
                        )
                    )
                    importedCount++
                }
            }
            importedCount
        }
    }

    suspend fun exportLogsJson(uri: Uri): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val logs = connectionLogDao.getExportSnapshot()
            val arr = JSONArray()
            logs.forEach { l ->
                arr.put(JSONObject().apply {
                    put("timestampMs", l.timestampMs)
                    put("appName", l.appName)
                    put("packageName", l.packageName)
                    put("uid", l.uid)
                    put("executionState", l.executionState)
                    put("transport", l.transportLabel)
                    put("protocol", l.protocol)
                    put("sourceIp", l.sourceIp)
                    put("destIp", l.destIp)
                    put("destPort", l.destPort)
                    put("domain", l.resolvedDomain)
                    put("reverseResolvedHost", l.reverseResolvedHost)
                    put("resolutionSource", l.resolutionSource)
                    put("decision", l.decision)
                    put("reason", l.reason)
                    put("bytesUp", l.bytesUp)
                    put("bytesDown", l.bytesDown)
                })
            }
            context.contentResolver.openOutputStream(uri)?.use { out ->
                out.write(arr.toString(2).toByteArray(Charsets.UTF_8))
            } ?: error("Unable to open export file")
            logs.size
        }
    }

    suspend fun exportPcapFile(uri: Uri, rawCapturedPackets: List<Pair<Long, ByteArray>>): Result<Int> =
        withContext(Dispatchers.IO) {
            runCatching {
                val out = ByteArrayOutputStream()
                val globalHeader = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putInt(0xa1b2c3d4.toInt())
                    putShort(2)
                    putShort(4)
                    putInt(0)
                    putInt(0)
                    putInt(65535)
                    putInt(101) // LINKTYPE_RAW
                }
                out.write(globalHeader.array())

                var count = 0
                if (rawCapturedPackets.isNotEmpty()) {
                    for ((tsMs, packet) in rawCapturedPackets) {
                        val sec = (tsMs / 1000L).toInt()
                        val usec = ((tsMs % 1000L) * 1000L).toInt()
                        val recHeader = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
                            putInt(sec)
                            putInt(usec)
                            putInt(packet.size)
                            putInt(packet.size)
                        }
                        out.write(recHeader.array())
                        out.write(packet)
                        count++
                    }
                } else {
                    val logs = connectionLogDao.getExportSnapshot()
                    for (log in logs) {
                        val synthetic = buildMinimalIpv4Frame(log) ?: continue
                        val sec = (log.timestampMs / 1000L).toInt()
                        val usec = ((log.timestampMs % 1000L) * 1000L).toInt()
                        val recHeader = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
                            putInt(sec)
                            putInt(usec)
                            putInt(synthetic.size)
                            putInt(synthetic.size)
                        }
                        out.write(recHeader.array())
                        out.write(synthetic)
                        count++
                    }
                }

                context.contentResolver.openOutputStream(uri)?.use { os ->
                    os.write(out.toByteArray())
                } ?: error("Unable to write PCAP destination")
                count
            }
        }

    private fun extractGrantedNearbyPermissions(pkgInfo: PackageInfo): List<String> {
        val req = pkgInfo.requestedPermissions ?: return emptyList()
        val flags = pkgInfo.requestedPermissionsFlags ?: return emptyList()
        val granted = mutableListOf<String>()
        for (i in req.indices) {
            val perm = req[i]
            if (perm in NEARBY_PERMISSION_SET && i < flags.size &&
                (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            ) {
                granted.add(friendlyNearbyPermName(perm))
            }
        }
        return granted
    }

    private fun buildMinimalIpv4Frame(log: ConnectionLogEntity): ByteArray? {
        val srcParts = log.sourceIp.split(".").mapNotNull { it.toIntOrNull()?.coerceIn(0, 255) }
        val dstParts = log.destIp.split(".").mapNotNull { it.toIntOrNull()?.coerceIn(0, 255) }
        if (srcParts.size != 4 || dstParts.size != 4) return null

        val payload = "${log.appName}|${log.decision}|${log.resolvedDomain}".toByteArray(Charsets.UTF_8)
        val totalLen = 20 + 8 + payload.size
        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(0x45.toByte())
        buf.put(0)
        buf.putShort(totalLen.toShort())
        buf.putShort(0)
        buf.putShort(0)
        buf.put(64)
        val protoNum = when (log.protocol.uppercase()) {
            "TCP" -> 6
            "ICMP" -> 1
            else -> 17
        }
        buf.put(protoNum.toByte())
        buf.putShort(0)
        srcParts.forEach { buf.put(it.toByte()) }
        dstParts.forEach { buf.put(it.toByte()) }
        buf.putShort(50000.toShort())
        buf.putShort(log.destPort.coerceIn(0, 65535).toShort())
        buf.putShort((8 + payload.size).toShort())
        buf.putShort(0)
        buf.put(payload)
        return buf.array()
    }

    private fun friendlyNearbyPermName(perm: String): String = when (perm) {
        "android.permission.NEARBY_WIFI_DEVICES" -> "Nearby Wi-Fi"
        "android.permission.BLUETOOTH_SCAN" -> "BT Scan"
        "android.permission.BLUETOOTH_CONNECT" -> "BT Connect"
        "android.permission.BLUETOOTH_ADVERTISE" -> "BT Advertise"
        "android.permission.BLUETOOTH" -> "Bluetooth"
        "android.permission.CHANGE_WIFI_MULTICAST_STATE" -> "Wi-Fi Multicast"
        else -> perm.substringAfterLast(".")
    }

    private fun isKnownPaymentPackage(packageName: String, appName: String): Boolean {
        val haystack = "$packageName $appName".lowercase()
        return PAYMENT_HINTS.any { hint -> haystack.contains(hint) }
    }

    private fun isKnownLivestreamPackage(packageName: String, appName: String): Boolean {
        val haystack = "$packageName $appName".lowercase()
        return LIVESTREAM_HINTS.any { hint -> haystack.contains(hint) }
    }

    companion object {
        private val PAYMENT_HINTS = listOf(
            "upi", "paytm", "phonepe", "gpay", "paisa", "bhim", "cred.club", "razorpay",
            "paypal", "venmo", "cashapp", "squareup", "stripe", "revolut", "wise", "monzo",
            "chase", "wellsfargo", "bank", "hdfc", "icici", "sbi", "axis", "kotak",
            "wallet", "binance", "coinbase", "metamask", "trustwallet", "phantom", "exodus"
        )

        private val LIVESTREAM_HINTS = listOf(
            "bigo", "sg.bigo.live", "bigolive", "papaya", "papayalive", "papaya.live",
            "mango live", "mangolive", "mango.live", "com.mango", "tv.mango",
            "happs", "tango", "yalla", "chamet", "poppo", "mico", "uplive", "nimo",
            "likee", "nonolive", "liveme", "sugarlive", "dreamlive", "kittylive",
            "hot51", "honeylive", "memelive", "starmaker", "smule", "clubhouse", "rave",
            "agora", "zego", "trtc", "tencent.liteav", "rongcloud",
            "youtube", "twitch", "kick.com", "tv.twitch", "tiktok", "zhiliaoapp", "instagram",
            "hotstar", "jio", "sonyliv", "zee5", "vimeo", "livestream", "obs", "streamlabs",
            "prism", "discord", "zoom", "teams", "meet", "vlc", "kodi", "plex", "spotify",
            ".live", " live"
        )

        private val NEARBY_PERMISSION_SET = setOf(
            "android.permission.NEARBY_WIFI_DEVICES",
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.BLUETOOTH_CONNECT",
            "android.permission.BLUETOOTH_ADVERTISE",
            "android.permission.BLUETOOTH",
            "android.permission.CHANGE_WIFI_MULTICAST_STATE"
        )
    }
}
