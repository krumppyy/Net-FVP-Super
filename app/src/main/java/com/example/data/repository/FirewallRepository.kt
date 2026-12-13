package com.example.data.repository

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.TrafficStats
import android.net.Uri
import android.os.Build
import com.example.data.local.AppRuleEntity
import com.example.data.local.ConnectionLogEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.local.NetFvpDatabase
import com.example.data.local.PreferencesRepository
import com.example.data.local.ThreatEventEntity
import com.example.data.model.AppThemeOption
import com.example.data.model.BlocklistCategory
import com.example.data.model.DohProvider
import com.example.data.model.EndpointAction
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.data.model.NearbyAuditApp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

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

    val appRulesFlow: Flow<List<AppRuleEntity>> = appRuleDao.observeAllRules()
    val allEndpointsFlow: Flow<List<EndpointRuleEntity>> = endpointRuleDao.observeAllEndpoints()
    val recentLogsFlow: Flow<List<ConnectionLogEntity>> = connectionLogDao.observeRecentLogs()
    val threatsFlow: Flow<List<ThreatEventEntity>> = threatEventDao.observeThreats()
    val dnsBlocklistFlow: Flow<List<DnsBlocklistEntity>> = dnsBlocklistDao.observeAll()

    val blockedTotalFlow: Flow<Int> = connectionLogDao.observeBlockedTotal()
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

    suspend fun initializeSeedAndSyncApps() = withContext(Dispatchers.IO) {
        dnsBlocklistDao.insertAll(NetFvpDatabase.defaultSeedBlocklist)
        syncInstalledApps()
    }

    suspend fun syncInstalledApps() = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val packages = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            }
        }.getOrElse { emptyList() }

        val existingMap = appRuleDao.getAllRulesSnapshot().associateBy { it.packageName }
        val prefs = preferences.getSnapshot()
        val defaultAllow = prefs.posture != FirewallPosture.ZERO_TRUST

        val missingRules = mutableListOf<AppRuleEntity>()
        for (pkgInfo in packages) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            val pkgName = pkgInfo.packageName
            if (pkgName == context.packageName) continue

            val requestedPerms = pkgInfo.requestedPermissions?.toSet() ?: emptySet()
            val hasInternet = requestedPerms.contains(Manifest.permission.INTERNET)
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0

            val hasNearby = requestedPerms.any { it in NEARBY_PERMISSION_SET }
            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrElse { pkgName }
            val rx = TrafficStats.getUidRxBytes(appInfo.uid).coerceAtLeast(0L)
            val tx = TrafficStats.getUidTxBytes(appInfo.uid).coerceAtLeast(0L)

            val existing = existingMap[pkgName]
            if (existing == null) {
                missingRules.add(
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
                        isCustomConfigured = false,
                        bytesRx = rx,
                        bytesTx = tx
                    )
                )
            } else if (existing.bytesRx != rx || existing.bytesTx != tx || existing.hasNearbyPermissions != hasNearby) {
                appRuleDao.updateRule(
                    existing.copy(
                        uid = appInfo.uid,
                        appName = label,
                        hasInternetPermission = hasInternet,
                        hasNearbyPermissions = hasNearby,
                        bytesRx = rx,
                        bytesTx = tx
                    )
                )
            }
        }
        if (missingRules.isNotEmpty()) {
            appRuleDao.insertMissingRules(missingRules)
        }
    }

    suspend fun auditNearbyPermissionApps(): List<NearbyAuditApp> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val packages = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            }
        }.getOrElse { emptyList() }

        val rulesMap = appRuleDao.getAllRulesSnapshot().associateBy { it.packageName }
        val result = mutableListOf<NearbyAuditApp>()
        for (pkgInfo in packages) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            if (pkgInfo.packageName == context.packageName) continue
            val req = pkgInfo.requestedPermissions ?: continue
            val flags = pkgInfo.requestedPermissionsFlags
            val grantedNearby = mutableListOf<String>()
            for (i in req.indices) {
                val perm = req[i]
                if (perm in NEARBY_PERMISSION_SET) {
                    val isGranted = flags != null && i < flags.size &&
                        (flags[i] and android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                    if (isGranted) {
                        grantedNearby.add(friendlyNearbyPermName(perm))
                    }
                }
            }
            if (grantedNearby.isNotEmpty()) {
                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrElse { pkgInfo.packageName }
                val rule = rulesMap[pkgInfo.packageName]
                result.add(
                    NearbyAuditApp(
                        packageName = pkgInfo.packageName,
                        appName = label,
                        isSystemApp = isSystem,
                        grantedPermissions = grantedNearby.distinct(),
                        isLanBlocked = rule != null && !rule.allowLanNearby
                    )
                )
            }
        }
        result.sortedWith(compareBy<NearbyAuditApp> { it.isSystemApp }.thenBy { it.appName.lowercase() })
    }

    suspend fun getAllRulesSnapshot(): List<AppRuleEntity> = appRuleDao.getAllRulesSnapshot()
    suspend fun getRule(packageName: String): AppRuleEntity? = appRuleDao.getRule(packageName)
    suspend fun getAllEndpointsSnapshot(): List<EndpointRuleEntity> = endpointRuleDao.getAllSnapshot()
    suspend fun getEnabledBlocklistSnapshot(): List<DnsBlocklistEntity> = dnsBlocklistDao.getEnabledSnapshot()

    suspend fun upsertAppRule(rule: AppRuleEntity) {
        appRuleDao.upsertRule(rule.copy(isCustomConfigured = true, lastUpdatedMs = System.currentTimeMillis()))
    }

    suspend fun quickSetAppAllow(packageName: String, allow: Boolean) {
        val current = appRuleDao.getRule(packageName) ?: return
        appRuleDao.upsertRule(
            current.copy(
                allowWifi = allow,
                allowSim1 = allow,
                allowSim2 = allow,
                allowOtherNetwork = allow,
                allow2G = allow,
                allow3G = allow,
                allow4G = allow,
                allow5G = allow,
                allowForeground = allow,
                allowBackground = allow,
                allowScreenOff = allow,
                isCustomConfigured = true,
                lastUpdatedMs = System.currentTimeMillis()
            )
        )
    }

    suspend fun bulkBlockSystemApps() = appRuleDao.blockAllSystemApps()
    suspend fun bulkForegroundOnlyUserApps() = appRuleDao.enforceForegroundOnlyForUserApps()
    suspend fun bulkResetAllAllow() = appRuleDao.resetAllToAllow()

    suspend fun upsertEndpointRule(
        packageName: String,
        hostOrIp: String,
        port: Int = 0,
        action: EndpointAction
    ) {
        endpointRuleDao.upsertEndpoint(
            EndpointRuleEntity(
                packageName = packageName,
                hostOrIp = hostOrIp.trim().lowercase(),
                port = port,
                action = action.name
            )
        )
    }

    suspend fun deleteEndpointRule(id: Long) = endpointRuleDao.deleteEndpoint(id)

    suspend fun recordConnectionLog(log: ConnectionLogEntity) {
        connectionLogDao.insertLog(log)
        if (log.decision != com.example.data.model.PacketDecision.ALLOWED.name) {
            appRuleDao.incrementBlockedHits(log.packageName)
        }
        connectionLogDao.pruneOldLogs()
    }

    suspend fun clearConnectionLogs() = connectionLogDao.clearLogs()

    suspend fun recordThreat(event: ThreatEventEntity) = threatEventDao.insertThreat(event)
    suspend fun acknowledgeThreat(id: Long) = threatEventDao.acknowledgeThreat(id)
    suspend fun acknowledgeAllThreats() = threatEventDao.acknowledgeAll()
    suspend fun clearThreats() = threatEventDao.clearThreats()

    suspend fun upsertDnsRule(
        domain: String,
        category: BlocklistCategory = BlocklistCategory.CUSTOM,
        isAllowException: Boolean = false
    ) {
        val normalized = domain.trim().lowercase()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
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
                put("format", "net_fvp_super_backup_v1")
                put("exportedAtMs", System.currentTimeMillis())
                put("preferences", JSONObject().apply {
                    put("engineMode", prefs.engineMode.name)
                    put("posture", prefs.posture.name)
                    put("autoStartOnBoot", prefs.autoStartOnBoot)
                    put("ipv6LeakProtection", prefs.ipv6LeakProtection)
                    put("captivePortalBypass", prefs.captivePortalBypass)
                    put("blockBackgroundTrackersGlobal", prefs.blockBackgroundTrackersGlobal)
                    put("blockForegroundTrackersGlobal", prefs.blockForegroundTrackersGlobal)
                    put("blockNearbyLanGlobal", prefs.blockNearbyLanGlobal)
                    put("blockMdns", prefs.blockMdns)
                    put("blockSsdpUpnp", prefs.blockSsdpUpnp)
                    put("blockNetbiosLlmnr", prefs.blockNetbiosLlmnr)
                    put("blockCastDiscovery", prefs.blockCastDiscovery)
                    put("blockPrivateLanSubnets", prefs.blockPrivateLanSubnets)
                    put("ddosProtectionEnabled", prefs.ddosProtectionEnabled)
                    put("ddosPpsThreshold", prefs.ddosPpsThreshold)
                    put("dohEnabled", prefs.dohEnabled)
                    put("dohProvider", prefs.dohProvider.name)
                    put("customDohUrl", prefs.customDohUrl)
                    put("theme", prefs.theme.name)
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
                            put("bypassLockdown", r.bypassLockdown)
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

            root.optJSONObject("preferences")?.let { p ->
                preferences.update { cur ->
                    cur.copy(
                        engineMode = runCatching { EngineMode.valueOf(p.optString("engineMode")) }
                            .getOrDefault(cur.engineMode),
                        posture = runCatching { FirewallPosture.valueOf(p.optString("posture")) }
                            .getOrDefault(cur.posture),
                        autoStartOnBoot = p.optBoolean("autoStartOnBoot", cur.autoStartOnBoot),
                        ipv6LeakProtection = p.optBoolean("ipv6LeakProtection", cur.ipv6LeakProtection),
                        captivePortalBypass = p.optBoolean("captivePortalBypass", cur.captivePortalBypass),
                        blockBackgroundTrackersGlobal = p.optBoolean(
                            "blockBackgroundTrackersGlobal",
                            cur.blockBackgroundTrackersGlobal
                        ),
                        blockForegroundTrackersGlobal = p.optBoolean(
                            "blockForegroundTrackersGlobal",
                            cur.blockForegroundTrackersGlobal
                        ),
                        blockNearbyLanGlobal = p.optBoolean("blockNearbyLanGlobal", cur.blockNearbyLanGlobal),
                        blockMdns = p.optBoolean("blockMdns", cur.blockMdns),
                        blockSsdpUpnp = p.optBoolean("blockSsdpUpnp", cur.blockSsdpUpnp),
                        blockNetbiosLlmnr = p.optBoolean("blockNetbiosLlmnr", cur.blockNetbiosLlmnr),
                        blockCastDiscovery = p.optBoolean("blockCastDiscovery", cur.blockCastDiscovery),
                        blockPrivateLanSubnets = p.optBoolean("blockPrivateLanSubnets", cur.blockPrivateLanSubnets),
                        ddosProtectionEnabled = p.optBoolean("ddosProtectionEnabled", cur.ddosProtectionEnabled),
                        ddosPpsThreshold = p.optInt("ddosPpsThreshold", cur.ddosPpsThreshold),
                        dohEnabled = p.optBoolean("dohEnabled", cur.dohEnabled),
                        dohProvider = runCatching { DohProvider.valueOf(p.optString("dohProvider")) }
                            .getOrDefault(cur.dohProvider),
                        customDohUrl = p.optString("customDohUrl", cur.customDohUrl),
                        theme = runCatching { AppThemeOption.valueOf(p.optString("theme")) }
                            .getOrDefault(cur.theme)
                    )
                }
            }

            var importedCount = 0
            val existingRules = appRuleDao.getAllRulesSnapshot().associateBy { it.packageName }
            val appRulesArr = root.optJSONArray("appRules")
            if (appRulesArr != null) {
                for (i in 0 until appRulesArr.length()) {
                    val obj = appRulesArr.getJSONObject(i)
                    val pkg = obj.optString("packageName")
                    val base = existingRules[pkg] ?: continue
                    appRuleDao.upsertRule(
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
                            bypassLockdown = obj.optBoolean("bypassLockdown", base.bypassLockdown),
                            isCustomConfigured = obj.optBoolean("isCustomConfigured", true)
                        )
                    )
                    importedCount++
                }
            }

            val endpointsArr = root.optJSONArray("endpointRules")
            if (endpointsArr != null) {
                for (i in 0 until endpointsArr.length()) {
                    val obj = endpointsArr.getJSONObject(i)
                    endpointRuleDao.upsertEndpoint(
                        EndpointRuleEntity(
                            packageName = obj.optString("packageName"),
                            hostOrIp = obj.optString("hostOrIp"),
                            port = obj.optInt("port", 0),
                            action = obj.optString("action", EndpointAction.BLOCK.name)
                        )
                    )
                    importedCount++
                }
            }

            val dnsArr = root.optJSONArray("customDnsRules")
            if (dnsArr != null) {
                for (i in 0 until dnsArr.length()) {
                    val obj = dnsArr.getJSONObject(i)
                    dnsBlocklistDao.upsert(
                        DnsBlocklistEntity(
                            domain = obj.optString("domain"),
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

    /**
     * Exports captured raw IPv4/IPv6 packets (or synthesized IPv4 metadata frames from logs)
     * into a standard Wireshark-compatible libpcap (.pcap) binary file.
     */
    suspend fun exportPcapFile(uri: Uri, rawCapturedPackets: List<Pair<Long, ByteArray>>): Result<Int> =
        withContext(Dispatchers.IO) {
            runCatching {
                val out = ByteArrayOutputStream()
                // Standard libpcap global header (24 bytes, little-endian, LinkType = 101 RAW IP)
                val globalHeader = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putInt(0xa1b2c3d4.toInt()) // magic_number
                    putShort(2) // version_major
                    putShort(4) // version_minor
                    putInt(0) // thiszone
                    putInt(0) // sigfigs
                    putInt(65535) // snaplen
                    putInt(101) // LINKTYPE_RAW (Raw IPv4/IPv6)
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

    private fun buildMinimalIpv4Frame(log: ConnectionLogEntity): ByteArray? {
        val srcParts = log.sourceIp.split(".").mapNotNull { it.toIntOrNull()?.coerceIn(0, 255) }
        val dstParts = log.destIp.split(".").mapNotNull { it.toIntOrNull()?.coerceIn(0, 255) }
        if (srcParts.size != 4 || dstParts.size != 4) return null

        val payload = "${log.appName}|${log.decision}|${log.resolvedDomain}".toByteArray(Charsets.UTF_8)
        val totalLen = 20 + 8 + payload.size
        val buf = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN)
        buf.put(0x45.toByte()) // Version 4, IHL 5
        buf.put(0)
        buf.putShort(totalLen.toShort())
        buf.putShort(0)
        buf.putShort(0)
        buf.put(64) // TTL
        val protoNum = when (log.protocol.uppercase()) {
            "TCP" -> 6
            "ICMP" -> 1
            else -> 17
        }
        buf.put(protoNum.toByte())
        buf.putShort(0) // checksum
        srcParts.forEach { buf.put(it.toByte()) }
        dstParts.forEach { buf.put(it.toByte()) }
        // UDP-style 8-byte transport header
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

    companion object {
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
