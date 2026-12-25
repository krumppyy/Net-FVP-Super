package com.example.vpn

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.util.LruCache
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.NetFvpApp
import com.example.R
import com.example.data.local.AppRuleEntity
import com.example.data.local.ConnectionLogEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.local.ThreatEventEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.DohProvider
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPreferences
import com.example.data.model.PacketDecision
import com.example.data.model.ThreatSeverity
import com.example.data.repository.FirewallRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory

class NetFvpVpnService : VpnService() {

    private data class CachedDnsAnswer(val payload: ByteArray, val expiresAtMs: Long)

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var repository: FirewallRepository
    private val ruleEvaluator = RuleEvaluator()
    private var networkMonitor: NetworkAndAppMonitor? = null

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null
    private val tunnelFdLock = Any()
    @Volatile
    private var userRequestedStop: Boolean = false
    @Volatile
    private var isServiceDestroyed: Boolean = false
    @Volatile
    private var revokedBySystem: Boolean = false
    private var packetLoopJob: Job? = null
    private var telemetryJob: Job? = null
    private var logFlusherJob: Job? = null
    private var pendingReloadJob: Job? = null
    private val tunnelMutex = Mutex()
    private val logChannel = Channel<ConnectionLogEntity>(
        capacity = 512,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    @Volatile
    private var lastNotifSignature: String = ""

    @Volatile
    private var cachedPrefs: FirewallPreferences = FirewallPreferences()
    @Volatile
    private var cachedRulesByPkg: Map<String, AppRuleEntity> = emptyMap()
    @Volatile
    private var cachedRulesByUidList: Map<Int, List<AppRuleEntity>> = emptyMap()
    @Volatile
    private var cachedEndpoints: List<EndpointRuleEntity> = emptyList()
    @Volatile
    private var cachedBlocklist: List<DnsBlocklistEntity> = emptyList()
    @Volatile
    private var cachedNetState: ActiveNetworkState = ActiveNetworkState()

    private val ppsCounter = AtomicInteger(0)
    private val blockedInSecond = AtomicInteger(0)
    private val alertedPackages = ConcurrentHashMap.newKeySet<String>()
    private val recentThreatTimestamps = ConcurrentHashMap<String, Long>()
    private val writeLock = Any()

    // High-speed local DNS cache (512 entries, up to 90s TTL) + Reverse IP -> Domain & PTR rDNS caches
    private val dnsCache = object : LruCache<String, CachedDnsAnswer>(512) {}
    private val ipToDomainMap = ConcurrentHashMap<String, String>()
    private val reverseDnsCache = object : LruCache<String, String>(512) {}
    private val inFlightPtrLookups = ConcurrentHashMap.newKeySet<String>()
    private val flowUidCache = FlowUidCache(maxEntries = 4096, ttlMs = 60_000L)
    private lateinit var connectivityManager: ConnectivityManager

    private sealed interface PacketSideEffect {
        data class PtrLookup(val ip: String) : PacketSideEffect
        data class DiscoveryHit(val hit: com.example.vpn.DiscoveryHit) : PacketSideEffect
    }

    private val sideEffectChannel = Channel<PacketSideEffect>(
        capacity = 256,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    private var sideEffectWorkersStarted = false

    private var vpnSlotCallback: ConnectivityManager.NetworkCallback? = null
    private var wakeReconnectReceiver: BroadcastReceiver? = null

    // Every DoH socket is unconditionally protected via VpnService.protect() to prevent routing loops
    private val protectedSocketFactory = object : SocketFactory() {
        private val delegate = getDefault()
        override fun createSocket(): Socket = delegate.createSocket().also { protect(it) }
        override fun createSocket(host: String?, port: Int): Socket =
            delegate.createSocket(host, port).also { protect(it) }
        override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
            delegate.createSocket(host, port, localHost, localPort).also { protect(it) }
        override fun createSocket(host: InetAddress?, port: Int): Socket =
            delegate.createSocket(host, port).also { protect(it) }
        override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
            delegate.createSocket(address, port, localAddress, localPort).also { protect(it) }
    }

    @Volatile
    private var dohClientSignature: String = ""
    @Volatile
    private var cachedDohClient: OkHttpClient? = null

    private fun getActiveDohClient(): OkHttpClient {
        val p = cachedPrefs
        val sig = "${p.proxyChainEnabled}|${p.proxyProtocol.name}|${p.proxyHost}|${p.proxyPort}|${p.proxyUsername}"
        val existing = cachedDohClient
        if (existing != null && sig == dohClientSignature) return existing
        val created = ProxyChainEngine.buildDohHttpClient(protectedSocketFactory, p)
        cachedDohClient = created
        dohClientSignature = sig
        return created
    }

    override fun onCreate() {
        super.onCreate()
        isServiceDestroyed = false
        FirewallRuntimeHub.registerActiveService(this)
        repository = (application as NetFvpApp).firewallRepository
        connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        ensureNotificationChannels()
        startSideEffectWorkersIfNeeded()
        networkMonitor = NetworkAndAppMonitor(
            context = this,
            onStateChanged = { state ->
                val foregroundChanged = state.foregroundPackage != cachedNetState.foregroundPackage
                val needsFgTunnelReload = foregroundChanged && (
                    cachedPrefs.effectiveNetworkOnlyMode() == com.example.data.model.NetworkOnlyMode.LOCKDOWN ||
                        cachedPrefs.engineMode == EngineMode.SINKHOLE_FAST ||
                        com.example.isolation.IsolationBoxRuntime.state.value.isRunning
                    )
                val transportChanged = state.transport != cachedNetState.transport ||
                    state.simSlot != cachedNetState.simSlot ||
                    state.cellularGen != cachedNetState.cellularGen ||
                    state.isRoaming != cachedNetState.isRoaming ||
                    state.isScreenOn != cachedNetState.isScreenOn
                cachedNetState = state
                FirewallRuntimeHub.updateActiveNetwork(state)
                if (!state.isScreenOn) {
                    AppLockGuardMonitor.onScreenTurnedOff()
                }
                AppLockGuardMonitor.onForegroundPackageObserved(
                    context = applicationContext,
                    foregroundPkg = state.foregroundPackage,
                    prefs = cachedPrefs,
                    rulesByPkg = cachedRulesByPkg
                )
                if (FirewallRuntimeHub.isVpnRunning.value && (transportChanged || needsFgTunnelReload)) {
                    scheduleDebouncedTunnelReload()
                }
            },
            onWifiAnomalyDetected = { title, detail ->
                if (cachedPrefs.wifiEvilTwinMonitorEnabled) {
                    serviceScope.launch {
                        repository.recordThreat(
                            ThreatEventEntity(
                                title = title,
                                description = detail,
                                sourceInfo = cachedNetState.wifiBssid.ifBlank { "Wi-Fi Transport" },
                                category = "WIFI_SECURITY",
                                severity = ThreatSeverity.HIGH.name,
                                actionTaken = "User alerted & DoH enforced"
                            )
                        )
                        postSecurityAlertNotification(title, detail)
                    }
                }
            }
        )
        networkMonitor?.start(serviceScope)
        registerAntiAutoDisconnectGuards()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        when (action) {
            ACTION_STOP -> {
                userRequestedStop = true
                FirewallRuntimeHub.markStopRequested(true)
                stopFirewall(intentional = true)
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                if (isServiceDestroyed || userRequestedStop || FirewallRuntimeHub.isStopRequested() || !FirewallRuntimeHub.isVpnRunning.value) {
                    return START_NOT_STICKY
                }
                scheduleDebouncedTunnelReload()
                return START_STICKY
            }
            else -> {
                val isHumanStart = action == ACTION_START_HUMAN
                if (isHumanStart) {
                    FirewallRuntimeHub.markStopRequested(false)
                    userRequestedStop = false
                    revokedBySystem = false
                } else if (FirewallRuntimeHub.isStopRequested() || userRequestedStop) {
                    // Android 8+ requires startForeground() when invoked via startForegroundService() before stopSelf()
                    startFirewallForeground()
                    stopFirewall(intentional = false)
                    return START_NOT_STICKY
                }
                startFirewallForeground()
                serviceScope.launch {
                    val freshPrefs = runCatching { repository.preferences.getSnapshot() }
                        .getOrDefault(cachedPrefs)
                    cachedPrefs = freshPrefs
                    FirewallRuntimeHub.updateHumanOnlyVpnLock(freshPrefs.humanOnlyVpnControl)
                    val allowed = shouldAllowStart(
                        action = action,
                        stopRequested = FirewallRuntimeHub.isStopRequested() || userRequestedStop,
                        humanOnlyLock = freshPrefs.humanOnlyVpnControl,
                        humanVpnTargetOn = freshPrefs.humanVpnTargetOn,
                        isFirewallEnabled = freshPrefs.isFirewallEnabled
                    )
                    if (!allowed || isServiceDestroyed) {
                        stopFirewall(intentional = false)
                        return@launch
                    }
                    revokedBySystem = false
                    publishKernelAntiKillState()
                    if (!freshPrefs.humanOnlyVpnControl) {
                        FirewallWatchdogJobService.schedulePeriodicWatchdog(applicationContext)
                    } else {
                        FirewallRuntimeHub.cancelPendingResurrection(applicationContext)
                    }
                    startLogBatchFlusher()
                    val established = reconfigureTunnelAtomic()
                    if (established && !userRequestedStop && !FirewallRuntimeHub.isStopRequested() && !isServiceDestroyed) {
                        startTelemetryLoop()
                    }
                }
                return if (cachedPrefs.humanOnlyVpnControl) START_NOT_STICKY else START_STICKY
            }
        }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
        // Prevent task-swipe or third-party app cleaners from killing the firewall unless human-only lock forbids auto-restart
        if (!isServiceDestroyed && !userRequestedStop && !FirewallRuntimeHub.isStopRequested() && !cachedPrefs.humanOnlyVpnControl && cachedPrefs.isFirewallEnabled) {
            scheduleImmediateSelfResurrection()
        }
    }

    override fun onRevoke() {
        // Triggered when another app attempts to hijack the VPN slot or forcibly revoke protection
        revokedBySystem = true
        FirewallRuntimeHub.updateVpnSlotHealth(false)
        if (!userRequestedStop && !FirewallRuntimeHub.isStopRequested()) {
            FirewallRuntimeHub.recordRevokeAlert()
            val canAutoReconnect = !cachedPrefs.humanOnlyVpnControl &&
                cachedPrefs.preventAutoDisconnect && cachedPrefs.autoReconnectOnRevoke
            val appCtx = applicationContext
            val isKernelLockdown = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                runCatching { isLockdownEnabled }.getOrDefault(false)
            // Perform competing VPN package scan off the binder callback thread to avoid blocking onRevoke
            serviceScope.launch(Dispatchers.IO) {
                val competingVpns = runCatching {
                    MalwareAntivirusEngine.detectSystemAndInstalledVpns(appCtx)
                        .take(4)
                        .joinToString { "${it.appName}${if (it.isPreconfiguredOem) " (System VPN)" else ""}" }
                }.getOrDefault("")
                val vpnHint = if (competingVpns.isNotBlank()) " Detected competing/system VPN(s): $competingVpns." else ""
                val detail = when {
                    isKernelLockdown ->
                        "Another app or system action revoked the VPN slot.$vpnHint Android Kernel Lockdown blocked all traffic to prevent leaks."
                    canAutoReconnect ->
                        "Another app or system battery cleaner revoked Net FVP Super's VPN slot.$vpnHint Anti-Auto-Disconnect recovery has been armed."
                    else ->
                        "Another app or system action revoked Net FVP Super's VPN slot.$vpnHint Enable 'Block connections without VPN' in Android VPN Settings for zero-nanosecond leak protection."
                }
                repository.recordThreat(
                    ThreatEventEntity(
                        title = "VPN Hijack / Kill Attempt Detected",
                        description = detail,
                        sourceInfo = "Android VpnService.onRevoke()",
                        category = "ANTI_KILL",
                        severity = ThreatSeverity.CRITICAL.name,
                        actionTaken = if (canAutoReconnect) "Revocation alert raised & auto-reconnect scheduled" else "Revocation alert raised & recovery armed"
                    )
                )
                postRevokeRecoveryNotification(detail)
            }
            if (canAutoReconnect) {
                FirewallRuntimeHub.recordReconnectAttempt()
                scheduleImmediateSelfResurrection()
            }
        }
        stopFirewall(intentional = false)
        super.onRevoke()
    }

    override fun onDestroy() {
        isServiceDestroyed = true
        FirewallRuntimeHub.clearActiveService(this)
        pendingReloadJob?.cancel()
        telemetryJob?.cancel()
        logFlusherJob?.cancel()
        flushRemainingLogsAsync()
        unregisterAntiAutoDisconnectGuards()
        networkMonitor?.stop()
        closeTunnel()
        FirewallRuntimeHub.setVpnRunning(false)
        FirewallRuntimeHub.updateVpnSlotHealth(false)
        val shouldResurrect = shouldResurrectOnDestroy(
            humanOnlyLock = cachedPrefs.humanOnlyVpnControl,
            stopRequested = userRequestedStop || FirewallRuntimeHub.isStopRequested(),
            isFirewallEnabled = cachedPrefs.isFirewallEnabled,
            revokedBySystem = revokedBySystem,
            preventAutoDisconnect = cachedPrefs.preventAutoDisconnect,
            autoReconnectOnRevoke = cachedPrefs.autoReconnectOnRevoke
        )
        if (shouldResurrect) {
            // Unexpected OS / OOM / task-killer / 3P VPN termination while armed -> resurrect immediately
            FirewallRuntimeHub.recordReconnectAttempt()
            scheduleImmediateSelfResurrection()
        } else {
            FirewallRuntimeHub.cancelPendingResurrection(applicationContext)
        }
        sideEffectChannel.close()
        logChannel.close()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun registerAntiAutoDisconnectGuards() {
        runCatching {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val req = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    FirewallRuntimeHub.updateVpnSlotHealth(true)
                }

                override fun onLost(network: Network) {
                    FirewallRuntimeHub.updateVpnSlotHealth(false)
                    if (!isServiceDestroyed && !cachedPrefs.humanOnlyVpnControl && !userRequestedStop && !FirewallRuntimeHub.isStopRequested() && cachedPrefs.isFirewallEnabled && cachedPrefs.preventAutoDisconnect && cachedPrefs.autoReconnectOnRevoke) {
                        FirewallRuntimeHub.recordReconnectAttempt()
                        scheduleImmediateSelfResurrection()
                    }
                }
            }
            cm.registerNetworkCallback(req, cb)
            vpnSlotCallback = cb
        }
        runCatching {
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context?, intent: Intent?) {
                    if (!isServiceDestroyed && !cachedPrefs.humanOnlyVpnControl && !userRequestedStop && !FirewallRuntimeHub.isStopRequested() && cachedPrefs.isFirewallEnabled && cachedPrefs.preventAutoDisconnect && !FirewallRuntimeHub.isVpnRunning.value) {
                        FirewallRuntimeHub.recordReconnectAttempt()
                        FirewallWatchdogJobService.scheduleImmediateRecovery(applicationContext)
                    }
                }
            }
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_USER_PRESENT)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                registerReceiver(receiver, filter)
            }
            wakeReconnectReceiver = receiver
        }
    }

    private fun unregisterAntiAutoDisconnectGuards() {
        vpnSlotCallback?.let { cb ->
            runCatching {
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                cm.unregisterNetworkCallback(cb)
            }
            vpnSlotCallback = null
        }
        wakeReconnectReceiver?.let { rcv ->
            runCatching { unregisterReceiver(rcv) }
            wakeReconnectReceiver = null
        }
    }

    private fun publishKernelAntiKillState() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val alwaysOn = runCatching { isAlwaysOn }.getOrDefault(false)
            val lockdown = runCatching { isLockdownEnabled }.getOrDefault(false)
            FirewallRuntimeHub.updateAntiKillKernelStatus(
                isAlwaysOn = alwaysOn,
                isKernelLockdown = lockdown
            )
        }
    }

    private fun scheduleImmediateSelfResurrection() {
        if (isServiceDestroyed || userRequestedStop || FirewallRuntimeHub.isStopRequested() || cachedPrefs.humanOnlyVpnControl) {
            return
        }
        FirewallWatchdogJobService.scheduleImmediateRecovery(applicationContext)
        val alarmManager = getSystemService(AlarmManager::class.java) ?: return
        val restartIntent = Intent(applicationContext, NetFvpVpnService::class.java).apply {
            action = ACTION_START
        }
        val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            PendingIntent.getForegroundService(
                applicationContext,
                ALARM_REQUEST_CODE_RESURRECT,
                restartIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
        } else {
            PendingIntent.getService(
                applicationContext,
                ALARM_REQUEST_CODE_RESURRECT,
                restartIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
        }
        runCatching {
            alarmManager.setAndAllowWhileIdle(
                AlarmManager.ELAPSED_REALTIME_WAKEUP,
                SystemClock.elapsedRealtime() + 500L,
                pi
            )
        }
    }

    private fun scheduleDebouncedTunnelReload() {
        if (isServiceDestroyed || userRequestedStop || FirewallRuntimeHub.isStopRequested()) return
        pendingReloadJob?.cancel()
        pendingReloadJob = serviceScope.launch {
            delay(200L)
            if (!isServiceDestroyed && !userRequestedStop && !FirewallRuntimeHub.isStopRequested()) {
                reconfigureTunnelAtomic()
            }
        }
    }

    private fun startFirewallForeground() {
        val notification = buildStatusNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIF_ID_VPN,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIF_ID_VPN, notification)
        }
    }

    internal fun forceStopFromHub(): Boolean {
        userRequestedStop = true
        FirewallRuntimeHub.markStopRequested(true)
        cachedPrefs = cachedPrefs.copy(isFirewallEnabled = false, humanVpnTargetOn = false)
        FirewallRuntimeHub.cancelPendingResurrection(applicationContext)
        stopFirewall(intentional = true)
        return true
    }

    private fun stopFirewall(intentional: Boolean = true) {
        pendingReloadJob?.cancel()
        packetLoopJob?.cancel()
        telemetryJob?.cancel()
        logFlusherJob?.cancel()
        flushRemainingLogsAsync()
        if (intentional) {
            userRequestedStop = true
            FirewallRuntimeHub.markStopRequested(true)
            cachedPrefs = cachedPrefs.copy(isFirewallEnabled = false, humanVpnTargetOn = false)
            FirewallRuntimeHub.cancelPendingResurrection(applicationContext)
            // Detached scope prevents onDestroy() cancelling serviceScope from aborting the state write
            val nowMs = System.currentTimeMillis()
            CoroutineScope(Dispatchers.IO).launch {
                runCatching {
                    repository.preferences.update {
                        it.copy(
                            isFirewallEnabled = false,
                            humanVpnTargetOn = false,
                            lastHumanVpnToggleMs = nowMs
                        )
                    }
                }
            }
        }
        closeTunnel()
        FirewallRuntimeHub.setVpnRunning(false)
        FirewallRuntimeHub.updateVpnSlotHealth(false)
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        runCatching { stopSelf() }
    }

    private fun startSideEffectWorkersIfNeeded() {
        if (sideEffectWorkersStarted) return
        sideEffectWorkersStarted = true
        repeat(2) {
            serviceScope.launch(Dispatchers.IO) {
                for (work in sideEffectChannel) {
                    when (work) {
                        is PacketSideEffect.PtrLookup -> {
                            try {
                                val ptr = runCatching {
                                    val addr = InetAddress.getByName(work.ip)
                                    val host = addr.canonicalHostName
                                    if (host.isNotBlank() && host != work.ip) host.lowercase() else ""
                                }.getOrDefault("")
                                if (ptr.isNotBlank()) {
                                    synchronized(reverseDnsCache) { reverseDnsCache.put(work.ip, ptr) }
                                    runCatching { repository.updateReverseHostForIp(work.ip, ptr) }
                                }
                            } finally {
                                inFlightPtrLookups.remove(work.ip)
                            }
                        }
                        is PacketSideEffect.DiscoveryHit -> {
                            runCatching { repository.recordDiscoveredHit(work.hit) }
                        }
                    }
                }
            }
        }
    }

    private fun startLogBatchFlusher() {
        if (logFlusherJob?.isActive == true) return
        logFlusherJob = serviceScope.launch(Dispatchers.IO) {
            val batch = ArrayList<ConnectionLogEntity>(32)
            while (isActive) {
                val first = logChannel.receiveCatching().getOrNull() ?: break
                batch.add(first)
                val deadlineMs = SystemClock.elapsedRealtime() + 350L
                while (batch.size < 32) {
                    val next = logChannel.tryReceive().getOrNull()
                    if (next != null) {
                        batch.add(next)
                    } else {
                        val remaining = deadlineMs - SystemClock.elapsedRealtime()
                        if (remaining <= 0L) break
                        delay(remaining.coerceAtMost(50L))
                    }
                }
                if (batch.isNotEmpty()) {
                    val toFlush = batch.toList()
                    batch.clear()
                    runCatching { repository.recordConnectionLogsBatch(toFlush) }
                }
            }
        }
    }

    private fun flushRemainingLogsAsync() {
        val drained = ArrayList<ConnectionLogEntity>()
        while (true) {
            val item = logChannel.tryReceive().getOrNull() ?: break
            drained.add(item)
        }
        if (drained.isNotEmpty()) {
            CoroutineScope(Dispatchers.IO).launch {
                runCatching { repository.recordConnectionLogsBatch(drained) }
            }
        }
    }

    private suspend fun refreshRuleSnapshots() {
        cachedPrefs = repository.preferences.getSnapshot()
        FirewallRuntimeHub.updateHumanOnlyVpnLock(cachedPrefs.humanOnlyVpnControl)
        if (!isServiceDestroyed &&
            !userRequestedStop &&
            !FirewallRuntimeHub.isStopRequested() &&
            cachedPrefs.isolationSessionActive &&
            cachedPrefs.isolatedPackages.isNotEmpty() &&
            !com.example.isolation.IsolationBoxRuntime.state.value.isRunning
        ) {
            com.example.isolation.IsolationBoxRuntime.startOrUpdatePersistentSession(applicationContext, cachedPrefs.isolatedPackages)
        }
        val rules = repository.getAllRulesSnapshot()
        cachedRulesByPkg = rules.associateBy { it.packageName }
        cachedRulesByUidList = rules.groupBy { it.uid }
        cachedEndpoints = repository.getAllEndpointsSnapshot()
        cachedBlocklist = repository.getEnabledBlocklistSnapshot()
    }

    private fun closeTunnel() {
        synchronized(tunnelFdLock) {
            packetLoopJob?.cancel()
            packetLoopJob = null
            flowUidCache.clear()
            runCatching { tunInterface?.close() }
            tunInterface = null
        }
    }

    private suspend fun reconfigureTunnelAtomic(): Boolean = tunnelMutex.withLock {
        if (isServiceDestroyed || userRequestedStop || FirewallRuntimeHub.isStopRequested() || !serviceScope.isActive) {
            closeTunnel()
            FirewallRuntimeHub.setVpnRunning(false)
            FirewallRuntimeHub.updateVpnSlotHealth(false)
            return@withLock false
        }
        publishKernelAntiKillState()
        refreshRuleSnapshots()
        if (isServiceDestroyed || userRequestedStop || FirewallRuntimeHub.isStopRequested() || !serviceScope.isActive) {
            closeTunnel()
            FirewallRuntimeHub.setVpnRunning(false)
            FirewallRuntimeHub.updateVpnSlotHealth(false)
            return@withLock false
        }
        val prefs = cachedPrefs
        val net = cachedNetState

        val builder = Builder()
            .setSession("Net FVP Super")
            .setMtu(1500)
            .setBlocking(true)
            .addAddress(LOCAL_TUN_IPV4, 32)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(net.isMetered)
        }

        val blockedPackages = cachedRulesByPkg.values
            .filter { rule ->
                rule.packageName != packageName &&
                    ruleEvaluator.evaluateAppBlockedForCurrentNetwork(rule, prefs, net).first
            }
            .map { it.packageName }

        val activeMode = prefs.effectiveNetworkOnlyMode()
        val useStrictSinkholeRouting =
            prefs.engineMode == EngineMode.SINKHOLE_FAST || activeMode == com.example.data.model.NetworkOnlyMode.LOCKDOWN

        if (useStrictSinkholeRouting) {
            // Hard Layer-3 blackhole strictly for genuinely blocked apps so allowed/bypass/stream-hold apps keep working.
            // (Rootless DNS/blackhole TUN has no userspace TCP/UDP forwarder, so routing allowed apps to 0.0.0.0/0 would drop them!)
            if (blockedPackages.isEmpty()) {
                // Keep VPN alive via local DNS route only; NEVER add 0.0.0.0/0 for our own package
                builder.addDnsServer(LOCAL_DNS_IPV4)
                builder.addRoute(LOCAL_DNS_IPV4, 32)
                if (prefs.ipv6LeakProtection) {
                    runCatching {
                        builder.addAddress(LOCAL_TUN_IPV6, 128)
                        builder.addDnsServer(LOCAL_DNS_IPV6)
                        builder.addRoute(LOCAL_DNS_IPV6, 128)
                    }
                }
                runCatching { builder.addDisallowedApplication(packageName) }
            } else {
                builder.addRoute("0.0.0.0", 0)
                builder.addDnsServer(LOCAL_DNS_IPV4)
                if (prefs.ipv6LeakProtection) {
                    runCatching {
                        builder.addAddress(LOCAL_TUN_IPV6, 128)
                        builder.addDnsServer(LOCAL_DNS_IPV6)
                        builder.addRoute("::", 0)
                    }
                }
                for (pkg in blockedPackages) {
                    runCatching { builder.addAllowedApplication(pkg) }
                }
            }
        } else {
            // HYBRID_TUN or FULL_PCAP:
            // Intercept 100% of IPv4 & IPv6 DNS queries + Nearby Multicast + optional Private LAN
            // + targeted routes for concrete blocked IPv4/IPv6/CIDR per-app endpoints
            builder.addDnsServer(LOCAL_DNS_IPV4)
            builder.addRoute(LOCAL_DNS_IPV4, 32)
            if (prefs.blockNearbyLanGlobal) {
                runCatching { builder.addRoute("224.0.0.0", 4) }
                if (prefs.blockPrivateLanSubnets) {
                    runCatching {
                        builder.addRoute("192.168.0.0", 16)
                        builder.addRoute("172.16.0.0", 12)
                        builder.addRoute("169.254.0.0", 16)
                    }
                }
            }
            if (prefs.ipv6LeakProtection) {
                runCatching {
                    builder.addAddress(LOCAL_TUN_IPV6, 128)
                    builder.addDnsServer(LOCAL_DNS_IPV6)
                    builder.addRoute(LOCAL_DNS_IPV6, 128)
                    if (prefs.blockNearbyLanGlobal) {
                        builder.addRoute("ff00::", 8)
                    }
                }
            }
            // Route explicitly blocked concrete IPv4/IPv6/CIDR endpoints through TUN so direct-IP locks fire
            cachedEndpoints
                .asSequence()
                .filter { it.action != com.example.data.model.EndpointAction.ALLOW.name }
                .mapNotNull { PacketInspector.parseIpRoute(it.hostOrIp) }
                .filter { (ip, prefix) -> prefix > 0 && !isLocalTunAddress(ip) }
                .distinct()
                .take(128)
                .forEach { (ip, prefix) ->
                    val isIpv6Route = ip.contains(':')
                    if (!isIpv6Route || prefs.ipv6LeakProtection) {
                        runCatching { builder.addRoute(ip, prefix) }
                    }
                }
            // Route known hardcoded public DoH/DoT resolver IPs into TUN so third-party apps cannot bypass DNS filtering
            // (Our own DoH sockets call VpnService.protect() so Net FVP Super never loops)
            if (prefs.blockDohCanaryAndResolvers) {
                RuleEvaluator.PUBLIC_DOH_RESOLVER_IPS.forEach { resolverIp ->
                    val isIpv6 = resolverIp.contains(':')
                    if (!isIpv6 || prefs.ipv6LeakProtection) {
                        runCatching { builder.addRoute(resolverIp, if (isIpv6) 128 else 32) }
                    }
                }
            }
            // Dynamically route resolved push/in-app server IPs into local TUN so cached push sockets get dropped
            val pushBlockingEnabled = prefs.blockPushGlobal ||
                prefs.blockOverlaySignalingGlobal ||
                cachedRulesByPkg.values.any { it.blockPushForeground || it.blockPushBackground || it.blockPushInApp }
            if (pushBlockingEnabled) {
                RuleEvaluator.getKnownPushIpsSnapshot().forEach { pushIp ->
                    val isIpv6 = pushIp.contains(':')
                    if (!isIpv6 || prefs.ipv6LeakProtection) {
                        runCatching { builder.addRoute(pushIp, if (isIpv6) 128 else 32) }
                    }
                }
            }
            // Apply native HTTP proxy chaining on Android 10+ when HTTP_CONNECT proxy chaining is enabled
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                prefs.proxyChainEnabled &&
                prefs.proxyProtocol == com.example.data.model.ProxyProtocol.HTTP_CONNECT &&
                prefs.proxyHost.isNotBlank() &&
                prefs.proxyPort in 1..65535
            ) {
                runCatching {
                    val exclusions = if (prefs.proxyBypassLocalLan) {
                        listOf("localhost", "127.0.0.1", "10.*", "192.168.*")
                    } else {
                        emptyList()
                    }
                    builder.setHttpProxy(
                        android.net.ProxyInfo.buildDirectProxy(prefs.proxyHost.trim(), prefs.proxyPort, exclusions)
                    )
                }
            }
            if (prefs.vpnOnlySelectedAppsMode) {
                // Allowlist mode: ONLY apps with routeThroughVpn=true, perAppKillSwitch=true, or active Isolation Box use the VPN tunnel.
                val selectedForVpn = cachedRulesByPkg.values.filter { rule ->
                    rule.packageName != packageName && (
                        rule.routeThroughVpn ||
                            rule.perAppKillSwitch ||
                            com.example.isolation.IsolationBoxRuntime.isEffectivelyIsolated(
                                rule.packageName,
                                prefs.isolatedPackages,
                                prefs.isolationSessionActive
                            )
                        )
                }
                if (selectedForVpn.isNotEmpty()) {
                    selectedForVpn.forEach { target ->
                        runCatching { builder.addAllowedApplication(target.packageName) }
                    }
                } else {
                    // Nothing selected: keep self out so tunnel stays idle without routing self
                    runCatching { builder.addDisallowedApplication(packageName) }
                }
            } else {
                runCatching { builder.addDisallowedApplication(packageName) }
                // Split-tunnel bypass: exclude apps explicitly set Direct (!routeThroughVpn) OR Apply Rules OFF (unless Kill Switch or Isolation active)
                cachedRulesByPkg.values
                    .filter { rule ->
                        val isolated = com.example.isolation.IsolationBoxRuntime.isEffectivelyIsolated(
                            rule.packageName,
                            prefs.isolatedPackages,
                            prefs.isolationSessionActive
                        )
                        !isolated && !rule.perAppKillSwitch && (
                            !rule.routeThroughVpn || (activeMode != com.example.data.model.NetworkOnlyMode.LOCKDOWN && !rule.applyRules)
                            )
                    }
                    .forEach { bypassed ->
                        runCatching { builder.addDisallowedApplication(bypassed.packageName) }
                    }
            }
        }

        // Make-Before-Break atomic kernel handoff: establish replacement TUN BEFORE closing
        // the old TUN so zero packets leak even for a yoctosecond during rule/network reloads.
        val oldPfd: ParcelFileDescriptor?
        val oldLoopJob: Job?
        synchronized(tunnelFdLock) {
            if (isServiceDestroyed || userRequestedStop || FirewallRuntimeHub.isStopRequested() || !serviceScope.isActive) {
                return@withLock false
            }
            oldPfd = tunInterface
            oldLoopJob = packetLoopJob
        }

        val newPfd = runCatching { builder.establish() }.getOrNull()
        if (newPfd == null) {
            if (oldPfd == null) {
                FirewallRuntimeHub.setVpnRunning(false)
                FirewallRuntimeHub.updateVpnSlotHealth(false)
                runCatching {
                    repository.preferences.update { it.copy(isFirewallEnabled = false) }
                }
            }
            return@withLock oldPfd != null
        }

        // Critical race guard: if stop was requested while builder.establish() blocked on binder,
        // close the freshly created kernel TUN immediately so it never stays alive in the background.
        val accepted: Boolean
        synchronized(tunnelFdLock) {
            if (isServiceDestroyed || userRequestedStop || FirewallRuntimeHub.isStopRequested() || !serviceScope.isActive) {
                runCatching { newPfd.close() }
                runCatching { tunInterface?.close() }
                tunInterface = null
                packetLoopJob?.cancel()
                packetLoopJob = null
                accepted = false
            } else {
                tunInterface = newPfd
                packetLoopJob = serviceScope.launch(Dispatchers.IO) {
                    runPacketInspectionLoop(newPfd)
                }
                accepted = true
            }
        }
        if (!accepted) {
            FirewallRuntimeHub.setVpnRunning(false)
            FirewallRuntimeHub.updateVpnSlotHealth(false)
            return@withLock false
        }

        cachedPrefs = cachedPrefs.copy(isFirewallEnabled = true)
        runCatching {
            repository.preferences.update {
                if (!userRequestedStop && !FirewallRuntimeHub.isStopRequested()) {
                    it.copy(isFirewallEnabled = true)
                } else {
                    it
                }
            }
        }
        FirewallRuntimeHub.setVpnRunning(true)
        updateStatusNotification()

        // Safely tear down superseded TUN handle only after the new tunnel is live
        oldLoopJob?.cancel()
        if (oldPfd != null && oldPfd != newPfd) {
            runCatching { oldPfd.close() }
        }
        return@withLock true
    }

    private suspend fun runPacketInspectionLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)
        var consecutiveReadErrors = 0

        while (serviceScope.isActive && tunInterface == pfd) {
            val length = try {
                val n = input.read(buffer)
                consecutiveReadErrors = 0
                n
            } catch (e: java.io.InterruptedIOException) {
                continue
            } catch (e: java.io.IOException) {
                if (!serviceScope.isActive || tunInterface != pfd) break
                consecutiveReadErrors++
                if (consecutiveReadErrors >= 5) {
                    android.util.Log.w("NetFVP", "TUN read failed repeatedly; exiting loop for rebuild", e)
                    break
                }
                delay(50L * consecutiveReadErrors)
                continue
            }
            if (length < 0) {
                break
            }
            if (length == 0) {
                continue
            }

            val streamHoldSsdGuard = cachedPrefs.streamHoldShieldModeEnabled && cachedPrefs.streamHoldSsdWriteGuardEnabled
            ppsCounter.incrementAndGet()
            if (cachedPrefs.engineMode == EngineMode.FULL_PCAP && !streamHoldSsdGuard) {
                FirewallRuntimeHub.captureRawPacket(buffer, length)
            }

            val parsed = PacketInspector.parse(buffer, length) ?: continue
            val uid = resolveConnectionOwnerUid(parsed)
            val rule = resolveRuleForUid(uid)
            val forwardMappedDomain = ipToDomainMap[parsed.destIp].orEmpty()
            val cachedPtrHost = synchronized(reverseDnsCache) { reverseDnsCache.get(parsed.destIp) }.orEmpty()

            val eval = ruleEvaluator.evaluatePacket(
                uid = uid,
                rule = rule,
                packet = parsed,
                prefs = cachedPrefs,
                net = cachedNetState,
                endpoints = cachedEndpoints,
                dnsBlocklist = cachedBlocklist,
                reverseMappedDomain = forwardMappedDomain,
                reversePtrHost = cachedPtrHost,
                selfPackage = packageName,
                isVpnTunnelActive = true
            )

            val isBlocked = eval.decision != PacketDecision.ALLOWED
            FirewallRuntimeHub.incrementInspected(isBlocked)
            if (isBlocked) {
                blockedInSecond.incrementAndGet()
                if (eval.decision == PacketDecision.ISOLATION_BLOCKED) {
                    com.example.isolation.IsolationBoxRuntime.recordIsolatedLeakBlocked(applicationContext)
                }
            }

            // Handle both IPv4 & IPv6 DNS queries cleanly
            val isDnsQuery = parsed.protocolNumber == 17 &&
                parsed.destPort == 53 &&
                parsed.payloadLength >= 12

            if (isDnsQuery) {
                if (isBlocked) {
                    val sinkhole = PacketInspector.buildDnsSinkholeResponse(buffer, parsed)
                    if (sinkhole != null) {
                        synchronized(writeLock) {
                            runCatching { output.write(sinkhole) }
                        }
                    }
                } else {
                    val reqCopy = buffer.copyOf(length)
                    val blockInboundReply = rule?.applyRules == true && rule.blockIncomingData
                    if (!blockInboundReply) {
                        serviceScope.launch(Dispatchers.IO) {
                            val answerPayload = resolveUpstreamDnsWithCache(reqCopy, parsed)
                            if (answerPayload != null) {
                                val replyPacket = PacketInspector.wrapUdpResponse(
                                    reqCopy,
                                    parsed,
                                    answerPayload
                                )
                                if (replyPacket != null && tunInterface === pfd) {
                                    synchronized(writeLock) {
                                        runCatching { output.write(replyPacket) }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            val appName = rule?.appName ?: if (uid == Process.INVALID_UID) "System DNS / Kernel" else "UID $uid"
            val pkgName = rule?.packageName ?: "uid.$uid"
            val displayDomain = parsed.resolvedDomain.ifBlank { forwardMappedDomain }
            val resSource = when {
                parsed.dnsQueryDomain.isNotBlank() -> "DNS"
                parsed.tlsSniDomain.isNotBlank() -> "TLS SNI"
                forwardMappedDomain.isNotBlank() -> "DNS CACHE"
                cachedPtrHost.isNotBlank() -> "PTR rDNS"
                else -> "IP"
            }

            // Queue non-blocking PTR lookup through bounded worker pool (disabled in Zero-Log / SSD Guard mode)
            if (!cachedPrefs.vpnStrictZeroLogMode &&
                !streamHoldSsdGuard &&
                !cachedPrefs.disableSystemPtrLookups &&
                cachedPtrHost.isBlank() &&
                !isLocalTunAddress(parsed.destIp) &&
                !isNonRoutableForPtr(parsed.destIp) &&
                inFlightPtrLookups.add(parsed.destIp)
            ) {
                val queued = sideEffectChannel.trySend(PacketSideEffect.PtrLookup(parsed.destIp)).isSuccess
                if (!queued) {
                    inFlightPtrLookups.remove(parsed.destIp)
                }
            }

            // Always-on Discovery Scanner queued through bounded worker pool (skipped when SSD Write Guard is ON)
            if (cachedPrefs.backgroundDiscoveryScanEnabled && !streamHoldSsdGuard) {
                val hit = DiscoveryScannerEngine.classifyObservation(
                    packageName = pkgName,
                    appName = appName,
                    domain = displayDomain,
                    destIp = parsed.destIp,
                    protocolNumber = parsed.protocolNumber,
                    destPort = parsed.destPort,
                    decision = eval.decision,
                    modeSeen = DiscoveryScannerEngine.currentModeLabel(cachedPrefs)
                )
                if (hit != null) {
                    sideEffectChannel.trySend(PacketSideEffect.DiscoveryHit(hit))
                }
            }

            // Strict Zero-Log VPN Mode, StreamHold SSD Write Guard, OR global/per-app No-Log Policy stops persistent disk writes
            val suppressAppLog = cachedPrefs.vpnStrictZeroLogMode ||
                streamHoldSsdGuard ||
                cachedPrefs.noLogGlobalPolicy ||
                rule?.noLogPolicy == true
            val isDeviceOnline = cachedNetState.transport != com.example.data.model.ActiveTransport.NONE
            if (!suppressAppLog) {
                logChannel.trySend(
                    ConnectionLogEntity(
                        uid = uid,
                        packageName = pkgName,
                        appName = appName,
                        executionState = eval.executionState.name,
                        transportLabel = cachedNetState.badgeLabel,
                        protocol = parsed.protocolName,
                        sourceIp = parsed.sourceIp,
                        destIp = parsed.destIp,
                        destPort = parsed.destPort,
                        resolvedDomain = displayDomain,
                        reverseResolvedHost = cachedPtrHost,
                        resolutionSource = resSource,
                        decision = eval.decision.name,
                        reason = eval.reason,
                        bytesUp = length.toLong(),
                        bytesDown = 0L,
                        isOnlineState = isDeviceOnline
                    )
                )
            }

            if (eval.threatCategory != null || (eval.triggerInteractiveAlert && rule != null)) {
                if (eval.threatCategory == "DNS_TUNNEL") {
                    FirewallRuntimeHub.recordDnsTunnelFlagged()
                }
                val shouldRecordThreat = eval.threatCategory != null && shouldLogThreatNow(pkgName, eval.threatCategory)
                val shouldAlertApp = eval.triggerInteractiveAlert && rule != null && alertedPackages.add(rule.packageName)
                if (shouldRecordThreat || shouldAlertApp) {
                    serviceScope.launch(Dispatchers.IO) {
                        if (shouldRecordThreat && eval.threatCategory != null) {
                            repository.recordThreat(
                                ThreatEventEntity(
                                    title = when (eval.threatCategory) {
                                        "DDOS_FLOOD" -> "DDoS / High-Rate Packet Flood Mitigated"
                                        "PORT_SCAN" -> "Port-Scan Probe Detected"
                                        "NEARBY_PROBE" -> "Blocked Local Nearby Discovery Probe"
                                        "MALWARE_DNS" -> "Malicious Domain Sinkholed"
                                        "DNS_TUNNEL" -> "DNS Tunneling / Data Exfiltration Blocked"
                                        "CLOUD_C2_EXFIL" -> "Covert Cloud C2 / Spyware Exfiltration Blocked"
                                        "DOH_BYPASS" -> "Hardcoded DoH / DoT Bypass Attempt Blocked"
                                        "STUN_WEBRTC_LEAK" -> "STUN / WebRTC IP-Leak Blocked"
                                        "QUIC_BYPASS" -> "QUIC / HTTP3 Bypass Blocked (Forced TCP)"
                                        "PLAINTEXT_HTTP" -> "Insecure Plaintext HTTP Blocked"
                                        "DANGEROUS_PORT" -> "High-Risk Port Attempt Blocked"
                                        "HOMOGRAPH_PHISHING" -> "IDN Homograph / Phishing Domain Blocked"
                                        "STINGRAY_2G" -> "2G Downgrade / IMSI-Catcher Guard Triggered"
                                        "ISOLATION_AIRGAP" -> "Isolation Box Air-Gap Blocked Traffic"
                                        "ISOLATION_BG" -> "Isolation Box Sealed Background Leak"
                                        "ISOLATION_LAN" -> "Isolation Box Blocked Local LAN Probe"
                                        "ISOLATION_PROTOCOL" -> "Isolation Box Blocked Cleartext/QUIC/STUN"
                                        "METADATA_SSRF" -> "Cloud Metadata / SSRF Probe Blocked"
                                        "EXPLOIT_PAYLOAD" -> "Web / App Exploit Payload Blocked"
                                        "PAYMENT_CLEARTEXT" -> "Payment Shield Blocked Insecure HTTP"
                                        "PAYMENT_QUIC" -> "Payment Shield Forced Audited TLS (Blocked QUIC)"
                                        "PAYMENT_STUN" -> "Payment Shield Blocked WebRTC/STUN Leak"
                                        "IP_SHARING" -> "IP-Sharing / STUN Probe Blocked"
                                        "LOCATION_BLOCK" -> "Live / Geo-IP Location Endpoint Blocked"
                                        "LIVESTREAM_TELEMETRY" -> "Livestream SDK Telemetry Blocked (Media Preserved)"
                                        "STREAM_PUSH_CONTROL" -> "Livestream Push/Control Telemetry Blocked"
                                        "PUSH_BLOCKED" -> "Push Messaging Endpoint Blocked"
                                        "IN_APP_OVERLAY_BLOCKED" -> "In-App Overlay / Prompt Trigger Blocked"
                                        "ISOLATION_TRACKER_AD" -> "Isolation Box Stripped Ad / Tracker"
                                        "LOG_SHARE_BLOCKED" -> "App Log / Crash Upload Blocked"
                                        "OUTGOING_BLOCKED" -> "Outgoing Data Share Blocked"
                                        "INCOMING_BLOCKED" -> "Incoming Data Share Blocked"
                                        "STREAM_PIN_LOCK_BLOCKED" -> "Livestream PIN-Lock Trigger Blocked"
                                        "STREAM_SERVER_CUT_BLOCKED" -> "Livestream Server-Cut Signal Blocked"
                                        "KEYLOGGER_BLOCKED" -> "Suspected Keylogger Channel Blocked"
                                        "SHORT_CONN_BLOCKED" -> "Short / Ephemeral Connection Blocked"
                                        "PLAY_SERVICES_BLOCKED" -> "Google Play Services Blocked"
                                        "OTHER_VPN_BLOCKED" -> "Competing VPN / Tunnel Blocked"
                                        "RAW_IP_BLOCKED" -> "Direct Raw-IP Access Blocked"
                                        "CROSS_APP_BLOCKED" -> "Cross-App / Local IPC Blocked"
                                        "BLUR_OVERLAY_BLOCKED" -> "Blur / Scrim Overlay Trigger Blocked"
                                        "VPN_KILLSWITCH_BLOCKED" -> "Per-App VPN Kill Switch Locked"
                                        "FINGERPRINT_BLOCKED" -> "Anti-Fingerprinting / Replay SDK Blocked"
                                        "AUTO_UPDATE_BLOCKED" -> "Silent Auto-Update / OTA Blocked"
                                        "WEBRTC_BLOCKED" -> "WebRTC / STUN / TURN Leak Blocked"
                                        "SMTP_BLOCKED" -> "SMTP Mail Relay Exfiltration Blocked"
                                        "REMOTE_P2P_BLOCKED" -> "Remote-Access / P2P Port Blocked"
                                        "CLOUD_EXFIL_BLOCKED" -> "Cloud-Drive / Bot Exfiltration Blocked"
                                        "CRYPTO_MINING_BLOCKED" -> "StreamHold Blocked Crypto-Mining Pool"
                                        "FTP_HACK_BLOCKED" -> "StreamHold Blocked Insecure FTP/TFTP"
                                        "POPUP_BLOCKED" -> "StreamHold Blocked Popup / Overlay"
                                        "INSECURE_PORT_BLOCKED" -> "StreamHold Blocked Insecure Port"
                                        "INSECURE_CONNECTION_BLOCKED" -> "StreamHold Blocked Insecure Connection"
                                        else -> "Firewall Threat Mitigated"
                                    },
                                    description = "$appName -> ${displayDomain.ifBlank { "${parsed.destIp}:${parsed.destPort}" }} (${eval.reason})",
                                    sourceInfo = pkgName,
                                    category = eval.threatCategory,
                                    severity = when (eval.threatCategory) {
                                        "DDOS_FLOOD", "MALWARE_DNS", "DNS_TUNNEL", "CLOUD_C2_EXFIL", "DANGEROUS_PORT", "HOMOGRAPH_PHISHING", "STINGRAY_2G", "METADATA_SSRF", "EXPLOIT_PAYLOAD", "DNS_REBINDING", "KEYLOGGER_BLOCKED", "OTHER_VPN_BLOCKED", "VPN_KILLSWITCH_BLOCKED", "CLOUD_EXFIL_BLOCKED", "REMOTE_P2P_BLOCKED", "CRYPTO_MINING_BLOCKED", "FTP_HACK_BLOCKED" -> ThreatSeverity.CRITICAL.name
                                        "PORT_SCAN", "DOH_BYPASS", "STUN_WEBRTC_LEAK", "PLAINTEXT_HTTP", "ISOLATION_AIRGAP", "ISOLATION_LAN", "ISOLATION_PROTOCOL", "PAYMENT_CLEARTEXT", "PAYMENT_STUN", "IP_SHARING", "LOCATION_BLOCK", "STREAM_PIN_LOCK_BLOCKED", "STREAM_SERVER_CUT_BLOCKED", "RAW_IP_BLOCKED", "BLUR_OVERLAY_BLOCKED", "CROSS_APP_BLOCKED", "WEBRTC_BLOCKED", "SMTP_BLOCKED", "INSECURE_PORT_BLOCKED", "INSECURE_CONNECTION_BLOCKED", "POPUP_BLOCKED" -> ThreatSeverity.HIGH.name
                                        else -> ThreatSeverity.MEDIUM.name
                                    },
                                    actionTaken = eval.decision.label
                                )
                            )
                        }

                        if (shouldAlertApp && rule != null) {
                            postInteractiveAppNotification(rule)
                        }
                    }
                }
            }
        }
    }

    private fun resolveUpstreamDnsWithCache(requestPacket: ByteArray, parsed: ParsedPacket): ByteArray? {
        val dnsPayload = requestPacket.copyOfRange(parsed.payloadOffset, parsed.totalLength)
        val qtype = PacketInspector.extractDnsQtype(dnsPayload)
        val cacheKey = "${parsed.ipVersion}:${parsed.dnsQueryDomain}:$qtype"
        val now = System.currentTimeMillis()

        if (parsed.dnsQueryDomain.isNotBlank()) {
            val cached = synchronized(dnsCache) { dnsCache.get(cacheKey) }
            if (cached != null && now < cached.expiresAtMs && cached.payload.size >= 12) {
                // Patch the 2-byte Transaction ID so cached answer matches current query
                val patched = cached.payload.copyOf()
                patched[0] = dnsPayload[0]
                patched[1] = dnsPayload[1]
                FirewallRuntimeHub.recordDnsResolution(fromCache = true, latencyMs = 0L)
                return patched
            }
        }

        val startMs = SystemClock.elapsedRealtime()
        val (answer, usedFailover) = resolveUpstreamDnsNetwork(dnsPayload)
        val rttMs = (SystemClock.elapsedRealtime() - startMs).coerceAtLeast(1L)
        if (answer != null && answer.size >= 12) {
            FirewallRuntimeHub.recordDnsResolution(
                fromCache = false,
                latencyMs = rttMs,
                usedFailover = usedFailover
            )
            if (parsed.dnsQueryDomain.isNotBlank()) {
                val ips = PacketInspector.extractDnsAnswerIps(answer)
                val queryLower = parsed.dnsQueryDomain.lowercase()
                if (RuleEvaluator.isPushControlHost(queryLower) || RuleEvaluator.isInAppPromptHost(queryLower)) {
                    ips.forEach { RuleEvaluator.recordPushServerIp(it) }
                }
                val isExplicitLocalSuffix = queryLower.endsWith(".local") ||
                    queryLower.endsWith(".lan") ||
                    queryLower.endsWith(".home") ||
                    queryLower.endsWith(".internal")
                if (cachedPrefs.dnsRebindingGuardEnabled && !isExplicitLocalSuffix) {
                    val rebindIp = ips.firstOrNull { PacketInspector.isPrivateOrMetadataIp(it) }
                    if (rebindIp != null) {
                        serviceScope.launch(Dispatchers.IO) {
                            if (shouldLogThreatNow(queryLower, "DNS_REBINDING")) {
                                repository.recordThreat(
                                    ThreatEventEntity(
                                        title = "DNS Rebinding / SSRF IP Response Blocked",
                                        description = "Public domain $queryLower resolved to private/metadata IP $rebindIp",
                                        sourceInfo = queryLower,
                                        category = "DNS_REBINDING",
                                        severity = ThreatSeverity.CRITICAL.name,
                                        actionTaken = "DNS Answer Sinkholed (0.0.0.0)"
                                    )
                                )
                            }
                        }
                        val sinkholeFull = PacketInspector.buildDnsSinkholeResponse(requestPacket, parsed)
                        if (sinkholeFull != null && sinkholeFull.size > parsed.payloadOffset) {
                            return sinkholeFull.copyOfRange(parsed.payloadOffset, sinkholeFull.size)
                        }
                    }
                }
                synchronized(dnsCache) {
                    dnsCache.put(cacheKey, CachedDnsAnswer(answer.copyOf(), now + 90_000L))
                }
                for (ip in ips) {
                    if (ipToDomainMap.size > 1800) ipToDomainMap.clear()
                    ipToDomainMap[ip] = parsed.dnsQueryDomain
                }
            }
        }
        return answer
    }

    private fun isLocalTunAddress(ip: String): Boolean {
        return ip == LOCAL_TUN_IPV4 || ip == LOCAL_DNS_IPV4 ||
            ip == LOCAL_TUN_IPV6 || ip == LOCAL_DNS_IPV6 ||
            ip.startsWith("127.") || ip == "::1" || ip == "0.0.0.0"
    }

    private fun isNonRoutableForPtr(ip: String): Boolean {
        if (ip.isBlank()) return true
        val lower = ip.lowercase()
        if (lower.startsWith("ff") || lower.startsWith("fe80:") || lower == "::") return true
        if (lower.startsWith("169.254.") || lower.startsWith("255.")) return true
        val firstOctet = lower.substringBefore('.').toIntOrNull()
        return firstOctet != null && (firstOctet in 224..255 || firstOctet == 0)
    }

    private fun shouldLogThreatNow(pkgName: String, category: String): Boolean {
        val now = SystemClock.elapsedRealtime()
        val key = "$pkgName|$category"
        val prev = recentThreatTimestamps[key]
        if (prev != null && now - prev < 15_000L) return false
        if (recentThreatTimestamps.size > 256) recentThreatTimestamps.clear()
        recentThreatTimestamps[key] = now
        return true
    }

    private fun executeDohPost(url: String, dnsPayload: ByteArray): ByteArray? = runCatching {
        val req = Request.Builder()
            .url(url)
            .header("Accept", "application/dns-message")
            .post(dnsPayload.toRequestBody("application/dns-message".toMediaType()))
            .build()
        getActiveDohClient().newCall(req).execute().use { resp ->
            if (resp.isSuccessful) resp.body?.bytes() else null
        }
    }.getOrNull()

    private fun resolveUpstreamDnsNetwork(dnsPayload: ByteArray): Pair<ByteArray?, Boolean> {
        val prefs = cachedPrefs

        if (prefs.dohEnabled) {
            val primaryUrl = if (prefs.dohProvider == DohProvider.CUSTOM) {
                prefs.customDohUrl.ifBlank { DohProvider.CLOUDFLARE.url }
            } else {
                prefs.dohProvider.url
            }
            val primaryResult = executeDohPost(primaryUrl, dnsPayload)
            if (primaryResult != null && primaryResult.size >= 12) {
                return primaryResult to false
            }

            // Secondary encrypted DoH failover uses ONLY audited zero-log providers (Mullvad / DNS0.eu / Quad9)
            val failoverCandidates = listOf(
                DohProvider.MULLVAD.url,
                DohProvider.DNS0_ZERO.url,
                DohProvider.QUAD9.url
            ).filter { it != primaryUrl }
            for (failoverUrl in failoverCandidates) {
                val failoverResult = executeDohPost(failoverUrl, dnsPayload)
                if (failoverResult != null && failoverResult.size >= 12) {
                    return failoverResult to true
                }
            }
        }

        // Block unencrypted plaintext UDP port 53 fallback unless user explicitly opted in (never allowed in Strict Zero-Log mode!)
        if (!prefs.allowPlaintextDnsFallback || prefs.vpnStrictZeroLogMode) {
            return null to false
        }

        val udpFallback = runCatching {
            val upstreamIp = prefs.dohProvider.bootstrapIp.ifBlank { "194.242.2.2" }
            val socket = DatagramSocket()
            protect(socket)
            socket.soTimeout = 2500
            socket.use { s ->
                val outPacket = DatagramPacket(
                    dnsPayload,
                    dnsPayload.size,
                    InetAddress.getByName(upstreamIp),
                    53
                )
                s.send(outPacket)
                val recvBuf = ByteArray(2048)
                val inPacket = DatagramPacket(recvBuf, recvBuf.size)
                s.receive(inPacket)
                recvBuf.copyOf(inPacket.length)
            }
        }.getOrNull()
        return udpFallback to false
    }

    private fun resolveConnectionOwnerUid(parsed: ParsedPacket): Int {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val flowKey = FlowUidCache.FlowKey(
                protocol = parsed.protocolNumber,
                srcIp = parsed.sourceIp,
                srcPort = parsed.sourcePort,
                dstIp = parsed.destIp,
                dstPort = parsed.destPort
            )
            flowUidCache.get(flowKey)?.let { cachedUid ->
                if (cachedUid != Process.INVALID_UID) return cachedUid
            }
            val uid = runCatching {
                connectivityManager.getConnectionOwnerUid(
                    parsed.protocolNumber,
                    InetSocketAddress(InetAddress.getByName(parsed.sourceIp), parsed.sourcePort),
                    InetSocketAddress(InetAddress.getByName(parsed.destIp), parsed.destPort)
                )
            }.getOrDefault(Process.INVALID_UID)
            if (uid != Process.INVALID_UID) {
                flowUidCache.put(flowKey, uid)
                return uid
            }
        }
        val fgPkg = cachedNetState.foregroundPackage
        if (fgPkg != null) {
            cachedRulesByPkg[fgPkg]?.let { return it.uid }
        }
        return Process.INVALID_UID
    }

    private fun resolveRuleForUid(uid: Int): AppRuleEntity? {
        if (uid == Process.INVALID_UID) return null
        val candidates = cachedRulesByUidList[uid]
        if (!candidates.isNullOrEmpty()) {
            if (candidates.size == 1) return candidates.first()
            val fgPkg = cachedNetState.foregroundPackage
            if (fgPkg != null) {
                candidates.firstOrNull { it.packageName == fgPkg }?.let { return it }
            }
            if (cachedPrefs.isLockdownMode) {
                candidates.firstOrNull { it.bypassLockdown }?.let { return it }
            }
            return candidates.firstOrNull { it.isCustomConfigured } ?: candidates.first()
        }
        val pkgs = runCatching { packageManager.getPackagesForUid(uid) }.getOrNull().orEmpty()
        for (pkg in pkgs) {
            cachedRulesByPkg[pkg]?.let { return it }
        }
        return null
    }

    private fun startTelemetryLoop() {
        telemetryJob?.cancel()
        telemetryJob = serviceScope.launch(Dispatchers.Default) {
            var tickCount = 0
            while (isActive) {
                delay(1000L)
                tickCount++
                val pps = ppsCounter.getAndSet(0)
                val blk = blockedInSecond.getAndSet(0)
                FirewallRuntimeHub.flushTelemetrySnapshot()
                FirewallRuntimeHub.updatePps(pps)
                FirewallRuntimeHub.appendThroughputSample(blk)
                updateStatusNotification()

                // Continuous live StreamHold 24x7 Auto-Watchdog (every 15 seconds while VPN is running)
                if (tickCount % 15 == 0 && cachedPrefs.streamHoldShieldModeEnabled && cachedPrefs.streamHoldWatchdogEnabled && !userRequestedStop && !FirewallRuntimeHub.isStopRequested()) {
                    serviceScope.launch(Dispatchers.IO) {
                        val prefsSnap = runCatching { repository.preferences.getSnapshot() }.getOrDefault(cachedPrefs)
                        if (!prefsSnap.streamHoldShieldModeEnabled || !prefsSnap.streamHoldWatchdogEnabled) return@launch
                        val rulesSnap = cachedRulesByPkg.values.toList()
                        val seal = StreamHoldWatchdogEngine.auditAndSeal(
                            prefs = prefsSnap,
                            appRules = rulesSnap,
                            isVpnRunning = FirewallRuntimeHub.isVpnRunning.value,
                            activeNetwork = cachedNetState
                        )
                        if (seal.report.sealedCount > 0) {
                            cachedPrefs = seal.updatedPrefs
                            repository.preferences.update { current ->
                                seal.updatedPrefs.copy(
                                    isFirewallEnabled = current.isFirewallEnabled,
                                    humanVpnTargetOn = current.humanVpnTargetOn,
                                    lastHumanVpnToggleMs = current.lastHumanVpnToggleMs
                                )
                            }
                            if (seal.updatedRules != rulesSnap) {
                                repository.upsertRulesBatch(seal.updatedRules)
                            }
                            scheduleDebouncedTunnelReload()
                        }
                    }
                }
            }
        }
    }

    private fun ensureNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_VPN,
                    getString(R.string.notif_channel_vpn_name),
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = getString(R.string.notif_channel_vpn_desc)
                    setShowBadge(false)
                }
            )
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ALERTS,
                    getString(R.string.notif_channel_alerts_name),
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {
                    description = getString(R.string.notif_channel_alerts_desc)
                }
            )
        }
    }

    private fun buildStatusNotification(): Notification {
        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val lockdownPending = PendingIntent.getBroadcast(
            this,
            10,
            Intent(this, FirewallActionReceiver::class.java).apply {
                action = FirewallActionReceiver.ACTION_TOGGLE_LOCKDOWN
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val pausePending = PendingIntent.getBroadcast(
            this,
            11,
            Intent(this, FirewallActionReceiver::class.java).apply {
                action = FirewallActionReceiver.ACTION_PAUSE_FIREWALL
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val statusTitle = if (cachedPrefs.isLockdownMode) {
            "LOCKDOWN ACTIVE · ${cachedNetState.badgeLabel}"
        } else {
            "Shield Active · ${cachedNetState.badgeLabel}"
        }
        val statusText = "Blocked: ${FirewallRuntimeHub.sessionPacketsBlocked.value} · " +
            "Mode: ${cachedPrefs.engineMode.title}"

        return NotificationCompat.Builder(this, CHANNEL_VPN)
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setContentTitle(statusTitle)
            .setContentText(statusText)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openAppIntent)
            .addAction(
                0,
                if (cachedPrefs.isLockdownMode) "Exit Lockdown" else getString(R.string.action_lockdown),
                lockdownPending
            )
            .addAction(
                0,
                if (cachedPrefs.humanOnlyVpnControl) "Open" else getString(R.string.action_pause),
                pausePending
            )
            .build()
    }

    private fun updateStatusNotification() {
        val sig = "${cachedPrefs.isLockdownMode}|${cachedNetState.badgeLabel}|${FirewallRuntimeHub.sessionPacketsBlocked.value}|${cachedPrefs.engineMode.name}"
        if (sig == lastNotifSignature) return
        lastNotifSignature = sig
        val nm = getSystemService(NotificationManager::class.java)
        runCatching { nm.notify(NOTIF_ID_VPN, buildStatusNotification()) }
    }

    private fun postInteractiveAppNotification(rule: AppRuleEntity) {
        val allowPending = PendingIntent.getBroadcast(
            this,
            rule.uid * 2,
            Intent(this, FirewallActionReceiver::class.java).apply {
                action = FirewallActionReceiver.ACTION_ALLOW_APP
                putExtra(FirewallActionReceiver.EXTRA_PACKAGE_NAME, rule.packageName)
                putExtra(FirewallActionReceiver.EXTRA_NOTIF_ID, rule.uid)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val blockPending = PendingIntent.getBroadcast(
            this,
            rule.uid * 2 + 1,
            Intent(this, FirewallActionReceiver::class.java).apply {
                action = FirewallActionReceiver.ACTION_BLOCK_APP
                putExtra(FirewallActionReceiver.EXTRA_PACKAGE_NAME, rule.packageName)
                putExtra(FirewallActionReceiver.EXTRA_NOTIF_ID, rule.uid)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val notif = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setContentTitle("New App Connecting: ${rule.appName}")
            .setContentText("${rule.packageName} requested network access on ${cachedNetState.badgeLabel}")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .addAction(0, getString(R.string.action_allow), allowPending)
            .addAction(0, getString(R.string.action_block), blockPending)
            .build()

        runCatching { getSystemService(NotificationManager::class.java).notify(rule.uid, notif) }
    }

    private fun postSecurityAlertNotification(title: String, detail: String) {
        val notif = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setContentTitle(title)
            .setContentText(detail)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify((System.currentTimeMillis() % 10000).toInt() + 2000, notif)
        }
    }

    private fun postRevokeRecoveryNotification(detail: String) {
        val openAppIntent = PendingIntent.getActivity(
            this,
            9106,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val openVpnSettingsIntent = PendingIntent.getActivity(
            this,
            9108,
            Intent(Settings.ACTION_VPN_SETTINGS).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notif = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setContentTitle("ALERT: Firewall Interrupted / Revoked")
            .setContentText(detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(detail))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(openAppIntent)
            .addAction(0, "Re-Arm Shield", openAppIntent)
            .addAction(0, "Lock Always-On VPN", openVpnSettingsIntent)
            .setAutoCancel(true)
            .build()
        runCatching {
            getSystemService(NotificationManager::class.java).notify(9107, notif)
        }
    }

    companion object {
        const val ACTION_START = "com.example.netfvp.ACTION_START"
        const val ACTION_START_HUMAN = "com.example.netfvp.ACTION_START_HUMAN"
        const val ACTION_STOP = "com.example.netfvp.ACTION_STOP"
        const val ACTION_RELOAD = "com.example.netfvp.ACTION_RELOAD"
        const val ALARM_REQUEST_CODE_RESURRECT = 9105

        private const val LOCAL_TUN_IPV4 = "10.215.173.1"
        private const val LOCAL_DNS_IPV4 = "10.215.173.2"
        private const val LOCAL_TUN_IPV6 = "fd00:10:215:173::1"
        private const val LOCAL_DNS_IPV6 = "fd00:10:215:173::2"

        private const val CHANNEL_VPN = "net_fvp_vpn_status"
        private const val CHANNEL_ALERTS = "net_fvp_security_alerts"
        private const val NOTIF_ID_VPN = 7001

        /**
         * Pure decision guard preventing automatic, sticky, Always-On, or watchdog restarts
         * after the human turned the VPN OFF or while Human-Only VPN Control Lock is enabled.
         */
        internal fun shouldAllowStart(
            action: String?,
            stopRequested: Boolean,
            humanOnlyLock: Boolean,
            humanVpnTargetOn: Boolean,
            isFirewallEnabled: Boolean
        ): Boolean {
            if (action == ACTION_START_HUMAN) return true
            if (stopRequested) return false
            if (humanOnlyLock && !humanVpnTargetOn) return false
            if (action == null && !isFirewallEnabled) return false
            return true
        }

        internal fun shouldResurrectOnDestroy(
            humanOnlyLock: Boolean,
            stopRequested: Boolean,
            isFirewallEnabled: Boolean,
            revokedBySystem: Boolean,
            preventAutoDisconnect: Boolean,
            autoReconnectOnRevoke: Boolean
        ): Boolean {
            if (humanOnlyLock || stopRequested || !isFirewallEnabled) return false
            return !revokedBySystem || (preventAutoDisconnect && autoReconnectOnRevoke)
        }
    }
}
