package com.example.vpn

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import com.example.data.model.ActiveNetworkState
import com.example.data.model.ThroughputPoint
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.lang.ref.WeakReference
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

data class AntiKillRuntimeState(
    val isAlwaysOnActive: Boolean = false,
    val isKernelLockdownActive: Boolean = false,
    val watchdogRecoveries: Int = 0,
    val lastRevokeAlertMs: Long = 0L,
    val lastReconnectAttemptMs: Long = 0L,
    val vpnSlotHealthy: Boolean = false
)

data class DnsEngineTelemetry(
    val totalQueries: Long = 0L,
    val cacheHits: Long = 0L,
    val lastLatencyMs: Long = 0L,
    val dohFailovers: Int = 0,
    val dnsTunnelsFlagged: Int = 0
) {
    val cacheHitPercent: Int
        get() = if (totalQueries <= 0L) 0 else ((cacheHits * 100L) / totalQueries).toInt().coerceIn(0, 100)
}

object FirewallRuntimeHub {

    private var appContext: Context? = null

    private val _isVpnRunning = MutableStateFlow(false)
    val isVpnRunning: StateFlow<Boolean> = _isVpnRunning.asStateFlow()

    private val _lastKnownHumanOnlyVpnLock = MutableStateFlow(true)
    val lastKnownHumanOnlyVpnLock: StateFlow<Boolean> = _lastKnownHumanOnlyVpnLock.asStateFlow()

    private val _antiKillState = MutableStateFlow(AntiKillRuntimeState())
    val antiKillState: StateFlow<AntiKillRuntimeState> = _antiKillState.asStateFlow()

    @Volatile
    private var userStopRequested: Boolean = false

    @Volatile
    private var activeServiceRef: WeakReference<NetFvpVpnService>? = null

    fun isStopRequested(): Boolean = userStopRequested

    fun markStopRequested(requested: Boolean) {
        userStopRequested = requested
    }

    internal fun registerActiveService(service: NetFvpVpnService) {
        activeServiceRef = WeakReference(service)
    }

    internal fun clearActiveService(service: NetFvpVpnService) {
        if (activeServiceRef?.get() === service) {
            activeServiceRef = null
        }
    }

    fun cancelPendingResurrection(context: Context) {
        val appCtx = context.applicationContext
        FirewallWatchdogJobService.cancelWatchdog(appCtx)
        runCatching {
            val alarmManager = appCtx.getSystemService(AlarmManager::class.java) ?: return@runCatching
            val restartIntent = Intent(appCtx, NetFvpVpnService::class.java).apply {
                action = NetFvpVpnService.ACTION_START
            }
            val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_NO_CREATE
            val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                PendingIntent.getForegroundService(
                    appCtx,
                    NetFvpVpnService.ALARM_REQUEST_CODE_RESURRECT,
                    restartIntent,
                    flags
                )
            } else {
                PendingIntent.getService(
                    appCtx,
                    NetFvpVpnService.ALARM_REQUEST_CODE_RESURRECT,
                    restartIntent,
                    flags
                )
            }
            if (pi != null) {
                alarmManager.cancel(pi)
                pi.cancel()
            }
        }.onFailure {
            android.util.Log.w("NetFVP", "Failed to cancel pending VPN resurrection alarm", it)
        }
    }

    fun updateHumanOnlyVpnLock(locked: Boolean) {
        _lastKnownHumanOnlyVpnLock.value = locked
    }

    private val _dnsTelemetry = MutableStateFlow(DnsEngineTelemetry())
    val dnsTelemetry: StateFlow<DnsEngineTelemetry> = _dnsTelemetry.asStateFlow()

    private val _activeNetwork = MutableStateFlow(ActiveNetworkState())
    val activeNetwork: StateFlow<ActiveNetworkState> = _activeNetwork.asStateFlow()

    private val _sessionPacketsInspected = MutableStateFlow(0L)
    val sessionPacketsInspected: StateFlow<Long> = _sessionPacketsInspected.asStateFlow()

    private val _sessionPacketsBlocked = MutableStateFlow(0L)
    val sessionPacketsBlocked: StateFlow<Long> = _sessionPacketsBlocked.asStateFlow()

    private val _currentPps = MutableStateFlow(0)
    val currentPps: StateFlow<Int> = _currentPps.asStateFlow()

    private val _throughputHistory = MutableStateFlow<List<ThroughputPoint>>(emptyList())
    val throughputHistory: StateFlow<List<ThroughputPoint>> = _throughputHistory.asStateFlow()

    private val rawPcapBuffer = ArrayDeque<Pair<Long, ByteArray>>(600)
    @Volatile
    private var lastTotalBytes: Long = -1L

    // Hot-path lock-free counters flushed into StateFlows max 1x/sec (prevents per-packet CAS/recomposition churn)
    private val inspectedCounter = AtomicLong(0L)
    private val blockedCounter = AtomicLong(0L)
    private val dnsTotalCounter = AtomicLong(0L)
    private val dnsCacheHitCounter = AtomicLong(0L)
    private val dnsLastLatencyMs = AtomicLong(0L)
    private val dnsFailoverCounter = AtomicInteger(0)
    private val dnsTunnelCounter = AtomicInteger(0)
    private val lastTelemetryFlushMs = AtomicLong(0L)

    fun attachContext(context: Context) {
        appContext = context.applicationContext
    }

    fun setVpnRunning(running: Boolean) {
        _isVpnRunning.value = running
        appContext?.let { NetFvpTileService.requestTileSync(it) }
    }

    fun updateAntiKillKernelStatus(isAlwaysOn: Boolean, isKernelLockdown: Boolean) {
        _antiKillState.update {
            it.copy(
                isAlwaysOnActive = isAlwaysOn,
                isKernelLockdownActive = isKernelLockdown
            )
        }
    }

    fun recordWatchdogRecovery() {
        _antiKillState.update { it.copy(watchdogRecoveries = it.watchdogRecoveries + 1) }
    }

    fun recordRevokeAlert() {
        _antiKillState.update { it.copy(lastRevokeAlertMs = System.currentTimeMillis(), vpnSlotHealthy = false) }
    }

    fun updateVpnSlotHealth(healthy: Boolean) {
        _antiKillState.update { it.copy(vpnSlotHealthy = healthy) }
    }

    fun recordReconnectAttempt() {
        _antiKillState.update { it.copy(lastReconnectAttemptMs = System.currentTimeMillis()) }
    }

    fun recordDnsResolution(fromCache: Boolean, latencyMs: Long, usedFailover: Boolean = false) {
        dnsTotalCounter.incrementAndGet()
        if (fromCache) {
            dnsCacheHitCounter.incrementAndGet()
        } else {
            dnsLastLatencyMs.set(latencyMs)
        }
        if (usedFailover) {
            dnsFailoverCounter.incrementAndGet()
        }
        maybeFlushTelemetryThrottled()
    }

    fun recordDnsTunnelFlagged() {
        dnsTunnelCounter.incrementAndGet()
        maybeFlushTelemetryThrottled()
    }

    fun updateActiveNetwork(state: ActiveNetworkState) {
        _activeNetwork.value = state
    }

    fun incrementInspected(blocked: Boolean) {
        inspectedCounter.incrementAndGet()
        if (blocked) {
            blockedCounter.incrementAndGet()
        }
        maybeFlushTelemetryThrottled()
    }

    private fun maybeFlushTelemetryThrottled() {
        val now = System.currentTimeMillis()
        val prev = lastTelemetryFlushMs.get()
        if (now - prev >= 1_000L && lastTelemetryFlushMs.compareAndSet(prev, now)) {
            flushTelemetrySnapshot()
        }
    }

    fun flushTelemetrySnapshot() {
        lastTelemetryFlushMs.set(System.currentTimeMillis())
        _sessionPacketsInspected.value = inspectedCounter.get()
        _sessionPacketsBlocked.value = blockedCounter.get()
        _dnsTelemetry.value = DnsEngineTelemetry(
            totalQueries = dnsTotalCounter.get(),
            cacheHits = dnsCacheHitCounter.get(),
            lastLatencyMs = dnsLastLatencyMs.get(),
            dohFailovers = dnsFailoverCounter.get(),
            dnsTunnelsFlagged = dnsTunnelCounter.get()
        )
    }

    internal fun resetTelemetryForTesting() {
        inspectedCounter.set(0L)
        blockedCounter.set(0L)
        dnsTotalCounter.set(0L)
        dnsCacheHitCounter.set(0L)
        dnsLastLatencyMs.set(0L)
        dnsFailoverCounter.set(0)
        dnsTunnelCounter.set(0)
        lastTelemetryFlushMs.set(0L)
        flushTelemetrySnapshot()
    }

    fun updatePps(pps: Int) {
        _currentPps.value = pps
    }

    fun appendThroughputSample(blockedDelta: Int) {
        val nowBytes = (TrafficStats.getTotalRxBytes().coerceAtLeast(0L) +
            TrafficStats.getTotalTxBytes().coerceAtLeast(0L))
        val prev = lastTotalBytes
        val kbps = if (prev < 0L) {
            0f
        } else {
            ((nowBytes - prev).coerceAtLeast(0L) / 1024f)
        }
        lastTotalBytes = nowBytes

        _throughputHistory.update { existing ->
            val next = ArrayList<ThroughputPoint>(31)
            if (existing.size >= 30) {
                next.addAll(existing.subList(existing.size - 29, existing.size))
            } else {
                next.addAll(existing)
            }
            next.add(
                ThroughputPoint(
                    timestampMs = System.currentTimeMillis(),
                    allowedKbps = kbps,
                    blockedCount = blockedDelta
                )
            )
            next
        }
    }

    fun captureRawPacket(packet: ByteArray, length: Int) {
        synchronized(rawPcapBuffer) {
            if (rawPcapBuffer.size >= 500) {
                rawPcapBuffer.removeFirst()
            }
            rawPcapBuffer.addLast(System.currentTimeMillis() to packet.copyOf(length))
        }
    }

    fun getCapturedPacketsSnapshot(): List<Pair<Long, ByteArray>> {
        synchronized(rawPcapBuffer) {
            return rawPcapBuffer.toList()
        }
    }

    fun clearCapturedPackets() {
        synchronized(rawPcapBuffer) {
            rawPcapBuffer.clear()
        }
    }

    fun startVpnService(context: Context, humanInitiated: Boolean = false): Boolean {
        if (VpnService.prepare(context) != null) return false
        if (humanInitiated) {
            userStopRequested = false
        } else if (userStopRequested || _lastKnownHumanOnlyVpnLock.value) {
            return false
        }
        val intent = Intent(context, NetFvpVpnService::class.java).apply {
            action = if (humanInitiated) {
                NetFvpVpnService.ACTION_START_HUMAN
            } else {
                NetFvpVpnService.ACTION_START
            }
        }
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
            true
        }.onFailure {
            android.util.Log.w("NetFVP", "Failed to start NetFvpVpnService", it)
        }.getOrDefault(false)
    }

    fun stopVpnService(context: Context): Boolean {
        userStopRequested = true
        cancelPendingResurrection(context)
        val closedActive = runCatching {
            activeServiceRef?.get()?.forceStopFromHub() == true
        }.onFailure {
            android.util.Log.w("NetFVP", "Failed direct force-stop of NetFvpVpnService", it)
        }.getOrDefault(false)
        // stopService invokes onDestroy without triggering Android 8+ background startService restrictions
        val stoppedService = runCatching {
            context.stopService(Intent(context, NetFvpVpnService::class.java))
        }.onFailure {
            android.util.Log.w("NetFVP", "Failed to stop NetFvpVpnService", it)
        }.getOrDefault(false)
        setVpnRunning(false)
        updateVpnSlotHealth(false)
        return closedActive || stoppedService || !_isVpnRunning.value
    }

    fun reloadVpnRules(context: Context) {
        if (!_isVpnRunning.value || userStopRequested) return
        val intent = Intent(context, NetFvpVpnService::class.java).apply {
            action = NetFvpVpnService.ACTION_RELOAD
        }
        runCatching { context.startService(intent) }
            .onFailure { android.util.Log.w("NetFVP", "Failed to reload VPN rules", it) }
    }
}
