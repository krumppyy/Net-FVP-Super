package com.example.vpn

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
import java.util.ArrayDeque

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

    private val _antiKillState = MutableStateFlow(AntiKillRuntimeState())
    val antiKillState: StateFlow<AntiKillRuntimeState> = _antiKillState.asStateFlow()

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
        _dnsTelemetry.update {
            it.copy(
                totalQueries = it.totalQueries + 1L,
                cacheHits = if (fromCache) it.cacheHits + 1L else it.cacheHits,
                lastLatencyMs = if (fromCache) it.lastLatencyMs else latencyMs,
                dohFailovers = if (usedFailover) it.dohFailovers + 1 else it.dohFailovers
            )
        }
    }

    fun recordDnsTunnelFlagged() {
        _dnsTelemetry.update { it.copy(dnsTunnelsFlagged = it.dnsTunnelsFlagged + 1) }
    }

    fun updateActiveNetwork(state: ActiveNetworkState) {
        _activeNetwork.value = state
    }

    fun incrementInspected(blocked: Boolean) {
        _sessionPacketsInspected.update { it + 1L }
        if (blocked) {
            _sessionPacketsBlocked.update { it + 1L }
        }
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

    fun startVpnService(context: Context) {
        if (VpnService.prepare(context) != null) return
        val intent = Intent(context, NetFvpVpnService::class.java).apply {
            action = NetFvpVpnService.ACTION_START
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
    }

    fun stopVpnService(context: Context) {
        val intent = Intent(context, NetFvpVpnService::class.java).apply {
            action = NetFvpVpnService.ACTION_STOP
        }
        runCatching { context.startService(intent) }
    }

    fun reloadVpnRules(context: Context) {
        if (!_isVpnRunning.value) return
        val intent = Intent(context, NetFvpVpnService::class.java).apply {
            action = NetFvpVpnService.ACTION_RELOAD
        }
        runCatching { context.startService(intent) }
    }
}
