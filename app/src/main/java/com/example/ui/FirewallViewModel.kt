package com.example.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.NetFvpApp
import com.example.data.local.AppRuleEntity
import com.example.data.local.ConnectionLogEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.local.ThreatEventEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.AppThemeOption
import com.example.data.model.BlocklistCategory
import com.example.data.model.DohProvider
import com.example.data.model.EndpointAction
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.data.model.NearbyAuditApp
import com.example.data.model.ThroughputPoint
import com.example.vpn.FirewallRuntimeHub
import com.example.vpn.NetworkAndAppMonitor
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class FirewallViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as NetFvpApp
    private val repository = app.firewallRepository
    private val prefsRepo = app.preferencesRepository

    val preferences: StateFlow<FirewallPreferences> = prefsRepo.preferencesFlow.stateIn(
        viewModelScope,
        SharingStarted.Eagerly,
        FirewallPreferences()
    )

    val isVpnRunning: StateFlow<Boolean> = FirewallRuntimeHub.isVpnRunning
    val activeNetwork: StateFlow<ActiveNetworkState> = FirewallRuntimeHub.activeNetwork
    val currentPps: StateFlow<Int> = FirewallRuntimeHub.currentPps
    val throughputHistory: StateFlow<List<ThroughputPoint>> = FirewallRuntimeHub.throughputHistory

    val appRules: StateFlow<List<AppRuleEntity>> = repository.appRulesFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        emptyList()
    )

    val recentLogs: StateFlow<List<ConnectionLogEntity>> = repository.recentLogsFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        emptyList()
    )

    val threats: StateFlow<List<ThreatEventEntity>> = repository.threatsFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        emptyList()
    )

    val dnsBlocklist: StateFlow<List<DnsBlocklistEntity>> = repository.dnsBlocklistFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        emptyList()
    )

    val blockedTotal: StateFlow<Int> = repository.blockedTotalFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        0
    )

    val bgTrackersBlocked: StateFlow<Int> = repository.bgTrackersBlockedFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        0
    )

    val fgTrackersBlocked: StateFlow<Int> = repository.fgTrackersBlockedFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        0
    )

    val nearbyBlocked: StateFlow<Int> = repository.nearbyBlockedFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        0
    )

    val activeThreatCount: StateFlow<Int> = repository.activeThreatCountFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        0
    )

    val activeBlocklistCount: StateFlow<Int> = repository.activeBlocklistCountFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        0
    )

    private val _nearbyAuditApps = MutableStateFlow<List<NearbyAuditApp>>(emptyList())
    val nearbyAuditApps: StateFlow<List<NearbyAuditApp>> = _nearbyAuditApps.asStateFlow()

    private val _isVaultUnlocked = MutableStateFlow(false)
    val isVaultUnlocked: StateFlow<Boolean> = _isVaultUnlocked.asStateFlow()

    private val _isSyncingApps = MutableStateFlow(false)
    val isSyncingApps: StateFlow<Boolean> = _isSyncingApps.asStateFlow()

    private val _snackbarMessages = MutableSharedFlow<String>(extraBufferCapacity = 4)
    val snackbarMessages: SharedFlow<String> = _snackbarMessages.asSharedFlow()

    private var previewMonitor: NetworkAndAppMonitor? = null

    init {
        viewModelScope.launch {
            _isSyncingApps.value = true
            repository.initializeSeedAndSyncApps()
            _nearbyAuditApps.value = repository.auditNearbyPermissionApps()
            _isSyncingApps.value = false
        }
        // Keep live network telemetry accurate even while VPN is paused
        previewMonitor = NetworkAndAppMonitor(
            context = app,
            onStateChanged = { state ->
                if (!FirewallRuntimeHub.isVpnRunning.value) {
                    FirewallRuntimeHub.updateActiveNetwork(state)
                }
            },
            onWifiAnomalyDetected = { _, _ -> }
        ).also { it.start(viewModelScope) }
    }

    override fun onCleared() {
        previewMonitor?.stop()
        super.onCleared()
    }

    fun hasUsageAccessPermission(): Boolean = previewMonitor?.hasUsageStatsPermission() == true

    fun refreshAppsAndAudit() {
        viewModelScope.launch {
            _isSyncingApps.value = true
            repository.syncInstalledApps()
            _nearbyAuditApps.value = repository.auditNearbyPermissionApps()
            previewMonitor?.refreshNetworkState()
            _isSyncingApps.value = false
            emitMessage("Synced installed apps & Nearby permissions")
        }
    }

    fun startFirewall() {
        FirewallRuntimeHub.startVpnService(app)
        emitMessage("Net FVP Super Shield armed")
    }

    fun stopFirewall() {
        FirewallRuntimeHub.stopVpnService(app)
        emitMessage("Firewall Shield paused")
    }

    fun toggleLockdownMode() {
        viewModelScope.launch {
            val next = !preferences.value.isLockdownMode
            prefsRepo.update { it.copy(isLockdownMode = next) }
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (next) "LOCKDOWN KILL-SWITCH ENGAGED" else "Lockdown Mode disengaged")
        }
    }

    fun updatePreferences(transform: (FirewallPreferences) -> FirewallPreferences) {
        viewModelScope.launch {
            prefsRepo.update(transform)
            FirewallRuntimeHub.reloadVpnRules(app)
        }
    }

    fun setEngineMode(mode: EngineMode) {
        updatePreferences { it.copy(engineMode = mode) }
        emitMessage("Engine switched to ${mode.title}")
    }

    fun setPosture(posture: FirewallPosture) {
        updatePreferences { it.copy(posture = posture) }
        emitMessage("Posture set to ${posture.title}")
    }

    fun setTheme(theme: AppThemeOption) {
        updatePreferences { it.copy(theme = theme) }
    }

    fun setDohProvider(provider: DohProvider, customUrl: String = preferences.value.customDohUrl) {
        updatePreferences { it.copy(dohProvider = provider, customDohUrl = customUrl) }
        emitMessage("DNS upstream set to ${provider.displayName}")
    }

    fun updateAppRule(rule: AppRuleEntity) {
        viewModelScope.launch {
            repository.upsertAppRule(rule)
            _nearbyAuditApps.value = repository.auditNearbyPermissionApps()
            FirewallRuntimeHub.reloadVpnRules(app)
        }
    }

    fun observeAppRule(packageName: String): Flow<AppRuleEntity?> =
        repository.observeAppRule(packageName)

    fun observeEndpointsForApp(packageName: String): Flow<List<EndpointRuleEntity>> =
        repository.observeEndpointsForApp(packageName)

    fun observeLogsForApp(packageName: String): Flow<List<ConnectionLogEntity>> =
        repository.observeLogsForApp(packageName)

    fun upsertEndpointRule(
        packageName: String,
        hostOrIp: String,
        port: Int = 0,
        action: EndpointAction
    ) {
        if (hostOrIp.isBlank()) return
        viewModelScope.launch {
            repository.upsertEndpointRule(packageName, hostOrIp, port, action)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Endpoint rule saved: $hostOrIp (${action.label})")
        }
    }

    fun deleteEndpointRule(id: Long) {
        viewModelScope.launch {
            repository.deleteEndpointRule(id)
            FirewallRuntimeHub.reloadVpnRules(app)
        }
    }

    fun bulkBlockSystemApps() {
        viewModelScope.launch {
            repository.bulkBlockSystemApps()
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("All system apps restricted across networks")
        }
    }

    fun bulkForegroundOnlyUserApps() {
        viewModelScope.launch {
            repository.bulkForegroundOnlyUserApps()
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Foreground-only & BG tracker block applied to user apps")
        }
    }

    fun bulkResetAllAllow() {
        viewModelScope.launch {
            repository.bulkResetAllAllow()
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("All app network rules reset to Allow")
        }
    }

    fun addCustomDnsRule(domain: String, isAllowException: Boolean) {
        if (domain.isBlank()) return
        viewModelScope.launch {
            repository.upsertDnsRule(
                domain = domain,
                category = BlocklistCategory.CUSTOM,
                isAllowException = isAllowException
            )
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (isAllowException) "Allowed domain: $domain" else "Sinkholed domain: $domain")
        }
    }

    fun toggleDnsRule(entry: DnsBlocklistEntity, enabled: Boolean) {
        viewModelScope.launch {
            repository.toggleDnsRule(entry, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
        }
    }

    fun deleteDnsRule(domain: String) {
        viewModelScope.launch {
            repository.deleteDnsRule(domain)
            FirewallRuntimeHub.reloadVpnRules(app)
        }
    }

    fun clearConnectionLogs() {
        viewModelScope.launch {
            repository.clearConnectionLogs()
            FirewallRuntimeHub.clearCapturedPackets()
            emitMessage("Traffic & PCAP capture logs cleared")
        }
    }

    fun acknowledgeAllThreats() {
        viewModelScope.launch {
            repository.acknowledgeAllThreats()
            emitMessage("All threat alerts acknowledged")
        }
    }

    fun clearThreats() {
        viewModelScope.launch {
            repository.clearThreats()
            emitMessage("Threat log cleared")
        }
    }

    fun unlockVault(pin: String): Boolean {
        val ok = prefsRepo.verifyPin(preferences.value, pin)
        if (ok) {
            _isVaultUnlocked.value = true
        }
        return ok
    }

    fun lockVaultNow() {
        if (preferences.value.pinVaultEnabled) {
            _isVaultUnlocked.value = false
        }
    }

    fun enablePinVault(pin: String) {
        viewModelScope.launch {
            prefsRepo.setPin(pin)
            _isVaultUnlocked.value = true
            emitMessage("PIN Vault Lock enabled")
        }
    }

    fun disablePinVault() {
        viewModelScope.launch {
            prefsRepo.disablePin()
            _isVaultUnlocked.value = true
            emitMessage("PIN Vault Lock disabled")
        }
    }

    fun exportBackup(uri: Uri) {
        viewModelScope.launch {
            val result = repository.exportBackupJson(uri)
            result.onSuccess { count -> emitMessage("Exported backup ($count rules saved)") }
                .onFailure { err -> emitMessage("Backup failed: ${err.message}") }
        }
    }

    fun importBackup(uri: Uri) {
        viewModelScope.launch {
            val result = repository.importBackupJson(uri)
            result.onSuccess { count ->
                FirewallRuntimeHub.reloadVpnRules(app)
                emitMessage("Restored backup ($count rules imported)")
            }.onFailure { err ->
                emitMessage("Restore failed: ${err.message}")
            }
        }
    }

    fun exportLogsJson(uri: Uri) {
        viewModelScope.launch {
            val result = repository.exportLogsJson(uri)
            result.onSuccess { count -> emitMessage("Exported $count traffic logs to JSON") }
                .onFailure { err -> emitMessage("JSON export failed: ${err.message}") }
        }
    }

    fun exportPcap(uri: Uri) {
        viewModelScope.launch {
            val raw = FirewallRuntimeHub.getCapturedPacketsSnapshot()
            val result = repository.exportPcapFile(uri, raw)
            result.onSuccess { count -> emitMessage("Exported $count packets to Wireshark .pcap") }
                .onFailure { err -> emitMessage("PCAP export failed: ${err.message}") }
        }
    }

    fun emitMessage(msg: String) {
        _snackbarMessages.tryEmit(msg)
    }
}
