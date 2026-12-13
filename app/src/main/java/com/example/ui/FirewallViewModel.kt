package com.example.ui

import android.Manifest
import android.app.Application
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import androidx.core.content.ContextCompat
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
import com.example.data.model.DeviceSecurityAuditReport
import com.example.data.model.DnsSelfTestResult
import com.example.data.model.DohProvider
import com.example.data.model.EndpointAction
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.data.model.HostResolutionReport
import com.example.data.model.NearbyAuditApp
import com.example.data.model.TacticalProfile
import com.example.data.model.ThroughputPoint
import com.example.vpn.AntiKillRuntimeState
import com.example.vpn.DeviceSecurityAuditor
import com.example.vpn.DnsEngineTelemetry
import com.example.vpn.FirewallRuntimeHub
import com.example.vpn.NetworkAndAppMonitor
import com.example.vpn.RuleEvaluator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class PermissionReadinessState(
    val hasPhoneState: Boolean = false,
    val hasNotifications: Boolean = true,
    val hasUsageAccess: Boolean = false,
    val isBatteryUnrestricted: Boolean = false
)

class FirewallViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as NetFvpApp
    private val repository = app.firewallRepository
    private val prefsRepo = app.preferencesRepository
    private val ruleEvaluator = RuleEvaluator()

    private val _isPreferencesLoaded = MutableStateFlow(false)
    val isPreferencesLoaded: StateFlow<Boolean> = _isPreferencesLoaded.asStateFlow()

    val preferences: StateFlow<FirewallPreferences> = prefsRepo.preferencesFlow
        .onEach { _isPreferencesLoaded.value = true }
        .stateIn(
            viewModelScope,
            SharingStarted.Eagerly,
            FirewallPreferences()
        )

    val isVpnRunning: StateFlow<Boolean> = FirewallRuntimeHub.isVpnRunning
    val antiKillState: StateFlow<AntiKillRuntimeState> = FirewallRuntimeHub.antiKillState
    val dnsTelemetry: StateFlow<DnsEngineTelemetry> = FirewallRuntimeHub.dnsTelemetry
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

    private val _nearbyAuditApps = MutableStateFlow<List<NearbyAuditApp>>(emptyList())
    val nearbyAuditApps: StateFlow<List<NearbyAuditApp>> = _nearbyAuditApps.asStateFlow()

    private val _permissionReadiness = MutableStateFlow(PermissionReadinessState())
    val permissionReadiness: StateFlow<PermissionReadinessState> = _permissionReadiness.asStateFlow()

    private val _deviceSecurityAudit = MutableStateFlow(DeviceSecurityAuditReport())
    val deviceSecurityAudit: StateFlow<DeviceSecurityAuditReport> = _deviceSecurityAudit.asStateFlow()

    private val _dnsSelfTestResult = MutableStateFlow<DnsSelfTestResult?>(null)
    val dnsSelfTestResult: StateFlow<DnsSelfTestResult?> = _dnsSelfTestResult.asStateFlow()

    private val _isRunningSelfTest = MutableStateFlow(false)
    val isRunningSelfTest: StateFlow<Boolean> = _isRunningSelfTest.asStateFlow()

    private val _hostResolutionReports = MutableStateFlow<Map<String, HostResolutionReport>>(emptyMap())
    val hostResolutionReports: StateFlow<Map<String, HostResolutionReport>> = _hostResolutionReports.asStateFlow()

    private val _isVaultUnlocked = MutableStateFlow(false)
    val isVaultUnlocked: StateFlow<Boolean> = _isVaultUnlocked.asStateFlow()

    private val _isSyncingApps = MutableStateFlow(false)
    val isSyncingApps: StateFlow<Boolean> = _isSyncingApps.asStateFlow()

    private val _snackbarMessages = MutableSharedFlow<String>(extraBufferCapacity = 4)
    val snackbarMessages: SharedFlow<String> = _snackbarMessages.asSharedFlow()

    private var previewMonitor: NetworkAndAppMonitor? = null
    @Volatile
    private var lastResumeRefreshMs: Long = 0L

    init {
        lastResumeRefreshMs = System.currentTimeMillis()
        viewModelScope.launch(Dispatchers.IO) {
            previewMonitor = NetworkAndAppMonitor(
                context = app,
                onStateChanged = { state ->
                    if (!FirewallRuntimeHub.isVpnRunning.value) {
                        FirewallRuntimeHub.updateActiveNetwork(state)
                    }
                },
                onWifiAnomalyDetected = { _, _ -> }
            ).also { it.start(viewModelScope) }

            // Let Frame 1 compose and render before saturating CPU with PackageManager & CAStore scans
            delay(350L)
            refreshPermissionStateOffMain()
            _deviceSecurityAudit.value = DeviceSecurityAuditor.runFullAudit(app)
            _isSyncingApps.value = true
            _nearbyAuditApps.value = repository.initializeSeedAndSyncApps()
            _isSyncingApps.value = false
        }
    }

    override fun onCleared() {
        previewMonitor?.stop()
        super.onCleared()
    }

    fun refreshOnResume() {
        val now = System.currentTimeMillis()
        if (now - lastResumeRefreshMs < 1500L) return
        lastResumeRefreshMs = now
        viewModelScope.launch(Dispatchers.IO) {
            refreshPermissionStateOffMain()
            previewMonitor?.refreshNetworkState()
            _deviceSecurityAudit.value = DeviceSecurityAuditor.runFullAudit(app)
            repository.refreshTrafficStatsOnly()
        }
    }

    fun runDeviceSecurityAudit() {
        viewModelScope.launch(Dispatchers.IO) {
            val report = DeviceSecurityAuditor.runFullAudit(app)
            _deviceSecurityAudit.value = report
            val count = report.highRiskFindingCount
            emitMessage(
                if (count == 0) "Device integrity scan clean (0 security risks found)"
                else "Device integrity scan found $count security warning(s)"
            )
        }
    }

    fun blockPackageFromAudit(packageName: String) {
        viewModelScope.launch {
            repository.quickSetAppAllow(packageName, allow = false)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Blocked all network access for $packageName")
        }
    }

    private fun refreshPermissionStateOffMain() {
        val hasPhone = ContextCompat.checkSelfPermission(
            app,
            Manifest.permission.READ_PHONE_STATE
        ) == PackageManager.PERMISSION_GRANTED
        val hasNotif = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                app,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else true
        val hasUsage = previewMonitor?.hasUsageStatsPermission() == true
        val pm = app.getSystemService(PowerManager::class.java)
        val batteryUnrestricted = runCatching {
            pm?.isIgnoringBatteryOptimizations(app.packageName) == true
        }.getOrDefault(false)
        _permissionReadiness.value = PermissionReadinessState(
            hasPhoneState = hasPhone,
            hasNotifications = hasNotif,
            hasUsageAccess = hasUsage,
            isBatteryUnrestricted = batteryUnrestricted
        )
    }

    fun evaluateLiveAppStatus(rule: AppRuleEntity): Pair<Boolean, String> {
        return ruleEvaluator.evaluateAppBlockedForCurrentNetwork(
            rule = rule,
            prefs = preferences.value,
            net = activeNetwork.value
        )
    }

    fun refreshAppsAndAudit() {
        viewModelScope.launch {
            _isSyncingApps.value = true
            _nearbyAuditApps.value = repository.syncInstalledAppsAndAuditNearby()
            withContext(Dispatchers.IO) {
                previewMonitor?.refreshNetworkState()
                refreshPermissionStateOffMain()
            }
            _isSyncingApps.value = false
            emitMessage("Synced installed apps & Nearby permissions")
        }
    }

    fun applyTacticalProfile(profile: TacticalProfile) {
        viewModelScope.launch {
            repository.applyTacticalProfile(profile)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Profile applied: ${profile.title}")
        }
    }

    fun runDnsSelfTest() {
        if (_isRunningSelfTest.value) return
        viewModelScope.launch {
            _isRunningSelfTest.value = true
            val result = repository.runDnsSelfTest()
            _dnsSelfTestResult.value = result
            _isRunningSelfTest.value = false
            emitMessage(result.summary)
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
        updatePreferences { it.copy(theme = theme, dynamicMaterialYou = false) }
    }

    fun setDohProvider(provider: DohProvider, customUrl: String = preferences.value.customDohUrl) {
        updatePreferences { it.copy(dohProvider = provider, customDohUrl = customUrl) }
        emitMessage("DNS upstream set to ${provider.displayName}")
    }

    fun updateAppRule(rule: AppRuleEntity) {
        viewModelScope.launch {
            repository.upsertAppRule(rule)
            _nearbyAuditApps.value = _nearbyAuditApps.value.map { audit ->
                if (audit.packageName == rule.packageName) audit.copy(isLanBlocked = !rule.allowLanNearby) else audit
            }
            FirewallRuntimeHub.reloadVpnRules(app)
        }
    }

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
            emitMessage("Endpoint/CIDR rule saved: $hostOrIp (${action.label})")
        }
    }

    fun deleteEndpointRule(id: Long) {
        viewModelScope.launch {
            repository.deleteEndpointRule(id)
            FirewallRuntimeHub.reloadVpnRules(app)
        }
    }

    fun setLockdownBypass(packageName: String, allowInLockdown: Boolean) {
        viewModelScope.launch {
            repository.setLockdownBypass(packageName, allowInLockdown)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (allowInLockdown) "Added to Lockdown Whitelist"
                else "Removed from Lockdown Whitelist"
            )
        }
    }

    fun clearAllLockdownWhitelist() {
        viewModelScope.launch {
            repository.clearAllLockdownWhitelist()
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Cleared all Lockdown whitelist exceptions")
        }
    }

    fun setApplyRules(packageName: String, apply: Boolean) {
        viewModelScope.launch {
            repository.setApplyRules(packageName, apply)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (apply) "Firewall rules & conditions applied"
                else "Firewall bypassed for app (Apply Rules OFF)"
            )
        }
    }

    fun resetSingleAppRules(packageName: String) {
        viewModelScope.launch {
            repository.resetSingleAppRules(packageName)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("App rules reset to default")
        }
    }

    fun clearLogsForApp(packageName: String) {
        viewModelScope.launch {
            repository.clearLogsForApp(packageName)
            emitMessage("Cleared connection log for app")
        }
    }

    fun reResolveConnection(domain: String, destIp: String) {
        val key = domain.ifBlank { destIp }
        if (key.isBlank()) return
        viewModelScope.launch {
            val report = repository.reResolveHostOrIp(domain, destIp)
            _hostResolutionReports.value = _hostResolutionReports.value + (key to report)
            emitMessage(report.summary)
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
            emitMessage(if (isAllowException) "Allowed rule: $domain" else "Blocked domain/CIDR: $domain")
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
