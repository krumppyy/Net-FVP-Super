package com.example.ui

import android.Manifest
import android.app.Application
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.webkit.CookieManager
import android.webkit.WebStorage
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.NetFvpApp
import com.example.data.local.AppRuleEntity
import com.example.data.local.ConnectionLogEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.local.SecureNoteEntity
import com.example.data.local.ThreatEventEntity
import com.example.data.local.VaultCredentialEntity
import com.example.data.local.VaultCrypto
import com.example.data.model.ActiveNetworkState
import com.example.data.model.AppPermissionProfile
import com.example.data.model.AppStorageUsageInfo
import com.example.data.model.AppThemeOption
import com.example.data.model.AvCloudSyncResult
import com.example.data.model.AvScanReport
import com.example.data.model.BlocklistCategory
import com.example.data.model.DeviceHealthSnapshot
import com.example.data.model.DeviceSecurityAuditReport
import com.example.data.model.DnsSelfTestResult
import com.example.data.model.DohProvider
import com.example.data.model.EndpointAction
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.data.model.HostResolutionReport
import com.example.data.model.NearbyAuditApp
import com.example.data.model.ProxyProtocol
import com.example.data.model.ProxyTestResult
import com.example.data.model.SafeCleanerFile
import com.example.data.model.StorageOverview
import com.example.data.model.TacticalProfile
import com.example.data.model.ThreatSeverity
import com.example.data.model.ThroughputPoint
import com.example.data.model.UninstallAppInfo
import com.example.isolation.IsolationBoxRuntime
import com.example.isolation.IsolationSessionState
import com.example.tools.AppPermissionsEngine
import com.example.tools.AppUninstallerEngine
import com.example.tools.CleanerAutoScanJobService
import com.example.tools.SafeStorageCleanerEngine
import com.example.vpn.AntiKillRuntimeState
import com.example.vpn.AppLockGuardMonitor
import com.example.vpn.AvCloudUpdateJobService
import com.example.widget.NetFvpCleanerWidgetProvider
import com.example.vpn.DeviceSecurityAuditor
import com.example.vpn.DnsEngineTelemetry
import com.example.vpn.FirewallRuntimeHub
import com.example.vpn.InstalledVpnCompanion
import com.example.vpn.MalwareAntivirusEngine
import com.example.vpn.NetworkAndAppMonitor
import com.example.vpn.ProxyChainEngine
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
    val isolationState: StateFlow<IsolationSessionState> = IsolationBoxRuntime.state
    val antiKillState: StateFlow<AntiKillRuntimeState> = FirewallRuntimeHub.antiKillState
    val dnsTelemetry: StateFlow<DnsEngineTelemetry> = FirewallRuntimeHub.dnsTelemetry
    val activeNetwork: StateFlow<ActiveNetworkState> = FirewallRuntimeHub.activeNetwork
    val currentPps: StateFlow<Int> = FirewallRuntimeHub.currentPps
    val throughputHistory: StateFlow<List<ThroughputPoint>> = FirewallRuntimeHub.throughputHistory

    private val _deviceHealth = MutableStateFlow(DeviceHealthSnapshot())
    val deviceHealth: StateFlow<DeviceHealthSnapshot> = _deviceHealth.asStateFlow()

    private val _lastUndoLabel = MutableStateFlow<String?>(null)
    val lastUndoLabel: StateFlow<String?> = _lastUndoLabel.asStateFlow()
    private var undoRulesSnapshot: List<AppRuleEntity>? = null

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

    val vaultCredentials: StateFlow<List<VaultCredentialEntity>> = repository.vaultCredentialsFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        emptyList()
    )

    val secureNotes: StateFlow<List<SecureNoteEntity>> = repository.secureNotesFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        emptyList()
    )

    val blockedTotal: StateFlow<Int> = repository.blockedTotalFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        0
    )

    val adsBlocked: StateFlow<Int> = repository.adsBlockedFlow.stateIn(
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

    private val _proxyTestResult = MutableStateFlow<ProxyTestResult?>(null)
    val proxyTestResult: StateFlow<ProxyTestResult?> = _proxyTestResult.asStateFlow()

    private val _isTestingProxy = MutableStateFlow(false)
    val isTestingProxy: StateFlow<Boolean> = _isTestingProxy.asStateFlow()

    private val _installedVpnCompanions = MutableStateFlow<List<InstalledVpnCompanion>>(emptyList())
    val installedVpnCompanions: StateFlow<List<InstalledVpnCompanion>> = _installedVpnCompanions.asStateFlow()

    private val _storageOverview = MutableStateFlow(StorageOverview())
    val storageOverview: StateFlow<StorageOverview> = _storageOverview.asStateFlow()

    private val _cleanerFiles = MutableStateFlow<List<SafeCleanerFile>>(emptyList())
    val cleanerFiles: StateFlow<List<SafeCleanerFile>> = _cleanerFiles.asStateFlow()

    private val _isScanningCleaner = MutableStateFlow(false)
    val isScanningCleaner: StateFlow<Boolean> = _isScanningCleaner.asStateFlow()

    private val _uninstallApps = MutableStateFlow<List<UninstallAppInfo>>(emptyList())
    val uninstallApps: StateFlow<List<UninstallAppInfo>> = _uninstallApps.asStateFlow()

    private val _isLoadingUninstallApps = MutableStateFlow(false)
    val isLoadingUninstallApps: StateFlow<Boolean> = _isLoadingUninstallApps.asStateFlow()

    private val _hostResolutionReports = MutableStateFlow<Map<String, HostResolutionReport>>(emptyMap())
    val hostResolutionReports: StateFlow<Map<String, HostResolutionReport>> = _hostResolutionReports.asStateFlow()

    private val _isVaultUnlocked = MutableStateFlow(false)
    val isVaultUnlocked: StateFlow<Boolean> = _isVaultUnlocked.asStateFlow()

    private val _isSyncingApps = MutableStateFlow(false)
    val isSyncingApps: StateFlow<Boolean> = _isSyncingApps.asStateFlow()

    private val _avScanReport = MutableStateFlow(AvScanReport())
    val avScanReport: StateFlow<AvScanReport> = _avScanReport.asStateFlow()

    private val _isScanningAv = MutableStateFlow(false)
    val isScanningAv: StateFlow<Boolean> = _isScanningAv.asStateFlow()

    private val _avCloudSyncResult = MutableStateFlow<AvCloudSyncResult?>(null)
    val avCloudSyncResult: StateFlow<AvCloudSyncResult?> = _avCloudSyncResult.asStateFlow()

    private val _isSyncingAvCloud = MutableStateFlow(false)
    val isSyncingAvCloud: StateFlow<Boolean> = _isSyncingAvCloud.asStateFlow()

    private val _avSelfTestStatus = MutableStateFlow<String?>(null)
    val avSelfTestStatus: StateFlow<String?> = _avSelfTestStatus.asStateFlow()

    private val _permissionProfiles = MutableStateFlow<List<AppPermissionProfile>>(emptyList())
    val permissionProfiles: StateFlow<List<AppPermissionProfile>> = _permissionProfiles.asStateFlow()

    private val _isLoadingPermissions = MutableStateFlow(false)
    val isLoadingPermissions: StateFlow<Boolean> = _isLoadingPermissions.asStateFlow()

    private val _appStorageUsage = MutableStateFlow<List<AppStorageUsageInfo>>(emptyList())
    val appStorageUsage: StateFlow<List<AppStorageUsageInfo>> = _appStorageUsage.asStateFlow()

    private val _antiDisconnectKillers = MutableStateFlow<List<Pair<String, String>>>(emptyList())
    val antiDisconnectKillers: StateFlow<List<Pair<String, String>>> = _antiDisconnectKillers.asStateFlow()

    private val _snackbarMessages = MutableSharedFlow<String>(extraBufferCapacity = 6)
    val snackbarMessages: SharedFlow<String> = _snackbarMessages.asSharedFlow()

    private var previewMonitor: NetworkAndAppMonitor? = null
    @Volatile
    private var lastResumeRefreshMs: Long = 0L

    init {
        lastResumeRefreshMs = System.currentTimeMillis()
        viewModelScope.launch(Dispatchers.IO) {
            // Let Frame 1 compose and draw smoothly with zero mid-frame recomposition jank
            delay(220L)
            previewMonitor = NetworkAndAppMonitor(
                context = app,
                onStateChanged = { state ->
                    if (!FirewallRuntimeHub.isVpnRunning.value) {
                        FirewallRuntimeHub.updateActiveNetwork(state)
                    }
                    // Also drive App Lock Guard even when VPN tunnel isn't active
                    val prefsSnapshot = preferences.value
                    if (prefsSnapshot.appLockEngineEnabled && prefsSnapshot.hasVaultLockConfigured) {
                        if (!state.isScreenOn) {
                            AppLockGuardMonitor.onScreenTurnedOff()
                        } else {
                            AppLockGuardMonitor.onForegroundPackageObserved(
                                context = app,
                                foregroundPkg = state.foregroundPackage,
                                prefs = prefsSnapshot,
                                rulesByPkg = appRules.value.associateBy { it.packageName }
                            )
                        }
                    }
                },
                onWifiAnomalyDetected = { _, _ -> }
            ).also { it.start(viewModelScope) }

            delay(180L)
            refreshPermissionStateOffMain()
            val healthSnap = SafeStorageCleanerEngine.buildHealthSnapshot(
                context = app,
                scannedFiles = _cleanerFiles.value,
                autoCompleted = false
            )
            _storageOverview.value = healthSnap.storage
            _deviceHealth.value = healthSnap

            val currentPrefs = prefsRepo.getSnapshot()
            IsolationBoxRuntime.syncStoredPackagesOnly(currentPrefs.isolatedPackages)
            CleanerAutoScanJobService.scheduleOrCancel(app, currentPrefs.cleanerDailyAutoCheckEnabled)
            AvCloudUpdateJobService.scheduleOrCancel(app, currentPrefs.avCloudAutoUpdateDaily)

            _installedVpnCompanions.value = ProxyChainEngine.detectInstalledVpnCompanions(app)
            _isSyncingApps.value = true
            _nearbyAuditApps.value = repository.initializeSeedAndSyncApps()
            _isSyncingApps.value = false

            // Reuse cached app labels to avoid reopening ~120 APK/RRO assets during audit
            val cachedLabels = repository.getAllRulesSnapshot().associate { it.packageName to it.appName }
            _deviceSecurityAudit.value = DeviceSecurityAuditor.runFullAudit(app, cachedLabels)
            _antiDisconnectKillers.value = MalwareAntivirusEngine.detectCompetingKillerApps(app)
            if (SafeStorageCleanerEngine.hasUsageStatsPermission(app)) {
                _appStorageUsage.value = SafeStorageCleanerEngine.queryDeviceAppStorageStats(app)
            }
            if (currentPrefs.avCloudAutoUpdateDaily &&
                (System.currentTimeMillis() - currentPrefs.lastAvCloudSyncMs >= 23L * 60L * 60L * 1000L)
            ) {
                syncAvCloudDb(silentAuto = true)
            }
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
            val healthSnap = SafeStorageCleanerEngine.buildHealthSnapshot(
                context = app,
                scannedFiles = _cleanerFiles.value,
                autoCompleted = _deviceHealth.value.isAutoScanCompleted
            )
            _storageOverview.value = healthSnap.storage
            _deviceHealth.value = healthSnap
            _installedVpnCompanions.value = ProxyChainEngine.detectInstalledVpnCompanions(app)
            val cachedLabels = repository.getAllRulesSnapshot().associate { it.packageName to it.appName }
            _deviceSecurityAudit.value = DeviceSecurityAuditor.runFullAudit(app, cachedLabels)
            _antiDisconnectKillers.value = MalwareAntivirusEngine.detectCompetingKillerApps(app)
            if (SafeStorageCleanerEngine.hasUsageStatsPermission(app)) {
                _appStorageUsage.value = SafeStorageCleanerEngine.queryDeviceAppStorageStats(app)
            }
            repository.refreshTrafficStatsOnly()
        }
    }

    fun runDeviceSecurityAudit() {
        viewModelScope.launch(Dispatchers.IO) {
            val cachedLabels = repository.getAllRulesSnapshot().associate { it.packageName to it.appName }
            val report = DeviceSecurityAuditor.runFullAudit(app, cachedLabels)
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
            emitMessage("Synced installed apps & permissions")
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

    fun testProxyConnection() {
        if (_isTestingProxy.value) return
        viewModelScope.launch {
            _isTestingProxy.value = true
            val result = ProxyChainEngine.testProxyConnection(preferences.value)
            _proxyTestResult.value = result
            _isTestingProxy.value = false
            emitMessage(result.summary)
        }
    }

    fun applyProxyPreset(host: String, port: Int, protocol: ProxyProtocol, enableNow: Boolean = true) {
        updatePreferences {
            it.copy(
                proxyChainEnabled = enableNow,
                proxyHost = host,
                proxyPort = port,
                proxyProtocol = protocol
            )
        }
        emitMessage("Proxy preset configured: ${protocol.name} $host:$port")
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
            emitMessage(if (next) "LOCKDOWN ALL ENGAGED (Zero-Compromise)" else "Lockdown Mode disengaged")
        }
    }

    fun updatePreferences(transform: (FirewallPreferences) -> FirewallPreferences) {
        viewModelScope.launch {
            var strictCoupled = false
            var avAutoChanged = false
            var avAutoTarget = false
            prefsRepo.update { current ->
                val rawNext = transform(current)
                if (rawNext.avCloudAutoUpdateDaily != current.avCloudAutoUpdateDaily) {
                    avAutoChanged = true
                    avAutoTarget = rawNext.avCloudAutoUpdateDaily
                }
                if (rawNext.autoBlockBgTrackersWithStrictMode &&
                    rawNext.isStrictBlockModeActive() &&
                    !rawNext.blockBackgroundTrackersGlobal
                ) {
                    strictCoupled = true
                    rawNext.copy(blockBackgroundTrackersGlobal = true)
                } else {
                    rawNext
                }
            }
            if (avAutoChanged) {
                AvCloudUpdateJobService.scheduleOrCancel(app, avAutoTarget)
            }
            if (strictCoupled) {
                repository.syncCoupledBackgroundTrackersIfEnabled()
            }
            FirewallRuntimeHub.reloadVpnRules(app)
        }
    }

    fun togglePaymentShieldMode() {
        val next = !preferences.value.paymentShieldMode
        updatePreferences { cur ->
            if (next) {
                cur.copy(
                    paymentShieldMode = true,
                    dohEnabled = true,
                    dnsRebindingGuardEnabled = true,
                    antiTapjackingEnabled = true
                )
            } else {
                cur.copy(paymentShieldMode = false)
            }
        }
        emitMessage(
            if (next) "Payment & Banking Shield ON — UPI/bank apps hardened + auto App-Lock ready"
            else "Payment & Banking Shield disabled"
        )
    }

    fun hardenAllStackGuards() {
        updatePreferences { cur ->
            cur.copy(
                blockPlaintextHttp = true,
                blockDangerousPorts = true,
                ipv6LeakProtection = true,
                blockNearbyLanGlobal = true,
                blockHomographPhishingDns = true,
                blockStunWebRtcLeaks = true,
                dnsRebindingGuardEnabled = true,
                blockDohCanaryAndResolvers = true,
                blockCloudC2Abuse = true,
                exploitPayloadInspectionEnabled = true,
                antiTapjackingEnabled = true,
                preventAutoDisconnect = true,
                autoReconnectOnRevoke = true
            )
        }
        emitMessage("All IPv4, IPv6, Browser, Network, PHP, .NET & Android defenses armed")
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
                if (allowInLockdown) "Whitelisted in Lockdown (FG-only by default)"
                else "Removed from Lockdown Whitelist"
            )
        }
    }

    fun setLockdownFgBg(packageName: String, allowFg: Boolean, allowBg: Boolean) {
        viewModelScope.launch {
            repository.setLockdownFgBg(packageName, allowFg, allowBg)
            FirewallRuntimeHub.reloadVpnRules(app)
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

    fun setAllowAdsOverride(packageName: String, allowAds: Boolean) {
        viewModelScope.launch {
            repository.setAllowAdsOverride(packageName, allowAds)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (allowAds) "Ads manually ALLOWED for app" else "Ads BLOCKED for app")
        }
    }

    fun clearAllAdsOverrides() {
        viewModelScope.launch {
            repository.clearAllAdsOverrides()
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Cleared all per-app ad exceptions — Auto-Block restored")
        }
    }

    fun setAppLocked(packageName: String, locked: Boolean) {
        viewModelScope.launch {
            repository.setAppLocked(packageName, locked)
            emitMessage(if (locked) "App Lock enabled for app" else "App Lock removed")
        }
    }

    fun setAppLockedForGroup(isSystem: Boolean, locked: Boolean) {
        viewModelScope.launch {
            repository.setAppLockedForGroup(isSystem, locked)
            val group = if (isSystem) "System" else "Installed User"
            emitMessage(if (locked) "Locked all $group apps" else "Unlocked all $group apps")
        }
    }

    fun setAppLockedForAll(locked: Boolean) {
        viewModelScope.launch {
            repository.setAppLockedForAll(locked)
            if (!locked) AppLockGuardMonitor.clearAllUnlockedSessions()
            emitMessage(if (locked) "App Lock enabled for ALL apps" else "App Lock cleared for ALL apps")
        }
    }

    fun setAppLivestreamSafe(packageName: String, streamSafe: Boolean) {
        viewModelScope.launch {
            repository.setLivestreamSafe(packageName, streamSafe)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (streamSafe) "Livestream Anti-Cut enabled — keeps active streams stable"
                else "Livestream Anti-Cut removed"
            )
        }
    }

    fun setAppPaymentApp(packageName: String, isPayment: Boolean) {
        viewModelScope.launch {
            repository.setPaymentApp(packageName, isPayment)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (isPayment) "Tagged as Payment/Banking app for Quick Payment Shield"
                else "Removed Payment app tag"
            )
        }
    }

    // Lightweight Malware Scanner, Rootkit, AV & Daily Cloud DB Sync
    fun runAvScan() {
        if (_isScanningAv.value) return
        viewModelScope.launch {
            _isScanningAv.value = true
            val cachedLabels = appRules.value.associate { it.packageName to it.appName }
            val malwareDomains = repository.getMalwareDomainsSnapshot()
            val recentTrafficDomains = repository.getRecentDomainsByPackageSnapshot()
            val report = MalwareAntivirusEngine.runCustomScan(
                context = app,
                prefs = preferences.value,
                cachedLabels = cachedLabels,
                malwareDomains = malwareDomains,
                recentTrafficDomainsByPkg = recentTrafficDomains
            )
            _avScanReport.value = report
            prefsRepo.update { it.copy(lastAvScanMs = report.scannedAtMs) }
            _isScanningAv.value = false
            emitMessage(report.summary)
        }
    }

    fun runAvSelfTest() {
        viewModelScope.launch(Dispatchers.IO) {
            val status = MalwareAntivirusEngine.verifyAvEngineWithEicarSelfTest(app)
            _avSelfTestStatus.value = status
            emitMessage(status)
        }
    }

    fun syncAvCloudDb(silentAuto: Boolean = false) {
        if (_isSyncingAvCloud.value) return
        viewModelScope.launch {
            _isSyncingAvCloud.value = true
            val result = repository.syncCloudThreatDb()
            _avCloudSyncResult.value = result
            if (result.success) {
                prefsRepo.update {
                    it.copy(
                        lastAvCloudSyncMs = result.syncedAtMs,
                        avCloudSignatureCount = result.totalCloudSignatures
                    )
                }
                FirewallRuntimeHub.reloadVpnRules(app)
            }
            AvCloudUpdateJobService.scheduleOrCancel(app, preferences.value.avCloudAutoUpdateDaily)
            _isSyncingAvCloud.value = false
            if (!silentAuto) {
                emitMessage(result.summary)
            }
        }
    }

    // Per-App Permissions Manager & 1-Click Cutoff
    fun refreshPermissionProfiles() {
        viewModelScope.launch {
            _isLoadingPermissions.value = true
            val rulesByPkg = repository.getAllRulesSnapshot().associateBy { it.packageName }
            val policies = repository.getPermissionPoliciesSnapshot()
            _permissionProfiles.value = AppPermissionsEngine.loadPermissionProfiles(app, rulesByPkg, policies)
            _isLoadingPermissions.value = false
        }
    }

    fun toggleAppPermissionPolicy(packageName: String, permissionName: String, allowed: Boolean) {
        viewModelScope.launch {
            repository.setAppPermissionPolicy(packageName, permissionName, allowed)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshPermissionProfiles()
            emitMessage(
                if (allowed) "Permission marked ALLOWED in policy"
                else "Permission CUT OFF & background exfiltration sealed"
            )
        }
    }

    fun cutOffAppPermissions(profile: AppPermissionProfile, lockFullInternet: Boolean) {
        if (profile.isCriticalCoreOs) {
            emitMessage("Protected Core OS service cannot be bulk-cut")
            return
        }
        viewModelScope.launch {
            captureUndoSnapshot("Cut off permissions for ${profile.appName}")
            repository.cutOffAllPermissionsForSingleApp(profile, lockFullInternet)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshPermissionProfiles()
            emitMessage(
                if (lockFullInternet) "${profile.appName}: all sensitive permissions + full internet CUT OFF"
                else "${profile.appName}: sensitive permissions CUT OFF & BG sealed"
            )
        }
    }

    fun cutOffAllPermissionsInScope(
        profiles: List<AppPermissionProfile>,
        lockFullInternet: Boolean,
        scopeLabel: String
    ) {
        viewModelScope.launch {
            captureUndoSnapshot("Permission Cutoff: $scopeLabel")
            val affected = repository.cutOffAllPermissionsBulk(profiles, lockFullInternet)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshPermissionProfiles()
            emitMessage("1-Click Cutoff sealed $affected app(s) in $scopeLabel")
        }
    }

    fun restorePermissionPolicies(packageName: String? = null) {
        viewModelScope.launch {
            repository.restorePermissionPolicies(packageName)
            refreshPermissionProfiles()
            emitMessage(
                if (packageName == null) "Restored all permission checkboxes to Android OS state"
                else "Restored permission checkboxes for app"
            )
        }
    }

    fun openAppOsPermissions(packageName: String, forOverlay: Boolean = false) {
        val ok = AppPermissionsEngine.openAppPermissionSettings(app, packageName, forOverlay)
        if (!ok) emitMessage("Could not open Android Permissions settings")
    }

    fun copyAdbCutoffScript(profiles: List<AppPermissionProfile>): List<String> {
        val cmds = AppPermissionsEngine.buildAdbRevokeScript(profiles)
        if (cmds.isNotEmpty()) {
            val clipboard = app.getSystemService(android.content.ClipboardManager::class.java)
            val script = cmds.joinToString("\n")
            clipboard?.setPrimaryClip(android.content.ClipData.newPlainText("NetFVP ADB Revoke Script", script))
            emitMessage("Copied ${cmds.size} ADB revoke command(s) to clipboard")
        }
        return cmds
    }

    fun ignoreAvTarget(target: String) {
        updatePreferences { it.copy(ignoredAvPackages = it.ignoredAvPackages + target) }
        _avScanReport.value = _avScanReport.value.let { report ->
            report.copy(findings = report.findings.filterNot { it.packageNameOrTarget == target })
        }
        emitMessage("Added $target to trusted AV allowlist")
    }

    fun unignoreAvTarget(target: String) {
        updatePreferences { it.copy(ignoredAvPackages = it.ignoredAvPackages - target) }
        emitMessage("Removed $target from AV allowlist")
    }

    // Encrypted Password Manager & Secure Notepad
    fun decryptVaultText(cipherText: String): String = VaultCrypto.decrypt(cipherText)

    fun generateStrongVaultPassword(length: Int = 18, includeSymbols: Boolean = true): String =
        VaultCrypto.generateStrongPassword(length, includeSymbols)

    fun evaluateVaultPasswordStrength(password: String): Int =
        VaultCrypto.evaluatePasswordStrength(password)

    fun saveVaultCredential(
        id: Long = 0L,
        serviceName: String,
        username: String,
        rawPassword: String,
        websiteOrApp: String,
        rawNotes: String,
        category: String,
        isPinned: Boolean
    ) {
        if (serviceName.isBlank() || rawPassword.isBlank()) return
        viewModelScope.launch {
            repository.saveVaultCredential(
                id = id,
                serviceName = serviceName,
                username = username,
                rawPassword = rawPassword,
                websiteOrApp = websiteOrApp,
                rawNotes = rawNotes,
                category = category,
                isPinned = isPinned
            )
            emitMessage("Encrypted & saved credential for $serviceName")
        }
    }

    fun deleteVaultCredential(id: Long) {
        viewModelScope.launch {
            repository.deleteVaultCredential(id)
            emitMessage("Deleted credential")
        }
    }

    fun togglePinVaultCredential(entry: VaultCredentialEntity) {
        viewModelScope.launch {
            repository.togglePinVaultCredential(entry)
        }
    }

    fun saveSecureNote(
        id: Long = 0L,
        title: String,
        rawBody: String,
        category: String,
        isPinned: Boolean
    ) {
        if (title.isBlank() && rawBody.isBlank()) return
        viewModelScope.launch {
            repository.saveSecureNote(
                id = id,
                title = title.ifBlank { "Untitled Note" },
                rawBody = rawBody,
                category = category,
                isPinned = isPinned
            )
            emitMessage("Encrypted & saved secure note")
        }
    }

    fun deleteSecureNote(id: Long) {
        viewModelScope.launch {
            repository.deleteSecureNote(id)
            emitMessage("Deleted secure note")
        }
    }

    fun togglePinSecureNote(note: SecureNoteEntity) {
        viewModelScope.launch {
            repository.togglePinSecureNote(note)
        }
    }

    fun copyVaultText(label: String, plainText: String) {
        val clipboard = app.getSystemService(android.content.ClipboardManager::class.java) ?: return
        val clip = android.content.ClipData.newPlainText(label, plainText).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                description.extras = android.os.PersistableBundle().apply {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
            }
        }
        clipboard.setPrimaryClip(clip)
        emitMessage("Copied $label (hidden from clipboard previews)")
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

    // Bulk App & Multi-SIM Controls (all capture 1-Tap Undo snapshots)
    fun bulkBlockAllApps() {
        captureUndoSnapshot("Locked ALL apps")
        viewModelScope.launch {
            repository.bulkBlockAllApps()
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("LOCKED ALL apps across Wi-Fi, SIM 1, SIM 2 & Background")
        }
    }

    fun bulkBlockUserApps() {
        captureUndoSnapshot("Locked all Installed apps")
        viewModelScope.launch {
            repository.bulkBlockUserApps()
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("LOCKED all Installed (User) apps")
        }
    }

    fun bulkBlockSystemApps() {
        captureUndoSnapshot("Locked all System apps")
        viewModelScope.launch {
            repository.bulkBlockSystemApps()
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("LOCKED all System apps across networks")
        }
    }

    fun toggleGlobalSim1Lock() {
        val nextLocked = !preferences.value.lockSim1Global
        updatePreferences { it.copy(lockSim1Global = nextLocked) }
        emitMessage(if (nextLocked) "SIM 1 mobile data LOCKED globally" else "SIM 1 mobile data OPEN")
    }

    fun toggleGlobalSim2Lock() {
        val nextLocked = !preferences.value.lockSim2Global
        updatePreferences { it.copy(lockSim2Global = nextLocked) }
        emitMessage(if (nextLocked) "SIM 2 / eSIM mobile data LOCKED globally" else "SIM 2 / eSIM mobile data OPEN")
    }

    fun toggleGlobalAllMobileLock() {
        val nextLocked = !preferences.value.lockAllMobileData
        updatePreferences { it.copy(lockAllMobileData = nextLocked) }
        emitMessage(if (nextLocked) "ALL Mobile / Cellular Data LOCKED globally" else "Mobile Data OPEN (per-app rules active)")
    }

    fun toggleBulkForegroundAll() {
        val targetRules = appRules.value.filter { it.packageName != app.packageName }
        val currentlyAllLocked = targetRules.isNotEmpty() && targetRules.all { !it.allowForeground }
        val nextAllow = currentlyAllLocked
        captureUndoSnapshot(
            if (nextAllow) "Opened Foreground (FG) on ALL apps" else "Locked Foreground (FG) on ALL apps"
        )
        viewModelScope.launch {
            repository.bulkSetForegroundForAll(nextAllow)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (nextAllow) "Foreground (FG) OPENED for ALL apps"
                else "Foreground (FG) LOCKED for ALL apps"
            )
        }
    }

    fun toggleBulkBackgroundAll() {
        val targetRules = appRules.value.filter { it.packageName != app.packageName }
        val currentlyAllLocked = targetRules.isNotEmpty() && targetRules.all { !it.allowBackground }
        val nextAllow = currentlyAllLocked
        captureUndoSnapshot(
            if (nextAllow) "Opened Background (BG) on ALL apps" else "Locked Background (BG) on ALL apps"
        )
        viewModelScope.launch {
            repository.bulkSetBackgroundForAll(nextAllow)
            if (!nextAllow && preferences.value.autoBlockBgTrackersWithStrictMode) {
                prefsRepo.update { it.copy(blockBackgroundTrackersGlobal = true) }
            }
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (nextAllow) "Background (BG) OPENED for ALL apps"
                else "Background (BG) & BG Trackers LOCKED for ALL apps"
            )
        }
    }

    fun bulkForegroundOnlyUserApps() {
        captureUndoSnapshot("Set User apps to Foreground-Only")
        viewModelScope.launch {
            repository.bulkForegroundOnlyUserApps()
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Foreground-only & BG tracker block applied to user apps")
        }
    }

    fun bulkResetAllAllow() {
        captureUndoSnapshot("Reset all app rules to Open")
        viewModelScope.launch {
            repository.bulkResetAllAllow()
            prefsRepo.update { it.copy(lockSim1Global = false, lockSim2Global = false, lockAllMobileData = false) }
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("All app & SIM network rules reset to Allow")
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

    // Multi-Modal Vault Lock (Biometric / Pattern / PIN) with Intrusion Logging
    fun unlockVault(pin: String): Boolean {
        val ok = prefsRepo.verifyPin(preferences.value, pin)
        if (ok) {
            AppLockGuardMonitor.resetFailedAttempts()
            _isVaultUnlocked.value = true
        } else {
            handleVaultFailedAttempt("PIN")
        }
        return ok
    }

    fun unlockVaultPattern(nodes: List<Int>): Boolean {
        val ok = prefsRepo.verifyPattern(preferences.value, nodes)
        if (ok) {
            AppLockGuardMonitor.resetFailedAttempts()
            _isVaultUnlocked.value = true
        } else {
            handleVaultFailedAttempt("Pattern")
        }
        return ok
    }

    fun unlockVaultBiometric() {
        AppLockGuardMonitor.resetFailedAttempts()
        _isVaultUnlocked.value = true
    }

    private fun handleVaultFailedAttempt(method: String) {
        if (AppLockGuardMonitor.recordFailedAttempt()) {
            viewModelScope.launch {
                repository.recordThreat(
                    ThreatEventEntity(
                        title = "5 Failed Vault Unlock Attempts ($method)",
                        description = "Anti-brute-force triggered a 30-second lockout on Net FVP Super Vault.",
                        sourceInfo = app.packageName,
                        category = "VAULT_INTRUSION",
                        severity = ThreatSeverity.HIGH.name,
                        actionTaken = "30s Vault Lockout"
                    )
                )
            }
        }
    }

    fun lockVaultNow() {
        if (preferences.value.hasVaultLockConfigured) {
            AppLockGuardMonitor.clearAllUnlockedSessions()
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

    fun enablePatternVault(nodes: List<Int>) {
        viewModelScope.launch {
            prefsRepo.setPattern(nodes)
            _isVaultUnlocked.value = true
            emitMessage("3×3 Pattern Vault Lock enabled")
        }
    }

    fun disablePatternVault() {
        viewModelScope.launch {
            prefsRepo.disablePattern()
            _isVaultUnlocked.value = true
            emitMessage("Pattern Vault Lock disabled")
        }
    }

    // Persistent App Isolation Box (Never Auto-Turns Off on App Switch!)
    fun toggleAppInIsolationBox(packageName: String) {
        viewModelScope.launch {
            val current = preferences.value.isolatedPackages
            val added = packageName !in current
            val next = if (added) current + packageName else current - packageName
            prefsRepo.update { it.copy(isolatedPackages = next) }
            IsolationBoxRuntime.syncIsolatedPackages(app, next)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (added) "Added app to Persistent Isolation Box"
                else "Removed app from Isolation Box"
            )
        }
    }

    fun startPersistentIsolationBox() {
        val pkgs = preferences.value.isolatedPackages
        IsolationBoxRuntime.startOrUpdatePersistentSession(app, pkgs)
        NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
        emitMessage("Isolation Box ARMED (${pkgs.size} apps) — stays ON across app switches")
    }

    fun stopAndSealIsolationBox() {
        if (preferences.value.isolationWipeClipboardOnSwitch) {
            SafeStorageCleanerEngine.clearSensitiveClipboard(app)
        }
        IsolationBoxRuntime.stopAndSealSession(app)
        FirewallRuntimeHub.reloadVpnRules(app)
        NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
        emitMessage("Isolation Box manually stopped & sealed")
    }

    fun launchAppInsideIsolationBox(packageName: String) {
        viewModelScope.launch {
            val updated = preferences.value.isolatedPackages + packageName
            if (packageName !in preferences.value.isolatedPackages) {
                prefsRepo.update { it.copy(isolatedPackages = updated) }
            }
            val ok = IsolationBoxRuntime.launchIsolatedNativeApp(app, packageName, updated)
            FirewallRuntimeHub.reloadVpnRules(app)
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
            if (ok) {
                emitMessage("Launched in Persistent Isolation Box — stays active while switching apps")
            } else {
                emitMessage("Isolation Box ARMED for $packageName (no launcher activity found)")
            }
        }
    }

    fun shredWebSandboxData() {
        IsolationBoxRuntime.resetWebSandboxTabs()
        viewModelScope.launch(Dispatchers.Main) {
            runCatching {
                CookieManager.getInstance().apply {
                    removeAllCookies(null)
                    flush()
                }
                WebStorage.getInstance().deleteAllData()
            }
        }
        emitMessage("Isolated Web Sandbox cookies, cache & storage shredded")
    }

    // Undo Snapshot Support for Bulk & Swipe Actions
    fun captureUndoSnapshot(actionLabel: String) {
        undoRulesSnapshot = appRules.value
        _lastUndoLabel.value = actionLabel
    }

    fun undoLastRulesChange() {
        val snap = undoRulesSnapshot ?: return
        viewModelScope.launch {
            repository.upsertAppRulesBatch(snap)
            undoRulesSnapshot = null
            _lastUndoLabel.value = null
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Undid last rule change cleanly")
        }
    }

    fun dismissUndoBanner() {
        _lastUndoLabel.value = null
    }

    // Intelligent Storage (SSD) & Memory (RAM) Auto-Scan Cleaner + Widget
    fun refreshStorageOverview() {
        viewModelScope.launch(Dispatchers.IO) {
            val snap = SafeStorageCleanerEngine.buildHealthSnapshot(
                context = app,
                scannedFiles = _cleanerFiles.value,
                autoCompleted = _deviceHealth.value.isAutoScanCompleted
            )
            _storageOverview.value = snap.storage
            _deviceHealth.value = snap
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
        }
    }

    fun runIntelligentAutoScan(force: Boolean = false) {
        if (_isScanningCleaner.value) return
        if (!force && !preferences.value.cleanerAutoScanOnOpen && _deviceHealth.value.isAutoScanCompleted) {
            refreshStorageOverview()
            return
        }
        viewModelScope.launch {
            _isScanningCleaner.value = true
            val uris = preferences.value.cleanerTreeUris
            val files = SafeStorageCleanerEngine.scanGrantedTrees(app, uris)
            val snap = withContext(Dispatchers.IO) {
                SafeStorageCleanerEngine.buildHealthSnapshot(app, files, autoCompleted = true)
            }
            if (SafeStorageCleanerEngine.hasUsageStatsPermission(app)) {
                _appStorageUsage.value = SafeStorageCleanerEngine.queryDeviceAppStorageStats(app)
            }
            _cleanerFiles.value = files
            _storageOverview.value = snap.storage
            _deviceHealth.value = snap
            prefsRepo.update { it.copy(lastCleanerScanMs = snap.lastScannedAtMs) }
            CleanerAutoScanJobService.scheduleOrCancel(app, preferences.value.cleanerDailyAutoCheckEnabled)
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
            _isScanningCleaner.value = false
        }
    }

    fun runOneClickSmartClean() {
        viewModelScope.launch {
            val (freed, snap) = SafeStorageCleanerEngine.performOneClickSafeRelief(app, _cleanerFiles.value)
            _storageOverview.value = snap.storage
            _deviceHealth.value = snap
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
            val kb = freed / 1024.0
            emitMessage(
                "1-Click Relief: Freed %.1f KB cache, wiped clipboard & refreshed RAM (%d%% used)"
                    .format(kb, snap.ram.usedPercent)
            )
        }
    }

    /**
     * Executes ONLY the exact items manually ticked by the user in the Cleaner checklist + file list.
     */
    fun performSelectedManualClean(
        cleanOwnCache: Boolean,
        wipeClipboard: Boolean,
        refreshRam: Boolean,
        selectedFiles: List<SafeCleanerFile>
    ) {
        viewModelScope.launch {
            val actions = mutableListOf<String>()
            var totalFreedBytes = 0L

            if (cleanOwnCache) {
                val freedCache = SafeStorageCleanerEngine.clearOwnAppCache(app)
                totalFreedBytes += freedCache
                actions.add("cache")
            }
            if (wipeClipboard) {
                SafeStorageCleanerEngine.clearSensitiveClipboard(app)
                actions.add("clipboard")
            }
            if (refreshRam) {
                withContext(Dispatchers.IO) { runCatching { System.gc() } }
                actions.add("RAM")
            }
            var remainingFiles = _cleanerFiles.value
            if (selectedFiles.isNotEmpty()) {
                val (deletedCount, freedFiles) = SafeStorageCleanerEngine.deleteSelectedFiles(app, selectedFiles)
                totalFreedBytes += freedFiles
                val deletedUris = selectedFiles.mapTo(HashSet()) { it.uriString }
                remainingFiles = remainingFiles.filterNot { it.uriString in deletedUris }
                _cleanerFiles.value = remainingFiles
                actions.add("$deletedCount file(s)")
            }

            val snap = withContext(Dispatchers.IO) {
                SafeStorageCleanerEngine.buildHealthSnapshot(app, remainingFiles, autoCompleted = true)
            }
            _storageOverview.value = snap.storage
            _deviceHealth.value = snap
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)

            val summarySize = if (totalFreedBytes >= 1024L * 1024L) {
                "%.2f MB".format(totalFreedBytes / (1024.0 * 1024.0))
            } else {
                "%.1f KB".format(totalFreedBytes / 1024.0)
            }
            emitMessage(
                if (actions.isEmpty()) "Tick at least one item before cleaning"
                else "Cleaned ${actions.joinToString(" + ")} · Freed $summarySize"
            )
        }
    }

    fun setDailyCleanerAutoCheck(enabled: Boolean) {
        updatePreferences { it.copy(cleanerDailyAutoCheckEnabled = enabled) }
        CleanerAutoScanJobService.scheduleOrCancel(app, enabled)
        emitMessage(
            if (enabled) "Daily intelligent RAM & Storage health check scheduled"
            else "Daily background health check paused"
        )
    }

    fun requestPinCleanerWidget() {
        val ok = NetFvpCleanerWidgetProvider.requestPinWidget(app)
        emitMessage(
            if (ok) "Confirm on your home screen to pin the 1-Click Cleaner Widget"
            else "Long-press your Android home screen → Widgets → Net FVP 1-Click Cleaner"
        )
    }

    fun addCleanerFolderUri(uriString: String) {
        viewModelScope.launch {
            prefsRepo.update { it.copy(cleanerTreeUris = it.cleanerTreeUris + uriString) }
            scanCleanerFolders(preferences.value.cleanerTreeUris + uriString)
            emitMessage("Folder granted for safe per-file inspection")
        }
    }

    fun removeCleanerFolderUri(uriString: String) {
        viewModelScope.launch {
            val updated = preferences.value.cleanerTreeUris - uriString
            prefsRepo.update { it.copy(cleanerTreeUris = updated) }
            scanCleanerFolders(updated)
            emitMessage("Removed folder from cleaner scope")
        }
    }

    fun scanCleanerFolders(urisOverride: Set<String>? = null) {
        if (_isScanningCleaner.value) return
        viewModelScope.launch {
            _isScanningCleaner.value = true
            val uris = urisOverride ?: preferences.value.cleanerTreeUris
            val files = SafeStorageCleanerEngine.scanGrantedTrees(app, uris)
            val snap = withContext(Dispatchers.IO) {
                SafeStorageCleanerEngine.buildHealthSnapshot(app, files, autoCompleted = true)
            }
            _cleanerFiles.value = files
            _storageOverview.value = snap.storage
            _deviceHealth.value = snap
            prefsRepo.update { it.copy(lastCleanerScanMs = snap.lastScannedAtMs) }
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
            _isScanningCleaner.value = false
        }
    }

    fun deleteCleanerFiles(files: List<SafeCleanerFile>) {
        if (files.isEmpty()) return
        viewModelScope.launch {
            val (deletedCount, freedBytes) = SafeStorageCleanerEngine.deleteSelectedFiles(app, files)
            val deletedUris = files.mapTo(HashSet()) { it.uriString }
            val remaining = _cleanerFiles.value.filterNot { it.uriString in deletedUris }
            _cleanerFiles.value = remaining
            val snap = withContext(Dispatchers.IO) {
                SafeStorageCleanerEngine.buildHealthSnapshot(app, remaining, autoCompleted = true)
            }
            _storageOverview.value = snap.storage
            _deviceHealth.value = snap
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
            val mb = freedBytes / (1024.0 * 1024.0)
            emitMessage("Deleted $deletedCount file(s) · Freed %.2f MB safely".format(mb))
        }
    }

    fun clearOwnAppCache() {
        viewModelScope.launch {
            val freed = SafeStorageCleanerEngine.clearOwnAppCache(app)
            refreshStorageOverview()
            val kb = freed / 1024.0
            emitMessage("Cleared app cache · Freed %.1f KB".format(kb))
        }
    }

    fun clearClipboard() {
        val ok = SafeStorageCleanerEngine.clearSensitiveClipboard(app)
        emitMessage(if (ok) "Clipboard wiped cleanly for privacy" else "Clipboard is already empty")
    }

    // User & System App Uninstaller
    fun refreshUninstallApps() {
        if (_isLoadingUninstallApps.value) return
        viewModelScope.launch {
            _isLoadingUninstallApps.value = true
            val rulesByPkg = appRules.value.associateBy { it.packageName }
            _uninstallApps.value = AppUninstallerEngine.loadAppsForUninstaller(app, rulesByPkg)
            _isLoadingUninstallApps.value = false
        }
    }

    fun launchUserUninstall(packageName: String) {
        val ok = AppUninstallerEngine.launchUserUninstall(app, packageName)
        if (!ok) emitMessage("Could not open Android uninstaller for $packageName")
    }

    fun openSystemAppDetails(packageName: String) {
        val ok = AppUninstallerEngine.openSystemAppDetails(app, packageName)
        if (!ok) emitMessage("Could not open Android App Info for $packageName")
    }

    // Backup & Forensics Export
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
