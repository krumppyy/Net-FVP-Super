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
import com.example.data.local.DiscoveredTrackerEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.local.SecureNoteEntity
import com.example.data.local.ThreatEventEntity
import com.example.data.local.VaultCredentialEntity
import com.example.data.local.VaultCrypto
import com.example.data.model.ActiveNetworkState
import com.example.data.model.AppPermissionProfile
import com.example.data.model.PermissionBulkPreset
import com.example.data.model.SetupFixAction
import com.example.data.model.SetupFlawItem
import com.example.data.model.AppAuditActionType
import com.example.data.model.AutoIntelligentMode
import com.example.data.model.KeyloggerRiskApp
import com.example.data.model.SetupSecurityScore
import com.example.vpn.AppAuditAndSecurityEngine
import com.example.vpn.DiscoveryScannerEngine
import com.example.vpn.SetupAuditEngine
import com.example.data.model.AppStorageUsageInfo
import com.example.data.model.AppThemeOption
import com.example.data.model.AvCloudSyncResult
import com.example.data.model.AvScanReport
import com.example.data.model.BlocklistCategory
import com.example.data.model.DetectedVpnApp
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
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map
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
        .onEach {
            _isPreferencesLoaded.value = true
            FirewallRuntimeHub.updateHumanOnlyVpnLock(it.humanOnlyVpnControl)
        }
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

    private val _rootDetection = MutableStateFlow(com.example.vpn.RootDetectionResult())
    val rootDetection: StateFlow<com.example.vpn.RootDetectionResult> = _rootDetection.asStateFlow()

    private val _isSuDetected = MutableStateFlow(false)
    val isSuDetected: StateFlow<Boolean> = _isSuDetected.asStateFlow()

    private val _wifiSecurityReport = MutableStateFlow(com.example.vpn.WifiSecurityReport())
    val wifiSecurityReport: StateFlow<com.example.vpn.WifiSecurityReport> = _wifiSecurityReport.asStateFlow()

    private val _auditLabReport = MutableStateFlow(com.example.tools.SystemAuditLabReport())
    val auditLabReport: StateFlow<com.example.tools.SystemAuditLabReport> = _auditLabReport.asStateFlow()

    private val _isScanningAuditLab = MutableStateFlow(false)
    val isScanningAuditLab: StateFlow<Boolean> = _isScanningAuditLab.asStateFlow()

    private val _totalScanReport = MutableStateFlow<com.example.vpn.TotalScanReport?>(null)
    val totalScanReport: StateFlow<com.example.vpn.TotalScanReport?> = _totalScanReport.asStateFlow()

    private val _isRunningTotalScan = MutableStateFlow(false)
    val isRunningTotalScan: StateFlow<Boolean> = _isRunningTotalScan.asStateFlow()

    private val _lastBackupStatus = MutableStateFlow("")
    val lastBackupStatus: StateFlow<String> = _lastBackupStatus.asStateFlow()

    private val _lastWeaknessAlert = MutableStateFlow<com.example.data.model.SecurityRiskWarning?>(null)
    val lastWeaknessAlert: StateFlow<com.example.data.model.SecurityRiskWarning?> = _lastWeaknessAlert.asStateFlow()

    val securityWarnings: StateFlow<List<com.example.data.model.SecurityRiskWarning>> = preferences
        .map { com.example.vpn.SecurityImpactGuard.evaluateWeaknesses(it) }
        .flowOn(Dispatchers.Default)
        .stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    val totalAuditReport: StateFlow<com.example.data.model.TotalAuditReport> = combine(
        preferences,
        repository.appRulesFlow,
        _isSuDetected
    ) { prefs, rules, su ->
        com.example.vpn.SecurityImpactGuard.computeTotalAuditReport(prefs, rules, su)
    }
        .flowOn(Dispatchers.Default)
        .stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5000),
            com.example.vpn.SecurityImpactGuard.computeTotalAuditReport(FirewallPreferences(), emptyList(), false)
        )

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

    val discoveredTrackers: StateFlow<List<DiscoveredTrackerEntity>> = repository.discoveredTrackersFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        emptyList()
    )

    val pendingDiscoveredCount: StateFlow<Int> = repository.pendingDiscoveredCountFlow.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        0
    )

    private val _setupFlaws = MutableStateFlow<List<SetupFlawItem>>(emptyList())
    val setupFlaws: StateFlow<List<SetupFlawItem>> = _setupFlaws.asStateFlow()

    private val _keyloggerRisks = MutableStateFlow<List<KeyloggerRiskApp>>(emptyList())
    val keyloggerRisks: StateFlow<List<KeyloggerRiskApp>> = _keyloggerRisks.asStateFlow()

    private val _streamHoldReport = MutableStateFlow<com.example.vpn.StreamHoldWatchdogReport?>(null)
    val streamHoldReport: StateFlow<com.example.vpn.StreamHoldWatchdogReport?> = _streamHoldReport.asStateFlow()

    private val _isQuickScanning = MutableStateFlow(false)
    val isQuickScanning: StateFlow<Boolean> = _isQuickScanning.asStateFlow()

    private val _nearbyAuditApps = MutableStateFlow<List<NearbyAuditApp>>(emptyList())
    val nearbyAuditApps: StateFlow<List<NearbyAuditApp>> = _nearbyAuditApps.asStateFlow()

    private val _permissionReadiness = MutableStateFlow(PermissionReadinessState())
    val permissionReadiness: StateFlow<PermissionReadinessState> = _permissionReadiness.asStateFlow()

    private val _deviceSecurityAudit = MutableStateFlow(DeviceSecurityAuditReport())
    val deviceSecurityAudit: StateFlow<DeviceSecurityAuditReport> = _deviceSecurityAudit.asStateFlow()

    private val _selfIntegrityReport = MutableStateFlow(com.example.vpn.SelfIntegrityReport())
    val selfIntegrityReport: StateFlow<com.example.vpn.SelfIntegrityReport> = _selfIntegrityReport.asStateFlow()

    private var clipboardClearJob: kotlinx.coroutines.Job? = null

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

    private val _detectedVpns = MutableStateFlow<List<DetectedVpnApp>>(emptyList())
    val detectedVpns: StateFlow<List<DetectedVpnApp>> = _detectedVpns.asStateFlow()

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

            val allRulesInit = repository.getAllRulesSnapshot()
            val cachedLabels = allRulesInit.associate { it.packageName to it.appName }
            val blockedPkgsInit = allRulesInit
                .filter { it.applyRules && !it.allowWifi && !it.allowSim1 && !it.allowSim2 && !it.allowOtherNetwork }
                .mapTo(HashSet()) { it.packageName }
            _deviceSecurityAudit.value = DeviceSecurityAuditor.runFullAudit(app, cachedLabels)
            _antiDisconnectKillers.value = MalwareAntivirusEngine.detectCompetingKillerApps(app)
            _detectedVpns.value = MalwareAntivirusEngine.detectSystemAndInstalledVpns(app, blockedPkgsInit)
            if (SafeStorageCleanerEngine.hasUsageStatsPermission(app)) {
                _appStorageUsage.value = SafeStorageCleanerEngine.queryDeviceAppStorageStats(app)
            }
            if (currentPrefs.isolationSessionActive && currentPrefs.isolatedPackages.isNotEmpty()) {
                IsolationBoxRuntime.startOrUpdatePersistentSession(app, currentPrefs.isolatedPackages)
            }
            if (currentPrefs.avCloudAutoUpdateDaily &&
                !currentPrefs.vpnStrictZeroLogMode &&
                (System.currentTimeMillis() - currentPrefs.lastAvCloudSyncMs >= 23L * 60L * 60L * 1000L)
            ) {
                syncAvCloudDb(silentAuto = true)
            }
            val detectionInit = com.example.vpn.DeviceModeOptimizer.detectRootEnvironment()
            _rootDetection.value = detectionInit
            _isSuDetected.value = detectionInit.isRooted
            val targetInitMode = com.example.vpn.DeviceModeOptimizer.targetModeForDetection(detectionInit)
            if (currentPrefs.deviceRootMode != targetInitMode) {
                prefsRepo.update { cur -> com.example.vpn.DeviceModeOptimizer.applyMode(cur, targetInitMode) }
            }
            _wifiSecurityReport.value = com.example.vpn.WifiSecurityGuard.inspect(app)
            refreshSetupAudit()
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
            val allRulesResume = repository.getAllRulesSnapshot()
            val cachedLabels = allRulesResume.associate { it.packageName to it.appName }
            val blockedPkgsResume = allRulesResume
                .filter { it.applyRules && !it.allowWifi && !it.allowSim1 && !it.allowSim2 && !it.allowOtherNetwork }
                .mapTo(HashSet()) { it.packageName }
            _deviceSecurityAudit.value = DeviceSecurityAuditor.runFullAudit(app, cachedLabels)
            _selfIntegrityReport.value = com.example.vpn.SelfIntegrityShield.inspect(
                context = app,
                blockedPackages = blockedPkgsResume,
                cachedLabels = cachedLabels
            )
            val resumeDetection = com.example.vpn.DeviceModeOptimizer.detectRootEnvironment()
            _rootDetection.value = resumeDetection
            _isSuDetected.value = resumeDetection.isRooted
            _wifiSecurityReport.value = com.example.vpn.WifiSecurityGuard.inspect(app)
            _antiDisconnectKillers.value = MalwareAntivirusEngine.detectCompetingKillerApps(app)
            _detectedVpns.value = MalwareAntivirusEngine.detectSystemAndInstalledVpns(app, blockedPkgsResume)
            if (SafeStorageCleanerEngine.hasUsageStatsPermission(app)) {
                _appStorageUsage.value = SafeStorageCleanerEngine.queryDeviceAppStorageStats(app)
            }
            repository.refreshTrafficStatsOnly()
        }
    }

    fun runDeviceSecurityAudit() {
        viewModelScope.launch(Dispatchers.IO) {
            val allRules = repository.getAllRulesSnapshot()
            val cachedLabels = allRules.associate { it.packageName to it.appName }
            val blockedPkgs = allRules
                .filter { it.applyRules && !it.allowWifi && !it.allowSim1 && !it.allowSim2 && !it.allowOtherNetwork }
                .mapTo(HashSet()) { it.packageName }
            val report = DeviceSecurityAuditor.runFullAudit(app, cachedLabels)
            _deviceSecurityAudit.value = report
            _selfIntegrityReport.value = com.example.vpn.SelfIntegrityShield.inspect(app, blockedPkgs, cachedLabels)
            val auditDetection = com.example.vpn.DeviceModeOptimizer.detectRootEnvironment()
            _rootDetection.value = auditDetection
            _isSuDetected.value = auditDetection.isRooted
            _wifiSecurityReport.value = com.example.vpn.WifiSecurityGuard.inspect(app)
            val count = report.highRiskFindingCount
            emitMessage(
                if (count == 0) "Device integrity scan clean (0 security risks found)"
                else "Device integrity scan found $count security warning(s)"
            )
        }
    }

    fun refreshSelfIntegrity() {
        viewModelScope.launch(Dispatchers.IO) {
            val allRules = repository.getAllRulesSnapshot()
            val cachedLabels = allRules.associate { it.packageName to it.appName }
            val blockedPkgs = allRules
                .filter { it.applyRules && !it.allowWifi && !it.allowSim1 && !it.allowSim2 && !it.allowOtherNetwork }
                .mapTo(HashSet()) { it.packageName }
            _selfIntegrityReport.value = com.example.vpn.SelfIntegrityShield.inspect(app, blockedPkgs, cachedLabels)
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
        val started = FirewallRuntimeHub.startVpnService(app, humanInitiated = true)
        emitMessage(
            if (started) "Net FVP Super Shield armed"
            else "Could not start VPN service — check VPN permission and battery settings"
        )
    }

    fun stopFirewall() {
        val stopped = FirewallRuntimeHub.stopVpnService(app)
        viewModelScope.launch {
            val nowMs = System.currentTimeMillis()
            prefsRepo.update {
                it.copy(
                    isFirewallEnabled = false,
                    humanVpnTargetOn = false,
                    lastHumanVpnToggleMs = nowMs
                )
            }
        }
        emitMessage(
            if (stopped) "Firewall Shield paused"
            else "Could not pause Firewall Shield"
        )
    }

    /**
     * Strictly invoked by the human slide-to-toggle VPN control (after OS VPN consent if turning ON).
     * Never called by boot receivers, watchdogs, Auto-Fix, resets, or backup imports.
     */
    fun setFirewallByHumanSlider(turnOn: Boolean) {
        if (!turnOn) {
            // Immediately tear down the real kernel TUN and cancel resurrection timers before suspending on DataStore
            val stopped = FirewallRuntimeHub.stopVpnService(app)
            emitMessage(
                if (stopped) "VPN Firewall turned OFF by your slide"
                else "Could not pause VPN service"
            )
            viewModelScope.launch {
                val nowMs = System.currentTimeMillis()
                prefsRepo.update {
                    it.copy(
                        isFirewallEnabled = false,
                        humanVpnTargetOn = false,
                        lastHumanVpnToggleMs = nowMs
                    )
                }
            }
            return
        }
        viewModelScope.launch {
            val nowMs = System.currentTimeMillis()
            prefsRepo.update {
                it.copy(
                    humanVpnTargetOn = true,
                    lastHumanVpnToggleMs = nowMs
                )
            }
            val started = FirewallRuntimeHub.startVpnService(app, humanInitiated = true)
            if (started) {
                emitMessage("VPN Firewall turned ON by your slide")
            } else {
                prefsRepo.update {
                    it.copy(
                        isFirewallEnabled = false,
                        humanVpnTargetOn = false
                    )
                }
                emitMessage("Could not start VPN service — check VPN permission and battery settings")
            }
        }
    }

    fun setHumanOnlyVpnControl(enabled: Boolean) {
        FirewallRuntimeHub.updateHumanOnlyVpnLock(enabled)
        updatePreferences { it.copy(humanOnlyVpnControl = enabled) }
        emitMessage(
            if (enabled) "Human-Only VPN Lock ON — only the slider can toggle VPN"
            else "Human-Only VPN Lock OFF — boot/watchdog may restart VPN"
        )
    }

    fun runTotalScan() {
        if (_isRunningTotalScan.value) return
        viewModelScope.launch {
            _isRunningTotalScan.value = true
            try {
                val report = withContext(Dispatchers.Default) {
                    val prefs = preferences.value
                    val rules = appRules.value
                    val vpnRunning = isVpnRunning.value
                    val hasVpnConsent = android.net.VpnService.prepare(app) == null
                    val wifiReport = com.example.vpn.WifiSecurityGuard.inspect(app)
                    val appLockReadiness = AppLockGuardMonitor.checkReadiness(app)
                    val competingVpns = detectedVpns.value.size
                    _wifiSecurityReport.value = wifiReport
                    com.example.vpn.TotalScanEngine.evaluateSnapshot(
                        prefs = prefs,
                        appRules = rules,
                        isVpnRunning = vpnRunning,
                        hasVpnConsent = hasVpnConsent,
                        permissions = permissionReadiness.value,
                        appLockReadiness = appLockReadiness,
                        activeNetwork = activeNetwork.value,
                        wifiReport = wifiReport,
                        competingVpnCount = competingVpns
                    )
                }
                _totalScanReport.value = report
            } finally {
                _isRunningTotalScan.value = false
            }
        }
    }

    fun autoFixAllTotalScanFlaws() {
        val currentReport = _totalScanReport.value ?: return
        val fixable = currentReport.flaws.filter { it.canAutoFix }
        if (fixable.isEmpty()) {
            emitMessage("No auto-fixable flaws left — remaining items need manual action.")
            return
        }
        viewModelScope.launch {
            val prefsNow = preferences.value
            val rulesNow = appRules.value
            val result = withContext(Dispatchers.Default) {
                com.example.vpn.TotalScanEngine.applyAllAutoFixes(prefsNow, rulesNow, fixable)
            }
            // Strictly preserve human-only VPN state even after prefsRepo update
            prefsRepo.update { current ->
                result.updatedPrefs.copy(
                    isFirewallEnabled = current.isFirewallEnabled,
                    humanVpnTargetOn = current.humanVpnTargetOn,
                    lastHumanVpnToggleMs = current.lastHumanVpnToggleMs
                )
            }
            if (result.updatedRules != rulesNow) {
                repository.upsertRulesBatch(result.updatedRules)
            }
            FirewallRuntimeHub.updateHumanOnlyVpnLock(result.updatedPrefs.humanOnlyVpnControl)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                "Auto-Fixed ${result.fixedCount} flaw(s). VPN ON/OFF unchanged (human-only slider)."
            )
            runTotalScan()
        }
    }

    fun toggleStreamHoldShieldMode(enabled: Boolean) {
        viewModelScope.launch {
            if (enabled) {
                val prefsNow = preferences.value
                val rulesNow = appRules.value
                val hardened = com.example.vpn.StreamHoldWatchdogEngine.applyHardenedStreamHoldProfile(prefsNow)
                val result = withContext(Dispatchers.Default) {
                    com.example.vpn.StreamHoldWatchdogEngine.auditAndSeal(
                        prefs = hardened,
                        appRules = rulesNow,
                        isVpnRunning = isVpnRunning.value,
                        activeNetwork = activeNetwork.value
                    )
                }
                prefsRepo.update { current ->
                    result.updatedPrefs.copy(
                        isFirewallEnabled = current.isFirewallEnabled,
                        humanVpnTargetOn = current.humanVpnTargetOn,
                        lastHumanVpnToggleMs = current.lastHumanVpnToggleMs
                    )
                }
                if (result.updatedRules != rulesNow) {
                    repository.upsertRulesBatch(result.updatedRules)
                }
                com.example.vpn.StreamHoldWatchdogJobService.scheduleOrCancel(app, true)
                _streamHoldReport.value = result.report
                FirewallRuntimeHub.reloadVpnRules(app)
                emitMessage(
                    if (isVpnRunning.value) {
                        "StreamHold 24x7 Shield ON · Secure VPN/DoH profile assigned"
                    } else {
                        "StreamHold 24x7 Shield armed · Slide VPN ON to enforce live"
                    }
                )
            } else {
                prefsRepo.update { current ->
                    current.copy(streamHoldShieldModeEnabled = false)
                }
                com.example.vpn.StreamHoldWatchdogJobService.scheduleOrCancel(app, false)
                FirewallRuntimeHub.reloadVpnRules(app)
                emitMessage("StreamHold Shield Mode turned OFF")
            }
        }
    }

    fun runStreamHoldWatchdogScanAndSeal() {
        viewModelScope.launch {
            val prefsNow = preferences.value
            val rulesNow = appRules.value
            val result = withContext(Dispatchers.Default) {
                com.example.vpn.StreamHoldWatchdogEngine.auditAndSeal(
                    prefs = prefsNow,
                    appRules = rulesNow,
                    isVpnRunning = isVpnRunning.value,
                    activeNetwork = activeNetwork.value
                )
            }
            prefsRepo.update { current ->
                result.updatedPrefs.copy(
                    isFirewallEnabled = current.isFirewallEnabled,
                    humanVpnTargetOn = current.humanVpnTargetOn,
                    lastHumanVpnToggleMs = current.lastHumanVpnToggleMs
                )
            }
            if (result.updatedRules != rulesNow) {
                repository.upsertRulesBatch(result.updatedRules)
            }
            if (result.updatedPrefs.streamHoldShieldModeEnabled && result.updatedPrefs.streamHoldWatchdogEnabled) {
                com.example.vpn.StreamHoldWatchdogJobService.scheduleOrCancel(app, true)
            }
            _streamHoldReport.value = result.report
            if (result.report.sealedCount > 0) {
                FirewallRuntimeHub.reloadVpnRules(app)
            }
            emitMessage(result.report.summary)
        }
    }

    fun resetStreamHoldToDefaults() {
        viewModelScope.launch {
            prefsRepo.update { current ->
                current.copy(
                    streamHoldShieldModeEnabled = false,
                    streamHoldWatchdogEnabled = true,
                    streamHoldSsdWriteGuardEnabled = true,
                    streamHoldInsecurePortBlock = true,
                    streamHoldAntiMiningEnabled = true,
                    streamHoldAntiFtpHackEnabled = true,
                    streamHoldAntiPopupEnabled = true,
                    streamHoldAntiApiDisconnectEnabled = true,
                    streamHoldAntiNetworkDropEnabled = true,
                    streamHoldAutoAssignSecureVpn = true,
                    streamHoldLastWatchdogScanMs = 0L,
                    streamHoldLastSealedCount = 0
                )
            }
            com.example.vpn.StreamHoldWatchdogJobService.scheduleOrCancel(app, false)
            _streamHoldReport.value = null
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("StreamHold settings reset to default (VPN power unchanged)")
        }
    }

    fun fixSingleTotalScanFlaw(flaw: com.example.vpn.TotalScanFlaw) {
        if (!flaw.canAutoFix) {
            emitMessage(flaw.manualHint.ifBlank { "This item requires manual action." })
            return
        }
        viewModelScope.launch {
            val prefsNow = preferences.value
            val rulesNow = appRules.value
            val result = withContext(Dispatchers.Default) {
                com.example.vpn.TotalScanEngine.applyAutoFix(prefsNow, rulesNow, flaw)
            }
            prefsRepo.update { current ->
                result.updatedPrefs.copy(
                    isFirewallEnabled = current.isFirewallEnabled,
                    humanVpnTargetOn = current.humanVpnTargetOn,
                    lastHumanVpnToggleMs = current.lastHumanVpnToggleMs
                )
            }
            if (result.updatedRules != rulesNow) {
                repository.upsertRulesBatch(result.updatedRules)
            }
            FirewallRuntimeHub.updateHumanOnlyVpnLock(result.updatedPrefs.humanOnlyVpnControl)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Fixed: ${flaw.title}")
            runTotalScan()
        }
    }

    fun resetScopeToDefaults(scope: com.example.data.model.ResetScope) {
        viewModelScope.launch {
            repository.resetScopeToDefaults(scope)
            if (scope == com.example.data.model.ResetScope.PAGE_SETTINGS ||
                scope == com.example.data.model.ResetScope.FN_VPN_HUMAN_LOCK
            ) {
                FirewallRuntimeHub.updateHumanOnlyVpnLock(true)
            }
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshPermissionProfiles()
            emitMessage("Reset ${scope.title} to default (VPN ON/OFF unchanged).")
        }
    }

    fun toggleLockdownMode() {
        viewModelScope.launch {
            val next = preferences.value.effectiveNetworkOnlyMode() != com.example.data.model.NetworkOnlyMode.LOCKDOWN
            val nextMode = if (next) com.example.data.model.NetworkOnlyMode.LOCKDOWN else com.example.data.model.NetworkOnlyMode.ALL_NETWORKS
            prefsRepo.update { it.copy(isLockdownMode = next, networkOnlyMode = nextMode) }
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (next) "Lockdown Mode ON — only allowed apps can connect (with their rules)" else "Lockdown Mode OFF")
        }
    }

    fun setNetworkOnlyMode(mode: com.example.data.model.NetworkOnlyMode) {
        viewModelScope.launch {
            prefsRepo.update {
                it.copy(
                    networkOnlyMode = mode,
                    isLockdownMode = (mode == com.example.data.model.NetworkOnlyMode.LOCKDOWN)
                )
            }
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Network Mode: ${mode.label}")
        }
    }

    fun setGlobalRulePrecedence(precedence: com.example.data.model.GlobalRulePrecedence) {
        viewModelScope.launch {
            prefsRepo.update { it.copy(globalRulePrecedence = precedence) }
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Rule behavior: ${precedence.label}")
        }
    }

    fun setFollowGlobalMode(packageName: String, follow: Boolean) {
        viewModelScope.launch {
            repository.setFollowGlobalMode(packageName, follow)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (follow) "App now follows global network mode" else "App uses its own rules instead of global mode")
        }
    }

    fun togglePushAllForApp(packageName: String, blocked: Boolean) {
        viewModelScope.launch {
            repository.setPushAllForApp(packageName, blocked)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (blocked) "Push messaging blocked for app" else "Push messaging allowed for app")
        }
    }

    fun toggleGlobalPushBlocker(enabled: Boolean) {
        viewModelScope.launch {
            prefsRepo.update {
                it.copy(
                    blockPushGlobal = enabled,
                    blockPushMqttPorts = enabled,
                    blockOverlaySignalingGlobal = enabled
                )
            }
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Push Messaging & In-App Prompts BLOCKED" else "Push Messaging Blocker turned OFF")
        }
    }

    fun setProModeEnabled(enabled: Boolean) {
        updatePreferences { it.copy(isSimpleUiMode = !enabled) }
        emitMessage(if (enabled) "Pro Mode ON — Pro Tools unlocked" else "Simple Mode ON — extra tools hidden")
    }

    fun updatePreferences(transform: (FirewallPreferences) -> FirewallPreferences) {
        viewModelScope.launch {
            var strictCoupled = false
            var avAutoChanged = false
            var avAutoTarget = false
            var newRisk: com.example.data.model.SecurityRiskWarning? = null
            prefsRepo.update { current ->
                val rawNext = transform(current)
                if (rawNext.avCloudAutoUpdateDaily != current.avCloudAutoUpdateDaily) {
                    avAutoChanged = true
                    avAutoTarget = rawNext.avCloudAutoUpdateDaily
                }
                val finalNext = if (rawNext.autoBlockBgTrackersWithStrictMode &&
                    rawNext.isStrictBlockModeActive() &&
                    !rawNext.blockBackgroundTrackersGlobal
                ) {
                    strictCoupled = true
                    rawNext.copy(blockBackgroundTrackersGlobal = true)
                } else {
                    rawNext
                }
                newRisk = com.example.vpn.SecurityImpactGuard.detectNewlyIntroducedRisk(current, finalNext)
                finalNext
            }
            if (newRisk != null) {
                _lastWeaknessAlert.value = newRisk
            } else {
                // Auto-clear alert if the user fixed it manually
                val activeAlert = _lastWeaknessAlert.value
                if (activeAlert != null && securityWarnings.value.none { it.id == activeAlert.id }) {
                    _lastWeaknessAlert.value = null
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

    fun dismissWeaknessAlert() {
        _lastWeaknessAlert.value = null
    }

    fun applySecurityWarningFix(warning: com.example.data.model.SecurityRiskWarning) {
        updatePreferences { cur -> com.example.vpn.SecurityImpactGuard.applyFix(cur, warning.fixAction) }
        _lastWeaknessAlert.value = null
        emitMessage("Protected: ${warning.title.replace(" is OFF", "").replace(" is ALLOWED", "")} restored")
    }

    fun redetectRootAndAutoTune(silentIfUnchanged: Boolean = false) {
        viewModelScope.launch(Dispatchers.IO) {
            val detection = com.example.vpn.DeviceModeOptimizer.detectRootEnvironment()
            val prevMode = preferences.value.deviceRootMode
            val targetMode = com.example.vpn.DeviceModeOptimizer.targetModeForDetection(detection)
            _rootDetection.value = detection
            _isSuDetected.value = detection.isRooted
            if (prevMode != targetMode || !silentIfUnchanged) {
                prefsRepo.update { cur -> com.example.vpn.DeviceModeOptimizer.applyMode(cur, targetMode) }
                FirewallRuntimeHub.reloadVpnRules(app)
            }
            if (!silentIfUnchanged || prevMode != targetMode) {
                emitMessage("${detection.modeLabel} active — ${if (detection.isRooted) "tuned for Rooted Hybrid + iptables scripts" else "tuned for Non-Root VpnService protection"}")
            }
        }
    }

    fun refreshWifiSecurityGuard() {
        viewModelScope.launch(Dispatchers.IO) {
            val report = com.example.vpn.WifiSecurityGuard.inspect(app)
            _wifiSecurityReport.value = report
        }
    }

    fun applyWifiHardeningNow() {
        updatePreferences { cur -> com.example.vpn.WifiSecurityGuard.applyWifiHardening(cur) }
        refreshWifiSecurityGuard()
        emitMessage("Wi-Fi Vulnerability Guard hardened: DoH, IPv6, DNS Rebinding, LAN & HTTP protections ON")
    }

    fun runSystemAuditLab() {
        if (_isScanningAuditLab.value) return
        viewModelScope.launch(Dispatchers.IO) {
            _isScanningAuditLab.value = true
            try {
                val rules = repository.getAllRulesSnapshot()
                val report = com.example.tools.SystemAuditLabEngine.runFullAudit(
                    context = app,
                    rules = rules,
                    grantedSafTreeUris = preferences.value.cleanerTreeUris
                )
                _auditLabReport.value = report
                val baseDetect = com.example.vpn.DeviceModeOptimizer.detectRootEnvironment()
                _rootDetection.value = baseDetect
                _isSuDetected.value = report.rootReport.isRooted
                val targetMode = if (report.rootReport.isRooted) {
                    com.example.data.model.DeviceRootMode.ROOT_HYBRID
                } else {
                    com.example.data.model.DeviceRootMode.NON_ROOT_VPN
                }
                if (preferences.value.deviceRootMode != targetMode) {
                    prefsRepo.update { cur -> com.example.vpn.DeviceModeOptimizer.applyMode(cur, targetMode) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                }
                emitMessage("Audit Lab finished: ${report.overallScore}/100 · ${report.findings.size} finding(s) · ${report.rootReport.modeLabel}")
            } finally {
                _isScanningAuditLab.value = false
            }
        }
    }

    fun autoFixSafeAuditLabIssues() {
        viewModelScope.launch(Dispatchers.IO) {
            val targets = _auditLabReport.value.findings
                .filter { it.isAutoSafeFixable && it.packageName != null }
                .mapNotNull { it.packageName }
                .distinct()
            if (targets.isEmpty()) {
                emitMessage("No auto-fixable debuggable user apps pending.")
                return@launch
            }
            targets.forEach { pkg -> blockPackageFromAudit(pkg) }
            emitMessage("Blocked internet for ${targets.size} debuggable user app(s). Re-scanning...")
            _isScanningAuditLab.value = false
            runSystemAuditLab()
        }
    }

    fun handleAuditLabAction(finding: com.example.tools.AuditLabFinding, onOpenCleanerFolders: () -> Unit) {
        when (finding.fixType) {
            com.example.tools.AuditLabFixType.BLOCK_NET -> {
                finding.packageName?.let { pkg ->
                    blockPackageFromAudit(pkg)
                    runSystemAuditLab()
                }
            }
            com.example.tools.AuditLabFixType.LOCK_APP -> {
                finding.packageName?.let { pkg ->
                    setAppLocked(pkg, true)
                    emitMessage("Locked $pkg behind Vault Lock")
                    runSystemAuditLab()
                }
            }
            com.example.tools.AuditLabFixType.OPEN_APP_INFO -> {
                finding.packageName?.let { openSystemAppDetails(it) }
            }
            com.example.tools.AuditLabFixType.OPEN_OVERLAY_SETTINGS -> {
                finding.packageName?.let { openAppOsPermissions(it, true) }
            }
            com.example.tools.AuditLabFixType.OPEN_CLEANER_FOLDERS -> onOpenCleanerFolders()
            com.example.tools.AuditLabFixType.COPY_EXPERT_SNIPPET -> {
                copyPlainText(finding.title, finding.expertSnippet)
            }
        }
    }

    fun switchDeviceRootModeOneTap(targetMode: com.example.data.model.DeviceRootMode) {
        val detection = com.example.vpn.DeviceModeOptimizer.detectRootEnvironment()
        _rootDetection.value = detection
        _isSuDetected.value = detection.isRooted
        updatePreferences { cur -> com.example.vpn.DeviceModeOptimizer.applyMode(cur, targetMode) }
        val msg = when {
            targetMode == com.example.data.model.DeviceRootMode.NON_ROOT_VPN ->
                "Switched to NON-ROOTED MODE (safe Android VpnService on every device)"
            detection.isRooted ->
                "Switched to ROOTED MODE (root indicators detected · apply & rollback scripts ready)"
            else ->
                "ROOTED MODE prepared (no root detected — Non-Root VpnService stays active safely)"
        }
        emitMessage(msg)
    }

    fun copyRootHardeningScript() {
        val blocked = appRules.value
            .filter { !it.allowWifi && !it.allowSim1 && !it.allowSim2 }
            .map { it.packageName to it.uid }
        val script = com.example.vpn.DeviceModeOptimizer.buildRootScript(
            blockedPackagesWithUids = blocked,
            strictAntiDisconnect = preferences.value.preventAutoDisconnect
        )
        copyPlainText("Net FVP Root Script", script)
    }

    fun copyRootRollbackScript() {
        val script = com.example.vpn.DeviceModeOptimizer.buildRollbackScript()
        copyPlainText("Net FVP Root Rollback Script", script)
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

    fun allowAppInLockdownEssential(packageName: String) {
        viewModelScope.launch {
            repository.allowAppInLockdownEssential(packageName)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage("Allowed in Lockdown (Essential-Only: ads, trackers, LAN, IP & location blocked)")
        }
    }

    fun setLockdownEssentialOnly(packageName: String, essentialOnly: Boolean) {
        viewModelScope.launch {
            repository.setLockdownEssentialOnly(packageName, essentialOnly)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (essentialOnly) "Essential-Only Lockdown ON (trackers & ads stripped)"
                else "Essential-Only Lockdown OFF"
            )
        }
    }

    fun setStreamHold(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setStreamHold(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage(
                if (enabled) "Stream Hold ON — keeps live media active across Kill-Switch ON/OFF while blocking SDK telemetry"
                else "Stream Hold OFF"
            )
        }
    }

    fun setBlockIpSharing(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockIpSharing(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "IP-Sharing / STUN blocked for app" else "IP-Sharing filter lifted for app")
        }
    }

    fun setBlockLocationSharing(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockLocationSharing(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Live / Geo-IP location endpoints blocked for app" else "Location endpoint filter lifted for app")
        }
    }

    fun enableStrictZeroLogMode(enabled: Boolean) {
        updatePreferences { cur ->
            if (enabled) {
                cur.copy(
                    vpnStrictZeroLogMode = true,
                    allowPlaintextDnsFallback = false,
                    disableSystemPtrLookups = true,
                    dohEnabled = true,
                    dohProvider = if (cur.dohProvider.isStrictZeroLog) cur.dohProvider else DohProvider.MULLVAD_ADBLOCK
                )
            } else {
                cur.copy(vpnStrictZeroLogMode = false)
            }
        }
        viewModelScope.launch {
            if (enabled) repository.clearConnectionLogs()
            refreshSetupAudit()
        }
        emitMessage(
            if (enabled) "Strict Zero-Log Mode ON — disk packet logs wiped & paused, Zero-Log DoH enforced"
            else "Local traffic logging resumed"
        )
    }

    fun blockDiscoveredForApp(item: DiscoveredTrackerEntity) {
        viewModelScope.launch {
            repository.blockDiscoveredForApp(item)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage("Blocked ${item.hostOrIp} for ${item.appName}")
        }
    }

    fun blockDiscoveredGlobally(item: DiscoveredTrackerEntity) {
        viewModelScope.launch {
            repository.blockDiscoveredGlobally(item)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage("Blocked ${item.hostOrIp} globally across all apps")
        }
    }

    fun trustDiscoveredItem(item: DiscoveredTrackerEntity) {
        viewModelScope.launch {
            repository.trustDiscoveredItem(item)
            emitMessage("Marked ${item.hostOrIp} as allowed")
        }
    }

    fun clearDiscoveredTrackers() {
        viewModelScope.launch {
            repository.clearDiscoveredTrackers()
            emitMessage("Cleared discovered trackers list")
        }
    }

    fun runModificationDiscoveryScan() {
        viewModelScope.launch(Dispatchers.IO) {
            val rules = repository.getAllRulesSnapshot()
            val policies = repository.getPermissionPoliciesSnapshot()
            val profiles = AppPermissionsEngine.loadPermissionProfiles(app, rules.associateBy { it.packageName }, policies)
            _permissionProfiles.value = profiles
            val modeSeen = DiscoveryScannerEngine.currentModeLabel(preferences.value)
            val findings = DiscoveryScannerEngine.scanForModifications(rules, profiles, modeSeen)
            repository.recordModificationFindings(findings)
            refreshSetupAudit()
            emitMessage("Discovery scan checked ${rules.size} apps — found ${findings.size} modification/drift item(s)")
        }
    }

    fun refreshSetupAudit() {
        viewModelScope.launch(Dispatchers.IO) {
            val rules = appRules.value.ifEmpty { repository.getAllRulesSnapshot() }
            val pendingSinkholes = discoveredTrackers.value.count {
                it.status == "PENDING" && !it.hostOrIp.startsWith("rule:") && !it.hostOrIp.startsWith("perm:")
            }
            val keyloggers = if (preferences.value.antiKeyloggerEnabled) {
                AppAuditAndSecurityEngine.scanAntiKeyloggers(app).also { _keyloggerRisks.value = it }
            } else {
                _keyloggerRisks.value
            }
            val flaws = SetupAuditEngine.analyze(
                isVpnRunning = isVpnRunning.value,
                prefs = preferences.value,
                net = activeNetwork.value,
                audit = _deviceSecurityAudit.value,
                readiness = _permissionReadiness.value,
                appRules = rules,
                permissionProfiles = _permissionProfiles.value,
                antiDisconnectKillers = _antiDisconnectKillers.value,
                pendingSinkholeCount = pendingSinkholes,
                keyloggerRisks = keyloggers
            )
            _setupFlaws.value = flaws
        }
    }

    /**
     * Mode-aware Quick Scan that runs cleanly regardless of whether VPN, Security, or Kill-Switch are ON or OFF.
     */
    fun runQuickScanModeAware() {
        if (_isQuickScanning.value) return
        viewModelScope.launch(Dispatchers.IO) {
            _isQuickScanning.value = true
            val rules = repository.getAllRulesSnapshot()
            val policies = repository.getPermissionPoliciesSnapshot()
            val profiles = AppPermissionsEngine.loadPermissionProfiles(app, rules.associateBy { it.packageName }, policies)
            _permissionProfiles.value = profiles
            val auditReport = DeviceSecurityAuditor.runFullAudit(app, rules.associate { it.packageName to it.appName })
            _deviceSecurityAudit.value = auditReport
            val killers = MalwareAntivirusEngine.detectCompetingKillerApps(app)
            _antiDisconnectKillers.value = killers
            val blockedPkgsScan = rules
                .filter { it.applyRules && !it.allowWifi && !it.allowSim1 && !it.allowSim2 && !it.allowOtherNetwork }
                .mapTo(HashSet()) { it.packageName }
            _detectedVpns.value = MalwareAntivirusEngine.detectSystemAndInstalledVpns(app, blockedPkgsScan)
            val keyloggers = AppAuditAndSecurityEngine.scanAntiKeyloggers(app)
            _keyloggerRisks.value = keyloggers
            val modeSeen = DiscoveryScannerEngine.currentModeLabel(preferences.value)
            val modFindings = DiscoveryScannerEngine.scanForModifications(rules, profiles, modeSeen)
            repository.recordModificationFindings(modFindings)
            val pendingSinkholes = discoveredTrackers.value.count {
                it.status == "PENDING" && !it.hostOrIp.startsWith("rule:") && !it.hostOrIp.startsWith("perm:")
            }
            val flaws = SetupAuditEngine.analyze(
                isVpnRunning = isVpnRunning.value,
                prefs = preferences.value,
                net = activeNetwork.value,
                audit = auditReport,
                readiness = _permissionReadiness.value,
                appRules = rules,
                permissionProfiles = profiles,
                antiDisconnectKillers = killers,
                pendingSinkholeCount = pendingSinkholes,
                keyloggerRisks = keyloggers
            )
            _setupFlaws.value = flaws
            val score = SetupAuditEngine.computeSecurityScore(flaws)
            prefsRepo.update { it.copy(lastQuickScanMs = System.currentTimeMillis()) }
            _isQuickScanning.value = false
            val posture = buildString {
                append(if (isVpnRunning.value) "VPN ON" else "VPN OFF")
                append(" · ")
                append(if (preferences.value.isLockdownMode) "Kill-Switch ON" else "Kill-Switch OFF")
            }
            emitMessage("Quick Scan ($posture): Score ${score.score}/100 · ${flaws.size} suggestion(s)")
        }
    }

    fun scanAntiKeyloggersNow() {
        viewModelScope.launch(Dispatchers.IO) {
            val found = AppAuditAndSecurityEngine.scanAntiKeyloggers(app)
            _keyloggerRisks.value = found
            refreshSetupAudit()
            emitMessage(
                if (found.isEmpty()) "Anti-Keylogger Scan clean — no risky Accessibility or 3rd-party IME found"
                else "Anti-Keylogger found ${found.size} risky input/accessibility app(s)"
            )
        }
    }

    fun applySetupFlawFix(flaw: SetupFlawItem) {
        viewModelScope.launch {
            when (flaw.action) {
                SetupFixAction.ENABLE_ZERO_LOG_VPN -> enableStrictZeroLogMode(true)
                SetupFixAction.SWITCH_ZERO_LOG_DOH -> setDohProvider(SetupAuditEngine.recommendedZeroLogDoh())
                SetupFixAction.DISABLE_PLAINTEXT_DNS -> {
                    prefsRepo.update { it.copy(allowPlaintextDnsFallback = false) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Blocked plaintext UDP port 53 fallback")
                }
                SetupFixAction.DISABLE_SYSTEM_PTR -> {
                    prefsRepo.update { it.copy(disableSystemPtrLookups = true) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Disabled OS reverse-DNS PTR lookups")
                }
                SetupFixAction.ENABLE_IP_SHARING_BLOCK -> {
                    prefsRepo.update { it.copy(blockIpSharingGlobal = true, blockStunWebRtcLeaks = true) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Global IP-Sharing / STUN Shield enabled")
                }
                SetupFixAction.ENABLE_LOCATION_BLOCK -> {
                    prefsRepo.update { it.copy(blockLocationEndpointsGlobal = true) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Global Location & Geo-IP Endpoint Shield enabled")
                }
                SetupFixAction.ENABLE_IPV6_QUIC_STUN_GUARD -> {
                    prefsRepo.update { it.copy(ipv6LeakProtection = true, blockQuicUdp443 = true, blockStunWebRtcLeaks = true) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("IPv6, QUIC & STUN leak guards armed")
                }
                SetupFixAction.ENABLE_STREAM_HOLD -> {
                    val count = repository.enableStreamHoldForAllLivestreamApps()
                    prefsRepo.update { it.copy(streamHoldPreserveMediaOnKillSwitch = true) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Stream Hold enabled on $count livestream app(s)")
                }
                SetupFixAction.FIX_STREAM_LOCKDOWN_CONFLICT -> {
                    prefsRepo.update { it.copy(streamHoldPreserveMediaOnKillSwitch = true, livestreamAntiCutEnabled = true) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Active livestreams will now stay connected during Kill-Switch")
                }
                SetupFixAction.ARM_ISOLATION_BOX -> startPersistentIsolationBox()
                SetupFixAction.ENABLE_ISOLATION_STRIP_ADS -> {
                    prefsRepo.update { it.copy(isolationStripAdsTrackers = true) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Isolation Box ad & tracker stripping enabled")
                }
                SetupFixAction.ENABLE_ISOLATION_IP_LOC_BLOCK -> {
                    prefsRepo.update { it.copy(isolationBlockIpAndLocation = true) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Isolation Box IP & Location shield enabled")
                }
                SetupFixAction.ENABLE_CLOUD_AV_AUTO -> {
                    prefsRepo.update { it.copy(avCloudAutoUpdateDaily = true) }
                    AvCloudUpdateJobService.scheduleOrCancel(app, true)
                    emitMessage("Daily free AV cloud feed updates enabled")
                }
                SetupFixAction.SYNC_AV_CLOUD_NOW -> syncAvCloudDb()
                SetupFixAction.APPLY_RULES_TO_BYPASSED_APPS -> {
                    repository.applyRulesToAllBypassed()
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Re-applied firewall rules to all bypassed apps")
                }
                SetupFixAction.ENABLE_ANTI_DISCONNECT -> {
                    prefsRepo.update { it.copy(preventAutoDisconnect = true, autoReconnectOnRevoke = true) }
                    emitMessage("Anti-Auto-Disconnect watchdog armed")
                }
                SetupFixAction.ENABLE_DISCOVERY_SCANNER -> {
                    prefsRepo.update { it.copy(backgroundDiscoveryScanEnabled = true) }
                    emitMessage("Background Discovery Scanner enabled")
                }
                SetupFixAction.ENABLE_GLOBAL_PUSH_BLOCK -> {
                    prefsRepo.update { it.copy(blockPushGlobal = true, blockPushMqttPorts = true, blockOverlaySignalingGlobal = true) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Global Push & In-App Overlay Signaling Blocker enabled")
                }
                SetupFixAction.SEAL_ALL_SINKHOLES -> sealAllPendingSinkholes()
                SetupFixAction.ENABLE_LOG_SHARING_BLOCK_ALL -> setBlockLogSharingForAll(true)
                SetupFixAction.ENABLE_ANTI_KEYLOGGER -> {
                    prefsRepo.update { it.copy(antiKeyloggerEnabled = true) }
                    scanAntiKeyloggersNow()
                }
                SetupFixAction.ENABLE_ANTI_TAPJACK -> {
                    prefsRepo.update { it.copy(antiTapjackingEnabled = true) }
                    emitMessage("Anti-Tapjacking Overlay Shield enabled")
                }
                SetupFixAction.ENABLE_ANTI_DDOS -> {
                    prefsRepo.update { it.copy(ddosProtectionEnabled = true, portScanDetectionEnabled = true) }
                    FirewallRuntimeHub.reloadVpnRules(app)
                    emitMessage("Anti-DDoS & Port-Scan Shield enabled")
                }
                SetupFixAction.ENABLE_AUTO_INTELLIGENT_MODE -> applyAutoIntelligentMode(AutoIntelligentMode.AUTO_ADAPT)
                else -> Unit
            }
            refreshSetupAudit()
        }
    }

    fun setDataDirectionBlock(packageName: String, blockIn: Boolean, blockOut: Boolean) {
        viewModelScope.launch {
            repository.setDataDirectionBlock(packageName, blockIn, blockOut)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Data Share updated (Incoming:${if (blockIn) "BLK" else "ON"} · Outgoing:${if (blockOut) "BLK" else "ON"})")
        }
    }

    fun setNoLogPolicy(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setNoLogPolicy(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "No-Log Policy ON — app logs wiped & stopped" else "Per-app logging resumed")
        }
    }

    fun setNoLogPolicyForAll(enabled: Boolean) {
        viewModelScope.launch {
            repository.setNoLogPolicyForAll(enabled)
            prefsRepo.update { it.copy(noLogGlobalPolicy = enabled) }
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage(if (enabled) "No-Log Policy ON for ALL apps (incl. System)" else "No-Log Policy OFF for all apps")
        }
    }

    fun setBlockLogSharing(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockLogSharing(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Log & crash sharing BLOCKED for app" else "Log & crash sharing allowed for app")
        }
    }

    fun setBlockLogSharingForAll(enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockLogSharingForAll(enabled)
            prefsRepo.update { it.copy(blockLogSharingGlobal = enabled) }
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage(if (enabled) "Log & crash sharing BLOCKED for ALL apps (incl. System)" else "Log sharing restored for all apps")
        }
    }

    fun setStreamDefenseControls(packageName: String, disablePin: Boolean, blockCut: Boolean, blockOverlay: Boolean) {
        viewModelScope.launch {
            repository.setStreamDefenseControls(packageName, disablePin, blockCut, blockOverlay)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage("Livestream defense updated (PIN:${if (disablePin) "BLK" else "ON"} · Cut:${if (blockCut) "BLK" else "ON"} · Overlay:${if (blockOverlay) "BLK" else "ON"})")
        }
    }

    fun setAntiKick(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setAntiKick(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Anti-Kick ON (side-channel disconnect hosts blocked)" else "Anti-Kick OFF")
        }
    }

    fun setAntiBlock(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setAntiBlock(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Anti-Block ON (side-channel room-lock/overlay hosts blocked)" else "Anti-Block OFF")
        }
    }

    fun sealAllPendingSinkholes() {
        viewModelScope.launch {
            val count = repository.sealAllPendingSinkholes(discoveredTrackers.value)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage(if (count > 0) "Sealed $count newly discovered host(s) into DNS Sinkhole" else "No unsealed tracker/control hosts pending")
        }
    }

    fun applyAutoIntelligentMode(mode: AutoIntelligentMode) {
        viewModelScope.launch {
            prefsRepo.update { cur -> AppAuditAndSecurityEngine.applyIntelligentModePreset(cur, mode) }
            if (mode == AutoIntelligentMode.APEX_ZERO_TRUST_STREAM ||
                mode == AutoIntelligentMode.LIVESTREAM_FORTRESS ||
                mode == AutoIntelligentMode.ZERO_TRUST_MAX
            ) {
                val armed = repository.enableStreamHoldForAllLivestreamApps()
                if (mode == AutoIntelligentMode.APEX_ZERO_TRUST_STREAM) {
                    repository.clearConnectionLogs()
                }
                FirewallRuntimeHub.reloadVpnRules(app)
                refreshSetupAudit()
                val extra = if (armed > 0) " · Stream Hold armed on $armed live app(s)" else ""
                emitMessage("${mode.label} ON — user permissions kept intact$extra")
            } else {
                FirewallRuntimeHub.reloadVpnRules(app)
                refreshSetupAudit()
                emitMessage("Auto Intelligent Mode set to ${mode.label}")
            }
        }
    }

    fun setBlockShortConnections(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockShortConnections(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Short connection/probe blocker ON" else "Short connection blocker OFF")
        }
    }

    fun setBlockWriteSettings(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockWriteSettings(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Write-settings shield ON (use OS Settings button to revoke)" else "Write-settings shield OFF")
        }
    }

    fun setBlockOtherAppAccess(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockOtherAppAccess(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Cross-app / local IPC access BLOCKED" else "Cross-app / local IPC access allowed")
        }
    }

    fun setBlockAdsPerApp(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockAdsPerApp(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Advertising force-BLOCKED for app" else "Per-app ad force-block OFF")
        }
    }

    fun setBlockDirectRawIp(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockDirectRawIp(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Direct Raw-IP connections BLOCKED for app" else "Direct Raw-IP connections allowed")
        }
    }

    fun setBlockBlurScreenOverlay(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockBlurScreenOverlay(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Blur screen / overlay scrim blocker ON" else "Blur screen / overlay scrim blocker OFF")
        }
    }

    fun setBlockGooglePlayServices(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockGooglePlayServices(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Google Play Services / GMS network BLOCKED" else "Google Play Services / GMS allowed")
        }
    }

    fun setBlockOtherVpnAccess(packageName: String, enabled: Boolean) {
        if (packageName == app.packageName) {
            emitMessage("Net FVP Super protects itself and cannot block its own VPN tunnel.")
            return
        }
        viewModelScope.launch {
            repository.setBlockOtherVpnAccess(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Other VPN tunnel access BLOCKED for app" else "Other VPN tunnel access allowed")
        }
    }

    fun setBlockOtherVpnForAll(enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockOtherVpnForAll(enabled)
            prefsRepo.update { it.copy(blockOtherVpnsGlobal = enabled) }
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage(
                if (enabled) "Blocked competing VPN tunnels for ALL apps (Net FVP Super excluded)"
                else "Lifted competing VPN block for all apps"
            )
        }
    }

    fun setBlockCleartextHttpPerApp(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockCleartextHttpPerApp(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Cleartext HTTP (port 80) BLOCKED for app" else "Cleartext HTTP allowed for app")
        }
    }

    fun setBlockQuicPerApp(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockQuicPerApp(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "QUIC / UDP 443 BLOCKED for app" else "QUIC / UDP 443 allowed for app")
        }
    }

    fun setRouteThroughVpn(packageName: String, routeVpn: Boolean) {
        if (packageName == app.packageName) {
            emitMessage("Net FVP Super always protects its own control sockets directly.")
            return
        }
        viewModelScope.launch {
            repository.setRouteThroughVpn(packageName, routeVpn)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (routeVpn) "App routed THROUGH Net FVP VPN tunnel"
                else "App set to DIRECT (bypassing VPN tunnel)"
            )
        }
    }

    fun setPerAppKillSwitch(packageName: String, enabled: Boolean) {
        if (packageName == app.packageName) {
            emitMessage("Net FVP Super cannot apply a Kill Switch to itself.")
            return
        }
        viewModelScope.launch {
            repository.setPerAppKillSwitch(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (enabled) "Per-App VPN Kill Switch ON (works even if global Kill Switch is OFF)"
                else "Per-App VPN Kill Switch OFF (still follows global routing)"
            )
        }
    }

    fun setVpnOnlySelectedAppsMode(enabled: Boolean) {
        viewModelScope.launch {
            prefsRepo.update { it.copy(vpnOnlySelectedAppsMode = enabled) }
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage(
                if (enabled) "Split-Tunnel Allowlist ON — ONLY selected apps run through VPN"
                else "Split-Tunnel Allowlist OFF — all apps run through VPN unless bypassed"
            )
        }
    }

    fun setRouteThroughVpnForAll(routeVpn: Boolean) {
        viewModelScope.launch {
            repository.setRouteThroughVpnForAll(routeVpn)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (routeVpn) "All apps set to route THROUGH VPN"
                else "All apps set to DIRECT bypass (except isolated/kill-switch apps)"
            )
        }
    }

    fun setPerAppKillSwitchForAll(enabled: Boolean) {
        viewModelScope.launch {
            repository.setPerAppKillSwitchForAll(enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(
                if (enabled) "Per-App VPN Kill Switch ON for ALL apps"
                else "Per-App VPN Kill Switch cleared for all apps"
            )
        }
    }

    fun setBlockTelemetryFingerprinting(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockTelemetryFingerprinting(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Anti-Fingerprinting & replay blocker ON" else "Anti-Fingerprinting blocker OFF")
        }
    }

    fun setBlockAutoUpdateEndpoints(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockAutoUpdateEndpoints(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Silent auto-update / OTA blocker ON" else "Silent auto-update blocker OFF")
        }
    }

    fun setBlockWebRtcStunTurn(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockWebRtcStunTurn(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "WebRTC / STUN / TURN leak blocker ON" else "WebRTC / STUN / TURN allowed")
        }
    }

    fun setBlockSmtpMailRelay(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockSmtpMailRelay(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "SMTP mail-relay exfiltration BLOCKED" else "SMTP mail-relay allowed")
        }
    }

    fun setBlockRemoteDesktopP2p(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockRemoteDesktopP2p(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Remote-access / P2P / file-share BLOCKED" else "Remote-access / P2P allowed")
        }
    }

    fun setBlockCloudStorageExfil(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockCloudStorageExfil(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "Cloud-drive / bot / paste exfiltration BLOCKED" else "Cloud-drive / bot exfiltration allowed")
        }
    }

    fun blockCompetingVpnApp(packageName: String, block: Boolean) {
        if (packageName == app.packageName) return
        viewModelScope.launch(Dispatchers.IO) {
            val rules = repository.getAllRulesSnapshot()
            val rule = rules.firstOrNull { it.packageName == packageName }
            if (rule != null) {
                repository.upsertAppRule(
                    rule.copy(
                        applyRules = true,
                        allowWifi = !block,
                        allowSim1 = !block,
                        allowSim2 = !block,
                        allowOtherNetwork = !block,
                        allowForeground = !block,
                        allowBackground = !block,
                        allowScreenOff = !block,
                        blockOtherVpnAccess = block,
                        isCustomConfigured = true,
                        lastUpdatedMs = System.currentTimeMillis()
                    )
                )
            }
            val updatedRules = repository.getAllRulesSnapshot()
            val blockedPkgs = updatedRules
                .filter { it.applyRules && !it.allowWifi && !it.allowSim1 && !it.allowSim2 && !it.allowOtherNetwork }
                .mapTo(HashSet()) { it.packageName }
            _detectedVpns.value = MalwareAntivirusEngine.detectSystemAndInstalledVpns(app, blockedPkgs)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (block) "Blocked competing VPN network & tunnel access" else "Restored network access for VPN app")
        }
    }

    fun blockAllCompetingVpnsNow() {
        viewModelScope.launch(Dispatchers.IO) {
            val detected = _detectedVpns.value.ifEmpty {
                MalwareAntivirusEngine.detectSystemAndInstalledVpns(app, emptySet())
            }
            val rulesByPkg = repository.getAllRulesSnapshot().associateBy { it.packageName }
            var count = 0
            for (vpn in detected) {
                if (vpn.packageName == app.packageName) continue
                val rule = rulesByPkg[vpn.packageName] ?: continue
                repository.upsertAppRule(
                    rule.copy(
                        applyRules = true,
                        allowWifi = false,
                        allowSim1 = false,
                        allowSim2 = false,
                        allowOtherNetwork = false,
                        allowForeground = false,
                        allowBackground = false,
                        allowScreenOff = false,
                        blockOtherVpnAccess = true,
                        isCustomConfigured = true,
                        lastUpdatedMs = System.currentTimeMillis()
                    )
                )
                count++
            }
            repository.setBlockOtherVpnForAll(true)
            prefsRepo.update { it.copy(blockOtherVpnsGlobal = true) }
            val updatedRules = repository.getAllRulesSnapshot()
            val blockedPkgs = updatedRules
                .filter { it.applyRules && !it.allowWifi && !it.allowSim1 && !it.allowSim2 && !it.allowOtherNetwork }
                .mapTo(HashSet()) { it.packageName }
            _detectedVpns.value = MalwareAntivirusEngine.detectSystemAndInstalledVpns(app, blockedPkgs)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage("Blocked $count detected competing/system VPN app(s) + global VPN guard ON")
        }
    }

    fun openAppWriteSettings(packageName: String) {
        val ok = AppPermissionsEngine.openWriteSettingsPage(app, packageName)
        if (!ok) emitMessage("Could not open Write Settings page for this app")
    }

    fun applyAppAuditSuggestion(rule: AppRuleEntity, actionType: AppAuditActionType, onOpenPermissions: () -> Unit) {
        when (actionType) {
            AppAuditActionType.DISCONNECT_APP -> {
                updateAppRule(
                    rule.copy(
                        applyRules = true,
                        allowWifi = false,
                        allowSim1 = false,
                        allowSim2 = false,
                        allowOtherNetwork = false,
                        allowForeground = false,
                        allowBackground = false,
                        allowScreenOff = false,
                        isCustomConfigured = true
                    )
                )
            }
            AppAuditActionType.BLOCK_OUTGOING -> setDataDirectionBlock(rule.packageName, rule.blockIncomingData, true)
            AppAuditActionType.BLOCK_LOG_SHARING -> setBlockLogSharing(rule.packageName, true)
            AppAuditActionType.ENABLE_NO_LOG -> setNoLogPolicy(rule.packageName, true)
            AppAuditActionType.BLOCK_IP_SHARING -> setBlockIpSharing(rule.packageName, true)
            AppAuditActionType.BLOCK_LOCATION -> setBlockLocationSharing(rule.packageName, true)
            AppAuditActionType.BLOCK_PUSH_BG -> setPushControls(rule.packageName, rule.blockPushForeground, true, rule.blockPushInApp)
            AppAuditActionType.BLOCK_OVERLAY_TRIGGERS -> setBlockOverlayTriggers(rule.packageName, true)
            AppAuditActionType.ENABLE_STREAM_DEFENSE -> setStreamDefenseControls(rule.packageName, true, true, true)
            AppAuditActionType.BLOCK_SHORT_CONNECTIONS -> setBlockShortConnections(rule.packageName, true)
            AppAuditActionType.BLOCK_WRITE_SETTINGS -> setBlockWriteSettings(rule.packageName, true)
            AppAuditActionType.BLOCK_OTHER_APP_ACCESS -> setBlockOtherAppAccess(rule.packageName, true)
            AppAuditActionType.BLOCK_ADS_APP -> setBlockAdsPerApp(rule.packageName, true)
            AppAuditActionType.BLOCK_RAW_IP -> setBlockDirectRawIp(rule.packageName, true)
            AppAuditActionType.BLOCK_BLUR_OVERLAY -> setBlockBlurScreenOverlay(rule.packageName, true)
            AppAuditActionType.BLOCK_PLAY_SERVICES -> setBlockGooglePlayServices(rule.packageName, true)
            AppAuditActionType.BLOCK_OTHER_VPN -> setBlockOtherVpnAccess(rule.packageName, true)
            AppAuditActionType.ENABLE_PER_APP_VPN_KILLSWITCH -> setPerAppKillSwitch(rule.packageName, true)
            AppAuditActionType.BLOCK_FINGERPRINTING -> setBlockTelemetryFingerprinting(rule.packageName, true)
            AppAuditActionType.BLOCK_AUTO_UPDATES -> setBlockAutoUpdateEndpoints(rule.packageName, true)
            AppAuditActionType.BLOCK_WEBRTC_STUN -> setBlockWebRtcStunTurn(rule.packageName, true)
            AppAuditActionType.BLOCK_SMTP_RELAY -> setBlockSmtpMailRelay(rule.packageName, true)
            AppAuditActionType.BLOCK_REMOTE_P2P -> setBlockRemoteDesktopP2p(rule.packageName, true)
            AppAuditActionType.BLOCK_CLOUD_EXFIL -> setBlockCloudStorageExfil(rule.packageName, true)
            AppAuditActionType.OPEN_PERMISSIONS -> onOpenPermissions()
        }
    }

    fun setPushControls(packageName: String, fg: Boolean, bg: Boolean, inApp: Boolean) {
        viewModelScope.launch {
            repository.setPushControls(packageName, fg, bg, inApp)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage("Updated Push blocker (FG:${if (fg) "BLK" else "ON"} · BG:${if (bg) "BLK" else "ON"} · In-App:${if (inApp) "BLK" else "ON"})")
        }
    }

    fun setBlockOverlayTriggers(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setBlockOverlayTriggers(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            emitMessage(if (enabled) "In-app overlay trigger blocker ON" else "In-app overlay trigger blocker OFF")
        }
    }

    fun setStreamMediaOnlyMode(packageName: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.setStreamMediaOnlyMode(packageName, enabled)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshSetupAudit()
            emitMessage(
                if (enabled) "Stream Media-Only Hold ON (push/overlay/telemetry blocked, media pinned)"
                else "Stream Media-Only Hold OFF"
            )
        }
    }

    fun computeSetupSecurityScore(flaws: List<SetupFlawItem>): SetupSecurityScore =
        SetupAuditEngine.computeSecurityScore(flaws)

    fun applyAllSafeSetupFixes() {
        val fixables = _setupFlaws.value.filter { it.isAutoFixable }
        if (fixables.isEmpty()) {
            emitMessage("No auto-fixable flaws found")
            return
        }
        viewModelScope.launch {
            fixables.forEach { applySetupFlawFix(it) }
            emitMessage("Applied ${fixables.size} safe setup fix(es)")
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

    fun cutOffPermissionsWithPreset(
        profiles: List<AppPermissionProfile>,
        preset: PermissionBulkPreset,
        scopeLabel: String
    ) {
        viewModelScope.launch {
            captureUndoSnapshot("${preset.label}: $scopeLabel")
            val affected = repository.cutOffPermissionsWithPreset(profiles, preset)
            FirewallRuntimeHub.reloadVpnRules(app)
            refreshPermissionProfiles()
            refreshSetupAudit()
            emitMessage("${preset.label} applied to $affected app(s) in $scopeLabel")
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
        emitMessage("Copied $label (hidden preview · auto-clears in 30s)")

        // Automatically clear sensitive secret from clipboard after 30 seconds if unchanged
        clipboardClearJob?.cancel()
        clipboardClearJob = viewModelScope.launch {
            delay(30_000L)
            runCatching {
                val current = clipboard.primaryClip?.getItemAt(0)?.text?.toString()
                if (current == plainText) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        clipboard.clearPrimaryClip()
                    } else {
                        clipboard.setPrimaryClip(android.content.ClipData.newPlainText("", ""))
                    }
                }
            }
        }
    }

    fun copyPlainText(label: String, text: String) {
        val clipboard = app.getSystemService(android.content.ClipboardManager::class.java) ?: return
        clipboard.setPrimaryClip(android.content.ClipData.newPlainText(label, text))
        emitMessage("Copied $label")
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
            if (added) {
                val existing = appRules.value.firstOrNull { it.packageName == packageName }
                if (existing != null && (!existing.applyRules || !existing.routeThroughVpn)) {
                    repository.upsertAppRulesBatch(
                        listOf(existing.copy(applyRules = true, routeThroughVpn = true, isCustomConfigured = true))
                    )
                }
                prefsRepo.update { it.copy(isolatedPackages = next, isolationSessionActive = true) }
                IsolationBoxRuntime.startOrUpdatePersistentSession(app, next)
            } else {
                val shouldKeepActive = next.isNotEmpty() && preferences.value.isolationSessionActive
                prefsRepo.update { it.copy(isolatedPackages = next, isolationSessionActive = shouldKeepActive) }
                if (shouldKeepActive) {
                    IsolationBoxRuntime.syncIsolatedPackages(app, next)
                } else if (next.isEmpty()) {
                    IsolationBoxRuntime.stopAndSealSession(app)
                }
            }
            FirewallRuntimeHub.reloadVpnRules(app)
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
            refreshSetupAudit()
            emitMessage(
                if (added) "Added to Isolation Box — VPN, firewall & Isolation rules are now ON"
                else "Removed app from Isolation Box"
            )
        }
    }

    fun hardenIsolationBoxRules() {
        viewModelScope.launch {
            val isolatedPkgs = preferences.value.isolatedPackages
            val toFix = appRules.value.filter {
                it.packageName in isolatedPkgs && (!it.applyRules || !it.routeThroughVpn)
            }.map { it.copy(applyRules = true, routeThroughVpn = true, isCustomConfigured = true) }
            if (toFix.isNotEmpty()) {
                repository.upsertAppRulesBatch(toFix)
            }
            prefsRepo.update { cur ->
                val hardened = com.example.vpn.SecurityImpactGuard.hardenIsolationPrefs(cur)
                if (isolatedPkgs.isNotEmpty()) hardened.copy(isolationSessionActive = true) else hardened
            }
            if (isolatedPkgs.isNotEmpty()) {
                IsolationBoxRuntime.startOrUpdatePersistentSession(app, isolatedPkgs)
            }
            FirewallRuntimeHub.reloadVpnRules(app)
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
            refreshSetupAudit()
            emitMessage(
                if (toFix.isNotEmpty()) "Isolation Box hardened & locked VPN/Firewall ON for ${toFix.size} app(s)"
                else "Isolation Box hardened — HTTPS/TLS, DoH & privacy protections are ON"
            )
        }
    }

    fun startPersistentIsolationBox() {
        val pkgs = preferences.value.isolatedPackages
        viewModelScope.launch {
            val toFix = appRules.value.filter {
                it.packageName in pkgs && (!it.applyRules || !it.routeThroughVpn)
            }.map { it.copy(applyRules = true, routeThroughVpn = true, isCustomConfigured = true) }
            if (toFix.isNotEmpty()) {
                repository.upsertAppRulesBatch(toFix)
            }
            prefsRepo.update { it.copy(isolationSessionActive = true) }
            IsolationBoxRuntime.startOrUpdatePersistentSession(app, pkgs)
            FirewallRuntimeHub.reloadVpnRules(app)
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
            refreshSetupAudit()
            emitMessage("Isolation Box turned ON (${pkgs.size} apps) — stays ON across app switches")
        }
    }

    fun stopAndSealIsolationBox() {
        if (preferences.value.isolationWipeClipboardOnSwitch) {
            SafeStorageCleanerEngine.clearSensitiveClipboard(app)
        }
        viewModelScope.launch { prefsRepo.update { it.copy(isolationSessionActive = false) } }
        IsolationBoxRuntime.stopAndSealSession(app)
        FirewallRuntimeHub.reloadVpnRules(app)
        NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
        refreshSetupAudit()
        emitMessage("Isolation Box turned OFF & temporary data cleared")
    }

    fun launchAppInsideIsolationBox(packageName: String) {
        viewModelScope.launch {
            val updated = preferences.value.isolatedPackages + packageName
            val existing = appRules.value.firstOrNull { it.packageName == packageName }
            if (existing != null && (!existing.applyRules || !existing.routeThroughVpn)) {
                repository.upsertAppRulesBatch(
                    listOf(existing.copy(applyRules = true, routeThroughVpn = true, isCustomConfigured = true))
                )
            }
            prefsRepo.update { it.copy(isolatedPackages = updated, isolationSessionActive = true) }
            val ok = IsolationBoxRuntime.launchIsolatedNativeApp(app, packageName, updated)
            FirewallRuntimeHub.reloadVpnRules(app)
            NetFvpCleanerWidgetProvider.refreshAllWidgets(app)
            if (ok) {
                emitMessage("Opened in Isolation Box — VPN, firewall & Isolation rules stay ON")
            } else {
                emitMessage("Isolation Box turned ON for $packageName (no launch screen found)")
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
        emitMessage("Cleared all Isolated Web Sandbox cookies, cache & tabs")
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
            val stamp = java.text.SimpleDateFormat("HH:mm", java.util.Locale.getDefault())
                .format(java.util.Date())
            result.onSuccess { count ->
                val msg = "Backup exported at $stamp ($count rules & settings saved)"
                _lastBackupStatus.value = msg
                emitMessage(msg)
            }.onFailure { err ->
                val msg = "Backup failed: ${err.message}"
                _lastBackupStatus.value = msg
                emitMessage(msg)
            }
        }
    }

    fun importBackup(uri: Uri) {
        viewModelScope.launch {
            val result = repository.importBackupJson(uri)
            val stamp = java.text.SimpleDateFormat("HH:mm", java.util.Locale.getDefault())
                .format(java.util.Date())
            result.onSuccess { count ->
                FirewallRuntimeHub.reloadVpnRules(app)
                val msg = "Backup imported at $stamp ($count rules restored · VPN ON/OFF unchanged)"
                _lastBackupStatus.value = msg
                emitMessage(msg)
            }.onFailure { err ->
                val msg = "Restore failed: ${err.message}"
                _lastBackupStatus.value = msg
                emitMessage(msg)
            }
        }
    }

    fun restoreAllToBaseDefaults() {
        viewModelScope.launch {
            val result = repository.restoreAllToBaseDefaults()
            result.onSuccess { count ->
                IsolationBoxRuntime.stopAndSealSession(app)
                FirewallRuntimeHub.reloadVpnRules(app)
                refreshPermissionProfiles()
                refreshSetupAudit()
                emitMessage("Total reset done ($count apps). Tap 'Back to My Settings' anytime to undo.")
            }.onFailure { err ->
                emitMessage("Base reset failed: ${err.message}")
            }
        }
    }

    fun saveUserSettingsSnapshot() {
        viewModelScope.launch {
            val result = repository.saveUserSettingsSnapshot()
            result.onSuccess { count ->
                emitMessage("Saved your settings snapshot ($count items · zero secrets stored)")
            }.onFailure { err ->
                emitMessage("Save snapshot failed: ${err.message}")
            }
        }
    }

    fun restoreSavedUserSettingsSnapshot() {
        viewModelScope.launch {
            val result = repository.restoreSavedUserSettingsSnapshot()
            result.onSuccess { count ->
                FirewallRuntimeHub.reloadVpnRules(app)
                refreshPermissionProfiles()
                refreshSetupAudit()
                emitMessage("Restored back to your saved settings ($count items · Vault untouched)")
            }.onFailure { err ->
                emitMessage("Restore my settings failed: ${err.message}")
            }
        }
    }

    fun exportDualKeySettings(uri: Uri, primaryKey: String, secondaryKey: String) {
        viewModelScope.launch {
            val result = repository.exportDualKeySettings(uri, primaryKey, secondaryKey)
            result.onSuccess { count ->
                emitMessage("Two-key encrypted bundle saved ($count items · Zero secrets included)")
            }.onFailure { err ->
                emitMessage("Two-key export failed: ${err.message}")
            }
        }
    }

    fun importDualKeySettings(uri: Uri, primaryKey: String, secondaryKey: String) {
        viewModelScope.launch {
            val result = repository.importDualKeySettings(uri, primaryKey, secondaryKey)
            result.onSuccess { count ->
                FirewallRuntimeHub.reloadVpnRules(app)
                refreshPermissionProfiles()
                refreshSetupAudit()
                emitMessage("Applied two-key settings bundle ($count items · Vault secrets untouched)")
            }.onFailure { err ->
                emitMessage("Two-key unlock/apply failed: ${err.message}")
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
