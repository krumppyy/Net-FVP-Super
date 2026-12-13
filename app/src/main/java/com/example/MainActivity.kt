package com.example

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.MotionEvent
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Timeline
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Timeline
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.ui.FirewallViewModel
import com.example.ui.components.LockdownWhitelistSheet
import com.example.ui.components.PinVaultGate
import com.example.ui.screens.AppsFirewallScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.SettingsAndThemesScreen
import com.example.ui.screens.ShieldDefenseScreen
import com.example.ui.screens.TrafficMonitorScreen
import com.example.ui.theme.NetFvpSuperTheme

const val ROUTE_DASHBOARD = "dashboard"
const val ROUTE_APPS = "apps"
const val ROUTE_TRAFFIC = "traffic"
const val ROUTE_SHIELD = "shield"
const val ROUTE_SETTINGS = "settings"

private data class NavDestination(
    val route: String,
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
)

private val TopDestinations = listOf(
    NavDestination(ROUTE_DASHBOARD, "Command", Icons.Filled.Dashboard, Icons.Outlined.Dashboard),
    NavDestination(ROUTE_APPS, "Apps", Icons.Filled.Apps, Icons.Outlined.Apps),
    NavDestination(ROUTE_TRAFFIC, "Traffic", Icons.Filled.Timeline, Icons.Outlined.Timeline),
    NavDestination(ROUTE_SHIELD, "Shield", Icons.Filled.Security, Icons.Outlined.Security),
    NavDestination(ROUTE_SETTINGS, "Settings", Icons.Filled.Settings, Icons.Outlined.Settings)
)

class MainActivity : ComponentActivity() {

    @Volatile
    internal var antiTapjackingArmed: Boolean = true
    private var lastTapjackingToastMs: Long = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.decorView.filterTouchesWhenObscured = true
        setContent {
            NetFvpSuperAppRoot(activity = this)
        }
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        if (antiTapjackingArmed) {
            val isFullyObscured = (ev.flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0
            if (isFullyObscured) {
                val now = System.currentTimeMillis()
                if (now - lastTapjackingToastMs > 3000L) {
                    lastTapjackingToastMs = now
                    Toast.makeText(
                        this,
                        "Anti-Tapjacking Shield blocked touch from screen overlay",
                        Toast.LENGTH_SHORT
                    ).show()
                }
                return false
            }
        }
        return super.dispatchTouchEvent(ev)
    }

    internal fun applyWindowHardening(antiTapjacking: Boolean, flagSecure: Boolean) {
        antiTapjackingArmed = antiTapjacking
        window.decorView.filterTouchesWhenObscured = antiTapjacking
        if (flagSecure) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NetFvpSuperAppRoot(
    activity: MainActivity? = null,
    viewModel: FirewallViewModel = viewModel()
) {
    val context = LocalContext.current
    val prefs by viewModel.preferences.collectAsStateWithLifecycle()
    val isPreferencesLoaded by viewModel.isPreferencesLoaded.collectAsStateWithLifecycle()
    val isVaultUnlocked by viewModel.isVaultUnlocked.collectAsStateWithLifecycle()
    var showLockdownSheet by remember { mutableStateOf(false) }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                viewModel.refreshOnResume()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val snackbarHostState = remember { SnackbarHostState() }
    LaunchedEffect(Unit) {
        viewModel.snackbarMessages.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    // Native Android Activity Result Launchers (VpnService, Runtime Permissions, SAF Exports)
    val vpnConsentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            viewModel.startFirewall()
        } else {
            viewModel.emitMessage("VPN permission is required to activate the local firewall")
        }
    }

    val phonePermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        viewModel.refreshAppsAndAudit()
        viewModel.emitMessage(
            if (granted) "Dual-SIM & 2G/3G/4G/5G radio detection enabled"
            else "Using generic mobile data mode (SIM/2G-5G permission denied)"
        )
    }

    val notifPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        viewModel.refreshOnResume()
        viewModel.emitMessage(
            if (granted) "Firewall status & security alerts enabled"
            else "Notifications disabled; alerts will only appear in-app"
        )
    }

    val exportBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri -> uri?.let { viewModel.exportBackup(it) } }

    val importBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri -> uri?.let { viewModel.importBackup(it) } }

    val exportLogsJsonLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri -> uri?.let { viewModel.exportLogsJson(it) } }

    val exportPcapLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/vnd.tcpdump.pcap")
    ) { uri -> uri?.let { viewModel.exportPcap(it) } }

    val requestStartOrStopVpn: () -> Unit = {
        if (viewModel.isVpnRunning.value) {
            viewModel.stopFirewall()
        } else {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnConsentLauncher.launch(prepareIntent)
            } else {
                viewModel.startFirewall()
            }
        }
    }

    val openAlwaysOnVpnSettings: () -> Unit = {
        runCatching {
            context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        }.onFailure {
            viewModel.emitMessage("Open Android Settings > Network > VPN to enable Always-On VPN")
        }
    }

    val openUsageAccessSettings: () -> Unit = {
        runCatching {
            context.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
        }.onFailure {
            viewModel.emitMessage("Open Android Settings > Special App Access > Usage Access")
        }
    }

    val openBatteryOptimizationSettings: () -> Unit = {
        runCatching {
            context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }.onFailure {
            viewModel.emitMessage("Open Android Settings > Apps > Net FVP Super > Battery > Unrestricted")
        }
    }

    val openPrivateDnsSettings: () -> Unit = {
        runCatching {
            context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
        }.onFailure {
            runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
        }
    }

    val openAccessibilitySettings: () -> Unit = {
        runCatching {
            context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }.onFailure {
            viewModel.emitMessage("Open Android Settings > Accessibility to review active services")
        }
    }

    val shouldEnforceFlagSecure = prefs.screenPrivacyFlagSecure
    LaunchedEffect(prefs.antiTapjackingEnabled, shouldEnforceFlagSecure) {
        activity?.applyWindowHardening(
            antiTapjacking = prefs.antiTapjackingEnabled,
            flagSecure = shouldEnforceFlagSecure
        )
    }

    NetFvpSuperTheme(
        themeOption = prefs.theme,
        dynamicMaterialYou = prefs.dynamicMaterialYou
    ) {
        if (!isPreferencesLoaded) {
            Surface(
                color = MaterialTheme.colorScheme.background,
                modifier = Modifier.fillMaxSize()
            ) {
                Column(
                    modifier = Modifier.fillMaxSize(),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(
                        imageVector = Icons.Filled.Shield,
                        contentDescription = "Net FVP Super",
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(56.dp)
                    )
                    Spacer(Modifier.height(16.dp))
                    CircularProgressIndicator(
                        color = MaterialTheme.colorScheme.primary,
                        strokeWidth = 3.dp,
                        modifier = Modifier.size(28.dp)
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = "NET FVP SUPER",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                }
            }
            return@NetFvpSuperTheme
        }

        if (prefs.pinVaultEnabled && !isVaultUnlocked) {
            PinVaultGate(onVerifyPin = { viewModel.unlockVault(it) })
            return@NetFvpSuperTheme
        }

        val navController = rememberNavController()
        val backStackEntry by navController.currentBackStackEntryAsState()
        val currentRoute = backStackEntry?.destination?.route ?: ROUTE_DASHBOARD

        val navigateTopLevel: (String) -> Unit = { route ->
            navController.navigate(route) {
                popUpTo(navController.graph.findStartDestination().id) {
                    saveState = true
                }
                launchSingleTop = true
                restoreState = true
            }
        }

        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val useNavigationRail = maxWidth >= 700.dp

            Scaffold(
                contentWindowInsets = WindowInsets.safeDrawing,
                containerColor = MaterialTheme.colorScheme.background,
                snackbarHost = { SnackbarHost(snackbarHostState) },
                topBar = {
                    CenterAlignedTopAppBar(
                        title = {
                            Text(
                                text = when (currentRoute) {
                                    ROUTE_APPS -> "App Network Matrix"
                                    ROUTE_TRAFFIC -> "Live Packet Inspector"
                                    ROUTE_SHIELD -> "Defense & Nearby Shield"
                                    ROUTE_SETTINGS -> "System & Themes"
                                    else -> "NET FVP SUPER"
                                },
                                style = MaterialTheme.typography.titleLarge
                            )
                        },
                        colors = TopAppBarDefaults.centerAlignedTopAppBarColors(
                            containerColor = MaterialTheme.colorScheme.background,
                            titleContentColor = MaterialTheme.colorScheme.onBackground
                        )
                    )
                },
                bottomBar = {
                    if (!useNavigationRail) {
                        NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                            TopDestinations.forEach { dest ->
                                val selected = currentRoute == dest.route
                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { navigateTopLevel(dest.route) },
                                    icon = {
                                        Icon(
                                            imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                            contentDescription = dest.label
                                        )
                                    },
                                    label = { Text(dest.label, style = MaterialTheme.typography.labelSmall) },
                                    modifier = Modifier.testTag("nav_${dest.route}")
                                )
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    if (useNavigationRail) {
                        NavigationRail(containerColor = MaterialTheme.colorScheme.surface) {
                            TopDestinations.forEach { dest ->
                                val selected = currentRoute == dest.route
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { navigateTopLevel(dest.route) },
                                    icon = {
                                        Icon(
                                            imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                            contentDescription = dest.label
                                        )
                                    },
                                    label = { Text(dest.label, style = MaterialTheme.typography.labelSmall) }
                                )
                            }
                        }
                    }

                    Box(
                        modifier = Modifier.fillMaxSize(),
                        contentAlignment = Alignment.TopCenter
                    ) {
                        NavHost(
                            navController = navController,
                            startDestination = ROUTE_DASHBOARD,
                            modifier = Modifier
                                .fillMaxSize()
                                .widthIn(max = 760.dp)
                        ) {
                            composable(ROUTE_DASHBOARD) {
                                val isVpnRunning by viewModel.isVpnRunning.collectAsStateWithLifecycle()
                                val activeNetwork by viewModel.activeNetwork.collectAsStateWithLifecycle()
                                val antiKillState by viewModel.antiKillState.collectAsStateWithLifecycle()
                                val dnsTelemetry by viewModel.dnsTelemetry.collectAsStateWithLifecycle()
                                val currentPps by viewModel.currentPps.collectAsStateWithLifecycle()
                                val throughputHistory by viewModel.throughputHistory.collectAsStateWithLifecycle()
                                val blockedTotal by viewModel.blockedTotal.collectAsStateWithLifecycle()
                                val bgTrackersBlocked by viewModel.bgTrackersBlocked.collectAsStateWithLifecycle()
                                val fgTrackersBlocked by viewModel.fgTrackersBlocked.collectAsStateWithLifecycle()
                                val nearbyBlocked by viewModel.nearbyBlocked.collectAsStateWithLifecycle()
                                val activeThreatCount by viewModel.activeThreatCount.collectAsStateWithLifecycle()
                                val appRules by viewModel.appRules.collectAsStateWithLifecycle()
                                val permissionReadiness by viewModel.permissionReadiness.collectAsStateWithLifecycle()
                                val deviceSecurityAudit by viewModel.deviceSecurityAudit.collectAsStateWithLifecycle()

                                val topDataApps = remember(appRules) {
                                    appRules.filter { (it.bytesRx + it.bytesTx) > 0L }
                                        .sortedByDescending { it.bytesRx + it.bytesTx }
                                        .take(4)
                                }
                                val lockdownAllowedCount = remember(appRules) {
                                    appRules.count { it.bypassLockdown }
                                }
                                val blockedAppsCount = remember(appRules) {
                                    appRules.count { it.isAnyNetworkBlocked }
                                }

                                DashboardScreen(
                                    isVpnRunning = isVpnRunning,
                                    prefs = prefs,
                                    activeNetwork = activeNetwork,
                                    antiKillState = antiKillState,
                                    dnsTelemetry = dnsTelemetry,
                                    deviceSecurityAudit = deviceSecurityAudit,
                                    currentPps = currentPps,
                                    throughputHistory = throughputHistory,
                                    blockedTotal = blockedTotal,
                                    bgTrackersBlocked = bgTrackersBlocked,
                                    fgTrackersBlocked = fgTrackersBlocked,
                                    nearbyBlocked = nearbyBlocked,
                                    activeThreats = activeThreatCount,
                                    blockedAppsCount = blockedAppsCount,
                                    totalAppsCount = appRules.size,
                                    lockdownAllowedCount = lockdownAllowedCount,
                                    topDataApps = topDataApps,
                                    permissionReadiness = permissionReadiness,
                                    onToggleShield = requestStartOrStopVpn,
                                    onToggleLockdown = { viewModel.toggleLockdownMode() },
                                    onOpenLockdownManager = { showLockdownSheet = true },
                                    onToggleNearbyGlobal = {
                                        viewModel.updatePreferences {
                                            it.copy(blockNearbyLanGlobal = !it.blockNearbyLanGlobal)
                                        }
                                    },
                                    onToggleBgTrackersGlobal = {
                                        viewModel.updatePreferences {
                                            it.copy(blockBackgroundTrackersGlobal = !it.blockBackgroundTrackersGlobal)
                                        }
                                    },
                                    onApplyProfile = { viewModel.applyTacticalProfile(it) },
                                    onRequestPhonePermission = {
                                        phonePermLauncher.launch(Manifest.permission.READ_PHONE_STATE)
                                    },
                                    onRequestNotificationPermission = {
                                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                        } else {
                                            viewModel.emitMessage("Notifications are active")
                                        }
                                    },
                                    onOpenAlwaysOnVpn = openAlwaysOnVpnSettings,
                                    onOpenBatteryOptimization = openBatteryOptimizationSettings,
                                    onOpenUsageAccess = openUsageAccessSettings,
                                    onOpenPrivateDnsSettings = openPrivateDnsSettings,
                                    onNavigateToShield = { navigateTopLevel(ROUTE_SHIELD) },
                                    onNavigateToApps = { navigateTopLevel(ROUTE_APPS) }
                                )
                            }

                            composable(ROUTE_APPS) {
                                val appRules by viewModel.appRules.collectAsStateWithLifecycle()
                                val isSyncingApps by viewModel.isSyncingApps.collectAsStateWithLifecycle()
                                val activeNetwork by viewModel.activeNetwork.collectAsStateWithLifecycle()
                                val hostResolutionReports by viewModel.hostResolutionReports.collectAsStateWithLifecycle()

                                AppsFirewallScreen(
                                    rules = appRules,
                                    isSyncing = isSyncingApps,
                                    isLockdownMode = prefs.isLockdownMode,
                                    foregroundPackage = activeNetwork.foregroundPackage,
                                    activeNetworkBadge = activeNetwork.badgeLabel,
                                    hostResolutionReports = hostResolutionReports,
                                    evaluateLiveAppStatus = { viewModel.evaluateLiveAppStatus(it) },
                                    onUpdateRule = { viewModel.updateAppRule(it) },
                                    onSetApplyRules = { pkg, apply -> viewModel.setApplyRules(pkg, apply) },
                                    onSetLockdownBypass = { pkg, allowed -> viewModel.setLockdownBypass(pkg, allowed) },
                                    onResetAppRules = { pkg -> viewModel.resetSingleAppRules(pkg) },
                                    onOpenLockdownManager = { showLockdownSheet = true },
                                    onBulkBlockSystem = { viewModel.bulkBlockSystemApps() },
                                    onBulkForegroundOnly = { viewModel.bulkForegroundOnlyUserApps() },
                                    onBulkResetAll = { viewModel.bulkResetAllAllow() },
                                    onRescanApps = { viewModel.refreshAppsAndAudit() },
                                    observeEndpointsForApp = { viewModel.observeEndpointsForApp(it) },
                                    observeLogsForApp = { viewModel.observeLogsForApp(it) },
                                    onAddEndpointRule = { pkg, host, port, act ->
                                        viewModel.upsertEndpointRule(pkg, host, port, act)
                                    },
                                    onDeleteEndpointRule = { viewModel.deleteEndpointRule(it) },
                                    onBlockDomainGlobally = { domain ->
                                        viewModel.addCustomDnsRule(domain, false)
                                    },
                                    onReResolveConnection = { domain, ip ->
                                        viewModel.reResolveConnection(domain, ip)
                                    },
                                    onClearAppLogs = { pkg -> viewModel.clearLogsForApp(pkg) }
                                )
                            }

                            composable(ROUTE_TRAFFIC) {
                                val recentLogs by viewModel.recentLogs.collectAsStateWithLifecycle()
                                val isVpnRunning by viewModel.isVpnRunning.collectAsStateWithLifecycle()
                                val hostResolutionReports by viewModel.hostResolutionReports.collectAsStateWithLifecycle()

                                TrafficMonitorScreen(
                                    logs = recentLogs,
                                    isVpnRunning = isVpnRunning,
                                    hostResolutionReports = hostResolutionReports,
                                    onExportPcap = {
                                        exportPcapLauncher.launch("net_fvp_capture_${System.currentTimeMillis()}.pcap")
                                    },
                                    onExportJson = {
                                        exportLogsJsonLauncher.launch("net_fvp_traffic_${System.currentTimeMillis()}.json")
                                    },
                                    onClearLogs = { viewModel.clearConnectionLogs() },
                                    onBlockDomainGlobally = { domain ->
                                        viewModel.addCustomDnsRule(domain, false)
                                    },
                                    onAddAppEndpointRule = { pkg, host, port, act ->
                                        viewModel.upsertEndpointRule(pkg, host, port, act)
                                    },
                                    onReResolveConnection = { domain, ip ->
                                        viewModel.reResolveConnection(domain, ip)
                                    },
                                    onCopiedNotice = { viewModel.emitMessage(it) }
                                )
                            }

                            composable(ROUTE_SHIELD) {
                                val dnsBlocklist by viewModel.dnsBlocklist.collectAsStateWithLifecycle()
                                val threats by viewModel.threats.collectAsStateWithLifecycle()
                                val nearbyAuditApps by viewModel.nearbyAuditApps.collectAsStateWithLifecycle()
                                val appRules by viewModel.appRules.collectAsStateWithLifecycle()
                                val bgTrackersBlocked by viewModel.bgTrackersBlocked.collectAsStateWithLifecycle()
                                val fgTrackersBlocked by viewModel.fgTrackersBlocked.collectAsStateWithLifecycle()
                                val nearbyBlocked by viewModel.nearbyBlocked.collectAsStateWithLifecycle()
                                val dnsSelfTestResult by viewModel.dnsSelfTestResult.collectAsStateWithLifecycle()
                                val isRunningSelfTest by viewModel.isRunningSelfTest.collectAsStateWithLifecycle()
                                val deviceSecurityAudit by viewModel.deviceSecurityAudit.collectAsStateWithLifecycle()

                                ShieldDefenseScreen(
                                    prefs = prefs,
                                    dnsRules = dnsBlocklist,
                                    threats = threats,
                                    nearbyAuditApps = nearbyAuditApps,
                                    appRules = appRules,
                                    deviceSecurityAudit = deviceSecurityAudit,
                                    bgTrackersBlocked = bgTrackersBlocked,
                                    fgTrackersBlocked = fgTrackersBlocked,
                                    nearbyBlocked = nearbyBlocked,
                                    dnsSelfTestResult = dnsSelfTestResult,
                                    isRunningSelfTest = isRunningSelfTest,
                                    onRunDnsSelfTest = { viewModel.runDnsSelfTest() },
                                    onRescanSecurityAudit = { viewModel.runDeviceSecurityAudit() },
                                    onOpenPrivateDnsSettings = openPrivateDnsSettings,
                                    onOpenAccessibilitySettings = openAccessibilitySettings,
                                    onBlockAuditApp = { pkg -> viewModel.blockPackageFromAudit(pkg) },
                                    onUpdatePrefs = { viewModel.updatePreferences(it) },
                                    onSetDohProvider = { prov, custom -> viewModel.setDohProvider(prov, custom) },
                                    onAddDnsRule = { dom, allow -> viewModel.addCustomDnsRule(dom, allow) },
                                    onToggleDnsRule = { entry, enabled -> viewModel.toggleDnsRule(entry, enabled) },
                                    onDeleteDnsRule = { viewModel.deleteDnsRule(it) },
                                    onUpdateAppRule = { viewModel.updateAppRule(it) },
                                    onAcknowledgeAllThreats = { viewModel.acknowledgeAllThreats() },
                                    onClearThreats = { viewModel.clearThreats() }
                                )
                            }

                            composable(ROUTE_SETTINGS) {
                                val antiKillState by viewModel.antiKillState.collectAsStateWithLifecycle()
                                val permissionReadiness by viewModel.permissionReadiness.collectAsStateWithLifecycle()

                                SettingsAndThemesScreen(
                                    prefs = prefs,
                                    antiKillState = antiKillState,
                                    isBatteryUnrestricted = permissionReadiness.isBatteryUnrestricted,
                                    onSetEngineMode = { viewModel.setEngineMode(it) },
                                    onSetPosture = { viewModel.setPosture(it) },
                                    onSetTheme = { viewModel.setTheme(it) },
                                    onUpdatePrefs = { viewModel.updatePreferences(it) },
                                    onEnablePin = { viewModel.enablePinVault(it) },
                                    onDisablePin = { viewModel.disablePinVault() },
                                    onLockVaultNow = { viewModel.lockVaultNow() },
                                    onExportBackup = {
                                        exportBackupLauncher.launch("net_fvp_backup_${System.currentTimeMillis()}.json")
                                    },
                                    onImportBackup = {
                                        importBackupLauncher.launch(arrayOf("application/json", "text/plain"))
                                    },
                                    onOpenAlwaysOnVpn = openAlwaysOnVpnSettings,
                                    onOpenBatteryOptimization = openBatteryOptimizationSettings
                                )
                            }
                        }
                    }
                }
            }

            if (showLockdownSheet) {
                val appRules by viewModel.appRules.collectAsStateWithLifecycle()
                LockdownWhitelistSheet(
                    isLockdownActive = prefs.isLockdownMode,
                    rules = appRules,
                    onToggleLockdownMode = { viewModel.toggleLockdownMode() },
                    onSetLockdownBypass = { pkg, allowed -> viewModel.setLockdownBypass(pkg, allowed) },
                    onClearAllLockdownWhitelist = { viewModel.clearAllLockdownWhitelist() },
                    onDismiss = { showLockdownSheet = false }
                )
            }
        }
    }
}
