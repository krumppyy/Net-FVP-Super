package com.example

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.Uri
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
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.HelpOutline
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Timeline
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Timeline
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.runtime.mutableIntStateOf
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
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import com.example.tools.SafeStorageCleanerEngine
import com.example.ui.FirewallViewModel
import com.example.ui.components.IsolatedWebSandboxDialog
import com.example.ui.components.LockdownWhitelistSheet
import com.example.ui.components.MultiModalVaultGate
import com.example.ui.components.NoviceTutorialGuideSheet
import com.example.ui.components.SmartSecurityWeaknessBanner
import com.example.ui.screens.AppsFirewallScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.DualKeySettingsDialog
import com.example.ui.screens.SettingsAndThemesScreen
import com.example.ui.screens.ShieldDefenseScreen
import com.example.data.model.SetupFixAction
import com.example.ui.screens.TOOLS_SUBTAB_ADVISOR
import com.example.ui.screens.TOOLS_SUBTAB_CLEANER
import com.example.ui.screens.TOOLS_SUBTAB_ISOLATION
import com.example.ui.screens.TOOLS_SUBTAB_PERMISSIONS
import com.example.ui.screens.ToolsHubScreen
import com.example.ui.screens.TrafficMonitorScreen
import com.example.ui.theme.NetFvpSuperTheme

import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Settings
import com.example.data.model.PacketDecision
import com.example.data.model.ResetScope
import com.example.ui.components.StreamHoldShieldSheet
import com.example.ui.components.TotalScanSheet
import com.example.ui.screens.SimpleAppsScreen
import com.example.ui.screens.SimpleHomeScreen
import com.example.ui.screens.SimpleRulesScreen
import com.example.vpn.FirewallRuntimeHub

const val ROUTE_DASHBOARD = "dashboard"
const val ROUTE_APPS = "apps"
const val ROUTE_TRAFFIC = "traffic"
const val ROUTE_SHIELD = "shield"
const val ROUTE_TOOLS = "tools"
const val ROUTE_SETTINGS = "settings"

private data class NavDestination(
    val route: String,
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
)

private val TopDestinations = listOf(
    NavDestination(ROUTE_DASHBOARD, "Home", Icons.Filled.Home, Icons.Outlined.Home),
    NavDestination(ROUTE_APPS, "Apps", Icons.Filled.Apps, Icons.Outlined.Apps),
    NavDestination(ROUTE_SHIELD, "Rules", Icons.Filled.Security, Icons.Outlined.Security),
    NavDestination(ROUTE_TRAFFIC, "Activity", Icons.Filled.Timeline, Icons.Outlined.Timeline),
    NavDestination(ROUTE_SETTINGS, "Settings", Icons.Filled.Settings, Icons.Outlined.Settings)
)

class MainActivity : ComponentActivity() {

    @Volatile
    internal var antiTapjackingArmed: Boolean = true
    private var lastTapjackingToastMs: Long = 0L
    private val pendingDeepLinkRoute = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.decorView.filterTouchesWhenObscured = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { window.setHideOverlayWindows(true) }
        }
        pendingDeepLinkRoute.value = intent?.getStringExtra("open_route")
        setContent {
            NetFvpSuperAppRoot(
                activity = this,
                pendingDeepLink = pendingDeepLinkRoute.value,
                onConsumeDeepLink = { pendingDeepLinkRoute.value = null }
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        intent.getStringExtra("open_route")?.let { route ->
            pendingDeepLinkRoute.value = route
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
                        "Anti-Tapjacking Shield blocked touch from full-screen overlay",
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { window.setHideOverlayWindows(antiTapjacking) }
        }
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
    pendingDeepLink: String? = null,
    onConsumeDeepLink: () -> Unit = {},
    viewModel: FirewallViewModel = viewModel()
) {
    val context = LocalContext.current
    val prefs by viewModel.preferences.collectAsStateWithLifecycle()
    val isPreferencesLoaded by viewModel.isPreferencesLoaded.collectAsStateWithLifecycle()
    val isVaultUnlocked by viewModel.isVaultUnlocked.collectAsStateWithLifecycle()
    val rootDetection by viewModel.rootDetection.collectAsStateWithLifecycle()
    val isSuDetected by viewModel.isSuDetected.collectAsStateWithLifecycle()
    val wifiSecurityReport by viewModel.wifiSecurityReport.collectAsStateWithLifecycle()
    val auditLabReport by viewModel.auditLabReport.collectAsStateWithLifecycle()
    val isScanningAuditLab by viewModel.isScanningAuditLab.collectAsStateWithLifecycle()
    val lastWeaknessAlert by viewModel.lastWeaknessAlert.collectAsStateWithLifecycle()
    val securityWarnings by viewModel.securityWarnings.collectAsStateWithLifecycle()
    val totalAuditReport by viewModel.totalAuditReport.collectAsStateWithLifecycle()
    val selfIntegrityReport by viewModel.selfIntegrityReport.collectAsStateWithLifecycle()
    val totalScanReport by viewModel.totalScanReport.collectAsStateWithLifecycle()
    val streamHoldReport by viewModel.streamHoldReport.collectAsStateWithLifecycle()
    val isRunningTotalScan by viewModel.isRunningTotalScan.collectAsStateWithLifecycle()
    val lastBackupStatus by viewModel.lastBackupStatus.collectAsStateWithLifecycle()
    var showLockdownSheet by remember { mutableStateOf(false) }
    var showTutorialGuide by remember { mutableStateOf(false) }
    var showWebSandbox by remember { mutableStateOf(false) }
    var showTotalScanSheet by remember { mutableStateOf(false) }
    var showStreamHoldSheet by remember { mutableStateOf(false) }
    var pendingDualKeyExportKeys by remember { mutableStateOf<Pair<String, String>?>(null) }
    var pendingDualKeyImportUri by remember { mutableStateOf<Uri?>(null) }
    var toolsInitialSubTab by remember { mutableIntStateOf(TOOLS_SUBTAB_ISOLATION) }
    var initialPermissionPackage by remember { mutableStateOf<String?>(null) }
    var toolsNavNonce by remember { mutableIntStateOf(0) }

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

    // Native Android Activity Result Launchers (VpnService, Permissions, SAF Folder & Exports)
    val vpnConsentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            viewModel.setFirewallByHumanSlider(true)
        } else {
            viewModel.emitMessage("VPN permission is required to activate the local firewall")
        }
    }

    val phonePermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        viewModel.refreshAppsAndAudit()
        viewModel.emitMessage(
            if (granted) "Dual-SIM & radio detection enabled"
            else "Using generic mobile data mode (SIM permission denied)"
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

    val cleanerTreeLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { uri ->
        if (uri != null) {
            runCatching {
                context.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                )
            }
            viewModel.addCleanerFolderUri(uri.toString())
        }
    }

    val exportBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri -> uri?.let { viewModel.exportBackup(it) } }

    val importBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri -> uri?.let { viewModel.importBackup(it) } }

    val exportDualKeyLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        val keys = pendingDualKeyExportKeys
        pendingDualKeyExportKeys = null
        if (uri != null && keys != null) {
            viewModel.exportDualKeySettings(uri, keys.first, keys.second)
        }
    }

    val importDualKeyLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            pendingDualKeyImportUri = uri
        }
    }

    val exportLogsJsonLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri -> uri?.let { viewModel.exportLogsJson(it) } }

    val exportPcapLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/vnd.tcpdump.pcap")
    ) { uri -> uri?.let { viewModel.exportPcap(it) } }

    val handleHumanVpnSlide: (Boolean) -> Unit = { turnOn ->
        if (turnOn) {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnConsentLauncher.launch(prepareIntent)
            } else {
                viewModel.setFirewallByHumanSlider(true)
            }
        } else {
            viewModel.setFirewallByHumanSlider(false)
        }
    }

    val requestStartOrStopVpn: () -> Unit = {
        handleHumanVpnSlide(!viewModel.isVpnRunning.value)
    }

    val openTotalScan: () -> Unit = {
        showTotalScanSheet = true
        viewModel.runTotalScan()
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

    val openLocationSettings: () -> Unit = {
        runCatching {
            context.startActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS))
        }.onFailure {
            viewModel.emitMessage("Open Android Settings > Location to disable precise location services")
        }
    }

    val openInputMethodSettings: () -> Unit = {
        runCatching {
            context.startActivity(Intent(Settings.ACTION_INPUT_METHOD_SETTINGS))
        }.onFailure {
            viewModel.emitMessage("Open Android Settings > System > Languages & Input > On-screen keyboard")
        }
    }

    val shouldEnforceFlagSecure = prefs.screenPrivacyFlagSecure
    LaunchedEffect(prefs.antiTapjackingEnabled, prefs.streamHoldShieldModeEnabled, shouldEnforceFlagSecure) {
        activity?.applyWindowHardening(
            antiTapjacking = prefs.antiTapjackingEnabled || prefs.streamHoldShieldModeEnabled,
            flagSecure = shouldEnforceFlagSecure
        )
    }

    LaunchedEffect(prefs.humanOnlyVpnControl) {
        FirewallRuntimeHub.updateHumanOnlyVpnLock(prefs.humanOnlyVpnControl)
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

        if (prefs.hasVaultLockConfigured && !isVaultUnlocked) {
            MultiModalVaultGate(
                prefs = prefs,
                onVerifyPin = { viewModel.unlockVault(it) },
                onVerifyPattern = { viewModel.unlockVaultPattern(it) },
                onBiometricSuccess = { viewModel.unlockVaultBiometric() }
            )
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

        val openToolsAt: (Int) -> Unit = { subTab ->
            toolsInitialSubTab = subTab
            if (subTab != TOOLS_SUBTAB_PERMISSIONS) {
                initialPermissionPackage = null
            }
            toolsNavNonce++
            navigateTopLevel(ROUTE_TOOLS)
        }

        val openAppPermissionsFor: (String) -> Unit = { pkg ->
            initialPermissionPackage = pkg
            toolsInitialSubTab = TOOLS_SUBTAB_PERMISSIONS
            toolsNavNonce++
            viewModel.refreshPermissionProfiles()
            navigateTopLevel(ROUTE_TOOLS)
        }

        val handleSetupFlawFix: (com.example.data.model.SetupFlawItem) -> Unit = { flaw ->
            when (flaw.action) {
                SetupFixAction.START_VPN -> requestStartOrStopVpn()
                SetupFixAction.OPEN_ALWAYS_ON_VPN -> openAlwaysOnVpnSettings()
                SetupFixAction.OPEN_ANTI_KILL_SETTINGS -> openAlwaysOnVpnSettings()
                SetupFixAction.OPEN_PRIVATE_DNS_SETTINGS -> openPrivateDnsSettings()
                SetupFixAction.OPEN_BATTERY_OPTIMIZATION -> openBatteryOptimizationSettings()
                SetupFixAction.OPEN_USAGE_ACCESS -> openUsageAccessSettings()
                SetupFixAction.OPEN_LOCATION_SETTINGS -> openLocationSettings()
                SetupFixAction.OPEN_ACCESSIBILITY_SETTINGS -> openAccessibilitySettings()
                SetupFixAction.OPEN_INPUT_METHOD_SETTINGS -> openInputMethodSettings()
                SetupFixAction.OPEN_PERMISSIONS_MANAGER -> openToolsAt(TOOLS_SUBTAB_PERMISSIONS)
                SetupFixAction.OPEN_APPS_MATRIX -> navigateTopLevel(ROUTE_APPS)
                SetupFixAction.OPEN_SETTINGS_VAULT -> navController.navigate(ROUTE_SETTINGS) { launchSingleTop = true }
                SetupFixAction.DISABLE_STREAM_OVERLAY_PERM -> {
                    val target = flaw.targetPackage
                    if (target != null) viewModel.openAppOsPermissions(target, true)
                    else openToolsAt(TOOLS_SUBTAB_PERMISSIONS)
                }
                else -> viewModel.applySetupFlawFix(flaw)
            }
        }

        LaunchedEffect(pendingDeepLink) {
            when (pendingDeepLink) {
                "tools_isolation" -> {
                    openToolsAt(TOOLS_SUBTAB_ISOLATION)
                    onConsumeDeepLink()
                }
                "tools_cleaner" -> {
                    openToolsAt(TOOLS_SUBTAB_CLEANER)
                    onConsumeDeepLink()
                }
            }
        }

        LaunchedEffect(prefs.isSimpleUiMode, currentRoute) {
            if (prefs.isSimpleUiMode && currentRoute == ROUTE_TOOLS) {
                navigateTopLevel(ROUTE_DASHBOARD)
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
                        navigationIcon = {
                            if (currentRoute == ROUTE_TOOLS) {
                                IconButton(
                                    onClick = { navController.popBackStack() },
                                    modifier = Modifier.testTag("top_bar_back_button")
                                ) {
                                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                                }
                            } else {
                                // Crisp Simple / Pro Mode switcher pill (48.dp touch target, zero glow)
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant,
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                    modifier = Modifier
                                        .padding(start = 8.dp)
                                        .height(48.dp)
                                        .clip(RoundedCornerShape(10.dp))
                                        .clickable {
                                            viewModel.setProModeEnabled(prefs.isSimpleUiMode)
                                        }
                                        .testTag("top_bar_mode_toggle")
                                ) {
                                    Box(
                                        contentAlignment = Alignment.Center,
                                        modifier = Modifier.padding(horizontal = 10.dp)
                                    ) {
                                        Text(
                                            text = if (prefs.isSimpleUiMode) "SIMPLE" else "PRO",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontWeight = FontWeight.SemiBold,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                }
                            }
                        },
                        title = {
                            val titleTactical = com.example.ui.theme.LocalTacticalColors.current
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    text = when (currentRoute) {
                                        ROUTE_APPS -> "Apps"
                                        ROUTE_TRAFFIC -> "Activity"
                                        ROUTE_SHIELD -> "Rules"
                                        ROUTE_TOOLS -> "Pro Tools"
                                        ROUTE_SETTINGS -> "Settings"
                                        else -> "Net FVP Super"
                                    },
                                    style = MaterialTheme.typography.titleMedium
                                )
                                Text(
                                    text = rootDetection.modeLabel,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (rootDetection.isRooted) titleTactical.warning else titleTactical.safe,
                                    modifier = Modifier.testTag("top_bar_root_mode_badge")
                                )
                            }
                        },
                        actions = {
                            if (!prefs.isSimpleUiMode && currentRoute != ROUTE_TOOLS) {
                                IconButton(
                                    onClick = { openToolsAt(TOOLS_SUBTAB_ISOLATION) },
                                    modifier = Modifier.testTag("top_bar_pro_tools_button")
                                ) {
                                    Icon(
                                        imageVector = Icons.Filled.Build,
                                        contentDescription = "Open Pro Tools",
                                        tint = MaterialTheme.colorScheme.primary
                                    )
                                }
                            }
                            IconButton(
                                onClick = { showTutorialGuide = true },
                                modifier = Modifier.testTag("top_bar_tutorial_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.HelpOutline,
                                    contentDescription = "Open Guide",
                                    tint = MaterialTheme.colorScheme.primary
                                )
                            }
                        },
                        colors = TopAppBarDefaults.centerAlignedTopAppBarColors(
                            containerColor = MaterialTheme.colorScheme.background,
                            titleContentColor = MaterialTheme.colorScheme.onBackground
                        )
                    )
                },
                bottomBar = {
                    if (!useNavigationRail && currentRoute != ROUTE_TOOLS) {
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

                    Column(
                        modifier = Modifier.fillMaxSize(),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        val activeWarning = lastWeaknessAlert
                        if (activeWarning != null) {
                            SmartSecurityWeaknessBanner(
                                warning = activeWarning,
                                onFixNow = { viewModel.applySecurityWarningFix(activeWarning) },
                                onDismiss = { viewModel.dismissWeaknessAlert() },
                                modifier = Modifier.widthIn(max = 760.dp)
                            )
                        }
                        NavHost(
                            navController = navController,
                            startDestination = ROUTE_DASHBOARD,
                            modifier = Modifier
                                .weight(1f)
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
                                val adsBlocked by viewModel.adsBlocked.collectAsStateWithLifecycle()
                                val bgTrackersBlocked by viewModel.bgTrackersBlocked.collectAsStateWithLifecycle()
                                val fgTrackersBlocked by viewModel.fgTrackersBlocked.collectAsStateWithLifecycle()
                                val nearbyBlocked by viewModel.nearbyBlocked.collectAsStateWithLifecycle()
                                val activeThreatCount by viewModel.activeThreatCount.collectAsStateWithLifecycle()
                                val appRules by viewModel.appRules.collectAsStateWithLifecycle()
                                val permissionReadiness by viewModel.permissionReadiness.collectAsStateWithLifecycle()
                                val deviceSecurityAudit by viewModel.deviceSecurityAudit.collectAsStateWithLifecycle()
                                val isolationState by viewModel.isolationState.collectAsStateWithLifecycle()
                                val deviceHealth by viewModel.deviceHealth.collectAsStateWithLifecycle()
                                val antiDisconnectKillers by viewModel.antiDisconnectKillers.collectAsStateWithLifecycle()
                                val setupFlaws by viewModel.setupFlaws.collectAsStateWithLifecycle()
                                val pendingDiscoveredCount by viewModel.pendingDiscoveredCount.collectAsStateWithLifecycle()
                                val isQuickScanning by viewModel.isQuickScanning.collectAsStateWithLifecycle()

                                val topDataApps = remember(appRules) {
                                    appRules.filter { (it.bytesRx + it.bytesTx) > 0L }
                                        .sortedByDescending { it.bytesRx + it.bytesTx }
                                        .take(4)
                                }
                                val lockdownAllowedCount = remember(appRules, prefs) {
                                    appRules.count { rule ->
                                        val streamHold = prefs.streamHoldPreserveMediaOnKillSwitch && (
                                            rule.streamHoldEnabled ||
                                                rule.streamMediaOnlyMode ||
                                                (prefs.livestreamAntiCutEnabled && rule.isLivestreamSafe)
                                            )
                                        rule.bypassLockdown || streamHold
                                    }
                                }
                                val blockedAppsCount = remember(appRules) {
                                    appRules.count { it.isAnyNetworkBlocked }
                                }
                                val recentLogsForStats by viewModel.recentLogs.collectAsStateWithLifecycle()
                                val pushBlockedCount = remember(recentLogsForStats) {
                                    recentLogsForStats.count { it.decision == PacketDecision.PUSH_BLOCKED.name }
                                }

                                if (prefs.isSimpleUiMode) {
                                    SimpleHomeScreen(
                                        isVpnRunning = isVpnRunning,
                                        prefs = prefs,
                                        activeNetwork = activeNetwork,
                                        rootModeBadgeLabel = rootDetection.modeLabel,
                                        blockedAppsCount = blockedAppsCount,
                                        pushBlockedCount = pushBlockedCount,
                                        adsAndTrackersBlockedCount = adsBlocked + bgTrackersBlocked + fgTrackersBlocked,
                                        lockdownAllowedCount = lockdownAllowedCount,
                                        onHumanSlideToState = handleHumanVpnSlide,
                                        onSelectNetworkMode = { viewModel.setNetworkOnlyMode(it) },
                                        onSelectRulePrecedence = { viewModel.setGlobalRulePrecedence(it) },
                                        onTogglePushBlocker = { viewModel.toggleGlobalPushBlocker(it) },
                                        onToggleAdBlocker = { enabled ->
                                            viewModel.updatePreferences {
                                                it.copy(adBlockerGlobalEnabled = enabled, categoryAdsEnabled = enabled)
                                            }
                                        },
                                        onOpenLockdownRules = { navigateTopLevel(ROUTE_SHIELD) },
                                        onOpenProTools = { openToolsAt(TOOLS_SUBTAB_ISOLATION) },
                                        totalScanReport = totalScanReport,
                                        onOpenTotalScan = openTotalScan,
                                        onResetHomePage = { viewModel.resetScopeToDefaults(ResetScope.PAGE_HOME) },
                                        onToggleStreamHoldShield = { viewModel.toggleStreamHoldShieldMode(it) },
                                        onOpenStreamHoldPanel = {
                                            showStreamHoldSheet = true
                                            viewModel.runStreamHoldWatchdogScanAndSeal()
                                        }
                                    )
                                } else {
                                DashboardScreen(
                                    isVpnRunning = isVpnRunning,
                                    prefs = prefs,
                                    activeNetwork = activeNetwork,
                                    antiKillState = antiKillState,
                                    dnsTelemetry = dnsTelemetry,
                                    deviceSecurityAudit = deviceSecurityAudit,
                                    isolationState = isolationState,
                                    deviceHealth = deviceHealth,
                                    currentPps = currentPps,
                                    throughputHistory = throughputHistory,
                                    blockedTotal = blockedTotal,
                                    adsBlocked = adsBlocked,
                                    bgTrackersBlocked = bgTrackersBlocked,
                                    fgTrackersBlocked = fgTrackersBlocked,
                                    nearbyBlocked = nearbyBlocked,
                                    activeThreats = activeThreatCount,
                                    blockedAppsCount = blockedAppsCount,
                                    totalAppsCount = appRules.size,
                                    lockdownAllowedCount = lockdownAllowedCount,
                                    topDataApps = topDataApps,
                                    permissionReadiness = permissionReadiness,
                                    antiDisconnectKillers = antiDisconnectKillers,
                                    onToggleShield = requestStartOrStopVpn,
                                    onToggleLockdown = { viewModel.toggleLockdownMode() },
                                    onOpenLockdownManager = { showLockdownSheet = true },
                                    onToggleNearbyGlobal = {
                                        viewModel.updatePreferences { it.copy(blockNearbyLanGlobal = !it.blockNearbyLanGlobal) }
                                    },
                                    onToggleBgTrackersGlobal = {
                                        viewModel.updatePreferences { it.copy(blockBackgroundTrackersGlobal = !it.blockBackgroundTrackersGlobal) }
                                    },
                                    onToggleAdBlockerGlobal = {
                                        viewModel.updatePreferences {
                                            val next = !it.adBlockerGlobalEnabled
                                            it.copy(adBlockerGlobalEnabled = next, categoryAdsEnabled = next)
                                        }
                                    },
                                    onTogglePaymentShield = { viewModel.togglePaymentShieldMode() },
                                    onToggleLivestreamAntiCut = {
                                        viewModel.updatePreferences { it.copy(livestreamAntiCutEnabled = !it.livestreamAntiCutEnabled) }
                                    },
                                    onToggleGlobalSim1Lock = { viewModel.toggleGlobalSim1Lock() },
                                    onToggleGlobalSim2Lock = { viewModel.toggleGlobalSim2Lock() },
                                    onToggleGlobalAllMobileLock = { viewModel.toggleGlobalAllMobileLock() },
                                    onApplyProfile = { viewModel.applyTacticalProfile(it) },
                                    onStopIsolationBox = { viewModel.stopAndSealIsolationBox() },
                                    onPinCleanerWidget = { viewModel.requestPinCleanerWidget() },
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
                                    onNavigateToApps = { navigateTopLevel(ROUTE_APPS) },
                                    onNavigateToTraffic = { navigateTopLevel(ROUTE_TRAFFIC) },
                                    setupFlawCount = setupFlaws.size,
                                    pendingDiscoveredCount = pendingDiscoveredCount,
                                    onOpenToolsSubTab = openToolsAt,
                                    onOpenTutorialGuide = { showTutorialGuide = true },
                                    isQuickScanning = isQuickScanning,
                                    setupFlaws = setupFlaws,
                                    onRunQuickScan = { viewModel.runQuickScanModeAware() },
                                    onApplySetupFix = handleSetupFlawFix,
                                    onSelectAutoIntelligentMode = { viewModel.applyAutoIntelligentMode(it) },
                                    auditScore = totalAuditReport.totalScore,
                                    securityWarnings = securityWarnings,
                                    isSuDetected = isSuDetected,
                                    onApplySimplePreset = { key ->
                                        when (key) {
                                            "BALANCED", "everyday" -> viewModel.applyAutoIntelligentMode(com.example.data.model.AutoIntelligentMode.AUTO_ADAPT)
                                            "LIVESTREAM", "streaming" -> viewModel.applyAutoIntelligentMode(com.example.data.model.AutoIntelligentMode.APEX_ZERO_TRUST_STREAM)
                                            "PAYMENT" -> viewModel.togglePaymentShieldMode()
                                            "strict" -> viewModel.applyAutoIntelligentMode(com.example.data.model.AutoIntelligentMode.ZERO_TRUST_MAX)
                                        }
                                    },
                                    onSwitchRootMode = { viewModel.switchDeviceRootModeOneTap(it) },
                                    onSwitchToProMode = { viewModel.updatePreferences { it.copy(isSimpleUiMode = false) } },
                                    onSaveMySettings = { viewModel.saveUserSettingsSnapshot() },
                                    onRestoreBaseDefaults = { viewModel.restoreAllToBaseDefaults() },
                                    onBackToMySettings = { viewModel.restoreSavedUserSettingsSnapshot() },
                                    onFixWarning = { viewModel.applySecurityWarningFix(it) },
                                    onOpenAudit = { openToolsAt(TOOLS_SUBTAB_ADVISOR) },
                                    rootModeBadgeLabel = rootDetection.modeLabel,
                                    wifiSafetySummary = if (wifiSecurityReport.isConnectedToWifi) {
                                        "${wifiSecurityReport.standardLabel.substringBefore(" (")} · ${wifiSecurityReport.securityLevel.label}"
                                    } else {
                                        ""
                                    }
                                )
                                }
                            }

                            composable(ROUTE_APPS) {
                                val appRules by viewModel.appRules.collectAsStateWithLifecycle()
                                val isSyncingApps by viewModel.isSyncingApps.collectAsStateWithLifecycle()
                                val activeNetwork by viewModel.activeNetwork.collectAsStateWithLifecycle()
                                val isolationState by viewModel.isolationState.collectAsStateWithLifecycle()
                                val hostResolutionReports by viewModel.hostResolutionReports.collectAsStateWithLifecycle()
                                val lastUndoLabel by viewModel.lastUndoLabel.collectAsStateWithLifecycle()
                                val permissionProfiles by viewModel.permissionProfiles.collectAsStateWithLifecycle()

                                if (prefs.isSimpleUiMode) {
                                    SimpleAppsScreen(
                                        rules = appRules,
                                        prefs = prefs,
                                        activeNetwork = activeNetwork,
                                        isSyncing = isSyncingApps,
                                        evaluateLiveAppStatus = { viewModel.evaluateLiveAppStatus(it) },
                                        onUpdateRule = { viewModel.updateAppRule(it) },
                                        onSetApplyRules = { pkg, apply -> viewModel.setApplyRules(pkg, apply) },
                                        onSetLockdownBypass = { pkg, allowed -> viewModel.setLockdownBypass(pkg, allowed) },
                                        onSetFollowGlobalMode = { pkg, follow -> viewModel.setFollowGlobalMode(pkg, follow) },
                                        onTogglePushAllForApp = { pkg, blocked -> viewModel.togglePushAllForApp(pkg, blocked) },
                                        onResetApp = { pkg -> viewModel.resetSingleAppRules(pkg) },
                                        onRefreshApps = { viewModel.refreshAppsAndAudit() },
                                        onOpenOsPermissions = { pkg -> viewModel.openAppOsPermissions(pkg, false) },
                                        onResetAppsPage = { viewModel.resetScopeToDefaults(ResetScope.PAGE_APPS) }
                                    )
                                } else {
                                AppsFirewallScreen(
                                    rules = appRules,
                                    prefs = prefs,
                                    isSyncing = isSyncingApps,
                                    foregroundPackage = activeNetwork.foregroundPackage,
                                    activeNetworkBadge = activeNetwork.badgeLabel,
                                    isolatedPackagesActive = if (isolationState.isRunning) isolationState.activePackages else emptySet(),
                                    lastUndoLabel = lastUndoLabel,
                                    hostResolutionReports = hostResolutionReports,
                                    evaluateLiveAppStatus = { viewModel.evaluateLiveAppStatus(it) },
                                    onUpdateRule = { viewModel.updateAppRule(it) },
                                    onUpdatePrefs = { viewModel.updatePreferences(it) },
                                    onToggleLockdownAll = { viewModel.toggleLockdownMode() },
                                    onSetApplyRules = { pkg, apply -> viewModel.setApplyRules(pkg, apply) },
                                    onSetLockdownBypass = { pkg, allowed -> viewModel.setLockdownBypass(pkg, allowed) },
                                    onAllowInLockdownEssential = { pkg -> viewModel.allowAppInLockdownEssential(pkg) },
                                    onSetLockdownEssentialOnly = { pkg, enabled -> viewModel.setLockdownEssentialOnly(pkg, enabled) },
                                    onSetLockdownFgBg = { pkg, fg, bg -> viewModel.setLockdownFgBg(pkg, fg, bg) },
                                    onSetAllowAdsOverride = { pkg, allowAds -> viewModel.setAllowAdsOverride(pkg, allowAds) },
                                    onSetAppLocked = { pkg, locked -> viewModel.setAppLocked(pkg, locked) },
                                    onSetLivestreamSafe = { pkg, safe -> viewModel.setAppLivestreamSafe(pkg, safe) },
                                    onSetStreamHold = { pkg, enabled -> viewModel.setStreamHold(pkg, enabled) },
                                    onSetBlockIpSharing = { pkg, enabled -> viewModel.setBlockIpSharing(pkg, enabled) },
                                    onSetBlockLocationSharing = { pkg, enabled -> viewModel.setBlockLocationSharing(pkg, enabled) },
                                    onSetPushControls = { pkg, fg, bg, inApp -> viewModel.setPushControls(pkg, fg, bg, inApp) },
                                    onSetBlockOverlayTriggers = { pkg, enabled -> viewModel.setBlockOverlayTriggers(pkg, enabled) },
                                    onSetStreamMediaOnlyMode = { pkg, enabled -> viewModel.setStreamMediaOnlyMode(pkg, enabled) },
                                    onSetPaymentApp = { pkg, isPay -> viewModel.setAppPaymentApp(pkg, isPay) },
                                    onToggleAppIsolation = { pkg -> viewModel.toggleAppInIsolationBox(pkg) },
                                    onQuickBlockAllForApp = { rule ->
                                        viewModel.captureUndoSnapshot("Blocked all internet for ${rule.appName}")
                                        viewModel.updateAppRule(
                                            rule.copy(
                                                allowWifi = false,
                                                allowSim1 = false,
                                                allowSim2 = false,
                                                allowForeground = false,
                                                allowBackground = false
                                            )
                                        )
                                    },
                                    onUndoLastChange = { viewModel.undoLastRulesChange() },
                                    onDismissUndo = { viewModel.dismissUndoBanner() },
                                    onResetAppRules = { pkg -> viewModel.resetSingleAppRules(pkg) },
                                    onOpenLockdownManager = { showLockdownSheet = true },
                                    onBulkBlockAllApps = { viewModel.bulkBlockAllApps() },
                                    onBulkBlockUserApps = { viewModel.bulkBlockUserApps() },
                                    onBulkBlockSystem = { viewModel.bulkBlockSystemApps() },
                                    onToggleGlobalSim1Lock = { viewModel.toggleGlobalSim1Lock() },
                                    onToggleGlobalSim2Lock = { viewModel.toggleGlobalSim2Lock() },
                                    onToggleGlobalAllMobileLock = { viewModel.toggleGlobalAllMobileLock() },
                                    onToggleBulkForegroundAll = { viewModel.toggleBulkForegroundAll() },
                                    onToggleBulkBackgroundAll = { viewModel.toggleBulkBackgroundAll() },
                                    onBulkForegroundOnly = { viewModel.bulkForegroundOnlyUserApps() },
                                    onBulkResetAll = { viewModel.bulkResetAllAllow() },
                                    onRescanApps = { viewModel.refreshAppsAndAudit() },
                                    onManageAppPermissions = { pkg -> openAppPermissionsFor(pkg) },
                                    onUninstallApp = { pkg, isSystem ->
                                        if (isSystem) viewModel.openSystemAppDetails(pkg)
                                        else viewModel.launchUserUninstall(pkg)
                                    },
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
                                    onClearAppLogs = { pkg -> viewModel.clearLogsForApp(pkg) },
                                    permissionProfiles = permissionProfiles,
                                    onSetDataDirectionBlock = { pkg, blockIn, blockOut ->
                                        viewModel.setDataDirectionBlock(pkg, blockIn, blockOut)
                                    },
                                    onSetNoLogPolicy = { pkg, enabled ->
                                        viewModel.setNoLogPolicy(pkg, enabled)
                                    },
                                    onSetNoLogPolicyForAll = { enabled ->
                                        viewModel.setNoLogPolicyForAll(enabled)
                                    },
                                    onSetBlockLogSharing = { pkg, enabled ->
                                        viewModel.setBlockLogSharing(pkg, enabled)
                                    },
                                    onSetBlockLogSharingForAll = { enabled ->
                                        viewModel.setBlockLogSharingForAll(enabled)
                                    },
                                    onSetStreamDefenseControls = { pkg, disablePin, blockCut, blockOverlay ->
                                        viewModel.setStreamDefenseControls(pkg, disablePin, blockCut, blockOverlay)
                                    },
                                    onApplyAuditSuggestion = { rule, actionType ->
                                        viewModel.applyAppAuditSuggestion(rule, actionType) {
                                            openAppPermissionsFor(rule.packageName)
                                        }
                                    },
                                    onSetBlockShortConnections = { pkg, enabled -> viewModel.setBlockShortConnections(pkg, enabled) },
                                    onSetBlockWriteSettings = { pkg, enabled -> viewModel.setBlockWriteSettings(pkg, enabled) },
                                    onSetBlockOtherAppAccess = { pkg, enabled -> viewModel.setBlockOtherAppAccess(pkg, enabled) },
                                    onSetBlockAdsPerApp = { pkg, enabled -> viewModel.setBlockAdsPerApp(pkg, enabled) },
                                    onSetBlockDirectRawIp = { pkg, enabled -> viewModel.setBlockDirectRawIp(pkg, enabled) },
                                    onSetBlockBlurScreenOverlay = { pkg, enabled -> viewModel.setBlockBlurScreenOverlay(pkg, enabled) },
                                    onSetBlockGooglePlayServices = { pkg, enabled -> viewModel.setBlockGooglePlayServices(pkg, enabled) },
                                    onSetBlockOtherVpnAccess = { pkg, enabled -> viewModel.setBlockOtherVpnAccess(pkg, enabled) },
                                    onSetBlockOtherVpnForAll = { enabled -> viewModel.setBlockOtherVpnForAll(enabled) },
                                    onSetBlockCleartextHttpPerApp = { pkg, enabled -> viewModel.setBlockCleartextHttpPerApp(pkg, enabled) },
                                    onSetBlockQuicPerApp = { pkg, enabled -> viewModel.setBlockQuicPerApp(pkg, enabled) },
                                    onOpenWriteSettings = { pkg -> viewModel.openAppWriteSettings(pkg) },
                                    onOpenOverlaySettings = { pkg -> viewModel.openAppOsPermissions(pkg, true) },
                                    onSetRouteThroughVpn = { pkg, routeVpn -> viewModel.setRouteThroughVpn(pkg, routeVpn) },
                                    onSetPerAppKillSwitch = { pkg, enabled -> viewModel.setPerAppKillSwitch(pkg, enabled) },
                                    onSetVpnOnlySelectedAppsMode = { enabled -> viewModel.setVpnOnlySelectedAppsMode(enabled) },
                                    onSetPerAppKillSwitchForAll = { enabled -> viewModel.setPerAppKillSwitchForAll(enabled) },
                                    onSetBlockTelemetryFingerprinting = { pkg, enabled -> viewModel.setBlockTelemetryFingerprinting(pkg, enabled) },
                                    onSetBlockAutoUpdateEndpoints = { pkg, enabled -> viewModel.setBlockAutoUpdateEndpoints(pkg, enabled) },
                                    onSetBlockWebRtcStunTurn = { pkg, enabled -> viewModel.setBlockWebRtcStunTurn(pkg, enabled) },
                                    onSetBlockSmtpMailRelay = { pkg, enabled -> viewModel.setBlockSmtpMailRelay(pkg, enabled) },
                                    onSetBlockRemoteDesktopP2p = { pkg, enabled -> viewModel.setBlockRemoteDesktopP2p(pkg, enabled) },
                                    onSetBlockCloudStorageExfil = { pkg, enabled -> viewModel.setBlockCloudStorageExfil(pkg, enabled) },
                                    onSetAntiKick = { pkg, enabled -> viewModel.setAntiKick(pkg, enabled) },
                                    onSetAntiBlock = { pkg, enabled -> viewModel.setAntiBlock(pkg, enabled) }
                                )
                                }
                            }

                            composable(ROUTE_TRAFFIC) {
                                val recentLogs by viewModel.recentLogs.collectAsStateWithLifecycle()
                                val isVpnRunning by viewModel.isVpnRunning.collectAsStateWithLifecycle()
                                val hostResolutionReports by viewModel.hostResolutionReports.collectAsStateWithLifecycle()
                                val discoveredTrackers by viewModel.discoveredTrackers.collectAsStateWithLifecycle()

                                TrafficMonitorScreen(
                                    logs = recentLogs,
                                    isVpnRunning = isVpnRunning,
                                    hostResolutionReports = hostResolutionReports,
                                    discoveredTrackers = discoveredTrackers,
                                    vpnStrictZeroLogMode = prefs.vpnStrictZeroLogMode,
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
                                    onCopiedNotice = { viewModel.emitMessage(it) },
                                    onBlockDiscoveredApp = { viewModel.blockDiscoveredForApp(it) },
                                    onBlockDiscoveredGlobal = { viewModel.blockDiscoveredGlobally(it) },
                                    onTrustDiscovered = { viewModel.trustDiscoveredItem(it) },
                                    onClearDiscovered = { viewModel.clearDiscoveredTrackers() },
                                    onScanModifications = { viewModel.runModificationDiscoveryScan() },
                                    onSealAllNew = { viewModel.sealAllPendingSinkholes() }
                                )
                            }

                            composable(ROUTE_SHIELD) {
                                val dnsBlocklist by viewModel.dnsBlocklist.collectAsStateWithLifecycle()
                                val threats by viewModel.threats.collectAsStateWithLifecycle()
                                val nearbyAuditApps by viewModel.nearbyAuditApps.collectAsStateWithLifecycle()
                                val appRules by viewModel.appRules.collectAsStateWithLifecycle()
                                val adsBlocked by viewModel.adsBlocked.collectAsStateWithLifecycle()
                                val bgTrackersBlocked by viewModel.bgTrackersBlocked.collectAsStateWithLifecycle()
                                val fgTrackersBlocked by viewModel.fgTrackersBlocked.collectAsStateWithLifecycle()
                                val nearbyBlocked by viewModel.nearbyBlocked.collectAsStateWithLifecycle()
                                val dnsSelfTestResult by viewModel.dnsSelfTestResult.collectAsStateWithLifecycle()
                                val isRunningSelfTest by viewModel.isRunningSelfTest.collectAsStateWithLifecycle()
                                val proxyTestResult by viewModel.proxyTestResult.collectAsStateWithLifecycle()
                                val isTestingProxy by viewModel.isTestingProxy.collectAsStateWithLifecycle()
                                val installedVpnCompanions by viewModel.installedVpnCompanions.collectAsStateWithLifecycle()
                                val deviceSecurityAudit by viewModel.deviceSecurityAudit.collectAsStateWithLifecycle()
                                val antiDisconnectKillers by viewModel.antiDisconnectKillers.collectAsStateWithLifecycle()
                                val detectedVpns by viewModel.detectedVpns.collectAsStateWithLifecycle()
                                val keyloggerRisks by viewModel.keyloggerRisks.collectAsStateWithLifecycle()
                                val pendingDiscoveredCount by viewModel.pendingDiscoveredCount.collectAsStateWithLifecycle()

                                if (prefs.isSimpleUiMode) {
                                    SimpleRulesScreen(
                                        prefs = prefs,
                                        appRules = appRules,
                                        dnsRules = dnsBlocklist,
                                        onUpdatePrefs = { viewModel.updatePreferences(it) },
                                        onToggleGlobalPushBlocker = { viewModel.toggleGlobalPushBlocker(it) },
                                        onToggleLockdownMode = { viewModel.toggleLockdownMode() },
                                        onSetDohProvider = { viewModel.setDohProvider(it) },
                                        onAddDnsRule = { domain, allow -> viewModel.addCustomDnsRule(domain, allow) },
                                        onDeleteDnsRule = { viewModel.deleteDnsRule(it) },
                                        onUpdateAppRule = { viewModel.updateAppRule(it) },
                                        onSetApplyRules = { pkg, apply -> viewModel.setApplyRules(pkg, apply) },
                                        onSetLockdownBypass = { pkg, allowed -> viewModel.setLockdownBypass(pkg, allowed) },
                                        onSetFollowGlobalMode = { pkg, follow -> viewModel.setFollowGlobalMode(pkg, follow) },
                                        onResetApp = { pkg -> viewModel.resetSingleAppRules(pkg) },
                                        onOpenOsPermissions = { pkg -> viewModel.openAppOsPermissions(pkg, false) },
                                        onResetRulesPage = { viewModel.resetScopeToDefaults(ResetScope.PAGE_RULES) }
                                    )
                                } else {
                                ShieldDefenseScreen(
                                    prefs = prefs,
                                    dnsRules = dnsBlocklist,
                                    threats = threats,
                                    nearbyAuditApps = nearbyAuditApps,
                                    appRules = appRules,
                                    deviceSecurityAudit = deviceSecurityAudit,
                                    adsBlocked = adsBlocked,
                                    bgTrackersBlocked = bgTrackersBlocked,
                                    fgTrackersBlocked = fgTrackersBlocked,
                                    nearbyBlocked = nearbyBlocked,
                                    dnsSelfTestResult = dnsSelfTestResult,
                                    isRunningSelfTest = isRunningSelfTest,
                                    proxyTestResult = proxyTestResult,
                                    isTestingProxy = isTestingProxy,
                                    installedVpnCompanions = installedVpnCompanions,
                                    antiDisconnectKillers = antiDisconnectKillers,
                                    onRunDnsSelfTest = { viewModel.runDnsSelfTest() },
                                    onTestProxyConnection = { viewModel.testProxyConnection() },
                                    onApplyProxyPreset = { h, p, proto -> viewModel.applyProxyPreset(h, p, proto) },
                                    onClearAllAdsOverrides = { viewModel.clearAllAdsOverrides() },
                                    onRescanSecurityAudit = { viewModel.runDeviceSecurityAudit() },
                                    onOpenPrivateDnsSettings = openPrivateDnsSettings,
                                    onOpenAlwaysOnVpn = openAlwaysOnVpnSettings,
                                    onOpenAccessibilitySettings = openAccessibilitySettings,
                                    onBlockAuditApp = { pkg -> viewModel.blockPackageFromAudit(pkg) },
                                    onLockAuditApp = { pkg -> viewModel.setAppLocked(pkg, true) },
                                    onOpenToolsSubTab = openToolsAt,
                                    onTogglePaymentShield = { viewModel.togglePaymentShieldMode() },
                                    onHardenAllStacks = { viewModel.hardenAllStackGuards() },
                                    onUpdatePrefs = { viewModel.updatePreferences(it) },
                                    onSetDohProvider = { prov, custom -> viewModel.setDohProvider(prov, custom) },
                                    onAddDnsRule = { dom, allow -> viewModel.addCustomDnsRule(dom, allow) },
                                    onToggleDnsRule = { entry, enabled -> viewModel.toggleDnsRule(entry, enabled) },
                                    onDeleteDnsRule = { viewModel.deleteDnsRule(it) },
                                    onUpdateAppRule = { viewModel.updateAppRule(it) },
                                    onAcknowledgeAllThreats = { viewModel.acknowledgeAllThreats() },
                                    onClearThreats = { viewModel.clearThreats() },
                                    onEnableStrictZeroLogMode = { viewModel.enableStrictZeroLogMode(it) },
                                    onOpenLocationSettings = openLocationSettings,
                                    pendingSinkholeCount = pendingDiscoveredCount,
                                    keyloggerRisks = keyloggerRisks,
                                    onSealAllSinkholes = { viewModel.sealAllPendingSinkholes() },
                                    onScanAntiKeyloggers = { viewModel.scanAntiKeyloggersNow() },
                                    onOpenInputMethodSettings = openInputMethodSettings,
                                    onSetBlockLogSharingForAll = { viewModel.setBlockLogSharingForAll(it) },
                                    onSetNoLogPolicyForAll = { viewModel.setNoLogPolicyForAll(it) },
                                    onBlockKeyloggerApp = { pkg -> viewModel.blockPackageFromAudit(pkg) },
                                    detectedVpns = detectedVpns,
                                    onBlockCompetingVpnApp = { pkg, block -> viewModel.blockCompetingVpnApp(pkg, block) },
                                    onBlockAllCompetingVpns = { viewModel.blockAllCompetingVpnsNow() },
                                    onOpenSystemAppDetails = { pkg -> viewModel.openSystemAppDetails(pkg) },
                                    onSetBlockOtherVpnForAll = { enabled -> viewModel.setBlockOtherVpnForAll(enabled) }
                                )
                                }
                            }

                            composable(ROUTE_TOOLS) {
                                val appRules by viewModel.appRules.collectAsStateWithLifecycle()
                                val permissionReadiness by viewModel.permissionReadiness.collectAsStateWithLifecycle()
                                val isolationState by viewModel.isolationState.collectAsStateWithLifecycle()
                                val deviceHealth by viewModel.deviceHealth.collectAsStateWithLifecycle()
                                val appStorageUsage by viewModel.appStorageUsage.collectAsStateWithLifecycle()
                                val cleanerFiles by viewModel.cleanerFiles.collectAsStateWithLifecycle()
                                val isScanningCleaner by viewModel.isScanningCleaner.collectAsStateWithLifecycle()
                                val avScanReport by viewModel.avScanReport.collectAsStateWithLifecycle()
                                val isScanningAv by viewModel.isScanningAv.collectAsStateWithLifecycle()
                                val avCloudSyncResult by viewModel.avCloudSyncResult.collectAsStateWithLifecycle()
                                val isSyncingAvCloud by viewModel.isSyncingAvCloud.collectAsStateWithLifecycle()
                                val avSelfTestStatus by viewModel.avSelfTestStatus.collectAsStateWithLifecycle()
                                val vaultCredentials by viewModel.vaultCredentials.collectAsStateWithLifecycle()
                                val secureNotes by viewModel.secureNotes.collectAsStateWithLifecycle()
                                val uninstallApps by viewModel.uninstallApps.collectAsStateWithLifecycle()
                                val isLoadingUninstallApps by viewModel.isLoadingUninstallApps.collectAsStateWithLifecycle()
                                val permissionProfiles by viewModel.permissionProfiles.collectAsStateWithLifecycle()
                                val isLoadingPermissions by viewModel.isLoadingPermissions.collectAsStateWithLifecycle()
                                val setupFlaws by viewModel.setupFlaws.collectAsStateWithLifecycle()

                                ToolsHubScreen(
                                    initialSubTab = toolsInitialSubTab,
                                    navNonce = toolsNavNonce,
                                    prefs = prefs,
                                    hasUsageAccess = permissionReadiness.hasUsageAccess,
                                    appRules = appRules,
                                    isolationState = isolationState,
                                    deviceHealth = deviceHealth,
                                    appStorageUsage = appStorageUsage,
                                    cleanerFiles = cleanerFiles,
                                    isScanningCleaner = isScanningCleaner,
                                    avScanReport = avScanReport,
                                    isScanningAv = isScanningAv,
                                    avCloudSyncResult = avCloudSyncResult,
                                    isSyncingAvCloud = isSyncingAvCloud,
                                    avSelfTestStatus = avSelfTestStatus,
                                    vaultCredentials = vaultCredentials,
                                    secureNotes = secureNotes,
                                    uninstallApps = uninstallApps,
                                    isLoadingUninstallApps = isLoadingUninstallApps,
                                    permissionProfiles = permissionProfiles,
                                    isLoadingPermissions = isLoadingPermissions,
                                    initialPermissionPackage = initialPermissionPackage,
                                    onUpdatePrefs = { viewModel.updatePreferences(it) },
                                    onToggleAppInIsolationBox = { viewModel.toggleAppInIsolationBox(it) },
                                    onStartIsolationBox = { viewModel.startPersistentIsolationBox() },
                                    onStopAndSealIsolationBox = { viewModel.stopAndSealIsolationBox() },
                                    onLaunchAppInIsolationBox = { viewModel.launchAppInsideIsolationBox(it) },
                                    onOpenWebSandbox = {
                                        if (!isolationState.isRunning) viewModel.startPersistentIsolationBox()
                                        showWebSandbox = true
                                    },
                                    onShredWebSandbox = { viewModel.shredWebSandboxData() },
                                    onHardenIsolationBox = { viewModel.hardenIsolationBoxRules() },
                                    onRunIntelligentAutoScan = { force -> viewModel.runIntelligentAutoScan(force) },
                                    onSetDailyCleanerAutoCheck = { enabled -> viewModel.setDailyCleanerAutoCheck(enabled) },
                                    onRequestPinCleanerWidget = { viewModel.requestPinCleanerWidget() },
                                    onPickCleanerFolder = { cleanerTreeLauncher.launch(null) },
                                    onPickPresetCleanerFolder = { relPath ->
                                        cleanerTreeLauncher.launch(SafeStorageCleanerEngine.buildInitialDocumentTreeUri(relPath))
                                    },
                                    onRemoveCleanerFolder = { viewModel.removeCleanerFolderUri(it) },
                                    onPerformSelectedManualClean = { cache, clip, ram, files ->
                                        viewModel.performSelectedManualClean(cache, clip, ram, files)
                                    },
                                    onRunAvScan = { viewModel.runAvScan() },
                                    onRunAvSelfTest = { viewModel.runAvSelfTest() },
                                    onSyncAvCloudDb = { viewModel.syncAvCloudDb() },
                                    onHardenAllStacks = { viewModel.hardenAllStackGuards() },
                                    onIgnoreAvTarget = { viewModel.ignoreAvTarget(it) },
                                    onUnignoreAvTarget = { viewModel.unignoreAvTarget(it) },
                                    decryptVaultText = { viewModel.decryptVaultText(it) },
                                    generateStrongPassword = { len, sym -> viewModel.generateStrongVaultPassword(len, sym) },
                                    evaluatePasswordStrength = { pw -> viewModel.evaluateVaultPasswordStrength(pw) },
                                    onSaveVaultCredential = { id, svc, usr, pw, site, notes, cat, pin ->
                                        viewModel.saveVaultCredential(id, svc, usr, pw, site, notes, cat, pin)
                                    },
                                    onDeleteVaultCredential = { viewModel.deleteVaultCredential(it) },
                                    onTogglePinVaultCredential = { viewModel.togglePinVaultCredential(it) },
                                    onSaveSecureNote = { id, title, body, cat, pin ->
                                        viewModel.saveSecureNote(id, title, body, cat, pin)
                                    },
                                    onDeleteSecureNote = { viewModel.deleteSecureNote(it) },
                                    onTogglePinSecureNote = { viewModel.togglePinSecureNote(it) },
                                    onCopyVaultSensitive = { label, text -> viewModel.copyVaultText(label, text) },
                                    onSetAppLocked = { pkg, locked -> viewModel.setAppLocked(pkg, locked) },
                                    onSetAppLockedForGroup = { isSys, locked -> viewModel.setAppLockedForGroup(isSys, locked) },
                                    onSetAppLockedForAll = { locked -> viewModel.setAppLockedForAll(locked) },
                                    onOpenUsageAccess = openUsageAccessSettings,
                                    onOpenVaultSettings = { navController.navigate(ROUTE_SETTINGS) { launchSingleTop = true } },
                                    onRefreshUninstallApps = { viewModel.refreshUninstallApps() },
                                    onLaunchUserUninstall = { viewModel.launchUserUninstall(it) },
                                    onOpenSystemAppDetails = { viewModel.openSystemAppDetails(it) },
                                    onQuickBlockNet = { viewModel.blockPackageFromAudit(it) },
                                    onRefreshPermissions = { viewModel.refreshPermissionProfiles() },
                                    onTogglePermissionPolicy = { pkg, perm, allowed ->
                                        viewModel.toggleAppPermissionPolicy(pkg, perm, allowed)
                                    },
                                    onCutOffSingleAppPermissions = { profile, lockFullNet ->
                                        viewModel.cutOffAppPermissions(profile, lockFullNet)
                                    },
                                    onCutOffBulkPermissions = { targetProfiles, lockFullNet, scopeLbl ->
                                        viewModel.cutOffAllPermissionsInScope(targetProfiles, lockFullNet, scopeLbl)
                                    },
                                    onRestorePermissionPolicies = { pkg ->
                                        viewModel.restorePermissionPolicies(pkg)
                                    },
                                    onOpenOsAppPermissions = { pkg, isOverlay ->
                                        viewModel.openAppOsPermissions(pkg, isOverlay)
                                    },
                                    onCopyAdbPermissionScript = { targetProfiles ->
                                        viewModel.copyAdbCutoffScript(targetProfiles)
                                    },
                                    onApplyPermissionPresetBulk = { targetProfiles, preset, scopeLbl ->
                                        viewModel.cutOffPermissionsWithPreset(targetProfiles, preset, scopeLbl)
                                    },
                                    setupFlaws = setupFlaws,
                                    onRefreshSetupAudit = { viewModel.refreshSetupAudit() },
                                    onApplyAllSafeSetupFixes = { viewModel.applyAllSafeSetupFixes() },
                                    onOpenLocationSettings = openLocationSettings,
                                    onApplySetupFlawFix = handleSetupFlawFix,
                                    totalAuditReport = totalAuditReport,
                                    securityWarnings = securityWarnings,
                                    onFixWarning = { viewModel.applySecurityWarningFix(it) },
                                    selfIntegrityReport = selfIntegrityReport,
                                    onRefreshSelfIntegrity = { viewModel.refreshSelfIntegrity() },
                                    onCopyApkFingerprint = { sha -> viewModel.copyPlainText("APK SHA-256", sha) },
                                    onBlockOverlayApp = { pkg ->
                                        viewModel.blockPackageFromAudit(pkg)
                                        viewModel.refreshSelfIntegrity()
                                    },
                                    onOpenOverlaySettings = { pkg -> viewModel.openAppOsPermissions(pkg, true) },
                                    wifiSecurityReport = wifiSecurityReport,
                                    onRefreshWifiSecurity = { viewModel.refreshWifiSecurityGuard() },
                                    onAutoHardenWifi = { viewModel.applyWifiHardeningNow() },
                                    auditLabReport = auditLabReport,
                                    isScanningAuditLab = isScanningAuditLab,
                                    onRunAuditLabScan = { viewModel.runSystemAuditLab() },
                                    onAutoFixAuditLab = { viewModel.autoFixSafeAuditLabIssues() },
                                    onRecheckAuditLabRoot = {
                                        viewModel.redetectRootAndAutoTune(silentIfUnchanged = false)
                                        viewModel.runSystemAuditLab()
                                    },
                                    onAuditLabFindingAction = { finding, openFolders ->
                                        viewModel.handleAuditLabAction(finding, openFolders)
                                    },
                                    onCopyAuditLabReport = { md -> viewModel.copyPlainText("System Audit Lab Report", md) },
                                    onCopyAuditLabSnippet = { title, snippet -> viewModel.copyPlainText(title, snippet) },
                                    onOpenTutorialGuide = { showTutorialGuide = true }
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
                                    onEnablePattern = { viewModel.enablePatternVault(it) },
                                    onDisablePattern = { viewModel.disablePatternVault() },
                                    onLockVaultNow = { viewModel.lockVaultNow() },
                                    onOpenTutorialGuide = { showTutorialGuide = true },
                                    onExportBackup = {
                                        exportBackupLauncher.launch("net_fvp_backup_${System.currentTimeMillis()}.json")
                                    },
                                    onImportBackup = {
                                        importBackupLauncher.launch(arrayOf("application/json", "text/plain"))
                                    },
                                    onExportDualKeySettings = { key1, key2 ->
                                        pendingDualKeyExportKeys = key1 to key2
                                        exportDualKeyLauncher.launch("net_fvp_2key_settings_${System.currentTimeMillis()}.json")
                                    },
                                    onRequestImportDualKeySettings = {
                                        importDualKeyLauncher.launch(arrayOf("application/json", "text/plain"))
                                    },
                                    onRestoreAllToBaseDefaults = {
                                        viewModel.restoreAllToBaseDefaults()
                                    },
                                    onOpenAlwaysOnVpn = openAlwaysOnVpnSettings,
                                    onOpenBatteryOptimization = openBatteryOptimizationSettings,
                                    isSuDetected = isSuDetected,
                                    onSwitchRootMode = { viewModel.switchDeviceRootModeOneTap(it) },
                                    onCopyRootScript = { viewModel.copyRootHardeningScript() },
                                    onSaveMySettings = { viewModel.saveUserSettingsSnapshot() },
                                    onBackToMySettings = { viewModel.restoreSavedUserSettingsSnapshot() },
                                    rootDetection = rootDetection,
                                    onRedetectRoot = { viewModel.redetectRootAndAutoTune(silentIfUnchanged = false) },
                                    onCopyRootRollbackScript = { viewModel.copyRootRollbackScript() },
                                    lastBackupStatus = lastBackupStatus,
                                    onSetHumanOnlyVpnControl = { viewModel.setHumanOnlyVpnControl(it) },
                                    onOpenTotalScan = openTotalScan,
                                    onResetScopeToDefaults = { viewModel.resetScopeToDefaults(it) }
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
                    onSetLockdownFgBg = { pkg, fg, bg -> viewModel.setLockdownFgBg(pkg, fg, bg) },
                    onClearAllLockdownWhitelist = { viewModel.clearAllLockdownWhitelist() },
                    onDismiss = { showLockdownSheet = false }
                )
            }

            if (showWebSandbox) {
                val isolationState by viewModel.isolationState.collectAsStateWithLifecycle()
                val dnsBlocklist by viewModel.dnsBlocklist.collectAsStateWithLifecycle()
                val blockedDomainSet = remember(dnsBlocklist) {
                    dnsBlocklist.filter { it.isEnabled && !it.isAllowException }.mapTo(HashSet()) { it.domain.lowercase() }
                }
                IsolatedWebSandboxDialog(
                    isolationState = isolationState,
                    blockedDomains = blockedDomainSet,
                    blockCleartextHttp = prefs.isolationBlockCleartextQuicStun,
                    onDismissKeepRunning = { showWebSandbox = false },
                    onShredSandboxData = { viewModel.shredWebSandboxData() }
                )
            }

            if (showTutorialGuide) {
                NoviceTutorialGuideSheet(onDismiss = { showTutorialGuide = false })
            }

            if (showTotalScanSheet) {
                TotalScanSheet(
                    report = totalScanReport,
                    isScanning = isRunningTotalScan,
                    onRunScan = { viewModel.runTotalScan() },
                    onAutoFixAll = { viewModel.autoFixAllTotalScanFlaws() },
                    onFixSingleFlaw = { viewModel.fixSingleTotalScanFlaw(it) },
                    onDismiss = { showTotalScanSheet = false }
                )
            }

            if (showStreamHoldSheet) {
                val vpnRunningNow by viewModel.isVpnRunning.collectAsStateWithLifecycle()
                StreamHoldShieldSheet(
                    prefs = prefs,
                    isVpnRunning = vpnRunningNow,
                    report = streamHoldReport,
                    onToggleStreamHoldShield = { viewModel.toggleStreamHoldShieldMode(it) },
                    onUpdatePrefs = { viewModel.updatePreferences(it) },
                    onRunWatchdogScanAndSeal = { viewModel.runStreamHoldWatchdogScanAndSeal() },
                    onResetStreamHold = { viewModel.resetStreamHoldToDefaults() },
                    onDismiss = { showStreamHoldSheet = false }
                )
            }

            pendingDualKeyImportUri?.let { uri ->
                DualKeySettingsDialog(
                    title = "Unlock & Apply Settings (2 Keys)",
                    description = "Enter BOTH distinct keys used when this bundle was exported. Your Vault passwords, Secure Notes & lock settings remain untouched.",
                    confirmLabel = "Unlock & Apply",
                    onDismiss = { pendingDualKeyImportUri = null },
                    onConfirm = { key1, key2 ->
                        pendingDualKeyImportUri = null
                        viewModel.importDualKeySettings(uri, key1, key2)
                    }
                )
            }
        }
    }
}
