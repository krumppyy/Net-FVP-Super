package com.example.vpn

import android.Manifest
import android.annotation.SuppressLint
import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import com.example.data.model.ActiveNetworkState
import com.example.data.model.ActiveTransport
import com.example.data.model.CellularGen
import com.example.data.model.SimSlot
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class NetworkAndAppMonitor(
    private val context: Context,
    private val onStateChanged: (ActiveNetworkState) -> Unit,
    private val onWifiAnomalyDetected: (title: String, detail: String) -> Unit
) {
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val powerManager =
        context.getSystemService(Context.POWER_SERVICE) as PowerManager

    private var registered = false
    private var lastKnownSsid: String = ""
    private var lastKnownBssid: String = ""
    private var lastAlertedUnsecuredKey: String = ""
    @Volatile
    private var currentState = ActiveNetworkState(isScreenOn = true)
    private var foregroundPollJob: Job? = null

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = refreshNetworkState()
        override fun onLost(network: Network) = refreshNetworkState()
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
            refreshNetworkState()
        override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) =
            refreshNetworkState()
    }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> updateState { it.copy(isScreenOn = false) }
                Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT ->
                    updateState { it.copy(isScreenOn = true) }
            }
        }
    }

    fun start(scope: CoroutineScope) {
        if (registered) return
        registered = true
        scope.launch(Dispatchers.IO) {
            currentState = currentState.copy(isScreenOn = runCatching { powerManager.isInteractive }.getOrDefault(true))
            runCatching {
                val req = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build()
                connectivityManager.registerNetworkCallback(req, networkCallback)
            }
            runCatching {
                val filter = IntentFilter().apply {
                    addAction(Intent.ACTION_SCREEN_OFF)
                    addAction(Intent.ACTION_SCREEN_ON)
                    addAction(Intent.ACTION_USER_PRESENT)
                }
                ContextCompat.registerReceiver(
                    context,
                    screenReceiver,
                    filter,
                    ContextCompat.RECEIVER_NOT_EXPORTED
                )
            }
            refreshNetworkState()
        }

        foregroundPollJob?.cancel()
        foregroundPollJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                if (currentState.isScreenOn) {
                    val fgPkg = queryForegroundPackageIfPermitted()
                    if (fgPkg != null && fgPkg != currentState.foregroundPackage) {
                        updateState { it.copy(foregroundPackage = fgPkg) }
                    }
                }
                delay(2500L)
            }
        }
    }

    fun stop() {
        if (!registered) return
        registered = false
        foregroundPollJob?.cancel()
        foregroundPollJob = null
        runCatching { connectivityManager.unregisterNetworkCallback(networkCallback) }
        runCatching { context.unregisterReceiver(screenReceiver) }
    }

    fun refreshNetworkState() {
        val activeNetwork = findUnderlyingPhysicalNetwork(connectivityManager)
        val caps = activeNetwork?.let { connectivityManager.getNetworkCapabilities(it) }

        if (caps == null) {
            updateState {
                it.copy(
                    transport = ActiveTransport.NONE,
                    cellularGen = CellularGen.UNKNOWN,
                    simSlot = SimSlot.UNKNOWN,
                    carrierName = "",
                    isRoaming = false,
                    isMetered = false,
                    isCaptivePortal = false,
                    isWifiUnsecured = false,
                    wifiSsidOrSummary = "Offline"
                )
            }
            return
        }

        val isMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        val isRoaming = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING)
        val isCaptivePortal = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        val linkProps = activeNetwork?.let { runCatching { connectivityManager.getLinkProperties(it) }.getOrNull() }
        val isPrivateDnsActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && linkProps != null) {
            runCatching { linkProps.isPrivateDnsActive }.getOrDefault(false)
        } else {
            false
        }
        val privateDnsServer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && linkProps != null) {
            runCatching { linkProps.privateDnsServerName.orEmpty() }.getOrDefault("")
        } else {
            ""
        }
        val activeProxy = linkProps?.httpProxy?.takeIf { !it.host.isNullOrBlank() }
            ?.let { "${it.host}:${it.port}" }
            ?: run {
                val h = System.getProperty("http.proxyHost").orEmpty()
                val p = System.getProperty("http.proxyPort").orEmpty()
                if (h.isNotBlank()) if (p.isNotBlank()) "$h:$p" else h else ""
            }

        when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                val (ssid, bssid, unsecured) = inspectWifiSecurity(caps)
                if (ssid.isNotBlank() && bssid.isNotBlank()) {
                    if (lastKnownSsid == ssid && lastKnownBssid.isNotBlank() && lastKnownBssid != bssid) {
                        onWifiAnomalyDetected(
                            "Possible Evil-Twin Wi-Fi Access Point",
                            "SSID '$ssid' changed BSSID from $lastKnownBssid to $bssid unexpectedly."
                        )
                    }
                    lastKnownSsid = ssid
                    lastKnownBssid = bssid
                }
                val unsecuredKey = "${ssid.ifBlank { "wifi" }}|${bssid.ifBlank { "none" }}"
                if (unsecured) {
                    if (lastAlertedUnsecuredKey != unsecuredKey) {
                        lastAlertedUnsecuredKey = unsecuredKey
                        onWifiAnomalyDetected(
                            "Unsecured / Open Wi-Fi Detected",
                            "Connected to an open or weak Wi-Fi hotspot. Enable Lockdown or strict DoH."
                        )
                    }
                } else {
                    lastAlertedUnsecuredKey = ""
                }
                updateState {
                    it.copy(
                        transport = ActiveTransport.WIFI,
                        cellularGen = CellularGen.UNKNOWN,
                        simSlot = SimSlot.UNKNOWN,
                        carrierName = "",
                        isRoaming = isRoaming,
                        isMetered = isMetered,
                        isCaptivePortal = isCaptivePortal,
                        isWifiUnsecured = unsecured,
                        wifiSsidOrSummary = ssid.ifBlank { "Wi-Fi Network" },
                        wifiBssid = bssid,
                        isPrivateDnsActive = isPrivateDnsActive,
                        privateDnsServerName = privateDnsServer,
                        activeHttpProxy = activeProxy
                    )
                }
            }

            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                lastAlertedUnsecuredKey = ""
                val (simSlot, carrier, gen) = inspectCellularAndSim()
                updateState {
                    it.copy(
                        transport = ActiveTransport.CELLULAR,
                        cellularGen = gen,
                        simSlot = simSlot,
                        carrierName = carrier,
                        isRoaming = isRoaming,
                        isMetered = isMetered,
                        isCaptivePortal = isCaptivePortal,
                        isWifiUnsecured = false,
                        wifiSsidOrSummary = "",
                        isPrivateDnsActive = isPrivateDnsActive,
                        privateDnsServerName = privateDnsServer,
                        activeHttpProxy = activeProxy
                    )
                }
            }

            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> {
                updateState {
                    it.copy(
                        transport = ActiveTransport.ETHERNET,
                        cellularGen = CellularGen.UNKNOWN,
                        simSlot = SimSlot.UNKNOWN,
                        carrierName = "",
                        isRoaming = false,
                        isMetered = isMetered,
                        isCaptivePortal = isCaptivePortal,
                        isWifiUnsecured = false,
                        isPrivateDnsActive = isPrivateDnsActive,
                        privateDnsServerName = privateDnsServer,
                        activeHttpProxy = activeProxy
                    )
                }
            }

            else -> {
                val detail = classifyOtherTransportLabel(caps)
                updateState {
                    it.copy(
                        transport = ActiveTransport.OTHER,
                        cellularGen = CellularGen.UNKNOWN,
                        simSlot = SimSlot.UNKNOWN,
                        carrierName = "",
                        isRoaming = isRoaming,
                        isMetered = isMetered,
                        isCaptivePortal = isCaptivePortal,
                        isWifiUnsecured = false,
                        isPrivateDnsActive = isPrivateDnsActive,
                        privateDnsServerName = privateDnsServer,
                        activeHttpProxy = activeProxy,
                        transportDetail = detail
                    )
                }
            }
        }
    }

    private fun classifyOtherTransportLabel(caps: NetworkCapabilities): String = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) -> "Bluetooth Tether"
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_USB) -> "USB Tether"
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI_AWARE) -> "Wi-Fi Aware"
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1 &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_LOWPAN) -> "LoWPAN Mesh"
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_SATELLITE) -> "Satellite Link"
        else -> "Other / Tether"
    }

    @SuppressLint("MissingPermission")
    private fun inspectCellularAndSim(): Triple<SimSlot, String, CellularGen> {
        val hasPhonePerm = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.READ_PHONE_STATE
        ) == PackageManager.PERMISSION_GRANTED

        var simSlot = SimSlot.UNKNOWN
        var carrier = ""
        var gen = CellularGen.UNKNOWN

        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
        if (tm != null) {
            carrier = runCatching { tm.networkOperatorName.orEmpty() }.getOrDefault("")
            if (hasPhonePerm) {
                val dataType = runCatching { tm.dataNetworkType }.getOrDefault(TelephonyManager.NETWORK_TYPE_UNKNOWN)
                gen = mapTelephonyNetworkType(dataType)
            }
        }

        if (hasPhonePerm) {
            runCatching {
                val sm = context.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE) as? SubscriptionManager
                if (sm != null) {
                    val dataSubId = SubscriptionManager.getDefaultDataSubscriptionId()
                    if (dataSubId != SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
                        val subInfo = sm.getActiveSubscriptionInfo(dataSubId)
                        if (subInfo != null) {
                            simSlot = when (subInfo.simSlotIndex) {
                                0 -> SimSlot.SIM_1
                                1 -> SimSlot.SIM_2
                                else -> SimSlot.UNKNOWN
                            }
                            if (carrier.isBlank()) {
                                carrier = subInfo.carrierName?.toString().orEmpty()
                            }
                        }
                    }
                }
            }
        }

        return Triple(simSlot, carrier, gen)
    }

    private fun mapTelephonyNetworkType(type: Int): CellularGen =
        mapTelephonyNetworkTypeStatic(type)

    private fun inspectWifiSecurity(caps: NetworkCapabilities): Triple<String, String, Boolean> {
        val wifiInfo: WifiInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            caps.transportInfo as? WifiInfo
        } else {
            @Suppress("DEPRECATION")
            (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager)?.connectionInfo
        }
        val rawSsid = wifiInfo?.ssid?.removeSurrounding("\"").orEmpty()
        val ssid = if (rawSsid == "<unknown ssid>") "Wi-Fi" else rawSsid
        val bssid = wifiInfo?.bssid?.takeIf { it != "02:00:00:00:00:00" }.orEmpty()
        val unsecured = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && wifiInfo != null) {
            wifiInfo.currentSecurityType == WifiInfo.SECURITY_TYPE_OPEN ||
                wifiInfo.currentSecurityType == WifiInfo.SECURITY_TYPE_WEP
        } else {
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        }
        return Triple(ssid, bssid, unsecured)
    }

    fun hasUsageStatsPermission(): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName
            )
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    private fun queryForegroundPackageIfPermitted(): String? {
        if (!hasUsageStatsPermission()) return null
        val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager ?: return null
        val end = System.currentTimeMillis()
        val start = end - 10_000L
        val events = runCatching { usm.queryEvents(start, end) }.getOrNull() ?: return null
        val event = UsageEvents.Event()
        var latestPkg: String? = null
        while (events.hasNextEvent()) {
            events.getNextEvent(event)
            val isResumed = event.eventType == UsageEvents.Event.ACTIVITY_RESUMED ||
                @Suppress("DEPRECATION") (event.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND)
            if (isResumed && event.packageName != null) {
                latestPkg = event.packageName
            }
        }
        return latestPkg
    }

    private fun updateState(transform: (ActiveNetworkState) -> ActiveNetworkState) {
        val updated = transform(currentState)
        if (updated != currentState) {
            currentState = updated
            onStateChanged(updated)
        }
    }

    companion object {
        /**
         * Resolves the real underlying physical network (Wi-Fi, Cellular, Ethernet) even while
         * Net FVP Super's local VPN is active. Using cm.activeNetwork directly when VPN is ON
         * returns the TUN network, which hides Private DNS, HTTP Proxy, and WifiInfo telemetry.
         */
        @Suppress("DEPRECATION")
        fun findUnderlyingPhysicalNetwork(cm: ConnectivityManager): Network? {
            val defaultNet = cm.activeNetwork
            val defaultCaps = defaultNet?.let { cm.getNetworkCapabilities(it) }
            if (defaultNet != null && defaultCaps != null &&
                defaultCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            ) {
                return defaultNet
            }

            var bestFallback: Network? = null
            for (net in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                    return net
                }
                if (bestFallback == null) {
                    bestFallback = net
                }
            }
            return bestFallback ?: defaultNet
        }

        /**
         * Pure JVM mapping fixing N-02 from the NetFVP audit:
         * - Type 18 (IWLAN / Wi-Fi calling) is NOT cellular 4G -> UNKNOWN
         * - Type 19 (LTE_CA / carrier-aggregated LTE) IS cellular 4G -> GEN_4G
         */
        fun mapTelephonyNetworkTypeStatic(type: Int): CellularGen = when (type) {
            TelephonyManager.NETWORK_TYPE_GPRS,
            TelephonyManager.NETWORK_TYPE_EDGE,
            TelephonyManager.NETWORK_TYPE_CDMA,
            TelephonyManager.NETWORK_TYPE_1xRTT,
            TelephonyManager.NETWORK_TYPE_IDEN,
            TelephonyManager.NETWORK_TYPE_GSM -> CellularGen.GEN_2G

            TelephonyManager.NETWORK_TYPE_UMTS,
            TelephonyManager.NETWORK_TYPE_EVDO_0,
            TelephonyManager.NETWORK_TYPE_EVDO_A,
            TelephonyManager.NETWORK_TYPE_HSDPA,
            TelephonyManager.NETWORK_TYPE_HSUPA,
            TelephonyManager.NETWORK_TYPE_HSPA,
            TelephonyManager.NETWORK_TYPE_EVDO_B,
            TelephonyManager.NETWORK_TYPE_EHRPD,
            TelephonyManager.NETWORK_TYPE_HSPAP,
            TelephonyManager.NETWORK_TYPE_TD_SCDMA -> CellularGen.GEN_3G

            TelephonyManager.NETWORK_TYPE_LTE,
            NETWORK_TYPE_LTE_CA_CONST -> CellularGen.GEN_4G

            TelephonyManager.NETWORK_TYPE_IWLAN -> CellularGen.UNKNOWN

            TelephonyManager.NETWORK_TYPE_NR -> CellularGen.GEN_5G
            else -> CellularGen.UNKNOWN
        }

        private const val NETWORK_TYPE_LTE_CA_CONST = 19
    }
}
