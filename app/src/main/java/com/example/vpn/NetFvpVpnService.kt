package com.example.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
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
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class NetFvpVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var repository: FirewallRepository
    private val ruleEvaluator = RuleEvaluator()
    private var networkMonitor: NetworkAndAppMonitor? = null

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetLoopJob: Job? = null
    private var telemetryJob: Job? = null

    @Volatile
    private var cachedPrefs: FirewallPreferences = FirewallPreferences()
    @Volatile
    private var cachedRulesByPkg: Map<String, AppRuleEntity> = emptyMap()
    @Volatile
    private var cachedRulesByUid: Map<Int, AppRuleEntity> = emptyMap()
    @Volatile
    private var cachedEndpoints: List<EndpointRuleEntity> = emptyList()
    @Volatile
    private var cachedBlocklist: List<DnsBlocklistEntity> = emptyList()
    @Volatile
    private var cachedNetState: ActiveNetworkState = ActiveNetworkState()

    private val ppsCounter = AtomicInteger(0)
    private val blockedInSecond = AtomicInteger(0)
    private val alertedPackages = mutableSetOf<String>()
    private val writeLock = Any()

    private val dohClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(3, TimeUnit.SECONDS)
            .readTimeout(3, TimeUnit.SECONDS)
            .build()
    }

    override fun onCreate() {
        super.onCreate()
        repository = (application as NetFvpApp).firewallRepository
        ensureNotificationChannels()
        networkMonitor = NetworkAndAppMonitor(
            context = this,
            onStateChanged = { state ->
                val transportChanged = state.transport != cachedNetState.transport ||
                    state.simSlot != cachedNetState.simSlot ||
                    state.cellularGen != cachedNetState.cellularGen ||
                    state.isRoaming != cachedNetState.isRoaming ||
                    state.isScreenOn != cachedNetState.isScreenOn
                cachedNetState = state
                FirewallRuntimeHub.updateActiveNetwork(state)
                if (FirewallRuntimeHub.isVpnRunning.value && transportChanged) {
                    serviceScope.launch { reconfigureTunnel() }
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
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopFirewall()
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                if (FirewallRuntimeHub.isVpnRunning.value) {
                    serviceScope.launch {
                        refreshRuleSnapshots()
                        reconfigureTunnel()
                    }
                }
                return START_STICKY
            }
            else -> {
                startFirewallForeground()
                serviceScope.launch {
                    repository.preferences.update { it.copy(isFirewallEnabled = true) }
                    refreshRuleSnapshots()
                    reconfigureTunnel()
                    startTelemetryLoop()
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopFirewall()
        super.onRevoke()
    }

    override fun onDestroy() {
        networkMonitor?.stop()
        closeTunnel()
        FirewallRuntimeHub.setVpnRunning(false)
        serviceScope.cancel()
        super.onDestroy()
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

    private fun stopFirewall() {
        packetLoopJob?.cancel()
        telemetryJob?.cancel()
        closeTunnel()
        FirewallRuntimeHub.setVpnRunning(false)
        serviceScope.launch {
            repository.preferences.update { it.copy(isFirewallEnabled = false) }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private suspend fun refreshRuleSnapshots() {
        cachedPrefs = repository.preferences.getSnapshot()
        val rules = repository.getAllRulesSnapshot()
        cachedRulesByPkg = rules.associateBy { it.packageName }
        cachedRulesByUid = rules.associateBy { it.uid }
        cachedEndpoints = repository.getAllEndpointsSnapshot()
        cachedBlocklist = repository.getEnabledBlocklistSnapshot()
    }

    @Synchronized
    private fun closeTunnel() {
        packetLoopJob?.cancel()
        packetLoopJob = null
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    private suspend fun reconfigureTunnel() {
        refreshRuleSnapshots()
        val prefs = cachedPrefs
        val net = cachedNetState

        val builder = Builder()
            .setSession("Net FVP Super")
            .setMtu(1500)
            .addAddress(LOCAL_TUN_IPV4, 32)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(net.isMetered)
        }

        val blockedPackages = cachedRulesByPkg.values
            .filter { rule ->
                ruleEvaluator.evaluateAppBlockedForCurrentNetwork(rule, prefs, net).first
            }
            .map { it.packageName }

        val useStrictSinkholeRouting =
            prefs.engineMode == EngineMode.SINKHOLE_FAST || prefs.isLockdownMode

        if (useStrictSinkholeRouting) {
            // Hard Layer-3 blackhole strictly for blocked apps (zero latency for allowed apps)
            builder.addRoute("0.0.0.0", 0)
            if (prefs.ipv6LeakProtection) {
                runCatching {
                    builder.addAddress(LOCAL_TUN_IPV6, 128)
                    builder.addRoute("::", 0)
                }
            }
            if (blockedPackages.isEmpty()) {
                // Keep VPN active with DNS-only stub when nothing is blocked yet
                builder.addDnsServer(LOCAL_DNS_IPV4)
                runCatching { builder.addAllowedApplication(packageName) }
            } else {
                for (pkg in blockedPackages) {
                    runCatching { builder.addAllowedApplication(pkg) }
                }
            }
        } else {
            // HYBRID_TUN or FULL_PCAP:
            // Intercept 100% of DNS queries + Nearby Multicast across ALL apps via TUN,
            // while keeping allowed apps' normal HTTPS/TCP streams fast & unbroken!
            builder.addDnsServer(LOCAL_DNS_IPV4)
            builder.addRoute(LOCAL_DNS_IPV4, 32)
            if (prefs.blockNearbyLanGlobal) {
                // Capture mDNS (224.0.0.251), SSDP (239.255.255.250), and local multicast
                runCatching { builder.addRoute("224.0.0.0", 4) }
            }
            if (prefs.ipv6LeakProtection) {
                runCatching {
                    builder.addAddress(LOCAL_TUN_IPV6, 128)
                    builder.addDnsServer(LOCAL_DNS_IPV6)
                    builder.addRoute(LOCAL_DNS_IPV6, 128)
                }
            }
            // Never loop our own DoH / upstream DNS traffic back into TUN
            runCatching { builder.addDisallowedApplication(packageName) }
        }

        closeTunnel()
        val pfd = runCatching { builder.establish() }.getOrNull()
        if (pfd == null) {
            FirewallRuntimeHub.setVpnRunning(false)
            return
        }
        tunInterface = pfd
        FirewallRuntimeHub.setVpnRunning(true)
        updateStatusNotification()

        packetLoopJob = serviceScope.launch(Dispatchers.IO) {
            runPacketInspectionLoop(pfd)
        }
    }

    private suspend fun runPacketInspectionLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)

        while (serviceScope.isActive && tunInterface == pfd) {
            val length = runCatching { input.read(buffer) }.getOrDefault(-1)
            if (length <= 0) {
                if (length < 0) break
                delay(10)
                continue
            }

            ppsCounter.incrementAndGet()
            if (cachedPrefs.engineMode == EngineMode.FULL_PCAP) {
                FirewallRuntimeHub.captureRawPacket(buffer, length)
            }

            val parsed = PacketInspector.parse(buffer, length) ?: continue
            val uid = resolveConnectionOwnerUid(parsed)
            val rule = resolveRuleForUid(uid)
            val eval = ruleEvaluator.evaluatePacket(
                uid = uid,
                rule = rule,
                packet = parsed,
                prefs = cachedPrefs,
                net = cachedNetState,
                endpoints = cachedEndpoints,
                dnsBlocklist = cachedBlocklist
            )

            val isBlocked = eval.decision != PacketDecision.ALLOWED
            FirewallRuntimeHub.incrementInspected(isBlocked)
            if (isBlocked) {
                blockedInSecond.incrementAndGet()
            }

            // Handle DNS query forwarding (if allowed) or NXDOMAIN sinkhole (if blocked)
            val isDnsQuery = parsed.ipVersion == 4 &&
                parsed.protocolNumber == 17 &&
                parsed.destPort == 53 &&
                parsed.payloadLength >= 12

            if (isDnsQuery) {
                if (isBlocked) {
                    val sinkhole = PacketInspector.buildIpv4DnsSinkholeResponse(buffer, parsed)
                    if (sinkhole != null) {
                        synchronized(writeLock) {
                            runCatching { output.write(sinkhole) }
                        }
                    }
                } else {
                    val reqCopy = buffer.copyOf(length)
                    serviceScope.launch(Dispatchers.IO) {
                        val answerPayload = resolveUpstreamDns(reqCopy, parsed)
                        if (answerPayload != null) {
                            val replyPacket = PacketInspector.wrapIpv4UdpResponse(
                                reqCopy,
                                parsed,
                                answerPayload
                            )
                            if (replyPacket != null) {
                                synchronized(writeLock) {
                                    runCatching { output.write(replyPacket) }
                                }
                            }
                        }
                    }
                }
            }

            // Record live connection event in local Room DB
            val appName = rule?.appName ?: if (uid == Process.INVALID_UID) "System / Kernel" else "UID $uid"
            val pkgName = rule?.packageName ?: "uid.$uid"
            serviceScope.launch(Dispatchers.IO) {
                repository.recordConnectionLog(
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
                        resolvedDomain = parsed.resolvedDomain,
                        decision = eval.decision.name,
                        reason = eval.reason,
                        bytesUp = length.toLong(),
                        bytesDown = 0L
                    )
                )

                if (eval.threatCategory != null) {
                    repository.recordThreat(
                        ThreatEventEntity(
                            title = when (eval.threatCategory) {
                                "DDOS_FLOOD" -> "DDoS / High-Rate Packet Flood Mitigated"
                                "PORT_SCAN" -> "Port-Scan Probe Detected"
                                "NEARBY_PROBE" -> "Blocked Local Nearby Discovery Probe"
                                "MALWARE_DNS" -> "Malicious Domain Sinkholed"
                                else -> "Firewall Threat Mitigated"
                            },
                            description = "$appName -> ${parsed.resolvedDomain.ifBlank { "${parsed.destIp}:${parsed.destPort}" }} (${eval.reason})",
                            sourceInfo = pkgName,
                            category = eval.threatCategory,
                            severity = when (eval.threatCategory) {
                                "DDOS_FLOOD", "MALWARE_DNS" -> ThreatSeverity.CRITICAL.name
                                "PORT_SCAN" -> ThreatSeverity.HIGH.name
                                else -> ThreatSeverity.MEDIUM.name
                            },
                            actionTaken = eval.decision.label
                        )
                    )
                }

                if (eval.triggerInteractiveAlert && rule != null && alertedPackages.add(rule.packageName)) {
                    postInteractiveAppNotification(rule)
                }
            }
        }
    }

    private fun resolveUpstreamDns(requestPacket: ByteArray, parsed: ParsedPacket): ByteArray? {
        val dnsPayload = requestPacket.copyOfRange(parsed.payloadOffset, parsed.totalLength)
        val prefs = cachedPrefs

        // 1. Try Encrypted DNS-over-HTTPS (DoH) first when enabled
        if (prefs.dohEnabled) {
            val dohUrl = if (prefs.dohProvider == DohProvider.CUSTOM) {
                prefs.customDohUrl.ifBlank { DohProvider.CLOUDFLARE.url }
            } else {
                prefs.dohProvider.url
            }
            val dohResult = runCatching {
                val req = Request.Builder()
                    .url(dohUrl)
                    .header("Accept", "application/dns-message")
                    .post(dnsPayload.toRequestBody("application/dns-message".toMediaType()))
                    .build()
                dohClient.newCall(req).execute().use { resp ->
                    if (resp.isSuccessful) resp.body?.bytes() else null
                }
            }.getOrNull()
            if (dohResult != null && dohResult.size >= 12) return dohResult
        }

        // 2. Fallback to protected UDP DNS socket to configured provider bootstrap IP
        return runCatching {
            val upstreamIp = prefs.dohProvider.bootstrapIp.ifBlank { "1.1.1.1" }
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
    }

    private fun resolveConnectionOwnerUid(parsed: ParsedPacket): Int {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val uid = runCatching {
                cm.getConnectionOwnerUid(
                    parsed.protocolNumber,
                    InetSocketAddress(InetAddress.getByName(parsed.sourceIp), parsed.sourcePort),
                    InetSocketAddress(InetAddress.getByName(parsed.destIp), parsed.destPort)
                )
            }.getOrDefault(Process.INVALID_UID)
            if (uid != Process.INVALID_UID) return uid
        }
        // Fallback: if foreground package is known and rules exist, associate DNS query with foreground app
        val fgPkg = cachedNetState.foregroundPackage
        if (fgPkg != null) {
            cachedRulesByPkg[fgPkg]?.let { return it.uid }
        }
        return Process.INVALID_UID
    }

    private fun resolveRuleForUid(uid: Int): AppRuleEntity? {
        if (uid == Process.INVALID_UID) return null
        cachedRulesByUid[uid]?.let { return it }
        val pkgName = runCatching { packageManager.getPackagesForUid(uid)?.firstOrNull() }.getOrNull()
        return pkgName?.let { cachedRulesByPkg[it] }
    }

    private fun startTelemetryLoop() {
        telemetryJob?.cancel()
        telemetryJob = serviceScope.launch(Dispatchers.Default) {
            while (isActive) {
                delay(1000L)
                val pps = ppsCounter.getAndSet(0)
                val blk = blockedInSecond.getAndSet(0)
                FirewallRuntimeHub.updatePps(pps)
                FirewallRuntimeHub.appendThroughputSample(blk)
                updateStatusNotification()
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
            .addAction(0, getString(R.string.action_pause), pausePending)
            .build()
    }

    private fun updateStatusNotification() {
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

    companion object {
        const val ACTION_START = "com.example.netfvp.ACTION_START"
        const val ACTION_STOP = "com.example.netfvp.ACTION_STOP"
        const val ACTION_RELOAD = "com.example.netfvp.ACTION_RELOAD"

        private const val LOCAL_TUN_IPV4 = "10.215.173.1"
        private const val LOCAL_DNS_IPV4 = "10.215.173.2"
        private const val LOCAL_TUN_IPV6 = "fd00:fvp::1"
        private const val LOCAL_DNS_IPV6 = "fd00:fvp::2"

        private const val CHANNEL_VPN = "net_fvp_vpn_status"
        private const val CHANNEL_ALERTS = "net_fvp_security_alerts"
        private const val NOTIF_ID_VPN = 7001
    }
}
