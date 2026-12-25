package com.example.isolation

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.R
import com.example.tools.SafeStorageCleanerEngine
import com.example.vpn.FirewallRuntimeHub
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Persistent Foreground Service keeping the App Isolation Box alive continuously across app switches,
 * Home presses, and multitasking. Unlike naive sandbox apps, this NEVER auto-terminates when you
 * switch away from an isolated app — only an explicit manual "Stop & Seal" action stops it.
 */
class IsolationBoxService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    companion object {
        const val ACTION_START_OR_UPDATE = "com.example.isolation.START_OR_UPDATE"
        const val ACTION_REFRESH_NOTIFICATION = "com.example.isolation.REFRESH_NOTIFICATION"
        const val ACTION_WIPE_CLIPBOARD = "com.example.isolation.WIPE_CLIPBOARD"
        const val ACTION_STOP_MANUAL = "com.example.isolation.STOP_MANUAL"

        private const val CHANNEL_ID = "net_fvp_isolation_box_channel"
        private const val NOTIFICATION_ID = 4108

        @Volatile
        private var lastNotifUpdateMs: Long = 0L

        fun refreshActiveNotificationThrottled(context: Context, force: Boolean = false) {
            if (!IsolationBoxRuntime.state.value.isRunning) return
            val now = android.os.SystemClock.elapsedRealtime()
            if (!force && now - lastNotifUpdateMs < 2000L) return
            lastNotifUpdateMs = now
            runCatching {
                ensureChannel(context.applicationContext)
                val nm = context.applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                nm?.notify(NOTIFICATION_ID, buildNotification(context.applicationContext))
            }
        }

        internal fun buildNotification(context: Context): Notification {
            val state = IsolationBoxRuntime.state.value
            val appCount = state.activePackages.size
            val tabCount = state.webTabs.size
            val blocked = state.leaksBlockedInSession + state.totalWebTrackersBlocked

            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra("open_route", "tools_isolation")
            }
            val openPending = PendingIntent.getActivity(
                context,
                4101,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            val stopIntent = Intent(context, IsolationBoxService::class.java).apply {
                action = ACTION_STOP_MANUAL
            }
            val stopPending = PendingIntent.getService(
                context,
                4102,
                stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            val wipeClipIntent = Intent(context, IsolationBoxService::class.java).apply {
                action = ACTION_WIPE_CLIPBOARD
            }
            val wipeClipPending = PendingIntent.getService(
                context,
                4103,
                wipeClipIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            return NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_tile_shield)
                .setContentTitle("Isolation Box ON (Stays Active)")
                .setContentText("$appCount app(s) · $tabCount tab(s) · $blocked leak(s) blocked · Rules held across switches")
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setContentIntent(openPending)
                .addAction(0, "Switch / Open", openPending)
                .addAction(0, "Wipe Clip", wipeClipPending)
                .addAction(0, "Turn OFF & Clear", stopPending)
                .build()
        }

        internal fun ensureChannel(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
                if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                    val channel = NotificationChannel(
                        CHANNEL_ID,
                        "Persistent App Isolation Box",
                        NotificationManager.IMPORTANCE_LOW
                    ).apply {
                        description = "Keeps isolated apps and sandboxed web tabs shielded continuously across app switches."
                        setShowBadge(false)
                    }
                    nm.createNotificationChannel(channel)
                }
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_MANUAL -> {
                val appCtx = applicationContext
                IsolationBoxRuntime.markSessionStoppedLocally()
                stopForeground(STOP_FOREGROUND_REMOVE)
                serviceScope.launch {
                    val shouldWipe = runCatching {
                        val prefs = (appCtx as? com.example.NetFvpApp)?.preferencesRepository
                        val snap = prefs?.getSnapshot()
                        prefs?.update { it.copy(isolationSessionActive = false) }
                        snap?.isolationWipeClipboardOnSwitch == true
                    }.onFailure {
                        android.util.Log.w("NetFVP", "Isolation stop prefs update failed", it)
                    }.getOrDefault(true)
                    if (shouldWipe) {
                        SafeStorageCleanerEngine.clearSensitiveClipboard(appCtx)
                    }
                    FirewallRuntimeHub.reloadVpnRules(appCtx)
                    stopSelf(startId)
                }
                return START_NOT_STICKY
            }
            ACTION_WIPE_CLIPBOARD -> {
                SafeStorageCleanerEngine.clearSensitiveClipboard(applicationContext)
                refreshActiveNotificationThrottled(applicationContext, force = true)
                return START_STICKY
            }
            ACTION_REFRESH_NOTIFICATION -> {
                if (IsolationBoxRuntime.state.value.isRunning) {
                    refreshActiveNotificationThrottled(applicationContext, force = true)
                }
                return START_STICKY
            }
            else -> {
                val action = intent?.action
                val isRuntimeRunning = IsolationBoxRuntime.state.value.isRunning
                if (action == null && !isRuntimeRunning) {
                    val appCtx = applicationContext
                    val notification = buildNotification(appCtx)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        startForeground(
                            NOTIFICATION_ID,
                            notification,
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                        )
                    } else {
                        startForeground(NOTIFICATION_ID, notification)
                    }
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                val notification = buildNotification(applicationContext)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startForeground(
                        NOTIFICATION_ID,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                    )
                } else {
                    startForeground(NOTIFICATION_ID, notification)
                }
                if (action == null) {
                    serviceScope.launch {
                        val activeInPrefs = runCatching {
                            (applicationContext as? com.example.NetFvpApp)?.preferencesRepository
                                ?.getSnapshot()?.isolationSessionActive == true
                        }.getOrDefault(false)
                        if (!activeInPrefs && !IsolationBoxRuntime.state.value.isRunning) {
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf(startId)
                        }
                    }
                }
                FirewallRuntimeHub.reloadVpnRules(applicationContext)
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }
}
