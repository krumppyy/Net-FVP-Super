package com.example.vpn

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.example.NetFvpApp
import com.example.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class PackageInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val receivedAction = intent?.action ?: return
        val pkgName = intent.data?.schemeSpecificPart ?: return

        if (receivedAction == Intent.ACTION_PACKAGE_FULLY_REMOVED) {
            val pendingResult = goAsync()
            CoroutineScope(Dispatchers.IO).launch {
                try {
                    val app = context.applicationContext as? NetFvpApp ?: return@launch
                    app.firewallRepository.handleUninstalledPackage(pkgName)
                    FirewallRuntimeHub.reloadVpnRules(context)
                } finally {
                    pendingResult.finish()
                }
            }
            return
        }

        if (receivedAction != Intent.ACTION_PACKAGE_ADDED) return
        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return

        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val app = context.applicationContext as? NetFvpApp ?: return@launch
                val rule = app.firewallRepository.handleNewlyInstalledPackage(pkgName) ?: return@launch
                FirewallRuntimeHub.reloadVpnRules(context)

                val prefs = app.preferencesRepository.getSnapshot()
                if (prefs.quarantineNewInstalledApps) {
                    val nm = context.getSystemService(NotificationManager::class.java)
                    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O && nm != null) {
                        runCatching {
                            nm.createNotificationChannel(
                                android.app.NotificationChannel(
                                    "net_fvp_security_alerts",
                                    context.getString(R.string.notif_channel_alerts_name),
                                    NotificationManager.IMPORTANCE_HIGH
                                ).apply {
                                    description = context.getString(R.string.notif_channel_alerts_desc)
                                }
                            )
                        }
                    }
                    val allowPending = PendingIntent.getBroadcast(
                        context,
                        rule.uid * 3,
                        Intent(context, FirewallActionReceiver::class.java).apply {
                            action = FirewallActionReceiver.ACTION_ALLOW_APP
                            putExtra(FirewallActionReceiver.EXTRA_PACKAGE_NAME, rule.packageName)
                            putExtra(FirewallActionReceiver.EXTRA_NOTIF_ID, rule.uid + 9000)
                        },
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                    )
                    val notif = NotificationCompat.Builder(context, "net_fvp_security_alerts")
                        .setSmallIcon(R.drawable.ic_tile_shield)
                        .setContentTitle("New App Quarantined: ${rule.appName}")
                        .setContentText("Network access blocked by default. Tap Allow to permit.")
                        .setPriority(NotificationCompat.PRIORITY_HIGH)
                        .setAutoCancel(true)
                        .addAction(0, context.getString(R.string.action_allow), allowPending)
                        .build()
                    runCatching {
                        nm?.notify(rule.uid + 9000, notif)
                    }
                }
            } finally {
                pendingResult.finish()
            }
        }
    }
}
