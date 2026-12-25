package com.example.vpn

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.example.NetFvpApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

class FirewallActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val pendingResult = goAsync()
        val appCtx = context.applicationContext
        actionScope.launch {
            try {
                withTimeoutOrNull(8_000L) {
                    val app = appCtx as? NetFvpApp ?: return@withTimeoutOrNull
                    val repo = app.firewallRepository
                    when (action) {
                        ACTION_TOGGLE_LOCKDOWN -> {
                            repo.preferences.update {
                                val nextLockdown = it.effectiveNetworkOnlyMode() != com.example.data.model.NetworkOnlyMode.LOCKDOWN
                                it.copy(
                                    isLockdownMode = nextLockdown,
                                    networkOnlyMode = if (nextLockdown) {
                                        com.example.data.model.NetworkOnlyMode.LOCKDOWN
                                    } else {
                                        com.example.data.model.NetworkOnlyMode.ALL_NETWORKS
                                    }
                                )
                            }
                            FirewallRuntimeHub.reloadVpnRules(appCtx)
                        }
                        ACTION_PAUSE_FIREWALL -> {
                            val prefs = repo.preferences.getSnapshot()
                            if (prefs.humanOnlyVpnControl) {
                                val openApp = Intent(appCtx, com.example.MainActivity::class.java).apply {
                                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                                }
                                runCatching { appCtx.startActivity(openApp) }
                            } else {
                                FirewallRuntimeHub.stopVpnService(appCtx)
                            }
                        }
                        ACTION_ALLOW_APP -> {
                            val pkg = intent.getStringExtra(EXTRA_PACKAGE_NAME) ?: return@withTimeoutOrNull
                            val notifId = intent.getIntExtra(EXTRA_NOTIF_ID, -1)
                            repo.quickSetAppAllow(pkg, true)
                            if (notifId >= 0) {
                                appCtx.getSystemService(NotificationManager::class.java)?.cancel(notifId)
                            }
                            FirewallRuntimeHub.reloadVpnRules(appCtx)
                        }
                        ACTION_BLOCK_APP -> {
                            val pkg = intent.getStringExtra(EXTRA_PACKAGE_NAME) ?: return@withTimeoutOrNull
                            val notifId = intent.getIntExtra(EXTRA_NOTIF_ID, -1)
                            repo.quickSetAppAllow(pkg, false)
                            if (notifId >= 0) {
                                appCtx.getSystemService(NotificationManager::class.java)?.cancel(notifId)
                            }
                            FirewallRuntimeHub.reloadVpnRules(appCtx)
                        }
                    }
                }
            } finally {
                pendingResult.finish()
            }
        }
    }

    companion object {
        private val actionScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        const val ACTION_TOGGLE_LOCKDOWN = "com.example.netfvp.ACTION_TOGGLE_LOCKDOWN"
        const val ACTION_PAUSE_FIREWALL = "com.example.netfvp.ACTION_PAUSE_FIREWALL"
        const val ACTION_ALLOW_APP = "com.example.netfvp.ACTION_ALLOW_APP"
        const val ACTION_BLOCK_APP = "com.example.netfvp.ACTION_BLOCK_APP"
        const val EXTRA_PACKAGE_NAME = "extra_package_name"
        const val EXTRA_NOTIF_ID = "extra_notif_id"
    }
}
