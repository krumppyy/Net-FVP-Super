package com.example.vpn

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.example.NetFvpApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class FirewallActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val app = context.applicationContext as? NetFvpApp ?: return@launch
                val repo = app.firewallRepository
                when (action) {
                    ACTION_TOGGLE_LOCKDOWN -> {
                        repo.preferences.update { it.copy(isLockdownMode = !it.isLockdownMode) }
                        FirewallRuntimeHub.reloadVpnRules(context)
                    }
                    ACTION_PAUSE_FIREWALL -> {
                        FirewallRuntimeHub.stopVpnService(context)
                    }
                    ACTION_ALLOW_APP -> {
                        val pkg = intent.getStringExtra(EXTRA_PACKAGE_NAME) ?: return@launch
                        val notifId = intent.getIntExtra(EXTRA_NOTIF_ID, -1)
                        repo.quickSetAppAllow(pkg, true)
                        if (notifId >= 0) {
                            context.getSystemService(NotificationManager::class.java)?.cancel(notifId)
                        }
                        FirewallRuntimeHub.reloadVpnRules(context)
                    }
                    ACTION_BLOCK_APP -> {
                        val pkg = intent.getStringExtra(EXTRA_PACKAGE_NAME) ?: return@launch
                        val notifId = intent.getIntExtra(EXTRA_NOTIF_ID, -1)
                        repo.quickSetAppAllow(pkg, false)
                        if (notifId >= 0) {
                            context.getSystemService(NotificationManager::class.java)?.cancel(notifId)
                        }
                        FirewallRuntimeHub.reloadVpnRules(context)
                    }
                }
            } finally {
                pendingResult.finish()
            }
        }
    }

    companion object {
        const val ACTION_TOGGLE_LOCKDOWN = "com.example.netfvp.ACTION_TOGGLE_LOCKDOWN"
        const val ACTION_PAUSE_FIREWALL = "com.example.netfvp.ACTION_PAUSE_FIREWALL"
        const val ACTION_ALLOW_APP = "com.example.netfvp.ACTION_ALLOW_APP"
        const val ACTION_BLOCK_APP = "com.example.netfvp.ACTION_BLOCK_APP"
        const val EXTRA_PACKAGE_NAME = "extra_package_name"
        const val EXTRA_NOTIF_ID = "extra_notif_id"
    }
}
