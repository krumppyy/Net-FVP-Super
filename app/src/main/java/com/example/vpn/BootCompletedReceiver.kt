package com.example.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.example.NetFvpApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_LOCKED_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }

        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val app = context.applicationContext as? NetFvpApp ?: return@launch
                val prefs = runCatching { app.preferencesRepository.getSnapshot() }.getOrNull() ?: return@launch
                runCatching {
                    com.example.tools.CleanerAutoScanJobService.scheduleOrCancel(
                        context.applicationContext,
                        prefs.cleanerDailyAutoCheckEnabled
                    )
                    AvCloudUpdateJobService.scheduleOrCancel(
                        context.applicationContext,
                        prefs.avCloudAutoUpdateDaily
                    )
                    com.example.widget.NetFvpCleanerWidgetProvider.refreshAllWidgetsSync(context.applicationContext)
                }
                if (prefs.autoStartOnBoot && VpnService.prepare(context) == null) {
                    FirewallWatchdogJobService.schedulePeriodicWatchdog(context.applicationContext)
                    FirewallRuntimeHub.startVpnService(context)
                }
            } finally {
                pendingResult.finish()
            }
        }
    }
}
