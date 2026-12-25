package com.example.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.example.NetFvpApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }

        val pendingResult = goAsync()
        val appCtx = context.applicationContext
        receiverScope.launch {
            try {
                withTimeoutOrNull(8_000L) {
                    val app = appCtx as? NetFvpApp ?: return@withTimeoutOrNull
                    val prefs = runCatching { app.preferencesRepository.getSnapshot() }
                        .onFailure { android.util.Log.w("NetFVP", "Boot prefs read failed", it) }
                        .getOrNull() ?: return@withTimeoutOrNull
                    runCatching {
                        com.example.tools.CleanerAutoScanJobService.scheduleOrCancel(
                            appCtx,
                            prefs.cleanerDailyAutoCheckEnabled
                        )
                        AvCloudUpdateJobService.scheduleOrCancel(
                            appCtx,
                            prefs.avCloudAutoUpdateDaily
                        )
                        StreamHoldWatchdogJobService.scheduleOrCancel(
                            appCtx,
                            prefs.streamHoldShieldModeEnabled && prefs.streamHoldWatchdogEnabled
                        )
                        com.example.widget.NetFvpCleanerWidgetProvider.refreshAllWidgetsSync(appCtx)
                    }.onFailure { android.util.Log.w("NetFVP", "Boot job scheduling failed", it) }
                    FirewallRuntimeHub.updateHumanOnlyVpnLock(prefs.humanOnlyVpnControl)
                    if (!prefs.humanOnlyVpnControl && prefs.autoStartOnBoot && !FirewallRuntimeHub.isStopRequested() && VpnService.prepare(appCtx) == null) {
                        FirewallWatchdogJobService.schedulePeriodicWatchdog(appCtx)
                        FirewallRuntimeHub.startVpnService(appCtx, humanInitiated = false)
                    }
                }
            } finally {
                pendingResult.finish()
            }
        }
    }

    companion object {
        private val receiverScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }
}
