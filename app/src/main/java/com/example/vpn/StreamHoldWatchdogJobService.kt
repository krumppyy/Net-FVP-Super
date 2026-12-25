package com.example.vpn

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import com.example.NetFvpApp
import com.example.data.local.ThreatEventEntity
import com.example.data.model.ThreatSeverity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * 24x7 OS-managed StreamHold Mode Watchdog JobService.
 * Audits and auto-seals drifted StreamHold settings/app policies continuously while
 * strictly respecting the human-only VPN slider (never starts or stops the VPN service).
 */
class StreamHoldWatchdogJobService : JobService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeJob: Job? = null

    override fun onStartJob(params: JobParameters?): Boolean {
        activeJob?.cancel()
        activeJob = scope.launch {
            try {
                val app = applicationContext as? NetFvpApp ?: return@launch
                val prefs = app.preferencesRepository.getSnapshot()
                if (!prefs.streamHoldShieldModeEnabled || !prefs.streamHoldWatchdogEnabled) {
                    cancelWatchdog(applicationContext)
                    return@launch
                }
                val rules = app.firewallRepository.getAllRulesSnapshot()
                val result = StreamHoldWatchdogEngine.auditAndSeal(
                    prefs = prefs,
                    appRules = rules,
                    isVpnRunning = FirewallRuntimeHub.isVpnRunning.value,
                    activeNetwork = FirewallRuntimeHub.activeNetwork.value
                )
                app.preferencesRepository.update { current ->
                    result.updatedPrefs.copy(
                        isFirewallEnabled = current.isFirewallEnabled,
                        humanVpnTargetOn = current.humanVpnTargetOn,
                        lastHumanVpnToggleMs = current.lastHumanVpnToggleMs
                    )
                }
                if (result.updatedRules != rules) {
                    app.firewallRepository.upsertRulesBatch(result.updatedRules)
                }
                if (result.report.sealedCount > 0) {
                    app.firewallRepository.recordThreat(
                        ThreatEventEntity(
                            title = "StreamHold Watchdog Sealed ${result.report.sealedCount} Drift(s)",
                            description = result.report.summary,
                            sourceInfo = "StreamHoldWatchdogJobService",
                            category = "STREAMHOLD_WATCHDOG_SEALED",
                            severity = ThreatSeverity.MEDIUM.name,
                            actionTaken = "Auto-sealed 24x7"
                        )
                    )
                    FirewallRuntimeHub.reloadVpnRules(applicationContext)
                }
                if (result.report.networkDropped) {
                    app.firewallRepository.recordThreat(
                        ThreatEventEntity(
                            title = "StreamHold Detected Network Link Drop",
                            description = "No active Wi-Fi or cellular link detected during 24x7 StreamHold scan.",
                            sourceInfo = "StreamHoldWatchdogJobService",
                            category = "STREAMHOLD_NETWORK_DROP",
                            severity = ThreatSeverity.HIGH.name,
                            actionTaken = "Alert recorded"
                        )
                    )
                }
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        activeJob?.cancel()
        activeJob = null
        return true
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val JOB_ID_STREAMHOLD_WATCHDOG = 9109

        fun scheduleOrCancel(context: Context, enabled: Boolean) {
            if (enabled) schedulePeriodic(context) else cancelWatchdog(context)
        }

        fun schedulePeriodic(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            val component = ComponentName(context, StreamHoldWatchdogJobService::class.java)
            val info = JobInfo.Builder(JOB_ID_STREAMHOLD_WATCHDOG, component)
                .setPeriodic(15L * 60L * 1000L) // OS minimum periodic interval
                .setPersisted(true)
                .build()
            runCatching { scheduler.schedule(info) }
        }

        fun cancelWatchdog(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            runCatching { scheduler.cancel(JOB_ID_STREAMHOLD_WATCHDOG) }
        }
    }
}
