package com.example.vpn

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.net.VpnService
import com.example.NetFvpApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Persistent OS-managed JobScheduler watchdog that monitors Net FVP Super's VPN firewall.
 * If another app, task cleaner, or OOM killer terminates the VPN process while armed,
 * this watchdog resurrects NetFvpVpnService automatically. Combined with Android's
 * Always-On + "Block connections without VPN" kernel lockdown, zero packets leak even
 * for a single yoctosecond during recovery.
 */
class FirewallWatchdogJobService : JobService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeJob: Job? = null

    override fun onStartJob(params: JobParameters?): Boolean {
        activeJob?.cancel()
        activeJob = scope.launch {
            try {
                val app = applicationContext as? NetFvpApp
                if (app != null) {
                    val prefs = app.preferencesRepository.getSnapshot()
                    FirewallRuntimeHub.updateHumanOnlyVpnLock(prefs.humanOnlyVpnControl)
                    val shouldRun = !prefs.humanOnlyVpnControl &&
                        prefs.isFirewallEnabled &&
                        !FirewallRuntimeHub.isStopRequested()
                    val hasVpnConsent = VpnService.prepare(applicationContext) == null
                    if (shouldRun && hasVpnConsent && !FirewallRuntimeHub.isVpnRunning.value) {
                        FirewallRuntimeHub.recordWatchdogRecovery()
                        FirewallRuntimeHub.startVpnService(applicationContext, humanInitiated = false)
                    }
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
        private const val JOB_ID_PERIODIC_WATCHDOG = 9101
        private const val JOB_ID_IMMEDIATE_RECOVERY = 9102

        fun schedulePeriodicWatchdog(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            val component = ComponentName(context, FirewallWatchdogJobService::class.java)
            val info = JobInfo.Builder(JOB_ID_PERIODIC_WATCHDOG, component)
                .setPeriodic(15L * 60L * 1000L) // OS minimum periodic watchdog interval
                .setPersisted(true)
                .build()
            runCatching { scheduler.schedule(info) }
        }

        fun scheduleImmediateRecovery(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            val component = ComponentName(context, FirewallWatchdogJobService::class.java)
            val info = JobInfo.Builder(JOB_ID_IMMEDIATE_RECOVERY, component)
                .setMinimumLatency(300L)
                .setOverrideDeadline(1_500L)
                .setPersisted(true)
                .build()
            runCatching { scheduler.schedule(info) }
        }

        fun cancelWatchdog(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            runCatching {
                scheduler.cancel(JOB_ID_PERIODIC_WATCHDOG)
                scheduler.cancel(JOB_ID_IMMEDIATE_RECOVERY)
            }
        }
    }
}
