package com.example.vpn

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import com.example.NetFvpApp
import com.example.data.local.PreferencesRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Dedicated Zero-Google Daily Cloud Threat Database Sync JobService.
 * Requires network connectivity so Android schedules it cleanly when online once per 24 hours.
 */
class AvCloudUpdateJobService : JobService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeJob: kotlinx.coroutines.Job? = null

    override fun onStartJob(params: JobParameters?): Boolean {
        activeJob?.cancel()
        activeJob = scope.launch {
            try {
                val app = applicationContext as? NetFvpApp ?: return@launch
                val prefsRepo = app.preferencesRepository
                val prefs = prefsRepo.getSnapshot()
                if (!prefs.avCloudAutoUpdateDaily) return@launch

                val syncRes = CloudThreatUpdater.syncDailyThreatFeed(
                    context = applicationContext,
                    blocklistDao = app.database.dnsBlocklistDao()
                )
                prefsRepo.update {
                    it.copy(
                        lastAvCloudSyncMs = syncRes.syncedAtMs,
                        avCloudSignatureCount = syncRes.totalCloudSignatures
                    )
                }
                if (syncRes.success) {
                    FirewallRuntimeHub.reloadVpnRules(applicationContext)
                }
            } catch (_: Throwable) {
                // Keep JobScheduler stable even on transient socket errors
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
        private const val JOB_ID = 7743
        private const val DAILY_INTERVAL_MS = 24L * 60L * 60L * 1000L

        fun scheduleOrCancel(context: Context, enabled: Boolean) {
            val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
            if (!enabled) {
                scheduler.cancel(JOB_ID)
                return
            }
            val component = ComponentName(context, AvCloudUpdateJobService::class.java)
            val jobInfo = JobInfo.Builder(JOB_ID, component)
                .setPeriodic(DAILY_INTERVAL_MS)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPersisted(true)
                .build()
            runCatching { scheduler.schedule(jobInfo) }
        }
    }
}
