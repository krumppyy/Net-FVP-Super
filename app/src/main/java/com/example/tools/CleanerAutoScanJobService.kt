package com.example.tools

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import com.example.data.local.PreferencesRepository
import com.example.widget.NetFvpCleanerWidgetProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Zero-dependency daily intelligent storage (SSD) & memory (RAM) health-check job
 * using native Android JobScheduler. Refreshes the home screen cleaner widget and
 * records the last scan timestamp without deleting user files automatically.
 */
class CleanerAutoScanJobService : JobService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeJob: kotlinx.coroutines.Job? = null

    override fun onStartJob(params: JobParameters?): Boolean {
        activeJob?.cancel()
        activeJob = scope.launch {
            try {
                val app = applicationContext as? com.example.NetFvpApp
                val prefsRepo = app?.preferencesRepository ?: PreferencesRepository(applicationContext)
                val prefs = prefsRepo.getSnapshot()
                if (prefs.cleanerDailyAutoCheckEnabled) {
                    val scanned = SafeStorageCleanerEngine.scanGrantedTrees(
                        applicationContext,
                        prefs.cleanerTreeUris
                    )
                    val snapshot = SafeStorageCleanerEngine.buildHealthSnapshot(
                        applicationContext,
                        scanned,
                        autoCompleted = true
                    )
                    prefsRepo.update { it.copy(lastCleanerScanMs = snapshot.lastScannedAtMs) }
                    NetFvpCleanerWidgetProvider.refreshAllWidgetsSync(applicationContext)
                }
            } catch (_: Throwable) {
                // Swallow non-fatal background scan errors so job finishes cleanly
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
        private const val JOB_ID = 7742
        private const val DAILY_INTERVAL_MS = 24L * 60L * 60L * 1000L

        fun scheduleOrCancel(context: Context, enabled: Boolean) {
            val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
            if (!enabled) {
                scheduler.cancel(JOB_ID)
                return
            }
            val component = ComponentName(context, CleanerAutoScanJobService::class.java)
            val jobInfo = JobInfo.Builder(JOB_ID, component)
                .setPeriodic(DAILY_INTERVAL_MS)
                .setPersisted(true)
                .setRequiresBatteryNotLow(true)
                .build()
            runCatching { scheduler.schedule(jobInfo) }
        }
    }
}
