package com.example.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.widget.RemoteViews
import android.widget.Toast
import com.example.MainActivity
import com.example.R
import com.example.isolation.IsolationBoxRuntime
import com.example.tools.SafeStorageCleanerEngine
import com.example.vpn.FirewallRuntimeHub
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Locale

/**
 * Native Android One-Click Cleaner & Live RAM / SSD Health Home Screen Widget.
 * 100% zero Google dependencies; uses pure Android AppWidgetProvider + RemoteViews.
 */
class NetFvpCleanerWidgetProvider : AppWidgetProvider() {

    companion object {
        const val ACTION_ONE_CLICK_CLEAN = "com.example.widget.ACTION_ONE_CLICK_CLEAN"
        const val ACTION_REFRESH_WIDGET = "com.example.widget.ACTION_REFRESH_WIDGET"

        private val widgetScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        fun refreshAllWidgets(context: Context) {
            val appCtx = context.applicationContext
            widgetScope.launch {
                withTimeoutOrNull(8_000L) {
                    refreshAllWidgetsSync(appCtx)
                }
            }
        }

        internal fun refreshAllWidgetsSync(context: Context) {
            runCatching {
                val appWidgetManager = AppWidgetManager.getInstance(context)
                val component = ComponentName(context, NetFvpCleanerWidgetProvider::class.java)
                val ids = appWidgetManager.getAppWidgetIds(component)
                if (ids.isEmpty()) return
                ids.forEach { widgetId ->
                    updateSingleWidget(context, appWidgetManager, widgetId, statusNote = null)
                }
            }
        }

        fun requestPinWidget(context: Context): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return false
            val manager = AppWidgetManager.getInstance(context)
            if (!manager.isRequestPinAppWidgetSupported) return false
            val provider = ComponentName(context, NetFvpCleanerWidgetProvider::class.java)
            return runCatching {
                manager.requestPinAppWidget(provider, null, null)
            }.getOrDefault(false)
        }

        internal fun updateSingleWidget(
            context: Context,
            appWidgetManager: AppWidgetManager,
            appWidgetId: Int,
            statusNote: String?
        ) {
            val snapshot = SafeStorageCleanerEngine.buildHealthSnapshot(context)
            val ramPct = snapshot.ram.usedPercent
            val freeStorageGb = snapshot.storage.freeBytes / (1024.0 * 1024.0 * 1024.0)
            val freeRamGb = snapshot.ram.availableRamBytes / (1024.0 * 1024.0 * 1024.0)
            val shieldOn = FirewallRuntimeHub.isVpnRunning.value
            val isoOn = IsolationBoxRuntime.state.value.isRunning

            val views = RemoteViews(context.packageName, R.layout.widget_cleaner)
            views.setTextViewText(R.id.widget_health_score, "${snapshot.healthScore}%")
            views.setTextViewText(
                R.id.widget_ram_text,
                String.format(Locale.US, "RAM %d%% (%.1fG free)", ramPct, freeRamGb)
            )
            views.setTextViewText(
                R.id.widget_ssd_text,
                String.format(Locale.US, "SSD %.1fG free", freeStorageGb)
            )
            val statusSummary = statusNote ?: buildString {
                append(if (shieldOn) "Shield ARMED" else "Shield Paused")
                if (isoOn) append(" · Isolation ON")
            }
            views.setTextViewText(R.id.widget_status_line, statusSummary)
            views.setProgressBar(R.id.widget_ram_progress, 100, ramPct, false)
            views.setProgressBar(R.id.widget_ssd_progress, 100, snapshot.storageUsedPercent, false)

            // 1-Click Clean broadcast button
            val cleanIntent = Intent(context, NetFvpCleanerWidgetProvider::class.java).apply {
                action = ACTION_ONE_CLICK_CLEAN
            }
            val cleanPending = PendingIntent.getBroadcast(
                context,
                5101,
                cleanIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            views.setOnClickPendingIntent(R.id.widget_btn_clean, cleanPending)

            // Open Cleaner / App button
            val openCleanerIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra("open_route", "tools_cleaner")
            }
            val openPending = PendingIntent.getActivity(
                context,
                5102,
                openCleanerIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            views.setOnClickPendingIntent(R.id.widget_root, openPending)
            views.setOnClickPendingIntent(R.id.widget_btn_scan, openPending)

            appWidgetManager.updateAppWidget(appWidgetId, views)
        }
    }

    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray
    ) {
        val pendingResult = goAsync()
        val appCtx = context.applicationContext
        val idsCopy = appWidgetIds.copyOf()
        widgetScope.launch {
            try {
                withTimeoutOrNull(8_000L) {
                    idsCopy.forEach { widgetId ->
                        updateSingleWidget(appCtx, appWidgetManager, widgetId, statusNote = null)
                    }
                }
            } finally {
                pendingResult.finish()
            }
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        when (intent.action) {
            ACTION_REFRESH_WIDGET -> {
                val pendingResult = goAsync()
                val appCtx = context.applicationContext
                widgetScope.launch {
                    try {
                        withTimeoutOrNull(8_000L) {
                            refreshAllWidgetsSync(appCtx)
                        }
                    } finally {
                        pendingResult.finish()
                    }
                }
            }
            ACTION_ONE_CLICK_CLEAN -> {
                val pendingResult = goAsync()
                val appCtx = context.applicationContext
                widgetScope.launch {
                    try {
                        withTimeoutOrNull(8_000L) {
                            val (freedBytes, _) = SafeStorageCleanerEngine.performOneClickSafeRelief(appCtx)
                            val kb = (freedBytes / 1024L).coerceAtLeast(0L)
                            val note = if (kb > 1024L) {
                                String.format(Locale.US, "Cleaned %.1f MB + Clip wiped", kb / 1024.0)
                            } else {
                                "Cleaned ${kb} KB + Clip & RAM refreshed"
                            }
                            val manager = AppWidgetManager.getInstance(appCtx)
                            val ids = manager.getAppWidgetIds(
                                ComponentName(appCtx, NetFvpCleanerWidgetProvider::class.java)
                            )
                            ids.forEach { id -> updateSingleWidget(appCtx, manager, id, statusNote = note) }
                            withContext(Dispatchers.Main) {
                                Toast.makeText(appCtx, "Net FVP Super: $note", Toast.LENGTH_SHORT).show()
                            }
                        }
                    } finally {
                        pendingResult.finish()
                    }
                }
            }
        }
    }
}
