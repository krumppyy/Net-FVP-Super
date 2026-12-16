package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FolderOff
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.Widgets
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.model.AppStorageUsageInfo
import com.example.data.model.CleanerCategory
import com.example.data.model.DeviceHealthSnapshot
import com.example.data.model.FirewallPreferences
import com.example.data.model.SafeCleanerFile
import com.example.ui.components.TacticalSwitchRow
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle

/**
 * Intelligent Storage (SSD) & Memory (RAM) Auto-Scan Cleaner with:
 * - Real live RAM + Total SSD gauges & 0-100% Health Score
 * - Auto-scan on open + scheduled daily JobScheduler health check + manual Deep Scan
 * - One-Click Android Home Screen Widget pin button
 * - Explicit Manual Tick-Box Checklist BEFORE cleaning (user ticks every item/file manually!)
 */
@Composable
fun IntelligentCleanerSubScreen(
    prefs: FirewallPreferences,
    hasUsageAccess: Boolean,
    appStorageUsage: List<AppStorageUsageInfo>,
    deviceHealth: DeviceHealthSnapshot,
    files: List<SafeCleanerFile>,
    isScanning: Boolean,
    onUpdatePrefs: ((FirewallPreferences) -> FirewallPreferences) -> Unit,
    onRunIntelligentAutoScan: (Boolean) -> Unit,
    onSetDailyAutoCheck: (Boolean) -> Unit,
    onRequestPinWidget: () -> Unit,
    onPickFolder: () -> Unit,
    onPickPresetFolder: (String) -> Unit,
    onRemoveFolder: (String) -> Unit,
    onOpenUsageAccess: () -> Unit,
    onOpenAppStorageInfo: (String) -> Unit,
    onPerformSelectedManualClean: (
        cleanOwnCache: Boolean,
        wipeClipboard: Boolean,
        refreshRam: Boolean,
        selectedFiles: List<SafeCleanerFile>
    ) -> Unit
) {
    val tactical = LocalTacticalColors.current

    // Auto-scan RAM + SSD + granted folders automatically upon entering Cleaner
    LaunchedEffect(Unit) {
        onRunIntelligentAutoScan(false)
    }

    // Explicit Manual Tick-Box Checklist State (user controls every tick before cleaning!)
    var tickOwnCache by remember { mutableStateOf(true) }
    var tickClipboard by remember { mutableStateOf(true) }
    var tickRamRelief by remember { mutableStateOf(true) }

    var selectedCategory by remember { mutableStateOf<CleanerCategory?>(null) }
    var manuallyCheckedUris by remember { mutableStateOf<Set<String>>(emptySet()) }
    var showConfirmCleanDialog by remember { mutableStateOf(false) }

    // Prune stale URIs whenever the scanned file list changes
    LaunchedEffect(files) {
        val validUris = files.mapTo(HashSet()) { it.uriString }
        manuallyCheckedUris = manuallyCheckedUris.filterTo(HashSet()) { it in validUris }
    }

    val safeWhatsappFiles = remember(files) {
        files.filter { it.category == CleanerCategory.WHATSAPP && !it.isProtectedRecentOrDoc }
    }
    val safeSocialFiles = remember(files) {
        files.filter { it.category == CleanerCategory.SOCIAL_MEDIA && !it.isProtectedRecentOrDoc }
    }
    // Always preserve at least 1 original copy per SHA-256 duplicate group!
    val safeDuplicateFiles = remember(files) {
        selectRedundantDuplicateCopies(files)
    }
    val safeDownloadLargeFiles = remember(files) {
        files.filter {
            (it.category == CleanerCategory.DOWNLOADS_TEMP || it.category == CleanerCategory.LARGE_FILES) &&
                !it.isProtectedRecentOrDoc
        }
    }
    val safeThumbnailFiles = remember(files) {
        files.filter { it.category == CleanerCategory.THUMBNAILS_TEMP && !it.isProtectedRecentOrDoc }
    }
    val safeEmptyFolders = remember(files) {
        files.filter { it.category == CleanerCategory.EMPTY_FOLDERS }
    }

    val tickWhatsAppJunk = safeWhatsappFiles.isNotEmpty() &&
        safeWhatsappFiles.all { it.uriString in manuallyCheckedUris }
    val tickSocialJunk = safeSocialFiles.isNotEmpty() &&
        safeSocialFiles.all { it.uriString in manuallyCheckedUris }
    val tickDuplicates = safeDuplicateFiles.isNotEmpty() &&
        safeDuplicateFiles.all { it.uriString in manuallyCheckedUris }
    val tickDownloadsLarge = safeDownloadLargeFiles.isNotEmpty() &&
        safeDownloadLargeFiles.all { it.uriString in manuallyCheckedUris }
    val tickThumbnails = safeThumbnailFiles.isNotEmpty() &&
        safeThumbnailFiles.all { it.uriString in manuallyCheckedUris }
    val tickEmptyDirs = safeEmptyFolders.isNotEmpty() &&
        safeEmptyFolders.all { it.uriString in manuallyCheckedUris }

    val toggleCategoryBucket: (List<SafeCleanerFile>, Boolean) -> Unit = { bucket, checked ->
        val uris = bucket.mapTo(HashSet()) { it.uriString }
        manuallyCheckedUris = if (checked) manuallyCheckedUris + uris else manuallyCheckedUris - uris
    }

    val filteredFiles = remember(files, selectedCategory) {
        if (selectedCategory == null) files else files.filter { it.category == selectedCategory }
    }

    val effectiveSelectedFiles = remember(files, manuallyCheckedUris) {
        files.filter { it.uriString in manuallyCheckedUris }
    }

    val totalTickedCount = (if (tickOwnCache) 1 else 0) +
        (if (tickClipboard) 1 else 0) +
        (if (tickRamRelief) 1 else 0) +
        effectiveSelectedFiles.size
    val totalEstimatedCleanBytes = (if (tickOwnCache) deviceHealth.storage.appOwnCacheBytes else 0L) +
        effectiveSelectedFiles.sumOf { it.sizeBytes }

    val healthScore = deviceHealth.healthScore
    val healthTint = when {
        healthScore >= 80 -> tactical.safe
        healthScore >= 55 -> tactical.warning
        else -> tactical.threat
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("intelligent_cleaner_subscreen"),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // 1. Live RAM (Memory) + Total Storage (SSD) + Health Score Telemetry Hero
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.2.dp, healthTint.copy(alpha = 0.55f))
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.AutoAwesome, null, tint = healthTint, modifier = Modifier.size(24.dp))
                        Spacer(Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Intelligent SSD & RAM Scanner", style = MaterialTheme.typography.titleMedium)
                            Text(
                                text = if (isScanning) "Auto-scanning storage, RAM & duplicates..."
                                else "Real device telemetry · Zero broad permissions",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = healthTint.copy(alpha = 0.16f),
                            border = BorderStroke(1.dp, healthTint.copy(alpha = 0.6f))
                        ) {
                            Column(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                                horizontalAlignment = Alignment.CenterHorizontally
                            ) {
                                Text(
                                    "$healthScore%",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.ExtraBold,
                                    color = healthTint
                                )
                                Text("Health", style = MaterialTheme.typography.labelSmall, color = healthTint)
                            }
                        }
                    }

                    // Live Memory (RAM) Gauge
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Memory, null, tint = tactical.cyanAccent, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(5.dp))
                            Text("Live Memory (RAM)", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                            Spacer(Modifier.weight(1f))
                            Text(
                                text = "${formatBytes(deviceHealth.ram.usedRamBytes)} / ${formatBytes(deviceHealth.ram.totalRamBytes)} (${deviceHealth.ram.usedPercent}%)",
                                style = MonoTelemetryStyle,
                                color = if (deviceHealth.ram.isLowMemory) tactical.threat else tactical.cyanAccent
                            )
                        }
                        LinearProgressIndicator(
                            progress = { deviceHealth.ram.usedFraction },
                            color = if (deviceHealth.ram.usedPercent >= 85) tactical.threat else tactical.cyanAccent,
                            modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp))
                        )
                        Text(
                            text = "Free RAM: ${formatBytes(deviceHealth.ram.availableRamBytes)} · App footprint: ${formatBytes(deviceHealth.ram.appPssBytes)}",
                            style = MonoTelemetryStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }

                    // Live Total Storage (SSD) Gauge
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Storage, null, tint = tactical.safe, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(5.dp))
                            Text("Total Storage (Internal SSD)", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                            Spacer(Modifier.weight(1f))
                            Text(
                                text = "${formatBytes(deviceHealth.storage.usedBytes)} / ${formatBytes(deviceHealth.storage.totalBytes)} (${deviceHealth.storageUsedPercent}%)",
                                style = MonoTelemetryStyle,
                                color = if (deviceHealth.storageUsedPercent >= 88) tactical.threat else tactical.safe
                            )
                        }
                        LinearProgressIndicator(
                            progress = { deviceHealth.storage.usedFraction },
                            color = if (deviceHealth.storageUsedPercent >= 88) tactical.threat else tactical.safe,
                            modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp))
                        )
                        Text(
                            text = "Free SSD: ${formatBytes(deviceHealth.storage.freeBytes)} · App cache: ${formatBytes(deviceHealth.storage.appOwnCacheBytes)}",
                            style = MonoTelemetryStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }

                    // Action Row: Deep Scan Now + Pin 1-Click Cleaner Widget to Home Screen
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilledTonalButton(
                            onClick = { onRunIntelligentAutoScan(true) },
                            enabled = !isScanning,
                            modifier = Modifier.weight(1f).height(44.dp).testTag("cleaner_deep_scan_btn")
                        ) {
                            if (isScanning) {
                                CircularProgressIndicator(Modifier.size(15.dp), strokeWidth = 2.dp)
                            } else {
                                Icon(Icons.Filled.Refresh, null, Modifier.size(16.dp))
                            }
                            Spacer(Modifier.width(5.dp))
                            Text("Deep Scan", style = MaterialTheme.typography.labelMedium)
                        }
                        OutlinedButton(
                            onClick = onRequestPinWidget,
                            modifier = Modifier.weight(1f).height(44.dp).testTag("cleaner_pin_widget_btn")
                        ) {
                            Icon(Icons.Filled.Widgets, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(5.dp))
                            Text("Pin Home Widget", style = MaterialTheme.typography.labelMedium)
                        }
                    }
                }
            }
        }

        // 2. Manual Tick Checklist BEFORE Cleaning (Full User Control!)
        item {
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f))
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.CleaningServices, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Manual Pre-Clean Checklist (Tick What You Want)", style = MaterialTheme.typography.titleSmall)
                            Text(
                                "Nothing is cleaned until you tick items below and tap Clean Selected.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    Spacer(Modifier.height(4.dp))

                    ManualCleanTickRow(
                        title = "App Own Cache & Temp Buffers",
                        subtitle = "Safe temporary files inside Net FVP Super",
                        badge = formatBytes(deviceHealth.storage.appOwnCacheBytes),
                        checked = tickOwnCache,
                        onCheckedChange = { tickOwnCache = it }
                    )
                    ManualCleanTickRow(
                        title = "Sensitive Clipboard Privacy Wipe",
                        subtitle = "Clears copied passwords, OTPs, and private links",
                        badge = "Privacy",
                        checked = tickClipboard,
                        onCheckedChange = { tickClipboard = it }
                    )
                    ManualCleanTickRow(
                        title = "Safe Memory (RAM) Relief & Heap GC",
                        subtitle = "Reclaims idle app heap & refreshes live RAM telemetry",
                        badge = "RAM ${deviceHealth.ram.usedPercent}%",
                        checked = tickRamRelief,
                        onCheckedChange = { tickRamRelief = it }
                    )

                    HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

                    ManualCleanTickRow(
                        title = "WhatsApp Old Media Junk (>7 days)",
                        subtitle = if (safeWhatsappFiles.isEmpty()) "Grant WhatsApp folder below to inspect"
                        else "${safeWhatsappFiles.size} non-protected files · Recent/docs excluded",
                        badge = formatBytes(safeWhatsappFiles.sumOf { it.sizeBytes }),
                        checked = tickWhatsAppJunk,
                        enabled = safeWhatsappFiles.isNotEmpty(),
                        onCheckedChange = { toggleCategoryBucket(safeWhatsappFiles, it) }
                    )
                    ManualCleanTickRow(
                        title = "Social Media & Telegram Old Media",
                        subtitle = if (safeSocialFiles.isEmpty()) "Grant Telegram/Instagram folder below to inspect"
                        else "${safeSocialFiles.size} non-protected files",
                        badge = formatBytes(safeSocialFiles.sumOf { it.sizeBytes }),
                        checked = tickSocialJunk,
                        enabled = safeSocialFiles.isNotEmpty(),
                        onCheckedChange = { toggleCategoryBucket(safeSocialFiles, it) }
                    )
                    ManualCleanTickRow(
                        title = "Exact SHA-256 Duplicate Copies",
                        subtitle = if (safeDuplicateFiles.isEmpty()) "0 verified extra duplicates found"
                        else "${safeDuplicateFiles.size} extra copies (1 original kept per group)",
                        badge = formatBytes(safeDuplicateFiles.sumOf { it.sizeBytes }),
                        checked = tickDuplicates,
                        enabled = safeDuplicateFiles.isNotEmpty(),
                        onCheckedChange = { toggleCategoryBucket(safeDuplicateFiles, it) }
                    )
                    ManualCleanTickRow(
                        title = "Old Downloads, APKs & Large Files (>10 MB)",
                        subtitle = if (safeDownloadLargeFiles.isEmpty()) "Grant Downloads folder below to inspect"
                        else "${safeDownloadLargeFiles.size} non-protected files",
                        badge = formatBytes(safeDownloadLargeFiles.sumOf { it.sizeBytes }),
                        checked = tickDownloadsLarge,
                        enabled = safeDownloadLargeFiles.isNotEmpty(),
                        onCheckedChange = { toggleCategoryBucket(safeDownloadLargeFiles, it) }
                    )
                    ManualCleanTickRow(
                        title = "Hidden Thumbnails, .Statuses & .tmp Junk",
                        subtitle = if (safeThumbnailFiles.isEmpty()) "0 hidden thumbnail or temp junk files found"
                        else "${safeThumbnailFiles.size} non-protected thumbnail/temp files",
                        badge = formatBytes(safeThumbnailFiles.sumOf { it.sizeBytes }),
                        checked = tickThumbnails,
                        enabled = safeThumbnailFiles.isNotEmpty(),
                        onCheckedChange = { toggleCategoryBucket(safeThumbnailFiles, it) }
                    )
                    ManualCleanTickRow(
                        title = "Leftover 0-Byte Empty Folders",
                        subtitle = if (safeEmptyFolders.isEmpty()) "0 empty leftover directories found"
                        else "${safeEmptyFolders.size} empty directories in granted folders",
                        badge = "${safeEmptyFolders.size} dirs",
                        checked = tickEmptyDirs,
                        enabled = safeEmptyFolders.isNotEmpty(),
                        onCheckedChange = { toggleCategoryBucket(safeEmptyFolders, it) }
                    )

                    Spacer(Modifier.height(8.dp))

                    Button(
                        onClick = {
                            if (effectiveSelectedFiles.isNotEmpty()) {
                                showConfirmCleanDialog = true
                            } else {
                                onPerformSelectedManualClean(
                                    tickOwnCache,
                                    tickClipboard,
                                    tickRamRelief,
                                    emptyList()
                                )
                            }
                        },
                        enabled = totalTickedCount > 0,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("cleaner_execute_ticked_button")
                    ) {
                        Icon(Icons.Filled.CleaningServices, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (effectiveSelectedFiles.isNotEmpty()) {
                                "Clean $totalTickedCount Ticked Items (${formatBytes(totalEstimatedCleanBytes)})"
                            } else {
                                "Clean $totalTickedCount Ticked Safe Items"
                            },
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }

        // 3. Auto-Scan Schedule & Folder Picker Card
        item {
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, tactical.cardBorder)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("AUTO-SCAN & FOLDER ACCESS (PLAY-COMPLIANT SAF)", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                    TacticalSwitchRow(
                        title = "Intelligent Auto-Scan on Open",
                        subtitle = "Automatically refreshes RAM, SSD & granted folders when opening Cleaner",
                        isRightSelected = prefs.cleanerAutoScanOnOpen,
                        leftLabel = "MANUAL",
                        rightLabel = "AUTO",
                        leftColor = tactical.warning,
                        rightColor = tactical.safe,
                        leftStatusHint = "Manual scan only",
                        rightStatusHint = "Auto-scans on open",
                        onToggle = { v -> onUpdatePrefs { it.copy(cleanerAutoScanOnOpen = v) } }
                    )
                    TacticalSwitchRow(
                        title = "Scheduled Daily Health Check",
                        subtitle = "Zero-dependency Android JobScheduler refreshes widget & RAM/SSD health daily",
                        isRightSelected = prefs.cleanerDailyAutoCheckEnabled,
                        leftLabel = "OFF",
                        rightLabel = "DAILY",
                        leftColor = tactical.warning,
                        rightColor = tactical.safe,
                        leftStatusHint = "Daily background check paused",
                        rightStatusHint = "Daily health check active",
                        onToggle = onSetDailyAutoCheck
                    )

                    Button(
                        onClick = onPickFolder,
                        modifier = Modifier.fillMaxWidth().height(46.dp).testTag("cleaner_pick_folder_btn")
                    ) {
                        Icon(Icons.Filled.CreateNewFolder, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Pick Any Folder Manually (SAF)")
                    }

                    Text(
                        text = "1-Tap Guided Folder Presets (Tap → Press 'Use this folder')",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedButton(
                            onClick = { onPickPresetFolder("Download") },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) { Text("+ Downloads", style = MaterialTheme.typography.labelSmall) }
                        OutlinedButton(
                            onClick = { onPickPresetFolder("Pictures") },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) { Text("+ Pictures", style = MaterialTheme.typography.labelSmall) }
                        OutlinedButton(
                            onClick = { onPickPresetFolder("Android/media/com.whatsapp/WhatsApp/Media") },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) { Text("+ WhatsApp Media", style = MaterialTheme.typography.labelSmall) }
                        OutlinedButton(
                            onClick = { onPickPresetFolder("Pictures/Telegram") },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) { Text("+ Telegram", style = MaterialTheme.typography.labelSmall) }
                    }

                    if (prefs.cleanerTreeUris.isNotEmpty()) {
                        prefs.cleanerTreeUris.forEach { uriStr ->
                            val nice = uriStr.substringAfterLast("%3A").substringAfterLast("/").ifBlank { uriStr }
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = nice,
                                        style = MonoTelemetryStyle,
                                        modifier = Modifier.weight(1f),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    IconButton(onClick = { onRemoveFolder(uriStr) }, modifier = Modifier.size(32.dp)) {
                                        Icon(Icons.Filled.FolderOff, contentDescription = "Revoke folder", modifier = Modifier.size(18.dp))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3b. Per-App Cache & Storage Inspector (StorageStatsManager via Usage Access)
        item {
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, tactical.cardBorder)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "PER-APP CACHE & STORAGE INSPECTOR",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                    if (!hasUsageAccess) {
                        Text(
                            text = "Grant Usage Access to measure exact app cache & data usage across every installed app (Android 8+ StorageStatsManager).",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        FilledTonalButton(
                            onClick = onOpenUsageAccess,
                            modifier = Modifier.fillMaxWidth().testTag("cleaner_grant_usage_btn")
                        ) {
                            Text("Grant Usage Access for App Cache Stats")
                        }
                    } else if (appStorageUsage.isEmpty()) {
                        Text(
                            text = "Tap Deep Scan above to query top cache-consuming apps.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        appStorageUsage.take(10).forEach { app ->
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = app.appName,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = "Cache ${formatBytes(app.cacheBytes)} · Data ${formatBytes(app.dataBytes)} · Total ${formatBytes(app.totalBytes)}",
                                            style = MonoTelemetryStyle,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    OutlinedButton(
                                        onClick = { onOpenAppStorageInfo(app.packageName) },
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                                    ) {
                                        Text("App Info", style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. Individual Per-File Inspection & Manual Tick Checkboxes
        if (files.isNotEmpty()) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "INDIVIDUAL FILE INSPECTOR (${files.size} FILES · TICK ANY FILE MANUALLY)",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilterChip(
                            selected = selectedCategory == null,
                            onClick = { selectedCategory = null },
                            label = { Text("All (${files.size})", style = MaterialTheme.typography.labelSmall) }
                        )
                        CleanerCategory.entries.forEach { cat ->
                            val cnt = files.count { it.category == cat }
                            if (cnt > 0) {
                                FilterChip(
                                    selected = selectedCategory == cat,
                                    onClick = { selectedCategory = cat },
                                    label = { Text("${cat.displayName} ($cnt)", style = MaterialTheme.typography.labelSmall) }
                                )
                            }
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedButton(
                            onClick = {
                                val nonDuplicates = filteredFiles.filterNot {
                                    it.isProtectedRecentOrDoc || it.category == CleanerCategory.DUPLICATES
                                }
                                val safeExtras = selectRedundantDuplicateCopies(filteredFiles)
                                manuallyCheckedUris = manuallyCheckedUris +
                                    (nonDuplicates + safeExtras).mapTo(HashSet()) { it.uriString }
                            },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) { Text("Tick Safe Old Files", style = MaterialTheme.typography.labelSmall) }
                        OutlinedButton(
                            onClick = {
                                manuallyCheckedUris = emptySet()
                            },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) { Text("Untick Files", style = MaterialTheme.typography.labelSmall) }
                    }
                }
            }

            items(filteredFiles, key = { it.uriString }) { file ->
                val isTicked = file.uriString in manuallyCheckedUris
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(
                        0.9.dp,
                        when {
                            isTicked -> tactical.threat.copy(alpha = 0.65f)
                            file.isProtectedRecentOrDoc -> tactical.warning.copy(alpha = 0.45f)
                            else -> tactical.cardBorder
                        }
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .clickable {
                            manuallyCheckedUris = if (file.uriString in manuallyCheckedUris) {
                                manuallyCheckedUris - file.uriString
                            } else {
                                manuallyCheckedUris + file.uriString
                            }
                        }
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(
                            checked = isTicked,
                            onCheckedChange = { c ->
                                manuallyCheckedUris = if (c) {
                                    manuallyCheckedUris + file.uriString
                                } else {
                                    manuallyCheckedUris - file.uriString
                                }
                            }
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = file.name,
                                    style = MaterialTheme.typography.titleSmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                Spacer(Modifier.width(5.dp))
                                TagBadge(file.category.displayName, MaterialTheme.colorScheme.primary)
                            }
                            Text(
                                text = "${formatBytes(file.sizeBytes)} · ${file.relativePath}",
                                style = MonoTelemetryStyle,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (file.isProtectedRecentOrDoc) {
                                Text(
                                    text = "Protected: Recent (<7d) or Document — double-check before deleting",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = tactical.warning
                                )
                            }
                        }
                    }
                }
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }

    if (showConfirmCleanDialog) {
        AlertDialog(
            onDismissRequest = { showConfirmCleanDialog = false },
            icon = { Icon(Icons.Filled.Delete, null, tint = tactical.threat) },
            title = { Text("Confirm Cleaning Ticked Items") },
            text = {
                Text(
                    "You manually ticked ${effectiveSelectedFiles.size} file(s) (${formatBytes(effectiveSelectedFiles.sumOf { it.sizeBytes })})" +
                        (if (tickOwnCache || tickClipboard || tickRamRelief) " plus your selected cache/clipboard/RAM actions." else ".") +
                        "\n\nDeleted files cannot be undone. Proceed?"
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showConfirmCleanDialog = false
                        onPerformSelectedManualClean(
                            tickOwnCache,
                            tickClipboard,
                            tickRamRelief,
                            effectiveSelectedFiles
                        )
                        manuallyCheckedUris = emptySet()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = tactical.threat)
                ) { Text("Clean Ticked Items") }
            },
            dismissButton = {
                TextButton(onClick = { showConfirmCleanDialog = false }) { Text("Cancel") }
            }
        )
    }
}

/**
 * Selects only redundant extra copies from SHA-256 duplicate groups, always preserving
 * at least 1 original copy (preferring the oldest file or shortest path) untouched.
 */
internal fun selectRedundantDuplicateCopies(files: List<SafeCleanerFile>): List<SafeCleanerFile> {
    val duplicates = files.filter { it.category == CleanerCategory.DUPLICATES }
    if (duplicates.isEmpty()) return emptyList()
    return duplicates
        .groupBy { it.duplicateGroupHash.ifBlank { it.uriString } }
        .values
        .flatMap { group ->
            if (group.size <= 1) {
                emptyList()
            } else {
                group
                    .sortedWith(
                        compareBy<SafeCleanerFile> { it.lastModifiedMs }
                            .thenBy { it.relativePath.length }
                            .thenBy { it.uriString }
                    )
                    .drop(1)
                    .filterNot { it.isProtectedRecentOrDoc }
            }
        }
}

@Composable
private fun ManualCleanTickRow(
    title: String,
    subtitle: String,
    badge: String,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit
) {
    val alpha = if (enabled) 1f else 0.5f
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .clickable(enabled = enabled) { onCheckedChange(!checked) }
            .padding(vertical = 4.dp, horizontal = 2.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Checkbox(
            checked = checked && enabled,
            enabled = enabled,
            onCheckedChange = onCheckedChange
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = alpha),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = alpha),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Spacer(Modifier.width(6.dp))
        TagBadge(
            text = badge,
            color = if (checked && enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
