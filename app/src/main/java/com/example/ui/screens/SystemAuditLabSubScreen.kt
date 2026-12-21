package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import com.example.tools.AuditDepthMode
import com.example.tools.AuditLabFinding
import com.example.tools.AuditLabFixType
import com.example.tools.AuditLabSeverity
import com.example.tools.SystemAuditLabReport
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle

/**
 * Separate menu: System Audit Lab.
 * Calm, zero-glow, defensive APK/Storage/Root diagnostic lab with 3 depths:
 * Auto-Intelligent, Pro, and Expert. Zero Google/Firebase SDK dependencies.
 */
@Composable
fun SystemAuditLabSubScreen(
    report: SystemAuditLabReport,
    isScanning: Boolean,
    onRunFullScan: () -> Unit,
    onAutoFixSafeIssues: () -> Unit,
    onRecheckRoot: () -> Unit,
    onFindingAction: (AuditLabFinding) -> Unit,
    onCopySanitizedReport: (String) -> Unit,
    onCopySnippet: (String, String) -> Unit,
    onOpenCleanerFolders: () -> Unit,
    onOpenTutorialGuide: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    var depthMode by remember { mutableStateOf(AuditDepthMode.AUTO_INTELLIGENT) }

    val autoFixableCount = remember(report.findings) { report.findings.count { it.isAutoSafeFixable } }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("system_audit_lab_screen"),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // 1. Header + 3-Depth Mode Switcher (Auto-Intelligent / Pro / Expert)
        item {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, tactical.cardBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.BugReport, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
                        Spacer(Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("System Audit Lab", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            Text(
                                text = "Read-only APK, Storage & Root diagnostics · 0 Google SDKs",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (report.scannedAtMs > 0L) {
                            Text(
                                text = "${report.overallScore}/100",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = when {
                                    report.overallScore >= 85 -> tactical.safe
                                    report.overallScore >= 65 -> tactical.warning
                                    else -> tactical.threat
                                }
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        AuditDepthMode.entries.forEach { mode ->
                            FilterChip(
                                selected = depthMode == mode,
                                onClick = { depthMode = mode },
                                label = {
                                    Text(
                                        text = when (mode) {
                                            AuditDepthMode.AUTO_INTELLIGENT -> "Auto"
                                            AuditDepthMode.PRO -> "Pro"
                                            AuditDepthMode.EXPERT -> "Expert"
                                        },
                                        style = MaterialTheme.typography.labelMedium,
                                        maxLines = 1
                                    )
                                },
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("audit_lab_mode_${mode.name.lowercase()}")
                            )
                        }
                    }

                    Text(
                        text = "${depthMode.label}: ${depthMode.shortHint}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onRunFullScan,
                            enabled = !isScanning,
                            modifier = Modifier
                                .weight(1f)
                                .heightIn(min = 48.dp)
                                .testTag("audit_lab_run_scan_button")
                        ) {
                            if (isScanning) {
                                CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                                Spacer(Modifier.width(6.dp))
                                Text("Scanning...")
                            } else {
                                Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Run Full Audit")
                            }
                        }
                        if (depthMode == AuditDepthMode.AUTO_INTELLIGENT && autoFixableCount > 0) {
                            Button(
                                onClick = onAutoFixSafeIssues,
                                colors = ButtonDefaults.buttonColors(containerColor = tactical.safe, contentColor = Color.White),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("audit_lab_auto_fix_button")
                            ) {
                                Text("Auto-Fix ($autoFixableCount)")
                            }
                        } else {
                            OutlinedButton(
                                onClick = { onCopySanitizedReport(report.sanitizedExportMarkdown) },
                                enabled = report.sanitizedExportMarkdown.isNotBlank(),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("audit_lab_copy_report_button")
                            ) {
                                Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Copy Report", maxLines = 1)
                            }
                        }
                    }

                    // Honest summary counters
                    if (report.scannedAtMs > 0L) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            AuditCountPill("Apps", report.totalAppsAudited.toString(), MaterialTheme.colorScheme.primary, Modifier.weight(1f))
                            AuditCountPill("Debug", report.debuggableAppsCount.toString(), if (report.debuggableAppsCount > 0) tactical.threat else tactical.safe, Modifier.weight(1f))
                            AuditCountPill("HTTP", report.cleartextAppsCount.toString(), if (report.cleartextAppsCount > 0) tactical.warning else tactical.safe, Modifier.weight(1f))
                            AuditCountPill("Files", report.storageArtifactsCount.toString(), if (report.storageArtifactsCount > 0) tactical.warning else tactical.safe, Modifier.weight(1f))
                        }
                    }
                }
            }
        }

        // 2. Root Checker & Automatic Permission Adapter
        item {
            val root = report.rootReport
            val badgeColor = if (root.isRooted) tactical.warning else tactical.safe
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, tactical.cardBorder),
                modifier = Modifier.fillMaxWidth().testTag("audit_lab_root_checker_card")
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.Security, contentDescription = null, tint = badgeColor, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Root Checker · ${root.modeLabel}", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, color = badgeColor)
                            Text(root.summary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        OutlinedButton(
                            onClick = onRecheckRoot,
                            modifier = Modifier.heightIn(min = 48.dp).testTag("audit_lab_recheck_root_button")
                        ) {
                            Text("Check")
                        }
                    }

                    if (root.checks.isNotEmpty() && depthMode != AuditDepthMode.AUTO_INTELLIGENT) {
                        HorizontalDivider(color = tactical.cardBorder)
                        root.checks.forEach { chk ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = if (chk.detected) Icons.Filled.Warning else Icons.Filled.CheckCircle,
                                    contentDescription = if (chk.detected) "Detected" else "Clear",
                                    tint = if (chk.detected) tactical.warning else tactical.safe,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(chk.label, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Medium)
                                    Text(chk.detail, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }

                    if (root.adaptedBehaviors.isNotEmpty()) {
                        HorizontalDivider(color = tactical.cardBorder)
                        Text("Permissions & Engine Adapted Automatically:", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                        root.adaptedBehaviors.forEach { line ->
                            Text("• $line", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }

        // 3. Storage Scope Card (honest Android Scoped Storage guidance)
        item {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, tactical.cardBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Filled.FolderOpen, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Shared Storage Scope (${report.storageFoldersScanned} folder(s))",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Scans loose APKs, .env/.pem/.jks keys, .dex/.so binaries & huge logs inside folders you grant. Android protects private /data/data.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    OutlinedButton(
                        onClick = onOpenCleanerFolders,
                        modifier = Modifier.heightIn(min = 48.dp).testTag("audit_lab_open_folders_button")
                    ) {
                        Text("Folders")
                    }
                }
            }
        }

        // 4. Findings adapted cleanly for Auto / Pro / Expert
        if (report.scannedAtMs > 0L) {
            if (report.findings.isEmpty()) {
                item {
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = tactical.safe.copy(alpha = 0.12f),
                        border = BorderStroke(1.dp, tactical.cardBorder),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(modifier = Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = tactical.safe, modifier = Modifier.size(24.dp))
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = "Clean read-only scan: no debuggable user apps, cleartext exposures, or risky shared-storage files found.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }
            } else {
                items(report.findings, key = { it.id }) { finding ->
                    AuditLabFindingCard(
                        finding = finding,
                        depthMode = depthMode,
                        onAction = { onFindingAction(finding) },
                        onCopySnippet = { onCopySnippet(finding.title, finding.expertSnippet) }
                    )
                }
            }
        }

        // 5. Unbiased Competitor Comparison + Honest OS Limits
        if (report.competitors.isNotEmpty()) {
            item {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, tactical.cardBorder),
                    modifier = Modifier.fillMaxWidth().testTag("audit_lab_competitor_card")
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Unbiased Tool Comparison (0–100)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        }
                        report.competitors.forEach { comp ->
                            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                    Text(comp.name, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Medium)
                                    Text("~${comp.estimatedScore}/100", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                                }
                                LinearProgressIndicator(
                                    progress = { comp.estimatedScore / 100f },
                                    color = MaterialTheme.colorScheme.primary,
                                    trackColor = MaterialTheme.colorScheme.surfaceVariant,
                                    modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(4.dp))
                                )
                                Text("+ ${comp.strength}", style = MaterialTheme.typography.labelSmall, color = tactical.safe)
                                Text("- ${comp.gap}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        HorizontalDivider(color = tactical.cardBorder)
                        Text("Honest Limits & Zero-Google Policy", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold)
                        report.osLimits.forEach { lim ->
                            Text("• $lim", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        OutlinedButton(
                            onClick = onOpenTutorialGuide,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                        ) {
                            Text("Read Full Guide in Tutor (Chapter 15)")
                        }
                    }
                }
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun AuditCountPill(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    val tactical = LocalTacticalColors.current
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(vertical = 8.dp, horizontal = 4.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(value, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, color = accent)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
        }
    }
}

@Composable
private fun AuditLabFindingCard(
    finding: AuditLabFinding,
    depthMode: AuditDepthMode,
    onAction: () -> Unit,
    onCopySnippet: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val sevColor = when (finding.severity) {
        AuditLabSeverity.CRITICAL, AuditLabSeverity.HIGH -> tactical.threat
        AuditLabSeverity.MEDIUM -> tactical.warning
        AuditLabSeverity.LOW -> MaterialTheme.colorScheme.primary
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = Modifier.fillMaxWidth().testTag("audit_lab_finding_${finding.id}")
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "${finding.severity.label} · ${finding.category.label}",
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = sevColor
                )
            }
            Text(
                text = finding.title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )

            when (depthMode) {
                AuditDepthMode.AUTO_INTELLIGENT -> {
                    Text(
                        text = finding.autoSummary,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                AuditDepthMode.PRO -> {
                    Text(
                        text = finding.proDetail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    finding.packageName?.let {
                        Text(it, style = MonoTelemetryStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    finding.filePath?.let {
                        Text(it, style = MonoTelemetryStyle, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                AuditDepthMode.EXPERT -> {
                    Text(
                        text = finding.proDetail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                        border = BorderStroke(1.dp, tactical.cardBorder),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = finding.expertSnippet,
                            style = MonoTelemetryStyle,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (depthMode == AuditDepthMode.EXPERT) {
                    OutlinedButton(
                        onClick = onCopySnippet,
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                    ) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Copy Fix", maxLines = 1)
                    }
                }
                Button(
                    onClick = onAction,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (finding.fixType == AuditLabFixType.BLOCK_NET && !finding.isNetworkBlocked) tactical.threat else MaterialTheme.colorScheme.primary,
                        contentColor = Color.White
                    ),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                ) {
                    Text(finding.fixLabel, maxLines = 1)
                }
            }
        }
    }
}
