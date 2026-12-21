package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.ReportProblem
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.draw.clip
import com.example.data.model.SecurityRiskWarning
import com.example.data.model.SetupFlawCategory
import com.example.data.model.SetupFlawItem
import com.example.data.model.SetupFlawSeverity
import com.example.data.model.TotalAuditReport
import com.example.ui.components.SelfIntegrityAndOverlayCard
import com.example.ui.components.UnbiasedAuditScorecardSection
import com.example.ui.components.WifiSecurityGuardCard
import com.example.ui.theme.LocalTacticalColors
import com.example.vpn.SelfIntegrityReport
import com.example.vpn.SetupAuditEngine
import com.example.vpn.WifiSecurityReport

/**
 * Intelligent Setup Flaws Analyzer & Rectification Menu.
 * Explains real flaws in the user's current firewall, VPN privacy, livestream, Isolation Box,
 * permission, and anti-kill setup with 1-tap safe fixes or direct Android Settings deep-links.
 */
@Composable
fun SetupAdvisorSubScreen(
    flaws: List<SetupFlawItem>,
    onRefresh: () -> Unit,
    onApplyFix: (SetupFlawItem) -> Unit,
    onApplyAllSafeFixes: () -> Unit,
    totalAuditReport: TotalAuditReport? = null,
    securityWarnings: List<SecurityRiskWarning> = emptyList(),
    onFixWarning: (SecurityRiskWarning) -> Unit = {},
    selfIntegrityReport: SelfIntegrityReport? = null,
    onRefreshSelfIntegrity: () -> Unit = {},
    onCopyApkFingerprint: (String) -> Unit = {},
    onBlockOverlayApp: (String) -> Unit = {},
    onOpenOverlaySettings: (String) -> Unit = {},
    wifiSecurityReport: WifiSecurityReport? = null,
    onRefreshWifiSecurity: () -> Unit = {},
    onAutoHardenWifi: () -> Unit = {}
) {
    val tactical = LocalTacticalColors.current
    var selectedSeverity by remember { mutableStateOf<SetupFlawSeverity?>(null) }
    var selectedCategory by remember { mutableStateOf<SetupFlawCategory?>(null) }

    val criticalCount = remember(flaws) { flaws.count { it.severity == SetupFlawSeverity.CRITICAL } }
    val warningCount = remember(flaws) { flaws.count { it.severity == SetupFlawSeverity.WARNING } }
    val tipCount = remember(flaws) { flaws.count { it.severity == SetupFlawSeverity.TIP } }
    val autoFixCount = remember(flaws) { flaws.count { it.isAutoFixable } }
    val scoreInfo = remember(flaws) { SetupAuditEngine.computeSecurityScore(flaws) }

    val filtered = remember(flaws, selectedSeverity, selectedCategory) {
        flaws.filter { item ->
            (selectedSeverity == null || item.severity == selectedSeverity) &&
                (selectedCategory == null || item.category == selectedCategory)
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("setup_advisor_subscreen"),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Unbiased Total Security Audit Scorecard (compared honestly to similar Android apps)
        if (totalAuditReport != null) {
            item {
                UnbiasedAuditScorecardSection(report = totalAuditReport)
            }
        }

        // Wi-Fi Version & Encryption Vulnerability Guard
        if (wifiSecurityReport != null) {
            item {
                WifiSecurityGuardCard(
                    report = wifiSecurityReport,
                    onRefresh = onRefreshWifiSecurity,
                    onAutoHarden = onAutoHardenWifi
                )
            }
        }

        // App Self-Integrity & Defensive Overlay/Screen-Lock Hijack Scanner
        if (selfIntegrityReport != null) {
            item {
                SelfIntegrityAndOverlayCard(
                    report = selfIntegrityReport,
                    onRefresh = onRefreshSelfIntegrity,
                    onCopyFingerprint = onCopyApkFingerprint,
                    onBlockOverlayApp = onBlockOverlayApp,
                    onOpenOverlaySettings = onOpenOverlaySettings
                )
            }
        }

        // Active Intelligent Background Guard Warnings (from turned-off switches)
        if (securityWarnings.isNotEmpty()) {
            item {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, tactical.cardBorder),
                    modifier = Modifier.fillMaxWidth().testTag("advisor_active_warnings_card")
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "Weakened Protections (${securityWarnings.size})",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = tactical.warning
                        )
                        securityWarnings.forEach { warning ->
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                                border = BorderStroke(1.dp, tactical.cardBorder),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(10.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp)
                                ) {
                                    Text(
                                        text = "${warning.severity.label} · ${warning.title}",
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    Text(
                                        text = "Risk: ${warning.whatCouldGoWrong}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Text(
                                        text = "Do this: ${warning.whatToDo}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.End
                                    ) {
                                        Button(
                                            onClick = { onFixWarning(warning) },
                                            colors = ButtonDefaults.buttonColors(containerColor = tactical.safe),
                                            modifier = Modifier.height(48.dp).testTag("advisor_guard_fix_${warning.id}")
                                        ) {
                                            Text("Fix Now (Turn On)")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Summary Card
        item {
            val accent = when {
                criticalCount > 0 -> tactical.threat
                warningCount > 0 -> tactical.warning
                else -> tactical.safe
            }
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, accent.copy(alpha = 0.55f))
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = when {
                                criticalCount > 0 -> Icons.Filled.ReportProblem
                                warningCount > 0 -> Icons.Filled.Warning
                                else -> Icons.Filled.CheckCircle
                            },
                            contentDescription = "Setup health status",
                            tint = accent,
                            modifier = Modifier.size(28.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Setup Advisor · Score ${scoreInfo.score}/100 (${scoreInfo.gradeLabel})", style = MaterialTheme.typography.titleMedium)
                            Text(
                                text = if (flaws.isEmpty()) {
                                    "Your current firewall, Zero-Log, leak, and anti-kill setup looks clean."
                                } else {
                                    "${flaws.size} item(s) found · $autoFixCount can be fixed in 1 tap right here."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    LinearProgressIndicator(
                        progress = { scoreInfo.score / 100f },
                        color = accent,
                        trackColor = MaterialTheme.colorScheme.surfaceVariant,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(8.dp)
                            .clip(RoundedCornerShape(4.dp))
                            .testTag("advisor_security_score_bar")
                    )

                    Text(
                        text = scoreInfo.nonRootCeilingNote,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        AdvisorCountTile(
                            label = "Critical",
                            count = criticalCount,
                            color = tactical.threat,
                            modifier = Modifier.weight(1f)
                        )
                        AdvisorCountTile(
                            label = "Warning",
                            count = warningCount,
                            color = tactical.warning,
                            modifier = Modifier.weight(1f)
                        )
                        AdvisorCountTile(
                            label = "Tip",
                            count = tipCount,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.weight(1f)
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = onRefresh,
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("advisor_rescan_button")
                        ) {
                            Icon(Icons.Filled.Refresh, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Re-Scan Setup")
                        }
                        Button(
                            onClick = onApplyAllSafeFixes,
                            enabled = autoFixCount > 0,
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                            modifier = Modifier
                                .weight(1.25f)
                                .height(48.dp)
                                .testTag("advisor_apply_all_fixes_button")
                        ) {
                            Icon(Icons.Filled.AutoFixHigh, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Apply Safe Fixes ($autoFixCount)")
                        }
                    }
                }
            }
        }

        // Severity & Category Filter Strips
        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    FilterChip(
                        selected = selectedSeverity == null,
                        onClick = { selectedSeverity = null },
                        label = { Text("All (${flaws.size})", style = MaterialTheme.typography.labelSmall) }
                    )
                    SetupFlawSeverity.entries.forEach { sev ->
                        val cnt = flaws.count { it.severity == sev }
                        FilterChip(
                            selected = selectedSeverity == sev,
                            onClick = { selectedSeverity = if (selectedSeverity == sev) null else sev },
                            label = { Text("${sev.label} ($cnt)", style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    FilterChip(
                        selected = selectedCategory == null,
                        onClick = { selectedCategory = null },
                        label = { Text("All Areas", style = MaterialTheme.typography.labelSmall) }
                    )
                    SetupFlawCategory.entries.forEach { cat ->
                        val cnt = flaws.count { it.category == cat }
                        if (cnt > 0) {
                            FilterChip(
                                selected = selectedCategory == cat,
                                onClick = { selectedCategory = if (selectedCategory == cat) null else cat },
                                label = { Text("${cat.label} ($cnt)", style = MaterialTheme.typography.labelSmall) }
                            )
                        }
                    }
                }
            }
        }

        if (filtered.isEmpty()) {
            item {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = tactical.safe.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, tactical.safe.copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(Icons.Filled.CheckCircle, null, tint = tactical.safe, modifier = Modifier.size(36.dp))
                        Text(
                            text = if (flaws.isEmpty()) "No setup flaws detected" else "No flaws match current filter",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = if (flaws.isEmpty()) {
                                "Tap Re-Scan Setup anytime after changing apps, DNS, or Android settings."
                            } else {
                                "Clear the severity or area filter to inspect remaining recommendations."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        } else {
            items(filtered, key = { it.id }) { flaw ->
                SetupFlawCard(flaw = flaw, onApplyFix = { onApplyFix(flaw) })
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun AdvisorCountTile(
    label: String,
    count: Int,
    color: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = color.copy(alpha = 0.12f),
        border = BorderStroke(0.8.dp, color.copy(alpha = 0.4f)),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(vertical = 8.dp, horizontal = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(count.toString(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = color)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun SetupFlawCard(
    flaw: SetupFlawItem,
    onApplyFix: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val accent = when (flaw.severity) {
        SetupFlawSeverity.CRITICAL -> tactical.threat
        SetupFlawSeverity.WARNING -> tactical.warning
        SetupFlawSeverity.TIP -> MaterialTheme.colorScheme.primary
    }
    val icon = when (flaw.severity) {
        SetupFlawSeverity.CRITICAL -> Icons.Filled.ReportProblem
        SetupFlawSeverity.WARNING -> Icons.Filled.Warning
        SetupFlawSeverity.TIP -> Icons.Filled.Info
    }

    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("advisor_flaw_${flaw.id}")
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, contentDescription = flaw.severity.label, tint = accent, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    text = flaw.title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f)
                )
                TagBadge(flaw.category.label, accent)
            }
            Text(
                text = flaw.explanation,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "How to fix: ${flaw.howToFix}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(10.dp)
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                TagBadge(
                    text = if (flaw.isAutoFixable) "1-Tap Fix" else "Guided Step",
                    color = if (flaw.isAutoFixable) tactical.safe else MaterialTheme.colorScheme.secondary
                )
                Button(
                    onClick = onApplyFix,
                    colors = ButtonDefaults.buttonColors(containerColor = accent),
                    modifier = Modifier
                        .height(48.dp)
                        .testTag("advisor_fix_${flaw.id}")
                ) {
                    Text(flaw.fixLabel, style = MaterialTheme.typography.labelMedium)
                }
            }
        }
    }
}
