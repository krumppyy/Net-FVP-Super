package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.AppRuleEntity
import com.example.ui.screens.AppIconBadge
import com.example.ui.screens.TagBadge
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle

private enum class LockdownFilter(val label: String) {
    ALL("All Apps"),
    WHITELISTED("Allowed in Lockdown"),
    LOCKED("Blocked in Lockdown")
}

/**
 * Dedicated NetGuard-style Lockdown Mode Whitelist Manager.
 * Lets the user quickly add or remove any user/system app from Lockdown Mode
 * and engage/disengage the global Kill-Switch in one place.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LockdownWhitelistSheet(
    isLockdownActive: Boolean,
    rules: List<AppRuleEntity>,
    onToggleLockdownMode: () -> Unit,
    onSetLockdownBypass: (String, Boolean) -> Unit,
    onSetLockdownFgBg: (String, Boolean, Boolean) -> Unit,
    onClearAllLockdownWhitelist: () -> Unit,
    onDismiss: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val tactical = LocalTacticalColors.current
    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(LockdownFilter.ALL) }

    val whitelistedCount = remember(rules) { rules.count { it.bypassLockdown } }
    val filtered = remember(rules, query, filter) {
        rules.filter { rule ->
            val matchQuery = query.isBlank() ||
                rule.appName.contains(query, ignoreCase = true) ||
                rule.packageName.contains(query, ignoreCase = true)
            val matchFilter = when (filter) {
                LockdownFilter.ALL -> true
                LockdownFilter.WHITELISTED -> rule.bypassLockdown
                LockdownFilter.LOCKED -> !rule.bypassLockdown
            }
            matchQuery && matchFilter
        }.sortedWith(compareByDescending<AppRuleEntity> { it.bypassLockdown }.thenBy { it.appName.lowercase() })
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp, vertical = 6.dp)
                .testTag("lockdown_whitelist_sheet"),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Filled.Lock,
                    contentDescription = null,
                    tint = tactical.threat,
                    modifier = Modifier.size(22.dp)
                )
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Zero-Compromise Lockdown Manager",
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "$whitelistedCount allowed (separate FG/BG) · Malware/Ads/DNS shields always active",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            // Master Lockdown Switch Banner
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = if (isLockdownActive) tactical.threat.copy(alpha = 0.16f)
                else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                border = BorderStroke(
                    1.dp,
                    if (isLockdownActive) tactical.threat.copy(alpha = 0.6f) else tactical.cardBorder
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (isLockdownActive) "LOCKDOWN ACTIVE (ALL BLOCKED)" else "Lockdown Kill-Switch (OPEN / OFF)",
                            style = MaterialTheme.typography.labelLarge,
                            color = if (isLockdownActive) tactical.threat else MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = if (isLockdownActive) "Blocking every app except OPEN FG/BG rules below"
                            else "Normal rules active · Click LOCKED to engage kill-switch",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    DualStatePillToggle(
                        isRightSelected = isLockdownActive,
                        leftLabel = "OPEN",
                        rightLabel = "LOCKED",
                        leftColor = tactical.warning,
                        rightColor = tactical.threat,
                        leftIcon = Icons.Filled.LockOpen,
                        rightIcon = Icons.Filled.Lock,
                        hoverActionText = if (isLockdownActive) "Lockdown is ACTIVE — Click to open normal traffic" else "Lockdown is OFF — Click to lock all apps",
                        modifier = Modifier.testTag("lockdown_sheet_master_switch"),
                        onToggle = { onToggleLockdownMode() }
                    )
                }
            }

            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Search apps for Lockdown FG/BG access...") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = "Search lockdown apps") },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                LockdownFilter.entries.forEach { tab ->
                    FilterChip(
                        selected = filter == tab,
                        onClick = { filter = tab },
                        label = { Text(tab.label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }

            if (whitelistedCount > 0) {
                OutlinedButton(
                    onClick = onClearAllLockdownWhitelist,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Lock All Apps (Clear $whitelistedCount Whitelist Exceptions)")
                }
            }

            HorizontalDivider(color = tactical.cardBorder)

            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 240.dp, max = 420.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(filtered, key = { it.packageName }) { rule ->
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = if (rule.bypassLockdown) tactical.safe.copy(alpha = 0.10f)
                        else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f),
                        border = BorderStroke(
                            1.dp,
                            if (rule.bypassLockdown) tactical.safe.copy(alpha = 0.45f) else tactical.cardBorder
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                AppIconBadge(packageName = rule.packageName, isSystem = rule.isSystemApp, sizeDp = 34)
                                Spacer(Modifier.width(10.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Text(
                                            text = rule.appName,
                                            style = MaterialTheme.typography.titleSmall,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f, fill = false)
                                        )
                                        if (rule.isSystemApp) {
                                            Spacer(Modifier.width(6.dp))
                                            TagBadge("SYS", MaterialTheme.colorScheme.tertiary)
                                        }
                                    }
                                    Text(
                                        text = if (rule.bypassLockdown) "Whitelisted · Configure FG / BG below"
                                        else "BLOCKED in Lockdown (Default)",
                                        style = MonoTelemetryStyle,
                                        color = if (rule.bypassLockdown) tactical.safe else tactical.threat,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Spacer(Modifier.width(8.dp))
                                DualStatePillToggle(
                                    isRightSelected = !rule.bypassLockdown,
                                    leftLabel = "OPEN",
                                    rightLabel = "BLOCKED",
                                    leftColor = tactical.safe,
                                    rightColor = tactical.threat,
                                    leftIcon = Icons.Filled.LockOpen,
                                    rightIcon = Icons.Filled.Lock,
                                    hoverActionText = if (rule.bypassLockdown) "${rule.appName} is OPEN in Lockdown — Click to block" else "${rule.appName} is BLOCKED in Lockdown — Click to allow",
                                    onToggle = { blockedInLockdown -> onSetLockdownBypass(rule.packageName, !blockedInLockdown) }
                                )
                            }
                            if (rule.bypassLockdown) {
                                Spacer(Modifier.height(7.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    TacticalChannelChip(
                                        label = "LD Foreground",
                                        allowed = rule.lockdownAllowForeground
                                    ) {
                                        onSetLockdownFgBg(rule.packageName, !rule.lockdownAllowForeground, rule.lockdownAllowBackground)
                                    }
                                    TacticalChannelChip(
                                        label = "LD Background",
                                        allowed = rule.lockdownAllowBackground
                                    ) {
                                        onSetLockdownFgBg(rule.packageName, rule.lockdownAllowForeground, !rule.lockdownAllowBackground)
                                    }
                                }
                            }
                        }
                    }
                }
                item { Spacer(Modifier.height(20.dp)) }
            }
        }
    }
}
