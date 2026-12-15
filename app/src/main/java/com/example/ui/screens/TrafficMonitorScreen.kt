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
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Timeline
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.ConnectionLogEntity
import com.example.data.model.EndpointAction
import com.example.data.model.HostResolutionReport
import com.example.data.model.PacketDecision
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class TrafficFilter(val label: String) {
    ALL("All"),
    BLOCKED("Blocked"),
    ISOLATED("Isolated"),
    TRACKERS("Ads & Trackers"),
    NEARBY("Nearby/LAN"),
    IPV4("IPv4"),
    IPV6("IPv6"),
    ALLOWED("Allowed")
}

@Composable
fun TrafficMonitorScreen(
    logs: List<ConnectionLogEntity>,
    isVpnRunning: Boolean,
    hostResolutionReports: Map<String, HostResolutionReport>,
    onExportPcap: () -> Unit,
    onExportJson: () -> Unit,
    onClearLogs: () -> Unit,
    onBlockDomainGlobally: (String) -> Unit,
    onAddAppEndpointRule: (String, String, Int, EndpointAction) -> Unit,
    onReResolveConnection: (String, String) -> Unit,
    onCopiedNotice: (String) -> Unit
) {
    var search by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(TrafficFilter.ALL) }
    var inspectingLog by remember { mutableStateOf<ConnectionLogEntity?>(null) }
    val clipboard = LocalClipboardManager.current
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    val filtered = remember(logs, search, filter) {
        logs.filter { log ->
            val matchQuery = search.isBlank() ||
                log.appName.contains(search, ignoreCase = true) ||
                log.resolvedDomain.contains(search, ignoreCase = true) ||
                log.reverseResolvedHost.contains(search, ignoreCase = true) ||
                log.destIp.contains(search, ignoreCase = true) ||
                log.protocol.contains(search, ignoreCase = true)
            val isIpv6 = log.destIp.contains(":")
            val matchFilter = when (filter) {
                TrafficFilter.ALL -> true
                TrafficFilter.BLOCKED -> log.decision != PacketDecision.ALLOWED.name
                TrafficFilter.ISOLATED -> log.decision == PacketDecision.ISOLATION_BLOCKED.name
                TrafficFilter.IPV4 -> !isIpv6
                TrafficFilter.IPV6 -> isIpv6
                TrafficFilter.TRACKERS -> log.decision == PacketDecision.BG_TRACKER_BLOCKED.name ||
                    log.decision == PacketDecision.FG_TRACKER_BLOCKED.name ||
                    log.decision == PacketDecision.AD_BLOCKED.name ||
                    log.decision == PacketDecision.SINKHOLED.name
                TrafficFilter.NEARBY -> log.decision == PacketDecision.NEARBY_BLOCKED.name
                TrafficFilter.ALLOWED -> log.decision == PacketDecision.ALLOWED.name
            }
            matchQuery && matchFilter
        }
    }

    val blockedCount = remember(logs) { logs.count { it.decision != PacketDecision.ALLOWED.name } }
    val isolatedCount = remember(logs) { logs.count { it.decision == PacketDecision.ISOLATION_BLOCKED.name } }
    val allowedCount = remember(logs) { logs.count { it.decision == PacketDecision.ALLOWED.name } }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .testTag("traffic_monitor_screen")
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                placeholder = { Text("Filter app, domain, IP, TCP/DNS...") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = "Search traffic") },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.weight(1f)
            )
            Spacer(Modifier.width(6.dp))
            IconButton(
                onClick = onClearLogs,
                modifier = Modifier.testTag("traffic_clear_button")
            ) {
                Icon(Icons.Filled.DeleteSweep, contentDescription = "Clear traffic logs")
            }
        }

        // Export Toolbar + Filter Chips
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilledTonalButton(
                onClick = onExportPcap,
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                modifier = Modifier
                    .weight(1f)
                    .testTag("export_pcap_button")
            ) {
                Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Export .PCAP", style = MaterialTheme.typography.labelLarge)
            }
            OutlinedButton(
                onClick = onExportJson,
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                modifier = Modifier
                    .weight(1f)
                    .testTag("export_json_logs_button")
            ) {
                Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Export .JSON", style = MaterialTheme.typography.labelLarge)
            }
        }

        Spacer(Modifier.height(8.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            TrafficFilter.entries.forEach { tab ->
                FilterChip(
                    selected = filter == tab,
                    onClick = { filter = tab },
                    label = { Text(tab.label, style = MaterialTheme.typography.labelLarge) }
                )
            }
        }

        if (logs.isNotEmpty()) {
            val tacticalSummary = LocalTacticalColors.current
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                TagBadge("Blocked: $blockedCount", tacticalSummary.threat)
                if (isolatedCount > 0) {
                    TagBadge("Isolated: $isolatedCount", tacticalSummary.cyanAccent)
                }
                TagBadge("Allowed: $allowedCount", tacticalSummary.safe)
            }
        }

        if (filtered.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(32.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                Icon(
                    imageVector = Icons.Filled.Timeline,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary.copy(alpha = 0.6f),
                    modifier = Modifier.size(56.dp)
                )
                Spacer(Modifier.height(14.dp))
                Text(
                    text = if (isVpnRunning) "Listening for Live Connections" else "Shield Paused · No Live Packets",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = if (isVpnRunning) {
                        "Open any app or website to inspect live DNS queries, SNI domains, Nearby probes, and foreground/background tracker decisions here."
                    } else {
                        "Arm Net FVP Super on the Dashboard to inspect real-time connections and capture Wireshark-compatible PCAP logs."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(filtered, key = { it.id }) { log ->
                    TrafficLogCard(
                        log = log,
                        timeText = timeFormatter.format(Date(log.timestampMs)),
                        onClick = { inspectingLog = log }
                    )
                }
                item { Spacer(Modifier.height(16.dp)) }
            }
        }
    }

    val activeLog = inspectingLog
    if (activeLog != null) {
        val targetHost = activeLog.resolvedDomain.ifBlank {
            activeLog.reverseResolvedHost.ifBlank { activeLog.destIp }
        }
        val isIpv6 = activeLog.destIp.contains(":")
        val reportKey = activeLog.resolvedDomain.ifBlank { activeLog.destIp }
        val resolutionReport = hostResolutionReports[reportKey] ?: hostResolutionReports[activeLog.destIp]
        val tactical = LocalTacticalColors.current

        AlertDialog(
            onDismissRequest = { inspectingLog = null },
            title = { Text("Packet & Endpoint Inspector") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("App: ${activeLog.appName} (${activeLog.packageName})", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "Stack: ${if (isIpv6) "IPv6" else "IPv4"} · State: ${activeLog.executionState} · ${activeLog.transportLabel}",
                        style = MonoTelemetryStyle
                    )
                    Text("Flow: ${activeLog.protocol} ${activeLog.sourceIp} -> ${activeLog.destIp}:${activeLog.destPort}", style = MonoTelemetryStyle)
                    if (activeLog.resolvedDomain.isNotBlank()) {
                        val srcLabel = activeLog.resolutionSource.ifBlank { "DNS/SNI" }
                        Text(
                            "Solved ($srcLabel): ${activeLog.resolvedDomain}",
                            style = MonoTelemetryStyle,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    if (activeLog.reverseResolvedHost.isNotBlank()) {
                        Text(
                            "Reverse PTR (rDNS): ${activeLog.reverseResolvedHost}",
                            style = MonoTelemetryStyle,
                            color = MaterialTheme.colorScheme.secondary
                        )
                    }
                    if (resolutionReport != null) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(8.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(
                                    "LIVE RE-RESOLVE (${resolutionReport.latencyMs}ms)",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = tactical.safe
                                )
                                if (resolutionReport.resolvedIpv4s.isNotEmpty()) {
                                    Text(
                                        "IPv4 A: ${resolutionReport.resolvedIpv4s.joinToString(", ")}",
                                        style = MonoTelemetryStyle
                                    )
                                }
                                if (resolutionReport.resolvedIpv6s.isNotEmpty()) {
                                    Text(
                                        "IPv6 AAAA: ${resolutionReport.resolvedIpv6s.joinToString(", ")}",
                                        style = MonoTelemetryStyle
                                    )
                                }
                                if (resolutionReport.reversePtrHost.isNotBlank()) {
                                    Text(
                                        "PTR: ${resolutionReport.reversePtrHost}",
                                        style = MonoTelemetryStyle
                                    )
                                }
                            }
                        }
                    }
                    Text("Decision: ${activeLog.decision}", style = MaterialTheme.typography.labelLarge)
                    Text("Reason: ${activeLog.reason}", style = MaterialTheme.typography.bodySmall)

                    Spacer(Modifier.height(6.dp))
                    FilledTonalButton(
                        onClick = { onReResolveConnection(activeLog.resolvedDomain, activeLog.destIp) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Re-Resolve IPv4 / IPv6 & PTR")
                    }
                    Button(
                        onClick = {
                            onAddAppEndpointRule(activeLog.packageName, targetHost, 0, EndpointAction.BLOCK)
                            inspectingLog = null
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Filled.Block, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Lock Connection for ${activeLog.appName}")
                    }
                    FilledTonalButton(
                        onClick = {
                            onAddAppEndpointRule(
                                activeLog.packageName,
                                targetHost,
                                0,
                                EndpointAction.BLOCK_BACKGROUND_ONLY
                            )
                            inspectingLog = null
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Lock in Background Only")
                    }
                    if (activeLog.resolvedDomain.isNotBlank()) {
                        OutlinedButton(
                            onClick = {
                                onBlockDomainGlobally(activeLog.resolvedDomain)
                                inspectingLog = null
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Sinkhole Domain Globally")
                        }
                    }
                    OutlinedButton(
                        onClick = {
                            clipboard.setText(AnnotatedString(targetHost))
                            onCopiedNotice("Copied $targetHost")
                            inspectingLog = null
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Copy Host / IP")
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { inspectingLog = null }) { Text("Close") }
            }
        )
    }
}

@Composable
private fun TrafficLogCard(
    log: ConnectionLogEntity,
    timeText: String,
    onClick: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val decisionEnum = runCatching { PacketDecision.valueOf(log.decision) }.getOrDefault(PacketDecision.ALLOWED)
    val badgeColor = when (decisionEnum) {
        PacketDecision.ALLOWED -> tactical.safe
        PacketDecision.ISOLATION_BLOCKED -> tactical.cyanAccent
        PacketDecision.BG_TRACKER_BLOCKED, PacketDecision.FG_TRACKER_BLOCKED, PacketDecision.AD_BLOCKED -> tactical.trackerAccent
        PacketDecision.NEARBY_BLOCKED -> tactical.nearbyAccent
        PacketDecision.RATE_LIMITED, PacketDecision.PORT_HARDENING_BLOCKED, PacketDecision.SCHEDULE_LOCKED -> tactical.warning
        else -> tactical.threat
    }
    val isIpv6 = log.destIp.contains(":")
    val destination = log.resolvedDomain.ifBlank { "${log.destIp}:${log.destPort}" }
    val stateWord = when (log.executionState) {
        "BACKGROUND" -> "in the background"
        "SCREEN_OFF" -> "while screen was off"
        else -> "on screen"
    }
    val plainEnglishSummary = when (decisionEnum) {
        PacketDecision.ALLOWED -> "${log.appName} connected to $destination $stateWord."
        PacketDecision.ISOLATION_BLOCKED -> "Isolation Box sealed ${log.appName}'s attempt to reach $destination $stateWord."
        PacketDecision.AD_BLOCKED -> "Blocked ad server $destination inside ${log.appName}."
        PacketDecision.BG_TRACKER_BLOCKED, PacketDecision.FG_TRACKER_BLOCKED ->
            "Stopped tracker $destination from ${log.appName} $stateWord."
        PacketDecision.NEARBY_BLOCKED -> "Blocked local network/nearby scan from ${log.appName}."
        else -> "Blocked ${log.appName} from contacting $destination $stateWord."
    }

    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .clickable(onClick = onClick)
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Text(
                        text = log.appName,
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    Spacer(Modifier.width(5.dp))
                    TagBadge(
                        text = if (isIpv6) "IPv6" else "IPv4",
                        color = if (isIpv6) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.secondary
                    )
                    Spacer(Modifier.width(5.dp))
                    TagBadge(
                        text = when (log.executionState) {
                            "BACKGROUND" -> "BG"
                            "SCREEN_OFF" -> "OFF"
                            else -> "FG"
                        },
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                Spacer(Modifier.width(8.dp))
                TagBadge(text = decisionEnum.label, color = badgeColor)
            }

            // Plain-English First summary for effortless novice comprehension
            Text(
                text = plainEnglishSummary,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )

            Text(
                text = buildString {
                    append(log.protocol)
                    if (log.resolutionSource.isNotBlank()) append(" [").append(log.resolutionSource).append("]")
                    append(" · ").append(destination)
                    if (log.resolvedDomain.isNotBlank()) append(" (${log.destIp}:${log.destPort})")
                },
                style = MonoTelemetryStyle,
                color = MaterialTheme.colorScheme.primary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )

            if (log.reverseResolvedHost.isNotBlank() &&
                !log.reverseResolvedHost.equals(log.resolvedDomain, ignoreCase = true)
            ) {
                Text(
                    text = "rDNS PTR: ${log.reverseResolvedHost}",
                    style = MonoTelemetryStyle,
                    color = MaterialTheme.colorScheme.secondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "${log.transportLabel} · ${log.reason}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = timeText,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
