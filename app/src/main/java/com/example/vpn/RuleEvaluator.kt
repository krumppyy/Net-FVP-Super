package com.example.vpn

import com.example.data.local.AppRuleEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.ActiveTransport
import com.example.data.model.AppExecutionState
import com.example.data.model.BlocklistCategory
import com.example.data.model.CellularGen
import com.example.data.model.EndpointAction
import com.example.data.model.FirewallPosture
import com.example.data.model.FirewallPreferences
import com.example.data.model.PacketDecision
import com.example.data.model.SimSlot
import java.util.Calendar
import java.util.concurrent.ConcurrentHashMap

data class EvaluationResult(
    val decision: PacketDecision,
    val reason: String,
    val executionState: AppExecutionState,
    val triggerInteractiveAlert: Boolean = false,
    val threatCategory: String? = null
)

class RuleEvaluator {

    private data class RateWindow(
        var windowStartMs: Long = System.currentTimeMillis(),
        var packetCount: Int = 0,
        val recentPorts: MutableSet<Int> = mutableSetOf(),
        var quarantineUntilMs: Long = 0L
    )

    private val rateTrackers = ConcurrentHashMap<Int, RateWindow>()

    fun isNightScheduleActive(prefs: FirewallPreferences, hourOfDay: Int = currentHour()): Boolean {
        if (!prefs.nightScheduleEnabled) return false
        val start = prefs.nightStartHour.coerceIn(0, 23)
        val end = prefs.nightEndHour.coerceIn(0, 23)
        return if (start <= end) {
            hourOfDay in start until end
        } else {
            hourOfDay >= start || hourOfDay < end
        }
    }

    fun evaluateAppBlockedForCurrentNetwork(
        rule: AppRuleEntity,
        prefs: FirewallPreferences,
        net: ActiveNetworkState,
        hourOfDay: Int = currentHour()
    ): Pair<Boolean, String> {
        // 1. Lockdown Kill-Switch (overrides even Apply Rules OFF unless explicitly whitelisted)
        if (prefs.isLockdownMode && !rule.bypassLockdown) {
            return true to "Lockdown Kill-Switch active"
        }

        // 2. NetGuard-style "Apply rules and conditions" master toggle
        if (!rule.applyRules) {
            return false to "Apply Rules OFF (bypassing firewall)"
        }

        // 3. Scheduled Night Lockdown (blocks background & screen-off unless whitelisted)
        val execState = resolveExecutionState(rule.packageName, net)
        if (isNightScheduleActive(prefs, hourOfDay) &&
            !rule.bypassLockdown &&
            execState != AppExecutionState.FOREGROUND
        ) {
            return true to "Night Schedule Guard (${prefs.nightStartHour}:00-${prefs.nightEndHour}:00)"
        }

        // 4. Posture Zero-Trust for unconfigured apps
        if (prefs.posture == FirewallPosture.ZERO_TRUST && !rule.isCustomConfigured) {
            return true to "Zero-Trust default block"
        }

        // 4. App Execution State (Screen-Off / Background / Foreground)
        if (execState == AppExecutionState.SCREEN_OFF && !rule.allowScreenOff) {
            return true to "Blocked while Screen-Off"
        }
        if (execState == AppExecutionState.BACKGROUND && !rule.allowBackground) {
            return true to "Blocked in Background"
        }
        if (execState == AppExecutionState.FOREGROUND && !rule.allowForeground) {
            return true to "Blocked in Foreground"
        }

        // 5. Transport, Dual-SIM, Roaming & Cellular Generation Matrix
        return when (net.transport) {
            ActiveTransport.WIFI -> {
                if (net.isCaptivePortal && prefs.captivePortalBypass) {
                    false to "Captive portal bypass"
                } else if (!rule.allowWifi) {
                    true to "Blocked on Wi-Fi"
                } else {
                    false to "Allowed on Wi-Fi"
                }
            }

            ActiveTransport.CELLULAR -> {
                if (net.isRoaming && !rule.allowRoaming) {
                    return true to "Blocked on Roaming"
                }
                if (net.simSlot == SimSlot.SIM_1 && !rule.allowSim1) {
                    return true to "Blocked on SIM 1"
                }
                if (net.simSlot == SimSlot.SIM_2 && !rule.allowSim2) {
                    return true to "Blocked on SIM 2 / eSIM"
                }
                when (net.cellularGen) {
                    CellularGen.GEN_2G -> if (!rule.allow2G) return true to "Blocked on 2G"
                    CellularGen.GEN_3G -> if (!rule.allow3G) return true to "Blocked on 3G"
                    CellularGen.GEN_4G -> if (!rule.allow4G) return true to "Blocked on 4G LTE"
                    CellularGen.GEN_5G -> if (!rule.allow5G) return true to "Blocked on 5G NR"
                    CellularGen.UNKNOWN -> {
                        if (!rule.allow2G && !rule.allow3G && !rule.allow4G && !rule.allow5G) {
                            return true to "Blocked on Mobile Data"
                        }
                    }
                }
                false to "Allowed on ${net.badgeLabel}"
            }

            ActiveTransport.ETHERNET, ActiveTransport.OTHER -> {
                if (!rule.allowOtherNetwork) {
                    true to "Blocked on Ethernet / Other Network"
                } else {
                    false to "Allowed on Other Network"
                }
            }

            ActiveTransport.NONE -> false to "Offline"
        }
    }

    fun evaluatePacket(
        uid: Int,
        rule: AppRuleEntity?,
        packet: ParsedPacket,
        prefs: FirewallPreferences,
        net: ActiveNetworkState,
        endpoints: List<EndpointRuleEntity>,
        dnsBlocklist: List<DnsBlocklistEntity>,
        reverseMappedDomain: String = "",
        reversePtrHost: String = "",
        nowMs: Long = System.currentTimeMillis(),
        hourOfDay: Int = currentHour()
    ): EvaluationResult {
        val pkgName = rule?.packageName ?: "uid.$uid"
        val execState = resolveExecutionState(pkgName, net)

        // 1. Lockdown Kill-Switch
        if (prefs.isLockdownMode && rule?.bypassLockdown != true) {
            return EvaluationResult(
                decision = PacketDecision.LOCKDOWN_BLOCKED,
                reason = "Lockdown Kill-Switch active",
                executionState = execState
            )
        }

        // 1b. NetGuard-style Apply Rules OFF -> bypass all firewall conditions
        if (rule != null && !rule.applyRules) {
            return EvaluationResult(
                decision = PacketDecision.ALLOWED,
                reason = "Apply Rules OFF (bypassing firewall)",
                executionState = execState
            )
        }

        // 2. Scheduled Night Lockdown
        if (isNightScheduleActive(prefs, hourOfDay) &&
            rule?.bypassLockdown != true &&
            execState != AppExecutionState.FOREGROUND
        ) {
            return EvaluationResult(
                decision = PacketDecision.SCHEDULE_LOCKED,
                reason = "Night Guard active (${prefs.nightStartHour}:00-${prefs.nightEndHour}:00)",
                executionState = execState
            )
        }

        // 3. DDoS Flood & Port-Scan Intrusion Shield
        if (prefs.ddosProtectionEnabled || prefs.portScanDetectionEnabled) {
            val window = rateTrackers.getOrPut(uid) { RateWindow(windowStartMs = nowMs) }
            synchronized(window) {
                if (nowMs < window.quarantineUntilMs) {
                    return EvaluationResult(
                        decision = PacketDecision.RATE_LIMITED,
                        reason = "Host/UID quarantined for DDoS burst",
                        executionState = execState,
                        threatCategory = "DDOS_QUARANTINE"
                    )
                }
                if (nowMs - window.windowStartMs > 1000L) {
                    window.windowStartMs = nowMs
                    window.packetCount = 0
                    if (window.recentPorts.size > 40) window.recentPorts.clear()
                }
                window.packetCount++
                if (packet.destPort > 0) window.recentPorts.add(packet.destPort)

                if (prefs.ddosProtectionEnabled && window.packetCount > prefs.ddosPpsThreshold) {
                    window.quarantineUntilMs = nowMs + 15_000L
                    return EvaluationResult(
                        decision = PacketDecision.RATE_LIMITED,
                        reason = "DDoS PPS flood detected (${window.packetCount} pkt/s > ${prefs.ddosPpsThreshold})",
                        executionState = execState,
                        threatCategory = "DDOS_FLOOD"
                    )
                }
                if (prefs.portScanDetectionEnabled && window.recentPorts.size >= 18 && packet.isTcpSynOnly) {
                    window.quarantineUntilMs = nowMs + 15_000L
                    return EvaluationResult(
                        decision = PacketDecision.RATE_LIMITED,
                        reason = "Sequential port-scan pattern (${window.recentPorts.size} ports)",
                        executionState = execState,
                        threatCategory = "PORT_SCAN"
                    )
                }
            }
        }

        // 4. Protocol Hardening Guards (Cleartext HTTP, DNS Bypass DoT/53, Dangerous Ports)
        if (prefs.blockPlaintextHttp &&
            packet.protocolNumber == 6 &&
            packet.destPort == 80 &&
            !(net.isCaptivePortal && prefs.captivePortalBypass)
        ) {
            return EvaluationResult(
                decision = PacketDecision.PORT_HARDENING_BLOCKED,
                reason = "Cleartext HTTP (port 80) blocked",
                executionState = execState,
                threatCategory = "PLAINTEXT_HTTP"
            )
        }
        if (prefs.blockDnsBypassPorts && packet.destPort == 853) {
            return EvaluationResult(
                decision = PacketDecision.PORT_HARDENING_BLOCKED,
                reason = "External DoT (port 853) DNS bypass blocked",
                executionState = execState
            )
        }
        if (prefs.blockDangerousPorts && packet.destPort in DANGEROUS_PORTS) {
            return EvaluationResult(
                decision = PacketDecision.PORT_HARDENING_BLOCKED,
                reason = "High-risk port ${packet.destPort} blocked (Telnet/SMB/RDP/RPC)",
                executionState = execState,
                threatCategory = "DANGEROUS_PORT"
            )
        }

        val inspectedDomain = packet.resolvedDomain.ifBlank { reverseMappedDomain }
        val explicitEndpointAllow = endpoints.any { ep ->
            ep.packageName == pkgName &&
                ep.action == EndpointAction.ALLOW.name &&
                (ep.port == 0 || ep.port == packet.destPort) &&
                (PacketInspector.matchesIpOrCidr(packet.destIp, ep.hostOrIp) ||
                    (inspectedDomain.isNotBlank() && (inspectedDomain == ep.hostOrIp || inspectedDomain.endsWith(".${ep.hostOrIp}"))) ||
                    (reversePtrHost.isNotBlank() && (reversePtrHost == ep.hostOrIp || reversePtrHost.endsWith(".${ep.hostOrIp}"))))
        }
        val explicitDnsAllow = dnsBlocklist.any { entry ->
            entry.isEnabled && entry.isAllowException &&
                targetMatches(inspectedDomain.ifBlank { reversePtrHost }, packet.destIp, entry.domain)
        }

        // 4b. QUIC / HTTP3 / DoH3 Anti-Bypass Guard (UDP 443 -> forces clean fallback to inspectable TCP 443)
        if (prefs.blockQuicUdp443 && !explicitEndpointAllow && packet.protocolNumber == 17 && packet.destPort == 443) {
            return EvaluationResult(
                decision = PacketDecision.PORT_HARDENING_BLOCKED,
                reason = "QUIC/HTTP3 (UDP 443) blocked to prevent firewall/SNI bypass",
                executionState = execState,
                threatCategory = "QUIC_BYPASS"
            )
        }

        // 4c. Anti-DoH Canary Sinkhole & Hardcoded Third-Party Public DoH/DoT Resolver Bypass Guard
        if (prefs.blockDohCanaryAndResolvers && !explicitEndpointAllow && !explicitDnsAllow) {
            if (inspectedDomain.isNotBlank() &&
                DOH_CANARY_DOMAINS.any { inspectedDomain == it || inspectedDomain.endsWith(".$it") }
            ) {
                return EvaluationResult(
                    decision = PacketDecision.SINKHOLED,
                    reason = "DoH canary domain sinkholed ($inspectedDomain) to keep local firewall in control",
                    executionState = execState
                )
            }
            val isPublicDohResolverDomain = inspectedDomain.isNotBlank() &&
                PUBLIC_DOH_RESOLVER_DOMAINS.any { inspectedDomain == it || inspectedDomain.endsWith(".$it") }
            val isPublicDohResolverIp = (packet.destPort == 443 || packet.destPort == 853) &&
                PUBLIC_DOH_RESOLVER_IPS.any { PacketInspector.matchesIpOrCidr(packet.destIp, it) }
            if (isPublicDohResolverDomain || isPublicDohResolverIp) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "Third-party DoH/DoT resolver bypass blocked (${inspectedDomain.ifBlank { packet.destIp }})",
                    executionState = execState,
                    threatCategory = "DOH_BYPASS"
                )
            }
        }

        // 4d. STUN / TURN / WebRTC IP-Leak & Covert UDP Tunneling Guard
        if (prefs.blockStunWebRtcLeaks && !explicitEndpointAllow && !explicitDnsAllow) {
            val isStunPort = packet.protocolNumber == 17 && packet.destPort in STUN_WEBRTC_PORTS
            val isStunDomain = inspectedDomain.startsWith("stun.") || inspectedDomain.startsWith("turn.") ||
                inspectedDomain.contains(".stun.") || inspectedDomain.contains("stunprotocol.org")
            if (isStunPort || isStunDomain) {
                return EvaluationResult(
                    decision = PacketDecision.PORT_HARDENING_BLOCKED,
                    reason = "STUN/WebRTC IP-leak or UDP tunnel blocked (${inspectedDomain.ifBlank { "UDP:${packet.destPort}" }})",
                    executionState = execState,
                    threatCategory = "STUN_WEBRTC_LEAK"
                )
            }
        }

        // 4e. Behavioral Living-off-the-Cloud (LotC) Spyware C2 Detection (Telegram Bot API / Discord Webhooks / Tunnel C2)
        if (prefs.blockCloudC2Abuse && !explicitEndpointAllow && !explicitDnsAllow && inspectedDomain.isNotBlank()) {
            val isTelegramBotApi = inspectedDomain == "api.telegram.org" || inspectedDomain.endsWith(".api.telegram.org")
            val isDiscordApi = inspectedDomain == "discord.com" || inspectedDomain.endsWith(".discord.com") ||
                inspectedDomain == "discordapp.com" || inspectedDomain.endsWith(".discordapp.com")
            val isCovertTunnelC2 = COVERT_TUNNEL_C2_DOMAINS.any {
                inspectedDomain == it || inspectedDomain.endsWith(".$it")
            }

            val effectivePkg = rule?.packageName ?: net.foregroundPackage.orEmpty()
            val isTrustedTelegram = effectivePkg in ALLOWED_TELEGRAM_PACKAGES || effectivePkg in BROWSER_PACKAGES
            val isTrustedDiscord = effectivePkg in ALLOWED_DISCORD_PACKAGES || effectivePkg in BROWSER_PACKAGES
            val unauthorizedTelegram = isTelegramBotApi && !isTrustedTelegram
            val unauthorizedDiscord = isDiscordApi && !isTrustedDiscord

            if (unauthorizedTelegram || unauthorizedDiscord || isCovertTunnelC2) {
                return EvaluationResult(
                    decision = PacketDecision.SINKHOLED,
                    reason = "Suspicious Cloud C2 / covert exfiltration channel blocked ($pkgName -> $inspectedDomain)",
                    executionState = execState,
                    threatCategory = "CLOUD_C2_EXFIL"
                )
            }
        }

        // 5. Nearby Services & Local LAN Discovery Guard
        if (packet.nearbyType != NearbyProtocolType.NONE) {
            val blockedByGlobalNearby = prefs.blockNearbyLanGlobal && when (packet.nearbyType) {
                NearbyProtocolType.MDNS -> prefs.blockMdns
                NearbyProtocolType.SSDP_UPNP -> prefs.blockSsdpUpnp
                NearbyProtocolType.NETBIOS_LLMNR -> prefs.blockNetbiosLlmnr
                NearbyProtocolType.CAST_AIRPLAY -> prefs.blockCastDiscovery
                NearbyProtocolType.PRIVATE_LAN -> prefs.blockPrivateLanSubnets
                NearbyProtocolType.MULTICAST -> prefs.blockMdns || prefs.blockSsdpUpnp
                NearbyProtocolType.NONE -> false
            }
            val blockedByAppNearby = rule != null && !rule.allowLanNearby
            if (blockedByGlobalNearby || blockedByAppNearby) {
                return EvaluationResult(
                    decision = PacketDecision.NEARBY_BLOCKED,
                    reason = "Nearby/LAN blocked: ${packet.nearbyType.label}",
                    executionState = execState,
                    threatCategory = "NEARBY_PROBE"
                )
            }
        }

        // 6. Per-App Endpoint Overrides (Solved Domain, Reverse PTR Host, exact IP, or CIDR range)
        // Prioritize exact-port matches over wildcard (port == 0), then most recently created rule
        val domain = packet.resolvedDomain.ifBlank { reverseMappedDomain }
        val matchingEndpoint = endpoints
            .filter { ep ->
                ep.packageName == pkgName &&
                    (ep.port == 0 || ep.port == packet.destPort) &&
                    (PacketInspector.matchesIpOrCidr(packet.destIp, ep.hostOrIp) ||
                        (domain.isNotBlank() && (domain == ep.hostOrIp || domain.endsWith(".${ep.hostOrIp}"))) ||
                        (reversePtrHost.isNotBlank() && (reversePtrHost == ep.hostOrIp || reversePtrHost.endsWith(".${ep.hostOrIp}"))))
            }
            .sortedWith(
                compareByDescending<EndpointRuleEntity> { it.port == packet.destPort && it.port > 0 }
                    .thenByDescending { it.createdAtMs }
                    .thenByDescending { it.id }
            )
            .firstOrNull()
        if (matchingEndpoint != null) {
            when (runCatching { EndpointAction.valueOf(matchingEndpoint.action) }.getOrNull()) {
                EndpointAction.ALLOW -> return EvaluationResult(
                    decision = PacketDecision.ALLOWED,
                    reason = "Explicit endpoint allowlist",
                    executionState = execState
                )
                EndpointAction.BLOCK -> return EvaluationResult(
                    decision = PacketDecision.BLOCKED,
                    reason = "Blocked by per-app endpoint/CIDR rule",
                    executionState = execState
                )
                EndpointAction.BLOCK_BACKGROUND_ONLY -> if (execState != AppExecutionState.FOREGROUND) {
                    return EvaluationResult(
                        decision = PacketDecision.BG_TRACKER_BLOCKED,
                        reason = "Endpoint blocked in ${execState.shortLabel}",
                        executionState = execState
                    )
                }
                null -> Unit
            }
        }

        // 7. Foreground vs. Background Tracker & DNS/CIDR Sinkhole Filter
        val match = findMatchingBlocklistRule(
            domain = domain.ifBlank { reversePtrHost },
            destIp = packet.destIp,
            blocklist = dnsBlocklist,
            prefs = prefs
        )
        if (match != null && !match.isAllowException) {
            val isTrackerCategory = match.category == BlocklistCategory.TRACKERS.name ||
                match.category == BlocklistCategory.TELEMETRY.name ||
                match.category == BlocklistCategory.ADS.name

            if (isTrackerCategory) {
                val blockBg = prefs.blockBackgroundTrackersGlobal || (rule?.blockBackgroundTrackers == true)
                val blockFg = prefs.blockForegroundTrackersGlobal || (rule?.blockForegroundTrackers == true)
                if (execState != AppExecutionState.FOREGROUND && blockBg) {
                    return EvaluationResult(
                        decision = PacketDecision.BG_TRACKER_BLOCKED,
                        reason = "Background tracker sinkholed: ${domain.ifBlank { packet.destIp }}",
                        executionState = execState
                    )
                }
                if (execState == AppExecutionState.FOREGROUND && blockFg) {
                    return EvaluationResult(
                        decision = PacketDecision.FG_TRACKER_BLOCKED,
                        reason = "Foreground tracker sinkholed: ${domain.ifBlank { packet.destIp }}",
                        executionState = execState
                    )
                }
            } else {
                return EvaluationResult(
                    decision = PacketDecision.SINKHOLED,
                    reason = "Sinkhole (${match.category}): ${domain.ifBlank { packet.destIp }}",
                    executionState = execState,
                    threatCategory = if (match.category == BlocklistCategory.MALWARE.name) "MALWARE_DNS" else null
                )
            }
        }

        // 7b. Shannon-Entropy DNS Tunneling / DGA Exfiltration Detector
        if (match?.isAllowException != true &&
            packet.dnsQueryDomain.isNotBlank() &&
            (prefs.ddosProtectionEnabled || prefs.posture == FirewallPosture.ZERO_TRUST) &&
            PacketInspector.isSuspiciousDnsTunnel(packet.dnsQueryDomain)
        ) {
            return EvaluationResult(
                decision = PacketDecision.SINKHOLED,
                reason = "High-entropy DNS tunnel / exfiltration blocked: ${packet.dnsQueryDomain}",
                executionState = execState,
                threatCategory = "DNS_TUNNEL"
            )
        }

        // 8. Per-App Multi-SIM / 2G-5G / Wi-Fi / Other / Screen-Off / BG Matrix
        if (rule != null) {
            val (isBlocked, reason) = evaluateAppBlockedForCurrentNetwork(rule, prefs, net, hourOfDay)
            if (isBlocked) {
                return EvaluationResult(
                    decision = PacketDecision.BLOCKED,
                    reason = reason,
                    executionState = execState
                )
            }
            if (prefs.posture == FirewallPosture.INTERACTIVE_ALERT && !rule.isCustomConfigured) {
                return EvaluationResult(
                    decision = PacketDecision.ALLOWED,
                    reason = "Interactive alert triggered for unconfigured app",
                    executionState = execState,
                    triggerInteractiveAlert = true
                )
            }
        }

        return EvaluationResult(
            decision = PacketDecision.ALLOWED,
            reason = "Permitted (${net.badgeLabel})",
            executionState = execState
        )
    }

    private fun resolveExecutionState(packageName: String, net: ActiveNetworkState): AppExecutionState {
        if (!net.isScreenOn) return AppExecutionState.SCREEN_OFF
        val fg = net.foregroundPackage ?: return AppExecutionState.FOREGROUND
        return if (fg == packageName) AppExecutionState.FOREGROUND else AppExecutionState.BACKGROUND
    }

    private fun findMatchingBlocklistRule(
        domain: String,
        destIp: String,
        blocklist: List<DnsBlocklistEntity>,
        prefs: FirewallPreferences
    ): DnsBlocklistEntity? {
        val allowMatch = blocklist.firstOrNull { entry ->
            entry.isEnabled && entry.isAllowException && targetMatches(domain, destIp, entry.domain)
        }
        if (allowMatch != null) return allowMatch

        return blocklist.firstOrNull { entry ->
            if (!entry.isEnabled || entry.isAllowException) return@firstOrNull false
            val catEnabled = when (entry.category) {
                BlocklistCategory.TRACKERS.name -> prefs.categoryTrackersEnabled
                BlocklistCategory.TELEMETRY.name -> prefs.categoryTelemetryEnabled
                BlocklistCategory.ADS.name -> prefs.categoryAdsEnabled
                BlocklistCategory.MALWARE.name -> prefs.categoryMalwareEnabled
                BlocklistCategory.CRYPTO_MINERS.name -> prefs.categoryCryptoEnabled
                else -> true
            }
            catEnabled && targetMatches(domain, destIp, entry.domain)
        }
    }

    private fun targetMatches(domain: String, destIp: String, rule: String): Boolean {
        if (PacketInspector.matchesIpOrCidr(destIp, rule)) return true
        if (domain.isNotBlank() && (domain == rule || domain.endsWith(".$rule"))) return true
        return false
    }

    private fun currentHour(): Int = Calendar.getInstance().get(Calendar.HOUR_OF_DAY)

    companion object {
        private val DANGEROUS_PORTS = setOf(23, 135, 445, 3389, 5900)
        private val STUN_WEBRTC_PORTS = setOf(3478, 3479, 5349, 19302, 19303, 19304, 19305, 19306, 19307, 19308, 19309)

        val DOH_CANARY_DOMAINS = setOf(
            "use-application-dns.net",
            "_dns.resolver.arpa",
            "mask.icloud.com",
            "mask-h2.icloud.com"
        )

        val PUBLIC_DOH_RESOLVER_DOMAINS = setOf(
            "dns.google",
            "dns.google.com",
            "dns64.dns.google",
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "security.cloudflare-dns.com",
            "family.cloudflare-dns.com",
            "one.one.one.one",
            "dns.quad9.net",
            "doh.opendns.com",
            "dns.nextdns.io",
            "dns.adguard-dns.com",
            "dns.adguard.com",
            "doh.cleanbrowsing.org",
            "dns.mullvad.net"
        )

        val PUBLIC_DOH_RESOLVER_IPS = listOf(
            "8.8.8.8",
            "8.8.4.4",
            "1.1.1.1",
            "1.0.0.1",
            "9.9.9.9",
            "149.112.112.112",
            "94.140.14.14",
            "94.140.15.15",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
            "2620:fe::fe"
        )

        private val COVERT_TUNNEL_C2_DOMAINS = setOf(
            "ngrok.io",
            "ngrok-free.app",
            "trycloudflare.com",
            "oastify.com",
            "interact.sh",
            "burpcollaborator.net",
            "transfer.sh"
        )

        private val ALLOWED_TELEGRAM_PACKAGES = setOf(
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "org.telegram.plus",
            "org.thunderdog.challegram",
            "tw.nekomimi.nekogram"
        )

        private val ALLOWED_DISCORD_PACKAGES = setOf(
            "com.discord",
            "com.aliucord"
        )

        private val BROWSER_PACKAGES = setOf(
            "com.android.chrome",
            "org.mozilla.firefox",
            "org.mozilla.fenix",
            "com.brave.browser",
            "com.duckduckgo.mobile.android",
            "com.microsoft.emmx",
            "com.vivaldi.browser",
            "org.cromite.cromite",
            "app.vanadium.browser"
        )
    }
}
