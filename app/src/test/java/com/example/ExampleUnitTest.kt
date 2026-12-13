package com.example

import com.example.data.local.AppRuleEntity
import com.example.data.local.DnsBlocklistEntity
import com.example.data.model.ActiveNetworkState
import com.example.data.model.ActiveTransport
import com.example.data.model.BlocklistCategory
import com.example.data.model.CellularGen
import com.example.data.model.FirewallPreferences
import com.example.data.model.PacketDecision
import com.example.data.model.SimSlot
import com.example.vpn.NearbyProtocolType
import com.example.vpn.PacketInspector
import com.example.vpn.ParsedPacket
import com.example.vpn.RuleEvaluator
import org.junit.Assert.assertEquals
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
}
