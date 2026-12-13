package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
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
import com.example.vpn.ParsedPacket
import com.example.vpn.RuleEvaluator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

    @Test
    fun `app name matches Net FVP Super`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val appName = context.getString(R.string.app_name)
        assertEquals("Net FVP Super", appName)
    }

    @Test
    fun `rule evaluator blocks SIM 2 5G and background trackers accurately`() {
        val evaluator = RuleEvaluator()
        val rule = AppRuleEntity(
            packageName = "com.test.social",
            uid = 10200,
            appName = "Test Social",
            isSystemApp = false,
            allowWifi = true,
            allowSim1 = true,
            allowSim2 = false,
            allow5G = true,
            allowBackground = true,
            blockBackgroundTrackers = true,
            blockForegroundTrackers = false
        )
        val prefs = FirewallPreferences(
            blockBackgroundTrackersGlobal = true,
            blockForegroundTrackersGlobal = false
        )
        val sim2Net = ActiveNetworkState(
            transport = ActiveTransport.CELLULAR,
            cellularGen = CellularGen.GEN_5G,
            simSlot = SimSlot.SIM_2,
            isScreenOn = true,
            foregroundPackage = "com.test.social"
        )
        val (blockedOnSim2, reason) = evaluator.evaluateAppBlockedForCurrentNetwork(rule, prefs, sim2Net)
        assertTrue(blockedOnSim2)
        assertTrue(reason.contains("SIM 2"))

        // Background tracker blocked while app is not in foreground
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

        // Nearby mDNS probe dropped when Nearby Guard is enabled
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
            prefs = prefs.copy(blockNearbyLanGlobal = true, blockMdns = true),
            net = wifiBgNet,
            endpoints = emptyList(),
            dnsBlocklist = emptyList()
        )
        assertEquals(PacketDecision.NEARBY_BLOCKED, nearbyEval.decision)
    }
}
