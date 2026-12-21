package com.example.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import com.example.data.model.FirewallPreferences

enum class WifiSecurityLevel(val label: String) {
    CRITICAL("CRITICAL"),
    HIGH("HIGH RISK"),
    MEDIUM("CAUTION"),
    SAFE("SECURE"),
    UNKNOWN("INFO")
}

data class WifiStandardInfo(
    val shortLabel: String,
    val generationLabel: String,
    val isLegacy: Boolean
)

data class WifiVulnerability(
    val id: String,
    val title: String,
    val severity: WifiSecurityLevel,
    val cveOrRef: String,
    val explanation: String,
    val mitigation: String
)

data class WifiSecurityReport(
    val scannedAtMs: Long = 0L,
    val isConnectedToWifi: Boolean = false,
    val standardLabel: String = "Not on Wi-Fi",
    val encryptionLabel: String = "Unknown",
    val securityLevel: WifiSecurityLevel = WifiSecurityLevel.UNKNOWN,
    val frequencyBandLabel: String = "",
    val linkSpeedMbps: Int = 0,
    val isCaptivePortal: Boolean = false,
    val isHiddenSsid: Boolean = false,
    val safetyScore: Int = 100,
    val vulnerabilities: List<WifiVulnerability> = emptyList(),
    val summary: String = "Connect to Wi-Fi to inspect protocol generation and encryption risks."
)

/**
 * Real on-device Wi-Fi Generation & Encryption Vulnerability Guard.
 * Inspects Wi-Fi standard (802.11a/b/g/n/ac/ax/be), encryption type (Open/WEP/WPA/WPA2/WPA3/OWE),
 * captive-portal state, and flags relevant protocol CVEs (KRACK, FragAttacks, Dragonblood, PMF/deauth)
 * with a 1-tap defensive firewall hardening preset. Zero extra dangerous permissions required.
 */
object WifiSecurityGuard {

    fun classifyWifiStandard(rawStandard: Int): WifiStandardInfo = when (rawStandard) {
        1 -> WifiStandardInfo("802.11a/b/g", "Legacy Wi-Fi 1/2/3 (802.11a/b/g)", isLegacy = true)
        4 -> WifiStandardInfo("Wi-Fi 4", "Wi-Fi 4 (802.11n)", isLegacy = true)
        5 -> WifiStandardInfo("Wi-Fi 5", "Wi-Fi 5 (802.11ac)", isLegacy = false)
        6 -> WifiStandardInfo("Wi-Fi 6/6E", "Wi-Fi 6/6E (802.11ax)", isLegacy = false)
        7 -> WifiStandardInfo("Wi-Fi 6 (AD)", "Wi-Fi 60GHz (802.11ad)", isLegacy = false)
        8 -> WifiStandardInfo("Wi-Fi 7", "Wi-Fi 7 (802.11be)", isLegacy = false)
        else -> WifiStandardInfo("Unknown", "Wi-Fi standard unavailable (OS/privacy masked)", isLegacy = false)
    }

    /**
     * Maps Android WifiInfo.SECURITY_TYPE_* integer constants (API 31+) without requiring API 31 linkage.
     */
    fun classifySecurityType(securityTypeInt: Int): Pair<String, WifiSecurityLevel> = when (securityTypeInt) {
        0 -> "Open (No Encryption)" to WifiSecurityLevel.CRITICAL
        1 -> "WEP (Broken Legacy RC4)" to WifiSecurityLevel.CRITICAL
        2 -> "WPA2-PSK (AES-CCMP)" to WifiSecurityLevel.MEDIUM
        3 -> "Enterprise (802.1X EAP)" to WifiSecurityLevel.SAFE
        4 -> "WPA3-SAE (Modern)" to WifiSecurityLevel.SAFE
        5 -> "Enterprise WPA3" to WifiSecurityLevel.SAFE
        6 -> "Enhanced Open (OWE)" to WifiSecurityLevel.MEDIUM
        7 -> "WAPI-PSK" to WifiSecurityLevel.MEDIUM
        8 -> "WAPI-CERT" to WifiSecurityLevel.SAFE
        9 -> "WPA3-Enterprise 192-bit" to WifiSecurityLevel.SAFE
        10 -> "WPA/WPA2 Legacy (TKIP)" to WifiSecurityLevel.HIGH
        11 -> "OWE Transition (Mixed Open)" to WifiSecurityLevel.HIGH
        12 -> "WPA2/WPA3 Transition" to WifiSecurityLevel.MEDIUM
        else -> "Unknown (grant Location or check Wi-Fi Settings)" to WifiSecurityLevel.UNKNOWN
    }

    fun formatBand(frequencyMhz: Int): String = when {
        frequencyMhz in 2400..2500 -> "2.4 GHz ($frequencyMhz MHz)"
        frequencyMhz in 4900..5925 -> "5 GHz ($frequencyMhz MHz)"
        frequencyMhz in 5926..7125 -> "6 GHz ($frequencyMhz MHz)"
        else -> ""
    }

    /**
     * Pure JVM evaluator for Wi-Fi generation & encryption risk scoring + CVE advisories.
     */
    fun evaluateWifiRisk(
        isConnectedToWifi: Boolean,
        standardInfo: WifiStandardInfo,
        encryptionLabel: String,
        securityLevel: WifiSecurityLevel,
        frequencyMhz: Int = 0,
        linkSpeedMbps: Int = 0,
        isCaptivePortal: Boolean = false,
        isHiddenSsid: Boolean = false
    ): WifiSecurityReport {
        if (!isConnectedToWifi) {
            return WifiSecurityReport(
                scannedAtMs = System.currentTimeMillis(),
                isConnectedToWifi = false,
                standardLabel = "Cellular / Offline",
                encryptionLabel = "Not on Wi-Fi",
                securityLevel = WifiSecurityLevel.SAFE,
                safetyScore = 100,
                summary = "Not connected to Wi-Fi — no local Wi-Fi protocol exposure right now."
            )
        }

        val vulns = mutableListOf<WifiVulnerability>()
        var score = 100

        // Encryption / cipher checks
        when (securityLevel) {
            WifiSecurityLevel.CRITICAL -> {
                score -= 55
                val isWep = encryptionLabel.contains("WEP", ignoreCase = true)
                vulns += WifiVulnerability(
                    id = if (isWep) "wep_broken" else "open_wifi",
                    title = if (isWep) "Broken WEP Encryption Detected" else "Unencrypted Open Wi-Fi",
                    severity = WifiSecurityLevel.CRITICAL,
                    cveOrRef = if (isWep) "RC4 / FMS-PTW" else "RFC 802.11 Open",
                    explanation = if (isWep) {
                        "WEP keys can be recovered passively within minutes by nearby attackers."
                    } else {
                        "Traffic travels unencrypted over the air; anyone nearby can sniff or spoof DNS/HTTP."
                    },
                    mitigation = "Tap Auto-Harden Wi-Fi Guard, keep VPN & DoH ON, and avoid logins/banking."
                )
            }
            WifiSecurityLevel.HIGH -> {
                score -= 32
                vulns += WifiVulnerability(
                    id = "legacy_tkip_mixed",
                    title = "Legacy TKIP / Mixed-Open Cipher Risk",
                    severity = WifiSecurityLevel.HIGH,
                    cveOrRef = "TKIP / Downgrade",
                    explanation = "Deprecated WPA/TKIP or mixed-open modes allow downgrade and packet injection attacks.",
                    mitigation = "Switch router to WPA2-AES or WPA3-SAE and enable Auto-Harden Wi-Fi Guard."
                )
            }
            WifiSecurityLevel.MEDIUM -> {
                if (encryptionLabel.contains("Transition", ignoreCase = true)) {
                    score -= 12
                    vulns += WifiVulnerability(
                        id = "dragonblood_transition",
                        title = "WPA2/WPA3 Transition Downgrade Exposure",
                        severity = WifiSecurityLevel.MEDIUM,
                        cveOrRef = "Dragonblood (CVE-2019-9494)",
                        explanation = "Mixed transition APs can let attackers force fallback from WPA3-SAE to weaker WPA2.",
                        mitigation = "Prefer WPA3-only on your router when all devices support it; keep DoH ON."
                    )
                } else if (encryptionLabel.contains("WPA2", ignoreCase = true)) {
                    score -= 10
                    vulns += WifiVulnerability(
                        id = "krack_wpa2",
                        title = "WPA2 Handshake & Offline Cracking Risk",
                        severity = WifiSecurityLevel.MEDIUM,
                        cveOrRef = "KRACK (CVE-2017-13077)",
                        explanation = "Unpatched WPA2 devices/routers risk key reinstallation; weak passwords can be cracked offline.",
                        mitigation = "Keep OS/router firmware updated, use a 16+ char passphrase, and keep VPN + DoH ON."
                    )
                } else if (encryptionLabel.contains("OWE", ignoreCase = true)) {
                    score -= 15
                    vulns += WifiVulnerability(
                        id = "owe_no_auth",
                        title = "Enhanced Open (OWE) Lacks AP Authentication",
                        severity = WifiSecurityLevel.MEDIUM,
                        cveOrRef = "RFC 8110",
                        explanation = "OWE encrypts passive eavesdropping, but still cannot verify the router is genuine (Evil Twin risk).",
                        mitigation = "Keep DNS Rebinding Guard, DoH, and Nearby LAN Blocking enabled."
                    )
                }
            }
            WifiSecurityLevel.UNKNOWN -> {
                score -= 10
                vulns += WifiVulnerability(
                    id = "wifi_enc_unknown",
                    title = "Wi-Fi Encryption Details Hidden by OS",
                    severity = WifiSecurityLevel.UNKNOWN,
                    cveOrRef = "Android Privacy Mask",
                    explanation = "Android masks exact SSID/security details unless location/Wi-Fi info is exposed.",
                    mitigation = "Treat unfamiliar Wi-Fi networks as untrusted and keep Auto-Harden Wi-Fi Guard ON."
                )
            }
            WifiSecurityLevel.SAFE -> Unit
        }

        // Wi-Fi generation / standard vulnerabilities
        when (standardInfo.shortLabel) {
            "802.11a/b/g" -> {
                score -= 22
                vulns += WifiVulnerability(
                    id = "legacy_abg",
                    title = "Outdated Wi-Fi 1/2/3 (802.11a/b/g)",
                    severity = WifiSecurityLevel.HIGH,
                    cveOrRef = "Legacy PHY / No PMF",
                    explanation = "Pre-2009 Wi-Fi networks lack Protected Management Frames (802.11w), exposing clients to trivial deauth/Evil Twin attacks.",
                    mitigation = "Avoid this network for sensitive tasks; upgrade router hardware to Wi-Fi 6/WPA3."
                )
            }
            "Wi-Fi 4" -> {
                score -= 12
                vulns += WifiVulnerability(
                    id = "wifi4_frag_deauth",
                    title = "Legacy Wi-Fi 4 (802.11n) Exposure",
                    severity = WifiSecurityLevel.MEDIUM,
                    cveOrRef = "FragAttacks / No PMF",
                    explanation = "Older 802.11n routers often ship unpatched against frame aggregation/fragmentation attacks and lack 802.11w PMF.",
                    mitigation = "Keep Local VPN, DoH, Nearby LAN Block, and HTTP blocking ON."
                )
            }
            "Wi-Fi 5", "Wi-Fi 6/6E", "Wi-Fi 7" -> {
                if (securityLevel == WifiSecurityLevel.MEDIUM || securityLevel == WifiSecurityLevel.HIGH) {
                    vulns += WifiVulnerability(
                        id = "fragattacks_advisory",
                        title = "${standardInfo.shortLabel} Firmware Advisory (FragAttacks)",
                        severity = WifiSecurityLevel.MEDIUM,
                        cveOrRef = "CVE-2020-24586..24588",
                        explanation = "Even modern Wi-Fi 5/6/7 routers can be vulnerable to frame-aggregation flaws if firmware is outdated.",
                        mitigation = "Update router firmware and keep HTTPS/DoH enforcement active on this device."
                    )
                    score -= 4
                }
            }
        }

        if (isCaptivePortal) {
            score -= 15
            vulns += WifiVulnerability(
                id = "captive_portal_mitm",
                title = "Captive Portal Intercepts Initial Traffic",
                severity = WifiSecurityLevel.HIGH,
                cveOrRef = "Public Hotspot",
                explanation = "Public hotel/cafe hotspots hijack DNS/HTTP for login pages and often allow peer-to-peer LAN probing.",
                mitigation = "Enable Nearby LAN Blocking, DNS Rebinding Guard, and IPv6 Leak Protection after login."
            )
        }

        if (isHiddenSsid) {
            score -= 3
            vulns += WifiVulnerability(
                id = "hidden_ssid",
                title = "Hidden SSID Increases Probe Leakage",
                severity = WifiSecurityLevel.MEDIUM,
                cveOrRef = "Probe Request Leak",
                explanation = "Devices connecting to hidden networks repeatedly broadcast probe requests, making tracking easier.",
                mitigation = "Hidden SSIDs do not add real encryption; rely on WPA3-SAE + strong passphrase."
            )
        }

        val finalScore = score.coerceIn(0, 100)
        val overallLevel = when {
            vulns.any { it.severity == WifiSecurityLevel.CRITICAL } -> WifiSecurityLevel.CRITICAL
            vulns.any { it.severity == WifiSecurityLevel.HIGH } -> WifiSecurityLevel.HIGH
            vulns.any { it.severity == WifiSecurityLevel.MEDIUM } -> WifiSecurityLevel.MEDIUM
            finalScore >= 90 -> WifiSecurityLevel.SAFE
            else -> WifiSecurityLevel.UNKNOWN
        }
        val summary = when (overallLevel) {
            WifiSecurityLevel.CRITICAL -> "High-risk Wi-Fi detected (${standardInfo.shortLabel} · $encryptionLabel). Harden immediately."
            WifiSecurityLevel.HIGH -> "Weak Wi-Fi security (${standardInfo.shortLabel} · $encryptionLabel). Enable firewall Wi-Fi guard."
            WifiSecurityLevel.MEDIUM -> "${standardInfo.shortLabel} · $encryptionLabel — review advisories and keep DoH/VPN armed."
            WifiSecurityLevel.SAFE -> "${standardInfo.shortLabel} · $encryptionLabel looks strong."
            WifiSecurityLevel.UNKNOWN -> "${standardInfo.shortLabel} connected. Treat unfamiliar hotspots cautiously."
        }

        return WifiSecurityReport(
            scannedAtMs = System.currentTimeMillis(),
            isConnectedToWifi = true,
            standardLabel = standardInfo.generationLabel,
            encryptionLabel = encryptionLabel,
            securityLevel = overallLevel,
            frequencyBandLabel = formatBand(frequencyMhz),
            linkSpeedMbps = linkSpeedMbps,
            isCaptivePortal = isCaptivePortal,
            isHiddenSsid = isHiddenSsid,
            safetyScore = finalScore,
            vulnerabilities = vulns,
            summary = summary
        )
    }

    /**
     * 1-Tap defensive Wi-Fi hardening preset protecting against untrusted/legacy Wi-Fi threats.
     */
    fun applyWifiHardening(prefs: FirewallPreferences): FirewallPreferences = prefs.copy(
        dohEnabled = true,
        allowPlaintextDnsFallback = false,
        ipv6LeakProtection = true,
        dnsRebindingGuardEnabled = true,
        blockNearbyLanGlobal = true,
        blockPlaintextHttp = true,
        blockDangerousPorts = true,
        blockStunWebRtcLeaks = true,
        blockHomographPhishingDns = true
    )

    @Suppress("DEPRECATION")
    fun inspect(context: Context): WifiSecurityReport = runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return evaluateWifiRisk(false, classifyWifiStandard(0), "Unknown", WifiSecurityLevel.UNKNOWN)

        val physicalNet = NetworkAndAppMonitor.findUnderlyingPhysicalNetwork(cm) ?: cm.activeNetwork
        val caps = physicalNet?.let { cm.getNetworkCapabilities(it) }
        val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        if (!isWifi) {
            return evaluateWifiRisk(false, classifyWifiStandard(0), "Not on Wi-Fi", WifiSecurityLevel.SAFE)
        }

        val isCaptivePortal = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val wifiInfo: WifiInfo? = (caps.transportInfo as? WifiInfo) ?: wm?.connectionInfo

        val rawStandard = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && wifiInfo != null) {
            runCatching { wifiInfo.wifiStandard }.getOrDefault(0)
        } else 0
        val standardInfo = classifyWifiStandard(rawStandard)

        val secPair = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && wifiInfo != null) {
            val secType = runCatching { wifiInfo.currentSecurityType }.getOrDefault(-1)
            classifySecurityType(secType)
        } else {
            "OS API < 31 (verify WPA2/WPA3 in Wi-Fi Settings)" to WifiSecurityLevel.UNKNOWN
        }

        val freq = wifiInfo?.frequency ?: 0
        val speed = wifiInfo?.linkSpeed ?: 0
        val hidden = wifiInfo?.hiddenSSID == true

        evaluateWifiRisk(
            isConnectedToWifi = true,
            standardInfo = standardInfo,
            encryptionLabel = secPair.first,
            securityLevel = secPair.second,
            frequencyMhz = freq,
            linkSpeedMbps = speed,
            isCaptivePortal = isCaptivePortal,
            isHiddenSsid = hidden
        )
    }.getOrElse {
        evaluateWifiRisk(false, classifyWifiStandard(0), "Unavailable", WifiSecurityLevel.UNKNOWN)
    }
}
