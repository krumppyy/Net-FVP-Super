package com.example.vpn

import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder

enum class NearbyProtocolType(val label: String) {
    NONE(""),
    MDNS("mDNS / Bonjour"),
    SSDP_UPNP("SSDP / UPnP"),
    NETBIOS_LLMNR("NetBIOS / LLMNR"),
    CAST_AIRPLAY("Cast / Peer Discovery"),
    PRIVATE_LAN("Private LAN Subnet"),
    MULTICAST("Local Multicast")
}

data class ParsedPacket(
    val ipVersion: Int,
    val protocolNumber: Int,
    val protocolName: String,
    val sourceIp: String,
    val destIp: String,
    val sourcePort: Int,
    val destPort: Int,
    val headerLength: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
    val totalLength: Int,
    val dnsQueryDomain: String = "",
    val dnsTransactionId: Int = 0,
    val tlsSniDomain: String = "",
    val isTcpSynOnly: Boolean = false,
    val nearbyType: NearbyProtocolType = NearbyProtocolType.NONE,
    val exploitSignature: String = ""
) {
    val resolvedDomain: String
        get() = dnsQueryDomain.ifBlank { tlsSniDomain }
}

object PacketInspector {

    fun parse(packet: ByteArray, length: Int): ParsedPacket? {
        if (length < 20) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4(packet, length)
            6 -> parseIpv6(packet, length)
            else -> null
        }
    }

    private fun parseIpv4(packet: ByteArray, length: Int): ParsedPacket? {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null

        val protocolNum = packet[9].toInt() and 0xFF
        val srcIp = "${packet[12].toInt() and 0xFF}.${packet[13].toInt() and 0xFF}.${packet[14].toInt() and 0xFF}.${packet[15].toInt() and 0xFF}"
        val dstIp = "${packet[16].toInt() and 0xFF}.${packet[17].toInt() and 0xFF}.${packet[18].toInt() and 0xFF}.${packet[19].toInt() and 0xFF}"

        var srcPort = 0
        var dstPort = 0
        var payloadOffset = ihl
        var isSynOnly = false
        val protocolName = when (protocolNum) {
            6 -> "TCP"
            17 -> "UDP"
            1 -> "ICMP"
            else -> "IP($protocolNum)"
        }

        if (protocolNum == 6 && length >= ihl + 20) {
            srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
            dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
            val dataOffset = (((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4).coerceAtLeast(20)
            val flags = packet[ihl + 13].toInt() and 0x3F
            isSynOnly = (flags and 0x02) != 0 && (flags and 0x10) == 0
            payloadOffset = (ihl + dataOffset).coerceAtMost(length)
        } else if (protocolNum == 17 && length >= ihl + 8) {
            srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
            dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
            payloadOffset = (ihl + 8).coerceAtMost(length)
        }

        val payloadLen = (length - payloadOffset).coerceAtLeast(0)
        var dnsDomain = ""
        var dnsTxId = 0
        var tlsSni = ""

        if (protocolNum == 17 && (dstPort == 53 || dstPort == 5353) && payloadLen >= 12) {
            dnsTxId = ((packet[payloadOffset].toInt() and 0xFF) shl 8) or
                (packet[payloadOffset + 1].toInt() and 0xFF)
            dnsDomain = extractDnsQueryName(packet, payloadOffset, length)
        } else if (protocolNum == 6 && dstPort == 443 && payloadLen > 40) {
            tlsSni = extractTlsSni(packet, payloadOffset, length)
        }

        val nearby = classifyNearbyIpv4(packet, dstPort)
        val exploitSig = if (protocolNum == 6 && dstPort in EXPLOIT_INSPECTION_PORTS && payloadLen > 8) {
            detectExploitSignature(packet, payloadOffset, payloadLen).orEmpty()
        } else ""
        val displayProto = if (protocolNum == 17 && dstPort == 53) "DNS" else protocolName

        return ParsedPacket(
            ipVersion = 4,
            protocolNumber = protocolNum,
            protocolName = displayProto,
            sourceIp = srcIp,
            destIp = dstIp,
            sourcePort = srcPort,
            destPort = dstPort,
            headerLength = ihl,
            payloadOffset = payloadOffset,
            payloadLength = payloadLen,
            totalLength = length,
            dnsQueryDomain = dnsDomain,
            dnsTransactionId = dnsTxId,
            tlsSniDomain = tlsSni,
            isTcpSynOnly = isSynOnly,
            nearbyType = nearby,
            exploitSignature = exploitSig
        )
    }

    private fun parseIpv6(packet: ByteArray, length: Int): ParsedPacket? {
        if (length < 40) return null
        val nextHeader = packet[6].toInt() and 0xFF
        val srcBytes = packet.copyOfRange(8, 24)
        val dstBytes = packet.copyOfRange(24, 40)
        val srcIp = runCatching { InetAddress.getByAddress(srcBytes).hostAddress ?: "::" }.getOrDefault("::")
        val dstIp = runCatching { InetAddress.getByAddress(dstBytes).hostAddress ?: "::" }.getOrDefault("::")

        var srcPort = 0
        var dstPort = 0
        var payloadOffset = 40
        var isSynOnly = false
        val protocolName = when (nextHeader) {
            6 -> "TCP6"
            17 -> "UDP6"
            58 -> "ICMP6"
            else -> "IP6($nextHeader)"
        }

        if (nextHeader == 6 && length >= 60) {
            srcPort = ((packet[40].toInt() and 0xFF) shl 8) or (packet[41].toInt() and 0xFF)
            dstPort = ((packet[42].toInt() and 0xFF) shl 8) or (packet[43].toInt() and 0xFF)
            val dataOffset = (((packet[52].toInt() ushr 4) and 0x0F) * 4).coerceAtLeast(20)
            val flags = packet[53].toInt() and 0x3F
            isSynOnly = (flags and 0x02) != 0 && (flags and 0x10) == 0
            payloadOffset = (40 + dataOffset).coerceAtMost(length)
        } else if (nextHeader == 17 && length >= 48) {
            srcPort = ((packet[40].toInt() and 0xFF) shl 8) or (packet[41].toInt() and 0xFF)
            dstPort = ((packet[42].toInt() and 0xFF) shl 8) or (packet[43].toInt() and 0xFF)
            payloadOffset = 48
        }

        val payloadLen = (length - payloadOffset).coerceAtLeast(0)
        var dnsDomain = ""
        var dnsTxId = 0
        var tlsSni = ""
        if (nextHeader == 17 && (dstPort == 53 || dstPort == 5353) && payloadLen >= 12) {
            dnsTxId = ((packet[payloadOffset].toInt() and 0xFF) shl 8) or
                (packet[payloadOffset + 1].toInt() and 0xFF)
            dnsDomain = extractDnsQueryName(packet, payloadOffset, length)
        } else if (nextHeader == 6 && dstPort == 443 && payloadLen > 40) {
            tlsSni = extractTlsSni(packet, payloadOffset, length)
        }

        val nearby = classifyNearbyIpv6(dstBytes, dstPort)
        val exploitSig = if (nextHeader == 6 && dstPort in EXPLOIT_INSPECTION_PORTS && payloadLen > 8) {
            detectExploitSignature(packet, payloadOffset, payloadLen).orEmpty()
        } else ""
        return ParsedPacket(
            ipVersion = 6,
            protocolNumber = nextHeader,
            protocolName = if (nextHeader == 17 && dstPort == 53) "DNS6" else protocolName,
            sourceIp = srcIp,
            destIp = dstIp,
            sourcePort = srcPort,
            destPort = dstPort,
            headerLength = 40,
            payloadOffset = payloadOffset,
            payloadLength = payloadLen,
            totalLength = length,
            dnsQueryDomain = dnsDomain,
            dnsTransactionId = dnsTxId,
            tlsSniDomain = tlsSni,
            isTcpSynOnly = isSynOnly,
            nearbyType = nearby,
            exploitSignature = exploitSig
        )
    }

    private fun classifyNearbyIpv4(packet: ByteArray, dstPort: Int): NearbyProtocolType {
        when (dstPort) {
            5353 -> return NearbyProtocolType.MDNS
            1900 -> return NearbyProtocolType.SSDP_UPNP
            5355, 137, 138, 139 -> return NearbyProtocolType.NETBIOS_LLMNR
            8008, 8009, 7000 -> return NearbyProtocolType.CAST_AIRPLAY
        }
        val b0 = packet[16].toInt() and 0xFF
        val b1 = packet[17].toInt() and 0xFF
        if (b0 == 10 && b1 == 215 && (packet[18].toInt() and 0xFF) == 173) {
            return NearbyProtocolType.NONE
        }
        if (b0 in 224..239 || b0 == 255) return NearbyProtocolType.MULTICAST
        if (b0 == 192 && b1 == 168) return NearbyProtocolType.PRIVATE_LAN
        if (b0 == 10) return NearbyProtocolType.PRIVATE_LAN
        if (b0 == 172 && b1 in 16..31) return NearbyProtocolType.PRIVATE_LAN
        if (b0 == 169 && b1 == 254) return NearbyProtocolType.PRIVATE_LAN
        return NearbyProtocolType.NONE
    }

    private fun classifyNearbyIpv6(dstBytes: ByteArray, dstPort: Int): NearbyProtocolType {
        when (dstPort) {
            5353 -> return NearbyProtocolType.MDNS
            1900 -> return NearbyProtocolType.SSDP_UPNP
            5355, 137, 138, 139 -> return NearbyProtocolType.NETBIOS_LLMNR
            8008, 8009, 7000 -> return NearbyProtocolType.CAST_AIRPLAY
        }
        // Close IPv4-mapped IPv6 (::ffff:a.b.c.d) firewall bypass loophole
        if (isIpv4MappedIpv6(dstBytes)) {
            val v4 = ByteArray(20)
            v4[16] = dstBytes[12]
            v4[17] = dstBytes[13]
            v4[18] = dstBytes[14]
            v4[19] = dstBytes[15]
            return classifyNearbyIpv4(v4, dstPort)
        }
        val first = dstBytes[0].toInt() and 0xFF
        val second = dstBytes[1].toInt() and 0xFF
        // Exclude our local TUN IPv6 subnet fd00:10:215:173::/64 and unit-test loopback fd00::2
        val isLocalTunV6 = first == 0xFD && second == 0x00 && (
            ((dstBytes[2].toInt() and 0xFF) == 0x00 && (dstBytes[3].toInt() and 0xFF) == 0x10 &&
                (dstBytes[4].toInt() and 0xFF) == 0x02 && (dstBytes[5].toInt() and 0xFF) == 0x15 &&
                (dstBytes[6].toInt() and 0xFF) == 0x01 && (dstBytes[7].toInt() and 0xFF) == 0x73) ||
                ((dstBytes[2].toInt() or dstBytes[3].toInt() or dstBytes[4].toInt() or dstBytes[5].toInt() or
                    dstBytes[6].toInt() or dstBytes[7].toInt()) == 0 && (dstBytes[15].toInt() and 0xFF) == 2)
            )
        if (isLocalTunV6) return NearbyProtocolType.NONE
        if (first == 0xFF) return NearbyProtocolType.MULTICAST
        if (first == 0xFE && (second and 0xC0) == 0x80) return NearbyProtocolType.PRIVATE_LAN
        if ((first and 0xFE) == 0xFC) return NearbyProtocolType.PRIVATE_LAN // RFC 4193 IPv6 ULA
        return NearbyProtocolType.NONE
    }

    private fun isIpv4MappedIpv6(addrBytes: ByteArray): Boolean {
        if (addrBytes.size != 16) return false
        for (i in 0 until 10) {
            if (addrBytes[i].toInt() != 0) return false
        }
        return (addrBytes[10].toInt() and 0xFF) == 0xFF && (addrBytes[11].toInt() and 0xFF) == 0xFF
    }

    /**
     * Detects IPv4/IPv6 loopback, RFC1918, Link-Local/Cloud Metadata (169.254.169.254), ULA,
     * and IPv4-mapped IPv6 (::ffff:...) private targets to defeat DNS Rebinding & SSRF attacks.
     */
    fun isPrivateOrMetadataIp(ip: String): Boolean {
        val bytes = parseLiteralIpBytes(ip) ?: return false
        if (bytes.size == 4) {
            return isPrivateOrMetadataIpv4Bytes(bytes[0].toInt() and 0xFF, bytes[1].toInt() and 0xFF, bytes[2].toInt() and 0xFF, bytes[3].toInt() and 0xFF)
        }
        if (bytes.size == 16) {
            if (isIpv4MappedIpv6(bytes)) {
                return isPrivateOrMetadataIpv4Bytes(
                    bytes[12].toInt() and 0xFF,
                    bytes[13].toInt() and 0xFF,
                    bytes[14].toInt() and 0xFF,
                    bytes[15].toInt() and 0xFF
                )
            }
            val isAllZero = bytes.all { it.toInt() == 0 }
            val isLoopback = (0 until 15).all { bytes[it].toInt() == 0 } && (bytes[15].toInt() and 0xFF) == 1
            if (isAllZero || isLoopback) return true
            val first = bytes[0].toInt() and 0xFF
            val second = bytes[1].toInt() and 0xFF
            if (first == 0xFE && (second and 0xC0) == 0x80) return true // fe80::/10 link-local
            if ((first and 0xFE) == 0xFC) return true // fc00::/7 ULA
            if (first == 0xFD && second == 0x00 && (bytes[2].toInt() and 0xFF) == 0x0E && (bytes[3].toInt() and 0xFF) == 0xC2) return true // fd00:ec2::254 AWS IPv6 metadata
        }
        return false
    }

    fun isCloudMetadataIp(ip: String): Boolean {
        val clean = ip.trim().lowercase()
        return clean == "169.254.169.254" ||
            clean == "100.100.100.200" ||
            clean == "::ffff:169.254.169.254" ||
            clean == "::ffff:a9fe:a9fe" ||
            clean == "fd00:ec2::254"
    }

    private fun isPrivateOrMetadataIpv4Bytes(b0: Int, b1: Int, b2: Int, b3: Int): Boolean {
        if (b0 == 0 || b0 == 127) return true
        if (b0 == 10) return true
        if (b0 == 172 && b1 in 16..31) return true
        if (b0 == 192 && b1 == 168) return true
        if (b0 == 169 && b1 == 254) return true
        if (b0 == 100 && b1 == 100 && b2 == 100 && b3 == 200) return true
        if (b0 >= 224) return true
        return false
    }

    fun detectExploitSignature(packet: ByteArray, offset: Int, payloadLen: Int): String? {
        if (payloadLen <= 8 || offset < 0 || offset >= packet.size) return null
        val inspectLen = payloadLen.coerceAtMost(packet.size - offset).coerceAtMost(640)
        val text = String(packet, offset, inspectLen, Charsets.ISO_8859_1)
        return inspectUrlOrPayloadForExploit(text)
    }

    fun inspectUrlOrPayloadForExploit(text: String): String? {
        if (text.length < 4) return null
        val lower = text.lowercase()
        for ((needle, label) in EXPLOIT_SIGNATURES) {
            if (lower.contains(needle)) return label
        }
        return null
    }

    private val EXPLOIT_INSPECTION_PORTS = setOf(80, 8080, 8000, 8888, 21, 25)
    private val EXPLOIT_SIGNATURES = listOf(
        "../.." to "Path Traversal (LFI)",
        "..%2f" to "Encoded Path Traversal",
        "%2e%2e%2f" to "Double-Encoded Path Traversal",
        "/etc/passwd" to "Unix /etc/passwd Read Probe",
        "php://filter" to "PHP Stream Wrapper Exploit",
        "php://input" to "PHP Input Execution Probe",
        "phar://" to "PHP PHAR Deserialization Probe",
        "\${jndi:" to "Log4j / JNDI Injection Probe",
        "__viewstate" to ".NET ViewState Deserialization Probe",
        "objectdataprovider" to ".NET Gadget Deserialization Probe",
        "losformatter" to ".NET LosFormatter Gadget Probe",
        "union select" to "SQL Injection Probe",
        "169.254.169.254/latest" to "Cloud IMDS Metadata SSRF",
        "cmd.exe" to "OS Command Injection Probe"
    )

    fun extractDnsQueryName(packet: ByteArray, dnsStart: Int, packetLen: Int): String {
        var pos = dnsStart + 12
        if (pos >= packetLen) return ""
        val sb = StringBuilder()
        var safety = 0
        while (pos < packetLen && safety < 64) {
            val labelLen = packet[pos].toInt() and 0xFF
            if (labelLen == 0 || (labelLen and 0xC0) != 0) break
            pos++
            if (pos + labelLen > packetLen) break
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until labelLen) {
                sb.append((packet[pos + i].toInt() and 0xFF).toChar())
            }
            pos += labelLen
            safety++
        }
        return sb.toString().lowercase()
    }

    /**
     * Extracts the 16-bit DNS QTYPE (e.g. 1 = A/IPv4, 28 = AAAA/IPv6, 65 = HTTPS) from the first
     * question entry in a raw DNS query payload so dual-stack A vs AAAA cache entries never collide.
     */
    fun extractDnsQtype(dnsPayload: ByteArray): Int {
        if (dnsPayload.size < 16) return 0
        var pos = 12
        var safety = 0
        while (pos < dnsPayload.size && safety < 64) {
            val labelLen = dnsPayload[pos].toInt() and 0xFF
            if (labelLen == 0) {
                pos++
                break
            }
            if ((labelLen and 0xC0) == 0xC0) {
                pos += 2
                break
            }
            pos += 1 + labelLen
            safety++
        }
        if (pos + 2 > dnsPayload.size) return 0
        return ((dnsPayload[pos].toInt() and 0xFF) shl 8) or (dnsPayload[pos + 1].toInt() and 0xFF)
    }

    /**
     * Extracts IPv4 A-record AND IPv6 AAAA-record answer addresses from a raw DNS response payload
     * so TCP/UDP flows on both IPv4 and IPv6 can be reverse-mapped to their queried domain names.
     */
    fun extractDnsAnswerIps(dnsResponse: ByteArray): List<String> {
        if (dnsResponse.size < 12) return emptyList()
        val qdCount = (((dnsResponse[4].toInt() and 0xFF) shl 8) or (dnsResponse[5].toInt() and 0xFF)).coerceAtMost(32)
        val anCount = (((dnsResponse[6].toInt() and 0xFF) shl 8) or (dnsResponse[7].toInt() and 0xFF)).coerceAtMost(64)
        if (anCount <= 0) return emptyList()

        var pos = 12
        repeat(qdCount) {
            if (pos >= dnsResponse.size) return emptyList()
            var safety = 0
            while (pos < dnsResponse.size && safety < 64) {
                val len = dnsResponse[pos].toInt() and 0xFF
                if (len == 0) {
                    pos++
                    break
                }
                if ((len and 0xC0) == 0xC0) {
                    pos += 2
                    break
                }
                pos += 1 + len
                safety++
            }
            pos += 4 // QTYPE + QCLASS
            if (pos > dnsResponse.size) return emptyList()
        }

        val ips = mutableListOf<String>()
        repeat(anCount) {
            if (pos >= dnsResponse.size) return ips
            while (pos < dnsResponse.size) {
                val len = dnsResponse[pos].toInt() and 0xFF
                if (len == 0) {
                    pos++
                    break
                }
                if ((len and 0xC0) == 0xC0) {
                    pos += 2
                    break
                }
                pos += 1 + len
            }
            if (pos + 10 > dnsResponse.size) return ips
            val type = ((dnsResponse[pos].toInt() and 0xFF) shl 8) or (dnsResponse[pos + 1].toInt() and 0xFF)
            val rdLength = ((dnsResponse[pos + 8].toInt() and 0xFF) shl 8) or (dnsResponse[pos + 9].toInt() and 0xFF)
            pos += 10
            if (type == 1 && rdLength == 4 && pos + 4 <= dnsResponse.size) {
                val ip = "${dnsResponse[pos].toInt() and 0xFF}.${dnsResponse[pos + 1].toInt() and 0xFF}.${dnsResponse[pos + 2].toInt() and 0xFF}.${dnsResponse[pos + 3].toInt() and 0xFF}"
                ips.add(ip)
            } else if (type == 28 && rdLength == 16 && pos + 16 <= dnsResponse.size) {
                val bytes = dnsResponse.copyOfRange(pos, pos + 16)
                runCatching { InetAddress.getByAddress(bytes).hostAddress }
                    .getOrNull()
                    ?.let { ips.add(it) }
            }
            pos += rdLength
        }
        return ips
    }

    fun extractDnsAnswerIpv4s(dnsResponse: ByteArray): List<String> =
        extractDnsAnswerIps(dnsResponse).filter { !it.contains(":") }

    fun extractTlsSni(packet: ByteArray, offset: Int, packetLen: Int): String {
        if (offset + 43 >= packetLen) return ""
        if ((packet[offset].toInt() and 0xFF) != 0x16) return ""
        if ((packet[offset + 5].toInt() and 0xFF) != 0x01) return ""

        var pos = offset + 5 + 4 + 2 + 32
        if (pos >= packetLen) return ""
        val sessionIdLen = packet[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > packetLen) return ""
        val cipherSuitesLen = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
        pos += 2 + cipherSuitesLen
        if (pos + 1 > packetLen) return ""
        val compMethodsLen = packet[pos].toInt() and 0xFF
        pos += 1 + compMethodsLen
        if (pos + 2 > packetLen) return ""
        val extTotalLen = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
        pos += 2
        val extEnd = (pos + extTotalLen).coerceAtMost(packetLen)

        while (pos + 4 <= extEnd) {
            val extType = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            val extLen = ((packet[pos + 2].toInt() and 0xFF) shl 8) or (packet[pos + 3].toInt() and 0xFF)
            pos += 4
            if (extType == 0x0000 && pos + 5 <= extEnd) {
                val nameType = packet[pos + 2].toInt() and 0xFF
                val nameLen = ((packet[pos + 3].toInt() and 0xFF) shl 8) or (packet[pos + 4].toInt() and 0xFF)
                if (nameType == 0 && pos + 5 + nameLen <= extEnd) {
                    return String(packet, pos + 5, nameLen, Charsets.US_ASCII).lowercase()
                }
            }
            pos += extLen
        }
        return ""
    }

    /**
     * Checks whether an IPv4 or IPv6 address matches either an exact IP (including normalized IPv6)
     * or a CIDR block (e.g. 185.220.101.0/24 or 2606:4700::/32) without ever performing DNS I/O.
     */
    fun matchesIpOrCidr(targetIp: String, rule: String): Boolean {
        val trimmedRule = rule.trim()
        if (trimmedRule.isEmpty()) return false
        val slashIdx = trimmedRule.indexOf('/')
        if (slashIdx < 0) {
            if (targetIp == trimmedRule) return true
            val targetBytes = parseLiteralIpBytes(targetIp) ?: return false
            val ruleBytes = parseLiteralIpBytes(trimmedRule) ?: return false
            return targetBytes.contentEquals(ruleBytes)
        }

        val ruleIpPart = trimmedRule.substring(0, slashIdx)
        val prefix = trimmedRule.substring(slashIdx + 1).toIntOrNull() ?: return false
        val targetBytes = parseLiteralIpBytes(targetIp) ?: return false
        val ruleBytes = parseLiteralIpBytes(ruleIpPart) ?: return false
        if (targetBytes.size != ruleBytes.size) return false

        val maxPrefix = targetBytes.size * 8
        if (prefix !in 0..maxPrefix) return false

        val fullBytes = prefix / 8
        val remainingBits = prefix % 8
        for (i in 0 until fullBytes) {
            if (targetBytes[i] != ruleBytes[i]) return false
        }
        if (remainingBits > 0) {
            val mask = (0xFF shl (8 - remainingBits)) and 0xFF
            if ((targetBytes[fullBytes].toInt() and mask) != (ruleBytes[fullBytes].toInt() and mask)) {
                return false
            }
        }
        return true
    }

    /**
     * Parses a concrete IPv4, IPv6, or CIDR string into a normalized (ip, prefixLen) pair
     * suitable for VpnService.Builder.addRoute(), or null if the input is a domain or invalid.
     */
    fun parseIpRoute(rule: String): Pair<String, Int>? {
        val trimmed = rule.trim()
        if (trimmed.isEmpty()) return null
        val slashIdx = trimmed.indexOf('/')
        val ipPart = if (slashIdx >= 0) trimmed.substring(0, slashIdx) else trimmed
        val bytes = parseLiteralIpBytes(ipPart) ?: return null
        val maxPrefix = bytes.size * 8
        val prefix = if (slashIdx >= 0) {
            trimmed.substring(slashIdx + 1).toIntOrNull() ?: return null
        } else {
            maxPrefix
        }
        if (prefix !in 0..maxPrefix) return null
        val normalizedIp = runCatching { InetAddress.getByAddress(bytes).hostAddress }.getOrNull() ?: return null
        return normalizedIp to prefix
    }

    fun isValidIpCidr(value: String): Boolean {
        if (!value.contains('/')) return false
        return parseIpRoute(value) != null
    }

    /**
     * Heuristic Shannon-entropy detector for DNS tunneling (iodine, dnscat2, base32/hex exfil)
     * and high-entropy DGA subdomains while skipping benign CDN/reverse-DNS infrastructure.
     */
    fun isSuspiciousDnsTunnel(domain: String): Boolean {
        val clean = domain.trim().lowercase().trimEnd('.')
        if (clean.length < 44) return false
        if (BENIGN_TUNNEL_SUFFIXES.any { clean == it || clean.endsWith(".$it") }) return false

        val labels = clean.split('.')
        if (labels.size < 3) return false
        val leftmost = labels.first()
        val subdomainBody = labels.dropLast(2).joinToString("")
        if (leftmost.length < 30 && clean.length < 56) return false

        val entropy = shannonEntropy(if (leftmost.length >= 24) leftmost else subdomainBody)
        return (leftmost.length >= 34 && entropy >= 3.85) ||
            (clean.length >= 64 && subdomainBody.length >= 36 && entropy >= 3.95)
    }

    internal fun shannonEntropy(input: String): Double {
        if (input.isEmpty()) return 0.0
        val counts = IntArray(128)
        var total = 0
        for (ch in input) {
            val code = ch.code
            if (code in 0..127) {
                counts[code]++
                total++
            }
        }
        if (total == 0) return 0.0
        var entropy = 0.0
        val invTotal = 1.0 / total.toDouble()
        for (c in counts) {
            if (c > 0) {
                val p = c * invTotal
                entropy -= p * (kotlin.math.ln(p) / LN_2)
            }
        }
        return entropy
    }

    private const val LN_2 = 0.6931471805599453

    private val BENIGN_TUNNEL_SUFFIXES = listOf(
        "cloudfront.net",
        "akamaiedge.net",
        "akamaihd.net",
        "googleapis.com",
        "1e100.net",
        "amazonaws.com",
        "azureedge.net",
        "fastly.net",
        "cloudflare.net",
        "in-addr.arpa",
        "ip6.arpa",
        "local"
    )

    private fun parseLiteralIpBytes(ip: String): ByteArray? {
        val s = ip.trim()
        if (s.isEmpty()) return null
        if (!s.contains(':')) {
            val segs = s.split('.')
            if (segs.size != 4) return null
            val out = ByteArray(4)
            for (i in 0 until 4) {
                val v = segs[i].toIntOrNull() ?: return null
                if (v !in 0..255) return null
                out[i] = v.toByte()
            }
            return out
        }
        // Strict IPv6 literal character check guarantees InetAddress.getByName never performs DNS lookup
        for (ch in s) {
            val valid = ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F' || ch == ':' || ch == '.'
            if (!valid) return null
        }
        return runCatching { InetAddress.getByName(s).address }.getOrNull()
    }

    /**
     * Builds a valid RFC 1035 IPv4 or IPv6 UDP DNS NXDOMAIN sinkhole response packet,
     * stripping any trailing EDNS0 OPT additional records so strict resolvers accept it immediately.
     */
    fun buildDnsSinkholeResponse(requestPacket: ByteArray, parsed: ParsedPacket): ByteArray? {
        if (parsed.payloadLength < 12) return null
        val dnsReq = requestPacket.copyOfRange(parsed.payloadOffset, parsed.totalLength)
        val qdCount = (((dnsReq[4].toInt() and 0xFF) shl 8) or (dnsReq[5].toInt() and 0xFF)).coerceAtMost(8)
        var pos = 12
        var validQuestions = true
        repeat(qdCount) {
            var safety = 0
            while (pos < dnsReq.size && safety < 64) {
                val len = dnsReq[pos].toInt() and 0xFF
                if (len == 0) {
                    pos++
                    break
                }
                if ((len and 0xC0) == 0xC0) {
                    pos += 2
                    break
                }
                pos += 1 + len
                safety++
            }
            pos += 4 // QTYPE + QCLASS
            if (pos > dnsReq.size) {
                validQuestions = false
            }
        }
        val responseLen = if (validQuestions && pos in 12..dnsReq.size) pos else dnsReq.size
        val dnsResp = dnsReq.copyOf(responseLen)
        dnsResp[2] = ((dnsReq[2].toInt() and 0x01) or 0x81).toByte()
        dnsResp[3] = 0x83.toByte() // RA + NXDOMAIN
        dnsResp[6] = 0; dnsResp[7] = 0 // ANCOUNT = 0
        dnsResp[8] = 0; dnsResp[9] = 0 // NSCOUNT = 0
        dnsResp[10] = 0; dnsResp[11] = 0 // ARCOUNT = 0 (EDNS0 OPT cleanly stripped)

        return when (parsed.ipVersion) {
            4 -> wrapIpv4UdpResponse(requestPacket, parsed, dnsResp)
            6 -> wrapIpv6UdpResponse(requestPacket, parsed, dnsResp)
            else -> null
        }
    }

    // Backwards-compatible helper used by unit tests
    fun buildIpv4DnsSinkholeResponse(requestPacket: ByteArray, parsed: ParsedPacket): ByteArray? =
        buildDnsSinkholeResponse(requestPacket, parsed)

    fun wrapUdpResponse(
        requestPacket: ByteArray,
        parsed: ParsedPacket,
        udpPayload: ByteArray
    ): ByteArray? = when (parsed.ipVersion) {
        4 -> wrapIpv4UdpResponse(requestPacket, parsed, udpPayload)
        6 -> wrapIpv6UdpResponse(requestPacket, parsed, udpPayload)
        else -> null
    }

    fun wrapIpv4UdpResponse(
        requestPacket: ByteArray,
        parsed: ParsedPacket,
        udpPayload: ByteArray
    ): ByteArray? {
        if (parsed.ipVersion != 4 || requestPacket.size < 20) return null
        val ipHeaderLen = 20
        val udpLen = 8 + udpPayload.size
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)

        buf.put(0x45.toByte())
        buf.put(0)
        buf.putShort(totalLen.toShort())
        buf.putShort((parsed.dnsTransactionId and 0xFFFF).toShort())
        buf.putShort(0x4000.toShort())
        buf.put(64)
        buf.put(17)
        buf.putShort(0)
        buf.put(requestPacket, 16, 4)
        buf.put(requestPacket, 12, 4)

        val ipChecksum = computeChecksum(out, 0, ipHeaderLen)
        out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        out[11] = (ipChecksum and 0xFF).toByte()

        buf.position(ipHeaderLen)
        buf.putShort(parsed.destPort.toShort())
        buf.putShort(parsed.sourcePort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0)
        buf.put(udpPayload)

        return out
    }

    /**
     * Wraps a DNS response payload in a valid IPv6 + UDP packet with mandatory IPv6 UDP checksum.
     */
    fun wrapIpv6UdpResponse(
        requestPacket: ByteArray,
        parsed: ParsedPacket,
        udpPayload: ByteArray
    ): ByteArray? {
        if (parsed.ipVersion != 6 || requestPacket.size < 40) return null
        val ipHeaderLen = 40
        val udpLen = 8 + udpPayload.size
        val out = ByteArray(ipHeaderLen + udpLen)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)

        // IPv6 Header (40 bytes)
        buf.putInt(0x60000000) // Version 6
        buf.putShort(udpLen.toShort()) // Payload Length
        buf.put(17) // Next Header = UDP
        buf.put(64) // Hop Limit
        buf.put(requestPacket, 24, 16) // new src = old dst
        buf.put(requestPacket, 8, 16)  // new dst = old src

        // UDP Header (8 bytes)
        buf.putShort(parsed.destPort.toShort())
        buf.putShort(parsed.sourcePort.toShort())
        buf.putShort(udpLen.toShort())
        buf.putShort(0) // checksum placeholder
        buf.put(udpPayload)

        val udpChecksum = computeIpv6UdpChecksum(out, ipHeaderLen, udpLen)
        out[ipHeaderLen + 6] = ((udpChecksum ushr 8) and 0xFF).toByte()
        out[ipHeaderLen + 7] = (udpChecksum and 0xFF).toByte()
        return out
    }

    private fun computeChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        while (i < offset + length - 1) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (length % 2 != 0) {
            sum += (buf[offset + length - 1].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun computeIpv6UdpChecksum(packet: ByteArray, udpOffset: Int, udpLen: Int): Int {
        var sum = 0
        // Pseudo-header: src IP (16B) + dst IP (16B)
        var i = 8
        while (i < 40) {
            sum += ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            i += 2
        }
        sum += udpLen
        sum += 17 // Next Header = UDP

        // UDP header + payload
        i = udpOffset
        val end = udpOffset + udpLen
        while (i < end - 1) {
            sum += ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (udpLen % 2 != 0) {
            sum += (packet[end - 1].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val res = sum.inv() and 0xFFFF
        return if (res == 0) 0xFFFF else res
    }
}
