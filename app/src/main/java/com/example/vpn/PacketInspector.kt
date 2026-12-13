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
    val nearbyType: NearbyProtocolType = NearbyProtocolType.NONE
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
            val dataOffset = ((packet[ihl + 12].toInt() ushr 4) and 0x0F) * 4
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
            nearbyType = nearby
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
            val dataOffset = ((packet[52].toInt() ushr 4) and 0x0F) * 4
            val flags = packet[53].toInt() and 0x3F
            isSynOnly = (flags and 0x02) != 0 && (flags and 0x10) == 0
            payloadOffset = (40 + dataOffset).coerceAtMost(length)
        } else if (nextHeader == 17 && length >= 48) {
            srcPort = ((packet[40].toInt() and 0xFF) shl 8) or (packet[41].toInt() and 0xFF)
            dstPort = ((packet[42].toInt() and 0xFF) shl 8) or (packet[43].toInt() and 0xFF)
            payloadOffset = 48
        }

        val payloadLen = (length - payloadOffset).coerceAtLeast(0)
        val dnsDomain = if (nextHeader == 17 && (dstPort == 53 || dstPort == 5353) && payloadLen >= 12) {
            extractDnsQueryName(packet, payloadOffset, length)
        } else ""

        val nearby = classifyNearbyIpv6(dstBytes, dstPort)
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
            isTcpSynOnly = isSynOnly,
            nearbyType = nearby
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
        // Skip our own local TUN DNS resolver IP (10.215.173.2)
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
        val first = dstBytes[0].toInt() and 0xFF
        val second = dstBytes[1].toInt() and 0xFF
        if (first == 0xFF) return NearbyProtocolType.MULTICAST
        if (first == 0xFE && (second and 0xC0) == 0x80) return NearbyProtocolType.PRIVATE_LAN
        return NearbyProtocolType.NONE
    }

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
                val c = packet[pos + i].toInt() and 0xFF
                sb.append(c.toChar())
            }
            pos += labelLen
            safety++
        }
        return sb.toString().lowercase()
    }

    /**
     * Extracts Server Name Indication (SNI) hostname from a TLS ClientHello payload.
     */
    fun extractTlsSni(packet: ByteArray, offset: Int, packetLen: Int): String {
        if (offset + 43 >= packetLen) return ""
        // TLS Record: ContentType = Handshake (0x16), HandshakeType = ClientHello (0x01)
        if ((packet[offset].toInt() and 0xFF) != 0x16) return ""
        if ((packet[offset + 5].toInt() and 0xFF) != 0x01) return ""

        var pos = offset + 5 + 4 + 2 + 32 // Handshake hdr + version + random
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
            if (extType == 0x0000 && pos + 5 <= extEnd) { // SNI extension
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
     * Builds a valid IPv4 + UDP DNS NXDOMAIN response packet to cleanly sinkhole blocked domains.
     */
    fun buildIpv4DnsSinkholeResponse(requestPacket: ByteArray, parsed: ParsedPacket): ByteArray? {
        if (parsed.ipVersion != 4 || parsed.payloadLength < 12) return null
        val dnsReq = requestPacket.copyOfRange(parsed.payloadOffset, parsed.totalLength)
        val dnsResp = dnsReq.copyOf()
        // Set QR=1 (response), RD preserved, RA=1, RCODE=3 (NXDOMAIN)
        dnsResp[2] = ((dnsReq[2].toInt() and 0x01) or 0x81).toByte()
        dnsResp[3] = 0x83.toByte()
        // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        dnsResp[6] = 0; dnsResp[7] = 0
        dnsResp[8] = 0; dnsResp[9] = 0
        dnsResp[10] = 0; dnsResp[11] = 0

        return wrapIpv4UdpResponse(requestPacket, parsed, dnsResp)
    }

    /**
     * Wraps a raw DNS answer payload from upstream DoH/UDP into a valid IPv4 + UDP reply packet
     * with swapped source/destination IPs and ports and valid IPv4 header checksum.
     */
    fun wrapIpv4UdpResponse(
        requestPacket: ByteArray,
        parsed: ParsedPacket,
        udpPayload: ByteArray
    ): ByteArray? {
        if (parsed.ipVersion != 4) return null
        val ipHeaderLen = 20
        val udpLen = 8 + udpPayload.size
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN)

        // IPv4 Header (20 bytes)
        buf.put(0x45.toByte())
        buf.put(0)
        buf.putShort(totalLen.toShort())
        buf.putShort((parsed.dnsTransactionId and 0xFFFF).toShort())
        buf.putShort(0x4000.toShort()) // Don't Fragment
        buf.put(64) // TTL
        buf.put(17) // UDP
        buf.putShort(0) // checksum placeholder
        // Swap src <-> dst IPs from request
        buf.put(requestPacket, 16, 4) // new src = old dst
        buf.put(requestPacket, 12, 4) // new dst = old src

        val ipChecksum = computeIpv4Checksum(out, 0, ipHeaderLen)
        out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        out[11] = (ipChecksum and 0xFF).toByte()

        // UDP Header (8 bytes)
        buf.position(ipHeaderLen)
        buf.putShort(parsed.destPort.toShort()) // new src port = old dst port (53)
        buf.putShort(parsed.sourcePort.toShort()) // new dst port = old src port
        buf.putShort(udpLen.toShort())
        buf.putShort(0) // UDP checksum optional in IPv4 (0 = omitted)
        buf.put(udpPayload)

        return out
    }

    private fun computeIpv4Checksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        while (i < offset + length) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }
}
