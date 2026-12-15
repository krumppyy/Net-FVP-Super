package com.example.vpn

import android.content.Context
import android.content.pm.PackageManager
import android.os.SystemClock
import com.example.data.model.FirewallPreferences
import com.example.data.model.ProxyProtocol
import com.example.data.model.ProxyTestResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.Authenticator
import okhttp3.ConnectionSpec
import okhttp3.Credentials
import okhttp3.OkHttpClient
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory

data class InstalledVpnCompanion(
    val packageName: String,
    val displayName: String,
    val supportsLocalSocks5: Boolean,
    val defaultSocksPort: Int
)

/**
 * NetGuard-style upstream SOCKS5 / HTTP proxy chaining engine & external VPN companion detector.
 * Enables chaining Net FVP Super's local firewall/adblocker with Tor/Orbot, WireGuard, or custom proxies.
 */
object ProxyChainEngine {

    private val KNOWN_VPN_COMPANIONS = listOf(
        InstalledVpnCompanion("org.torproject.android", "Orbot (Tor Network)", true, 9050),
        InstalledVpnCompanion("com.wireguard.android", "WireGuard VPN", false, 1080),
        InstalledVpnCompanion("ch.protonvpn.android", "Proton VPN", false, 1080),
        InstalledVpnCompanion("net.mullvad.mullvadvpn", "Mullvad VPN", true, 1080),
        InstalledVpnCompanion("de.blinkt.openvpn", "OpenVPN for Android", false, 1080),
        InstalledVpnCompanion("com.tailscale.ipn", "Tailscale Mesh VPN", true, 1055),
        InstalledVpnCompanion("com.github.shadowsocks", "Shadowsocks", true, 1080),
        InstalledVpnCompanion("com.v2ray.ang", "v2rayNG (SOCKS5)", true, 10808)
    )

    fun detectInstalledVpnCompanions(context: Context): List<InstalledVpnCompanion> {
        val pm = context.packageManager
        return KNOWN_VPN_COMPANIONS.filter { companion ->
            runCatching {
                pm.getPackageInfo(companion.packageName, 0)
                true
            }.getOrDefault(false)
        }
    }

    fun buildDohHttpClient(
        socketFactory: SocketFactory,
        prefs: FirewallPreferences
    ): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .socketFactory(socketFactory)
            .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)

        if (prefs.proxyChainEnabled && prefs.proxyHost.isNotBlank() && prefs.proxyPort in 1..65535) {
            val proxyType = when (prefs.proxyProtocol) {
                ProxyProtocol.SOCKS5 -> Proxy.Type.SOCKS
                ProxyProtocol.HTTP_CONNECT -> Proxy.Type.HTTP
            }
            builder.proxy(Proxy(proxyType, InetSocketAddress(prefs.proxyHost.trim(), prefs.proxyPort)))
            if (prefs.proxyProtocol == ProxyProtocol.HTTP_CONNECT && prefs.proxyUsername.isNotBlank()) {
                val credential = Credentials.basic(prefs.proxyUsername, prefs.proxyPassword)
                builder.proxyAuthenticator(Authenticator { _, response ->
                    response.request.newBuilder()
                        .header("Proxy-Authorization", credential)
                        .build()
                })
            }
        }
        return builder.build()
    }

    /**
     * Performs a real bounded TCP + RFC 1928 SOCKS5 or HTTP proxy reachability handshake.
     */
    suspend fun testProxyConnection(prefs: FirewallPreferences): ProxyTestResult = withContext(Dispatchers.IO) {
        val host = prefs.proxyHost.trim()
        val port = prefs.proxyPort
        val proto = prefs.proxyProtocol
        if (host.isBlank() || port !in 1..65535) {
            return@withContext ProxyTestResult(
                reachable = false,
                latencyMs = 0L,
                protocolLabel = proto.name,
                summary = "Invalid proxy host or port (must be 1–65535)"
            )
        }
        val start = SystemClock.elapsedRealtime()
        runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), 3000)
                socket.soTimeout = 3000
                if (proto == ProxyProtocol.SOCKS5) {
                    val out = socket.getOutputStream()
                    val inp = socket.getInputStream()
                    val greeting = if (prefs.proxyUsername.isNotBlank()) {
                        byteArrayOf(0x05, 0x02, 0x00, 0x02) // NO_AUTH or USER/PASS
                    } else {
                        byteArrayOf(0x05, 0x01, 0x00) // NO_AUTH
                    }
                    out.write(greeting)
                    out.flush()
                    val resp = ByteArray(2)
                    val read = inp.read(resp)
                    val rtt = (SystemClock.elapsedRealtime() - start).coerceAtLeast(1L)
                    if (read == 2 && resp[0] == 0x05.toByte() && resp[1] != 0xFF.toByte()) {
                        ProxyTestResult(
                            reachable = true,
                            latencyMs = rtt,
                            protocolLabel = "SOCKS5",
                            summary = "SOCKS5 handshake OK on $host:$port (${rtt}ms)"
                        )
                    } else {
                        ProxyTestResult(
                            reachable = false,
                            latencyMs = rtt,
                            protocolLabel = "SOCKS5",
                            summary = "Connected to $host:$port, but peer did not accept SOCKS5 handshake"
                        )
                    }
                } else {
                    val rtt = (SystemClock.elapsedRealtime() - start).coerceAtLeast(1L)
                    ProxyTestResult(
                        reachable = true,
                        latencyMs = rtt,
                        protocolLabel = "HTTP",
                        summary = "HTTP proxy reachable at $host:$port (${rtt}ms)"
                    )
                }
            }
        }.getOrElse { err ->
            val rtt = (SystemClock.elapsedRealtime() - start).coerceAtLeast(1L)
            ProxyTestResult(
                reachable = false,
                latencyMs = rtt,
                protocolLabel = proto.name,
                summary = "Proxy unreachable at $host:$port (${err.message ?: "connection refused"}). Start Orbot/local proxy first."
            )
        }
    }
}
