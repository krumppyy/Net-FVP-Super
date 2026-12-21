package com.example.vpn

import com.example.data.model.DeviceRootMode
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPreferences
import java.io.File

/**
 * One-button optimizer toggling between Non-Root (Android VpnService) and Rooted (Hybrid iptables + AppOps)
 * configurations. Checks real `su` binary presence honestly and never fakes root privileges.
 */
object DeviceModeOptimizer {

    private val COMMON_SU_PATHS = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/vendor/bin/su",
        "/system/app/Superuser.apk",
        "/data/adb/ksu/bin/ksud",
        "/data/adb/magisk/magisk"
    )

    fun isSuBinaryPresent(): Boolean = runCatching {
        COMMON_SU_PATHS.any { path -> File(path).exists() }
    }.getOrDefault(false)

    fun applyMode(
        prefs: FirewallPreferences,
        targetMode: DeviceRootMode
    ): FirewallPreferences = when (targetMode) {
        DeviceRootMode.NON_ROOT_VPN -> prefs.copy(
            deviceRootMode = DeviceRootMode.NON_ROOT_VPN,
            engineMode = EngineMode.HYBRID_TUN,
            preventAutoDisconnect = true,
            autoReconnectOnRevoke = true,
            autoStartOnBoot = true,
            ipv6LeakProtection = true,
            dohEnabled = true,
            allowPlaintextDnsFallback = false
        )

        DeviceRootMode.ROOT_HYBRID -> prefs.copy(
            deviceRootMode = DeviceRootMode.ROOT_HYBRID,
            engineMode = EngineMode.ROOT_IPTABLES,
            preventAutoDisconnect = true,
            autoReconnectOnRevoke = true,
            autoStartOnBoot = true,
            ipv6LeakProtection = true,
            dohEnabled = true,
            allowPlaintextDnsFallback = false
        )
    }

    /**
     * Generates a safe, inspectable shell script for genuinely rooted devices (Magisk/KernelSU/SuperSU).
     * Never silently executes privileged commands behind the user's back.
     */
    fun buildRootScript(
        blockedPackagesWithUids: List<Pair<String, Int>>,
        strictAntiDisconnect: Boolean
    ): String = buildString {
        appendLine("#!/system/bin/sh")
        appendLine("# Net FVP Super — Root Hybrid Hardening Script (Inspect before running as root)")
        appendLine("iptables -N NETFVP_OUT 2>/dev/null || iptables -F NETFVP_OUT")
        appendLine("ip6tables -N NETFVP_OUT 2>/dev/null || ip6tables -F NETFVP_OUT")
        appendLine("iptables -C OUTPUT -j NETFVP_OUT 2>/dev/null || iptables -I OUTPUT 1 -j NETFVP_OUT")
        appendLine("ip6tables -C OUTPUT -j NETFVP_OUT 2>/dev/null || ip6tables -I OUTPUT 1 -j NETFVP_OUT")
        if (strictAntiDisconnect) {
            appendLine("# Enforce Always-On VPN lock via Android global settings")
            appendLine("settings put secure always_on_vpn_lockdown 1")
            appendLine("settings put global private_dns_mode hostname")
        }
        blockedPackagesWithUids.take(40).forEach { (pkg, uid) ->
            appendLine("# Block $pkg (uid $uid)")
            appendLine("iptables -A NETFVP_OUT -m owner --uid-owner $uid -j REJECT --reject-with icmp-net-unreachable")
            appendLine("ip6tables -A NETFVP_OUT -m owner --uid-owner $uid -j REJECT --reject-with icmp6-adm-prohibited")
        }
        appendLine("echo \"Net FVP Super root rules applied (${blockedPackagesWithUids.size.coerceAtMost(40)} apps).\"")
    }
}
