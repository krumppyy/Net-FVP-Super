package com.example.vpn

import android.os.Build
import com.example.data.model.DeviceRootMode
import com.example.data.model.EngineMode
import com.example.data.model.FirewallPreferences
import java.io.File

data class RootDetectionResult(
    val isRooted: Boolean = false,
    val detectedIndicators: List<String> = emptyList(),
    val modeLabel: String = "NON-ROOTED MODE",
    val summary: String = "No root binaries detected. Running tuned Android VpnService protection."
)

/**
 * Auto-detects whether the device is genuinely rooted or non-rooted and tunes firewall defaults
 * appropriately for each environment. Never fakes root privileges and never silently executes
 * privileged shell commands — provides copyable Apply and Rollback scripts for rooted users.
 */
object DeviceModeOptimizer {

    private val COMMON_SU_PATHS = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/vendor/bin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/system/app/Superuser.apk",
        "/data/adb/ksu/bin/ksud",
        "/data/adb/magisk/magisk",
        "/data/adb/ap/bin/apd"
    )

    fun detectRootEnvironment(): RootDetectionResult {
        val indicators = mutableListOf<String>()
        for (path in COMMON_SU_PATHS) {
            if (runCatching { File(path).exists() }.getOrDefault(false)) {
                indicators += "Found: $path"
            }
        }
        val pathEnv = runCatching { System.getenv("PATH").orEmpty() }.getOrDefault("")
        pathEnv.split(":").filter { it.isNotBlank() }.forEach { dir ->
            val candidate = File(dir, "su")
            if (runCatching { candidate.exists() && candidate.canExecute() }.getOrDefault(false)) {
                val label = "Executable su in $dir"
                if (label !in indicators) indicators += label
            }
        }
        val tags = runCatching { Build.TAGS.orEmpty() }.getOrDefault("")
        if (tags.contains("test-keys", ignoreCase = true)) {
            indicators += "ROM signed with test-keys"
        }

        val isRooted = indicators.isNotEmpty()
        return RootDetectionResult(
            isRooted = isRooted,
            detectedIndicators = indicators,
            modeLabel = if (isRooted) "ROOTED MODE" else "NON-ROOTED MODE",
            summary = if (isRooted) {
                "Root indicators detected (${indicators.size}). Tuned for Rooted Hybrid + optional iptables hardening."
            } else {
                "Standard unrooted Android detected. Tuned for Non-Root VpnService with Always-On anti-disconnect."
            }
        )
    }

    fun isSuBinaryPresent(): Boolean = detectRootEnvironment().isRooted

    fun targetModeForDetection(detection: RootDetectionResult): DeviceRootMode =
        if (detection.isRooted) DeviceRootMode.ROOT_HYBRID else DeviceRootMode.NON_ROOT_VPN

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
            allowPlaintextDnsFallback = false,
            blockDnsBypassPorts = true,
            blockDangerousPorts = true
        )

        DeviceRootMode.ROOT_HYBRID -> prefs.copy(
            deviceRootMode = DeviceRootMode.ROOT_HYBRID,
            engineMode = EngineMode.ROOT_IPTABLES,
            preventAutoDisconnect = true,
            autoReconnectOnRevoke = true,
            autoStartOnBoot = true,
            ipv6LeakProtection = true,
            dohEnabled = true,
            allowPlaintextDnsFallback = false,
            blockDnsBypassPorts = true,
            blockDangerousPorts = true,
            blockQuicUdp443 = true,
            dnsRebindingGuardEnabled = true
        )
    }

    /**
     * Generates a safe, inspectable shell script for genuinely rooted devices (Magisk/KernelSU/APatch/SuperSU).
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
            appendLine("settings put global private_dns_mode off")
        }
        blockedPackagesWithUids.take(40).forEach { (pkg, uid) ->
            appendLine("# Block $pkg (uid $uid)")
            appendLine("iptables -A NETFVP_OUT -m owner --uid-owner $uid -j REJECT --reject-with icmp-net-unreachable")
            appendLine("ip6tables -A NETFVP_OUT -m owner --uid-owner $uid -j REJECT --reject-with icmp6-adm-prohibited")
        }
        appendLine("echo \"Net FVP Super root rules applied (${blockedPackagesWithUids.size.coerceAtMost(40)} apps).\"")
    }

    /**
     * Clean rollback script to completely remove Net FVP Super iptables rules if desired.
     */
    fun buildRollbackScript(): String = buildString {
        appendLine("#!/system/bin/sh")
        appendLine("# Net FVP Super — Safe Root Rollback Script")
        appendLine("iptables -D OUTPUT -j NETFVP_OUT 2>/dev/null || true")
        appendLine("ip6tables -D OUTPUT -j NETFVP_OUT 2>/dev/null || true")
        appendLine("iptables -F NETFVP_OUT 2>/dev/null || true")
        appendLine("ip6tables -F NETFVP_OUT 2>/dev/null || true")
        appendLine("iptables -X NETFVP_OUT 2>/dev/null || true")
        appendLine("ip6tables -X NETFVP_OUT 2>/dev/null || true")
        appendLine("echo \"Net FVP Super root rules removed.\"")
    }
}
