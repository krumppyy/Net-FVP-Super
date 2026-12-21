package com.example.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.HelpOutline
import androidx.compose.material.icons.filled.Inventory2
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MenuBook
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.TipsAndUpdates
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.ui.theme.LocalTacticalColors

private data class TutorialTopic(
    val title: String,
    val whatItDoes: String,
    val exactButtons: String,
    val realWorldExample: String,
    val safetyTip: String
)

private data class TutorialChapter(
    val number: Int,
    val title: String,
    val summary: String,
    val icon: ImageVector,
    val topics: List<TutorialTopic>
)

private val GUIDEBOOK_CHAPTERS = listOf(
    TutorialChapter(
        number = 1,
        title = "Command Center & 1-Tap Profiles",
        summary = "Arming the firewall, understanding your Security Score, and switching instant security modes.",
        icon = Icons.Filled.Dashboard,
        topics = listOf(
            TutorialTopic(
                title = "The Big Circular Shield Core Button",
                whatItDoes = "Starts or pauses Net FVP Super's local on-device VPN firewall. No traffic leaves your phone to a third-party VPN server — all filtering happens privately on your device.",
                exactButtons = "Green 'SECURED' = Firewall is actively filtering. Red 'LOCKED' = Lockdown Kill-Switch is on. Blue 'OFF (OPEN)' = Firewall paused (tap to secure).",
                realWorldExample = "Tap the Shield Core once after installing. Android asks for VPN permission once — tap OK and your phone is immediately protected.",
                safetyTip = "To make protection survive reboots and stop OS task killers, open Settings > Anti-Kill & Zero-Gap Kernel Shield > enable Always-On VPN."
            ),
            TutorialTopic(
                title = "1-Tap Tactical Profiles",
                whatItDoes = "Applies a complete pre-built security recipe in a single tap so novices never need to tweak 30 switches manually.",
                exactButtons = "Balanced (everyday safe use) · Ad-Free Privacy (max ad/tracker blocking) · Travel Safe (public Wi-Fi hardening) · Gaming Ultra (low latency, background quiet) · Fortress (maximum zero-trust lockdown).",
                realWorldExample = "Sitting at an airport or café? Tap 'Travel Safe' to immediately harden Wi-Fi, block Nearby scanning, and encrypt all DNS.",
                safetyTip = "You can switch profiles anytime without losing your custom per-app rules."
            ),
            TutorialTopic(
                title = "Global SIM 1, SIM 2 & All Mobile Locks",
                whatItDoes = "Lets you shut off mobile data on SIM 1, SIM 2 / eSIM, or ALL cellular SIMs in one click while keeping Wi-Fi working normally.",
                exactButtons = "SIM 1: OPEN/LOCKED · SIM 2: OPEN/LOCKED · ALL SIM: OPEN/LOCKED pills appear on Command and at the top of the Apps screen.",
                realWorldExample = "Traveling near a border with expensive roaming on SIM 2? Tap 'SIM 2' to LOCKED — zero background apps can burn SIM 2 data.",
                safetyTip = "Global SIM locks override individual app SIM toggles until you unlock the SIM again."
            )
        )
    ),
    TutorialChapter(
        number = 2,
        title = "Compact App Matrix & Bulk Locks",
        summary = "How to read all 8 compact columns (WiFi, S1, S2, FG, BG, Ads, Lock, LD) and control 7–9 apps per screen.",
        icon = Icons.Filled.Apps,
        topics = listOf(
            TutorialTopic(
                title = "Big Right-Aligned Icons, 4+4 Thumb Mode & Hold-to-Inspect",
                whatItDoes = "Every app shows big, human-finger-friendly buttons right-aligned on a single clean row — with zero wasted space! You can also switch to 4+4 Thumb Mode (4 extra-wide buttons + a '+4' button) or hold any button to see a popup explaining exactly what it does.",
                exactButtons = "WiFi = Wi-Fi · S1 = SIM 1 · S2 = SIM 2 · FG = On-Screen · BG = Background · Ads = AdBlocker (Red=Blocked, Green=Allowed) · Lock = App Lock · LD = Lockdown Whitelist. LONG-PRESS (hold) any icon to open its Feature Inspector popup! Swipe RIGHT on any app to instantly Block All; swipe LEFT to add/remove it from the Isolation Box; tap UNDO if you ever tap by mistake.",
                realWorldExample = "Not sure what 'S2' or 'LD' does on an app? Just PRESS AND HOLD the button for half a second — a plain-English explanation pops up with a 1-tap toggle right inside!",
                safetyTip = "Use the right-edge A–Z Fast-Scrubber rail to jump straight to any letter across 100+ apps, and tap the Layout icon in the top bar to switch between Big 8-Row, 4+4 Thumb Mode, and Detailed Cards."
            ),
            TutorialTopic(
                title = "Bulk Locks Menu (3-Dot Menu in Apps)",
                whatItDoes = "Applies instant group protection across your whole phone without toggling 100 apps one by one.",
                exactButtons = "Lock ALL Apps · Lock All Installed (User) Apps · Lock All System Apps · Lock SIM 1 / SIM 2 / ALL Mobile · Foreground-Only for User Apps · Reset All to Open.",
                realWorldExample = "Want to silence chatty pre-installed bloatware? Tap 3-Dots > 'Lock All System Apps'.",
                safetyTip = "If an essential system feature stops syncing (like Maps or Play Store), tap that app's row and flip WiFi / SIM back to GREEN."
            ),
            TutorialTopic(
                title = "Per-App Inspector & Live Connections Tab",
                whatItDoes = "Tapping any app's name opens its full Control Sheet with 2 tabs: Rules Matrix and Live Connections & DNS.",
                exactButtons = "Rules tab: Apply Firewall Rules (NetGuard bypass), Block All / Allow All / FG Only, Screen-Off cut, and Collapsible 2G/3G/4G/5G radio guard. Connections tab: See every IPv4/IPv6/Domain the app talked to and Lock, BG-Lock, or Re-Resolve any single server.",
                realWorldExample = "Notice a social app secretly pinging an analytics server? Open its Connections tab and tap 'Lock' on that single domain while the rest of the app keeps working.",
                safetyTip = "Use 'Apply Firewall Rules: BYPASS' only for trusted apps (like a local printer utility) that should skip firewall filtering."
            )
        )
    ),
    TutorialChapter(
        number = 3,
        title = "Foreground / Background & Zero-Compromise Lockdown",
        summary = "How separate FG/BG rules work, including inside Lockdown Mode without weakening security.",
        icon = Icons.Filled.Lock,
        topics = listOf(
            TutorialTopic(
                title = "Foreground (FG) vs Background (BG) Explained",
                whatItDoes = "Foreground means the app is visibly open on your screen right now. Background means you minimized it, switched apps, or turned off your screen.",
                exactButtons = "FG button on app row / sheet controls active on-screen internet. BG button controls hidden background internet. Screen-Off toggle cuts internet the instant you lock your phone.",
                realWorldExample = "Keep WhatsApp FG=OPEN and BG=OPEN so messages arrive, while setting shopping & game apps to FG=OPEN and BG=BLOCKED to save battery and stop silent spying.",
                safetyTip = "Grant 'Usage Access' in Command > System Readiness so Net FVP Super knows with 100% accuracy which app is currently in Foreground!"
            ),
            TutorialTopic(
                title = "Zero-Compromise Lockdown Mode (LD ALL)",
                whatItDoes = "Lockdown Mode is an emergency kill-switch that blocks EVERY app on your phone except apps you explicitly whitelist — and even for whitelisted apps, you control FG and BG separately!",
                exactButtons = "Tap 'LD ALL' in the Apps bar or 'Kill-Switch' on Command. Open 'Lockdown Manager' to mark essential apps (e.g., Phone/WhatsApp/Bank) as OPEN, then toggle their 'LD Foreground' and 'LD Background' chips individually.",
                realWorldExample = "Whitelist your banking app with LD Foreground = OPEN and LD Background = BLOCKED. During Lockdown, your bank works ONLY while you're looking at it — and AdBlocker, Malware, DNS Bypass, STUN, and Phishing shields STILL stay 100% active!",
                safetyTip = "Unlike basic firewalls where Lockdown bypass disables all protection, Net FVP Super NEVER disables security shields for whitelisted apps."
            )
        )
    ),
    TutorialChapter(
        number = 4,
        title = "Dedicated AdBlocker Engine",
        summary = "Auto-blocking ads across all apps and manually allowing ads for individual apps when needed.",
        icon = Icons.Filled.GppBad,
        topics = listOf(
            TutorialTopic(
                title = "Global Auto-Block All Ads vs Allow All Ads",
                whatItDoes = "Intercepts requests to 45+ major mobile ad networks (DoubleClick, AdMob, UnityAds, AppLovin, Meta Audience, Taboola, Outbrain, etc.) before the ad even downloads.",
                exactButtons = "Go to Shield > Trackers & DNS > 'Dedicated AdBlocker Engine' card. Flip the master switch between 'ALLOW ALL ADS' and 'BLOCK ALL ADS'.",
                realWorldExample = "Keep Global AdBlocker set to BLOCK ALL ADS to speed up browsing, save mobile data, and stop malvertising banners inside free apps.",
                safetyTip = "Combine our local AdBlocker with an Ad-Blocking DoH provider like 'AdGuard DNS' or 'Mullvad AdBlock' in Shield for double-layer coverage!"
            ),
            TutorialTopic(
                title = "Per-App Manual Allow Ads Override",
                whatItDoes = "Some reward-based games or loyalty apps refuse to load unless their ad SDK is reachable. You can allow ads for ONLY that one app while every other app stays ad-free.",
                exactButtons = "Tap the 'Ads' column pill directly on that app's compact row (switches Red -> Green) OR open the app's detail sheet > 'Per-App AdBlocker Control' > ALLOW ADS.",
                realWorldExample = "Allow ads only on your favorite daily puzzle game while blocking ads on 120 other apps. Tap 'Reset All Per-App Ad Exceptions' in Shield anytime to re-block everywhere.",
                safetyTip = "Even when you allow ads for one app, Malware, Phishing, and Spyware C2 domains remain strictly blocked."
            )
        )
    ),
    TutorialChapter(
        number = 5,
        title = "17 Free Encrypted DNS (DoH) & VPN / Proxy Chaining",
        summary = "Encrypting DNS lookups, choosing the right free resolver, and chaining Tor/Orbot or WireGuard SOCKS5 proxies.",
        icon = Icons.Filled.Dns,
        topics = listOf(
            TutorialTopic(
                title = "17 Free Encrypted DNS-over-HTTPS (DoH) Resolvers",
                whatItDoes = "Normally your ISP or café Wi-Fi sees every website name you visit. DoH wraps all DNS lookups in bank-grade HTTPS encryption.",
                exactButtons = "Go to Shield > Trackers & DNS > Encrypted DoH Catalog. Filter by category (Privacy, AdBlock, Security, Family, EU GDPR) and tap any free resolver, then tap 'Run Live DoH Self-Test'.",
                realWorldExample = "Pick Quad9 Security for malware blocking, AdGuard DNS or Mullvad AdBlock for zero ads, Cloudflare Family / CleanBrowsing Family to filter adult sites for kids, or DNS4EU / Swiss Privacy DNS for strict privacy.",
                safetyTip = "Important: Set Android's built-in 'Private DNS' to OFF so Android does not bypass Net FVP Super's local DNS filter."
            ),
            TutorialTopic(
                title = "Upstream SOCKS5 / HTTP Proxy Chaining & External VPNs",
                whatItDoes = "Android allows only one active VPN tunnel at a time. To combine Net FVP Super's firewall + AdBlocker WITH anonymity networks like Tor (Orbot) or Shadowsocks/v2rayNG, Net FVP Super chains DNS/HTTP traffic through a local SOCKS5 or HTTP proxy!",
                exactButtons = "Go to Shield > Trackers & DNS > 'Upstream VPN / Proxy Chaining'. Tap 1-tap presets ('Tor / Orbot 127.0.0.1:9050' or 'SOCKS5 127.0.0.1:1080'), enter custom proxy details, and tap 'Test Proxy Handshake' to verify live connectivity.",
                realWorldExample = "Start Orbot in VPN-off proxy mode, then enable Tor/Orbot SOCKS5 chaining inside Net FVP Super and tap 'Test Proxy Handshake' — you'll see a green millisecond confirmation.",
                safetyTip = "If you prefer running an external full-device VPN like Proton VPN or WireGuard instead, use the detected VPN Companion shortcuts right in that card."
            )
        )
    ),
    TutorialChapter(
        number = 6,
        title = "App Lock & Biometric / Pattern / PIN Vault",
        summary = "Locking Net FVP Super and any individual, installed, or system app with Fingerprint, 3×3 Pattern, or PIN.",
        icon = Icons.Filled.Key,
        topics = listOf(
            TutorialTopic(
                title = "Setting Up Fingerprint, 3×3 Pattern & PIN",
                whatItDoes = "Protects both Net FVP Super itself AND any locked apps on your phone so nobody can peek at private chats, gallery, banking, or disable your firewall.",
                exactButtons = "Go to Settings (gear icon at top-right) > 'Multi-Modal Vault Security'. Configure a 4–6 digit PIN, draw a 3×3 Pattern (4+ dots), and enable Fingerprint / Biometric unlock.",
                realWorldExample = "Enable 'Stealth Pattern Line' so shoulder-surfers watching over your shoulder cannot see the line as you draw your pattern!",
                safetyTip = "5 consecutive failed unlock attempts automatically trigger a 30-second anti-brute-force lockout and log a HIGH severity Intrusion Alert in Shield."
            ),
            TutorialTopic(
                title = "Locking Individual, Installed, System, or All Apps",
                whatItDoes = "Monitors app launches and immediately throws a native full-screen Vault Lock overlay over any protected app.",
                exactButtons = "Open the Tools tab > App Lock (or tap the 'Lock' pill on any app in Apps). Turn ON 'App Lock Engine', pick an Auto-Relock timeout (15s–5m), and lock individual apps or use 'Lock Installed', 'Lock System', or 'Lock ALL Apps'.",
                realWorldExample = "Lock WhatsApp, Photos, Gmail, and Banking apps. Core OS apps like Emergency Dialer and SystemUI are automatically excluded so you can never lock yourself out of your phone.",
                safetyTip = "App Lock requires 'Usage Access' permission — tap the 'Grant' prompt inside Tools > App Lock to enable it in Android Settings."
            )
        )
    ),
    TutorialChapter(
        number = 7,
        title = "Safe Mobile & WhatsApp Deep Cleaner + App Uninstaller",
        summary = "Reclaiming storage safely with 100% per-file user control and cleanly separating User vs System apps.",
        icon = Icons.Filled.CleaningServices,
        topics = listOf(
            TutorialTopic(
                title = "Intelligent RAM & Total SSD Auto-Scan Cleaner + Manual Tick Checklist + Home Widget",
                whatItDoes = "Automatically scans live Memory (RAM), Total Device Storage (SSD), Health Score (0–100%), WhatsApp/Telegram/Instagram clutter, large videos, and exact SHA-256 duplicates — with 100% manual tick-box control before anything is cleaned, plus a One-Click Android Home Screen Widget!",
                exactButtons = "Open Tools > RAM & SSD. Review live RAM & SSD gauges, tap 'Pin Home Widget' to add the One-Click Cleaner Widget to your Android home screen, toggle 'Daily Background Health Check', and manually TICK ONLY the checkboxes you want in the Pre-Clean Checklist AND per-file list before tapping 'Clean Selected'.",
                realWorldExample = "WhatsApp database backups (.crypt14/.crypt15/.db) and hidden .nomedia files are automatically shielded. Recent (<7 days) files and Documents show a yellow 'Protected' badge. Nothing is ever deleted unless you explicitly tick it and confirm.",
                safetyTip = "Tap 'Clean Now' right on the Android Home Screen Widget anytime for instant 1-tap safe cache, clipboard & RAM relief without even opening the app!"
            ),
            TutorialTopic(
                title = "User vs System App Uninstaller",
                whatItDoes = "Clearly separates Installed User Apps from System / Pre-Installed Apps, showing APK size, Sideloaded warnings, and Core OS protection badges.",
                exactButtons = "Open Tools > Uninstall. Switch between 'Installed Apps' and 'System Apps'. User apps have a red 'Uninstall' button; OEM system apps have 'Disable / App Info' PLUS 1-tap 'Block Net' and 'App Lock' buttons.",
                realWorldExample = "Can't uninstall a pre-installed vendor bloatware app without root? Tap 'Block Net' to freeze its internet completely and 'Disable / App Info' to deactivate it safely.",
                safetyTip = "Packages marked 'CORE OS' are essential to Android booting and calling — the Disable button is intentionally locked so your phone can never be harmed."
            )
        )
    ),
    TutorialChapter(
        number = 8,
        title = "Next-Gen Cyber Defenses & Troubleshooting FAQ",
        summary = "Stingray 2G guard, Homograph Phishing shield, Sideload/Stalkerware Radar, and solving common issues.",
        icon = Icons.Filled.Security,
        topics = listOf(
            TutorialTopic(
                title = "2G Stingray Guard, Homograph Shield & Stalkerware Radar",
                whatItDoes = "Protects against modern hacking vectors: fake 2G cell towers (IMSI catchers), lookalike Punycode phishing links (xn-- URLs), banking trojan/stalkerware permission triads, and sideloaded APKs.",
                exactButtons = "Open Shield > DDoS & Wi-Fi tab. Review 'Protocol Hardening' (2G Downgrade Guard, IDN Homograph Guard, QUIC/STUN/Cloud C2 blocks) and scroll to 'Device & Spyware Integrity Auditor' to scan sideloaded/risky apps.",
                realWorldExample = "If a spyware app installed outside the store holds Accessibility + SMS + Overlay permissions, it lights up in red with instant 'Block Net', 'App Lock', and 'Uninstall' buttons.",
                safetyTip = "Run 'Re-Scan Device & Spyware Integrity' whenever you connect to untrusted Wi-Fi or install a new APK."
            ),
            TutorialTopic(
                title = "Troubleshooting: Why Is an App Not Loading?",
                whatItDoes = "Quick 4-step checklist whenever a legitimate app can't connect while the firewall is armed.",
                exactButtons = "1) Check if 'LD ON' (Lockdown Mode) is active in Apps. 2) Check if the app is inside an active Air-Gapped Isolation Box. 3) Check Global SIM 1 / SIM 2 / ALL SIM pills. 4) Tap the app in Apps and verify Wi-Fi/SIM/FG are GREEN.",
                realWorldExample = "Hotel or airport Wi-Fi login page not opening? Make sure 'Captive Portal Login Bypass' is set to OPEN in Shield > DDoS & Audit.",
                safetyTip = "Every single block is logged in the Traffic tab in plain English with the exact reason (e.g., ISOLATED, AD_BLOCKED, BG_BLOCKED) so you never have to guess!"
            )
        )
    ),
    TutorialChapter(
        number = 9,
        title = "App Isolation Box & Private Browser",
        summary = "Keep risky apps and websites inside stricter privacy walls that STAY ON when you switch apps.",
        icon = Icons.Filled.Inventory2,
        topics = listOf(
            TutorialTopic(
                title = "Why Isolate Apps? (Stays ON Until You Turn It OFF)",
                whatItDoes = "Isolation Box puts chosen apps inside stricter VPN + Firewall + privacy walls so they cannot leak ads, trackers, background wake-ups, home Wi-Fi scans, or IP/location info. Adding an app automatically locks its VPN & Firewall rules ON so it holds every rule across app switches and restarts.",
                exactButtons = "Open Tools > Isolation Box (or swipe LEFT on any app in Apps). Tap 'Isolate' on an app, review the switches (Blocked / Allowed / Encrypted Only), and tap 'Turn ON Isolation' or 'Open'. When done, tap 'Turn OFF & Clear Data'.",
                realWorldExample = "Testing a new shopping or untrusted APK? Put it in Isolation Box and open it. Switch to messages — the isolated app stays strictly blocked in the background and holds its rules.",
                safetyTip = "Offline Auto-Guard Intelligence watches your Isolation Box locally (zero Google calls) and shows a 1-tap 'Harden All & Lock App Rules ON' button if anything is left open."
            ),
            TutorialTopic(
                title = "Connection Encryption & SHA-256 Integrity (Honest Facts)",
                whatItDoes = "SHA-256 is an integrity fingerprint (it proves your Isolation Box rules were not changed), NOT live network encryption. Live internet traffic is encrypted with HTTPS/TLS (AES-256-GCM / ChaCha20) and encrypted DNS (DoH). Isolation Box blocks plain HTTP (port 80) and plain external DNS (port 53) without breaking normal HTTPS apps.",
                exactButtons = "Check the 'Connection Encryption & SHA-256 Integrity' card inside Tools > Isolation Box to view your live rule-snapshot SHA-256 fingerprint and make sure 'Force Encrypted HTTPS/TLS & DoH' is set to 'Encrypted Only'.",
                realWorldExample = "Even if an app tries sending a plain unencrypted web request or bypassing encrypted DNS, Isolation Box drops that unsafe request while letting encrypted HTTPS keep working.",
                safetyTip = "Without root or a Work Profile, Android does not allow creating a separate file folder for another app — Isolation Box protects network traffic, VPN routing, DNS, ads, IP/location leaks, and clipboard."
            ),
            TutorialTopic(
                title = "Private Isolated Web Browser (Multi-Tab)",
                whatItDoes = "Opens suspicious links inside a separate hardened browser container with HTTPS-Only auto-upgrade, tracking code stripping (utm_*, fbclid, gclid), No-Referrer/DNT/Sec-GPC headers, anti-fingerprinting shield (hides battery, plugins, WebRTC IP & GPS), risky download blocking (.apk/.dex/.exe/.sh), and zero third-party cookies.",
                exactButtons = "Inside Tools > Isolation Box > tap 'Private Browser' > 'Open Private Browser'. Use '+' for tabs, back arrow to keep tabs active, or 'Clear Data' to wipe all cookies, cache & tabs.",
                realWorldExample = "Got a suspicious link by text? Open it in Private Browser instead of your main browser so tracking codes and cookies never mix with your personal accounts.",
                safetyTip = "Zero Google Safe Browsing pings are sent — tap 'Clear Data' anytime for a completely fresh slate."
            )
        )
    ),
    TutorialChapter(
        number = 10,
        title = "Simple Mode vs Pro Ops Mode & Zero-Google Privacy",
        summary = "Tailor the interface to your comfort level and verify 100% zero Google dependencies.",
        icon = Icons.Filled.Tune,
        topics = listOf(
            TutorialTopic(
                title = "Simple Mode vs Pro Ops Mode",
                whatItDoes = "Lets novices enjoy a calm, plain-English dashboard while giving power users and cybersecurity engineers full live PPS waveforms and raw packet telemetry.",
                exactButtons = "Tap the 'SIMPLE / PRO' pill in the top bar on any screen, or switch it in Settings > Interface Mode.",
                realWorldExample = "Start in Simple Mode while learning the app, then flip to Pro Mode anytime you want deep Wireshark PCAP captures and live throughput graphs.",
                safetyTip = "Switching between Simple and Pro Mode never changes your firewall rules or weakens security."
            ),
            TutorialTopic(
                title = "100% Zero Google Dependencies Guarantee",
                whatItDoes = "Net FVP Super uses zero Google Play Services, zero Firebase, zero AdMob, and zero telemetry SDKs — every firewall, Isolation Box, RAM/SSD Cleaner, and Home Widget feature runs 100% locally on open Android APIs.",
                exactButtons = "All storage, backups, DNS filtering, and security audits stay strictly on your device.",
                realWorldExample = "Works identically on standard Android phones, de-Googled GrapheneOS/LineageOS devices, and completely offline tablets.",
                safetyTip = "Back up your rules anytime in Settings > JSON Backup & Restore."
            )
        )
    ),
    TutorialChapter(
        number = 11,
        title = "Payment Shield, Livestream Keep-Alive & Anti-Disconnect",
        summary = "Harden UPI & banking apps in 1 tap, stop livestreams from cutting, and keep the shield running smoothly.",
        icon = Icons.Filled.Lock,
        topics = listOf(
            TutorialTopic(
                title = "Quick Payment & Banking Shield Mode",
                whatItDoes = "Immediately hardens all payment, UPI, wallet, and banking apps by blocking cleartext HTTP (port 80), QUIC UDP/443 bypasses, WebRTC STUN IP leaks, and background traffic — plus optional auto App Lock!",
                exactButtons = "Tap 'Pay Shield: ON/OFF' right on the Home Dashboard or inside Shield > Ads, DNS & VPN.",
                realWorldExample = "Before paying on PhonePe, Paytm, GPay, or mobile banking over public Wi-Fi, tap 'Pay Shield: ON' to seal every cleartext or WebRTC leak automatically.",
                safetyTip = "You can tag or untag any app as 'Payment' inside Apps > Tap App > Payment & Banking Shield Tag."
            ),
            TutorialTopic(
                title = "Livestream Anti-Cut & Anti-Auto-Disconnect Protection",
                whatItDoes = "Prevents YouTube, Twitch, Kick, TikTok, Instagram Live, Hotstar, or Discord streams from freezing or dropping under strict firewall / DDoS limits, while actively guarding Net FVP Super against task-killers and competing VPN revokes.",
                exactButtons = "Toggle 'Stream Keep-Alive' on the Home Dashboard, or mark custom streaming apps under Apps > Tap App > Livestream Anti-Cut. Check Shield > DDoS & Audit for competing cleaner/killer radar.",
                realWorldExample = "Watching a high-bitrate 4K stream while DDoS Rate Limiting is active? Livestream Anti-Cut automatically exempts tagged streaming apps from burst throttling and sudden background cuts.",
                safetyTip = "Set Battery to Unrestricted and Always-On VPN in Shield > Anti-Auto-Disconnect for rock-solid 24/7 uptime."
            )
        )
    ),
    TutorialChapter(
        number = 12,
        title = "Antivirus Scanner, Cloud Threat DB, Vault & Vulnerability Hub",
        summary = "Modular malware/rootkit scanning, daily HTTPS threat updates, AES-256 passwords & notes, and stack loophole defense.",
        icon = Icons.Filled.Security,
        topics = listOf(
            TutorialTopic(
                title = "Modular Malware, Rootkit & Cloud Threat DB",
                whatItDoes = "Scans installed apps, hidden-icon sideloads, rootkits/Magisk/Frida hooks, MITM CA certificates, and downloaded payloads — with individual checkboxes so you have 100% control — plus optional daily HTTPS cloud threat list updates.",
                exactButtons = "Open Tools > AV & Vulns. Check only the scan modules you want, tap 'Run Custom AV & Rootkit Scan', or tap 'Update DB' for daily open community malware feeds.",
                realWorldExample = "Trust a developer tool you installed manually? Tap 'Trust / Ignore' on that finding to keep it allowlisted across future scans.",
                safetyTip = "Tap 'Harden All' inside the Vulnerability Hub to seal IPv4, IPv6 ::ffff:, Browser XSS/WebRTC, DNS Rebinding, Cloud IMDS SSRF, PHP, and .NET loopholes at once."
            ),
            TutorialTopic(
                title = "AES-256 Password Manager, Secure Notepad & 1-Tap Cleaner Presets",
                whatItDoes = "Stores passwords (with strong generator & strength bar) and private recovery notes encrypted offline using hardware AndroidKeyStore AES-256-GCM, plus upgraded RAM & SSD Cleaner with 1-tap guided SAF folder presets and per-app cache stats.",
                exactButtons = "Open Tools > Pass & Notes to save encrypted logins/notes, or Tools > RAM & SSD to tap '+ Downloads / + WhatsApp Media / + Telegram' and 'Grant Usage Access' for per-app cache breakdown.",
                realWorldExample = "Need to clear heavy WhatsApp thumbnails or leftover empty folders? Tap '+ WhatsApp Media', review the exact items, tick them manually, and clean safely.",
                safetyTip = "Set up a Vault PIN or 3×3 Pattern in Settings so passwords and notes auto-lock behind Vault authentication."
            )
        )
    ),
    TutorialChapter(
        number = 13,
        title = "Each-App Permissions Manager & Live Cloud AV Feeds",
        summary = "Select or cut off individual permissions per app across Installed & System tabs, plus verified daily AV feeds.",
        icon = Icons.Filled.Lock,
        topics = listOf(
            TutorialTopic(
                title = "Individual Checkboxes & 1-Click Permission Cutoff",
                whatItDoes = "Inspects Camera, Mic, Location, SMS/OTP, Contacts, Files, Nearby & Special Overlay privileges separately for Installed Apps and System Apps, lets you tick/untick each permission individually, and supports 1-Click Cutoff across a whole tab or all non-core apps.",
                exactButtons = "Open Tools > Permissions (or Command > App Permissions, or tap the shield icon in any app sheet). Uncheck any permission checkbox or tap 'Cutoff Installed' / 'Cutoff ALL Apps' — optional Full Internet cut included.",
                realWorldExample = "Want a utility app to keep working while never leaking Camera/Location in the background? Uncheck Camera & Location — Net FVP seals Background/Trackers/Nearby immediately, flags 'OS Exposed' drift, and gives 1-tap Settings revocation + ADB batch script.",
                safetyTip = "Essential CORE OS Android packages are automatically shielded from bulk cutoffs so calling and Android stability stay intact."
            ),
            TutorialTopic(
                title = "5 Free Keyless Cloud Threat Feeds & EICAR Engine Verify",
                whatItDoes = "Updates malware & phishing domains plus MalwareBazaar SHA-256 hashes daily over HTTPS (HaGeZi TIF, Phishing.Database, OpenPhish, StevenBlack, Abuse.ch MalwareBazaar) with 0 Google dependencies and zero API keys required.",
                exactButtons = "Open Tools > AV & Vulns. Tap 'Update Cloud DB' to see per-provider sync status, or tap 'Verify Engine' to run the industry-standard EICAR SHA-256 self-test.",
                realWorldExample = "Newly synced MalwareBazaar digests and phishing domains immediately feed both the local AV APK/file scanner and the VPN DNS sinkhole.",
                safetyTip = "Keep 'Daily Cloud Threat DB Sync' toggled ON so your phone refreshes threat intelligence automatically every 24 hours."
            )
        )
    ),
    TutorialChapter(
        number = 14,
        title = "Essential-Only Lockdown, Stream Hold, Zero-Log & Advisor",
        summary = "1-tap essential apps in Lockdown, keeping livestreams connected, background tracker discovery, IP/location blocking & Setup Advisor.",
        icon = Icons.Filled.Security,
        topics = listOf(
            TutorialTopic(
                title = "Per-App Essential-Only Lockdown & Stream Hold",
                whatItDoes = "Let any app work in Lockdown Mode with ONLY essential connections (ads, FG+BG trackers, cleartext HTTP, IP-sharing, and location endpoints stay blocked). For livestream apps (Bigo, Papaya, Happs, etc.), Stream Hold keeps live media sockets up across Kill-Switch ON/OFF while blocking SDK telemetry and push/control domains.",
                exactButtons = "Tap the 'LD' pill on any app row (switches to LD-E Essential-Only) or open the app sheet > 'Allow in Lockdown (Essential-Only)' and 'Stream Hold'.",
                realWorldExample = "Keep Happs Live or Bigo connected while toggling Kill-Switch without losing your room. Note: non-root Android cannot modify third-party APKs or strip server-side encrypted TLS PIN-lock dialogs sent on the main stream socket.",
                safetyTip = "Always review newly spotted livestream telemetry/push domains in Traffic > Discovered."
            ),
            TutorialTopic(
                title = "Discovery Scanner, Zero-Log VPN, IP/Location & Setup Advisor",
                whatItDoes = "Continuous scanner lists newly spotted trackers, ads, push/control hosts, IP-sharing, location APIs, and permission drift across Open/Secure/Lockdown modes. Strict Zero-Log stops disk packet logging and enforces zero-log DoH failover. Setup Advisor inspects your whole setup and offers 1-tap fixes.",
                exactButtons = "Open Traffic > Discovered to Block App / Block Global / Allow. Open Shield > Zero-Log VPN, IP Sharing & Location Shield. Open Tools > Advisor (or Command > Advisor) to review flaws and tap 'Apply Safe Fixes'.",
                realWorldExample = "Not sure why DNS or battery might leak? Open Tools > Advisor to read each flaw in plain English and fix it in one tap.",
                safetyTip = "Grant Android OS Location permissions sparingly — Net FVP blocks Geo-IP/A-GPS network endpoints, and links straight to OS Location Settings for GPS toggles."
            )
        )
    ),
    TutorialChapter(
        number = 15,
        title = "System Audit Lab, Root Checker & Zero-Google Diagnostics",
        summary = "Separate read-only lab for APK security flags, user-granted storage artifacts, Auto/Pro/Expert modes, Root Checker & sanitized ADB/AI export.",
        icon = Icons.Filled.Security,
        topics = listOf(
            TutorialTopic(
                title = "Auto-Intelligent, Pro & Expert Modes (What Each Does)",
                whatItDoes = "Auto-Intelligent translates findings into plain English and offers a single 1-tap safe fix (blocking internet for debuggable third-party apps). Pro shows exact flags, package names, and per-app actions. Expert shows read-only ADB checks and developer manifest hardening snippets for your own apps.",
                exactButtons = "Open Tools > Audit Lab (or tap 'System Audit Lab' on Home). Switch between Auto, Pro, and Expert chips at the top, then tap 'Run Full Audit'.",
                realWorldExample = "Spot a sideloaded app with FLAG_DEBUGGABLE or cleartext HTTP enabled? Use Auto-Fix to cut its internet immediately, or switch to Expert to copy the read-only dumpsys verification command.",
                safetyTip = "This lab is strictly read-only: Android signature rules prohibit modifying or injecting debug flags into third-party signed APKs, so Net FVP Super never tampers with other apps."
            ),
            TutorialTopic(
                title = "Root Checker & Automatic Permission Adaptation",
                whatItDoes = "Checks su binaries, Magisk/KernelSU/APatch artifacts, legacy Superuser APKs, ROM signing keys, BusyBox, and ro.debuggable. Automatically tunes the engine and displays ROOTED MODE or NON-ROOTED MODE across the top bar, Home, and Settings.",
                exactButtons = "Tap 'Check' inside Root Checker (inside Audit Lab) or 'Re-Detect Device & Auto-Tune' in Settings > Device Mode. In Rooted Mode, Settings unlocks copyable Apply and Rollback iptables scripts.",
                realWorldExample = "On a standard unrooted phone, Net FVP Super runs tuned Non-Root VpnService with zero root attempts. On a genuinely rooted phone, it adapts to Rooted Hybrid and provides inspectable scripts.",
                safetyTip = "Net FVP Super never runs exploits to root a device and never executes hidden root shell commands behind your back."
            ),
            TutorialTopic(
                title = "Storage Artifact Scan & Zero-Google Report Export",
                whatItDoes = "Scans folders you explicitly grant via Android's folder picker (Downloads, WhatsApp Media, etc.) for loose APKs, .env/.pem/.jks key files, loose .dex/.so binaries, and huge debug logs — with zero Google, Firebase, or cloud AI SDK dependencies.",
                exactButtons = "Tap 'Folders' inside System Audit Lab to grant or review folders, then tap 'Copy Report' to export a sanitized Markdown summary (no Vault passwords or notes) that you can paste manually into ADB, Antigravity, or any external AI tool.",
                realWorldExample = "Accidentally saved a server .pem or .env file in Downloads? Audit Lab flags it as HIGH severity so you can move or shred it safely.",
                safetyTip = "Because of Android Scoped Storage (Android 11+), non-root apps cannot read other apps' private /data/data folders — keeping your apps isolated."
            )
        )
    )
)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun NoviceTutorialGuideSheet(
    onDismiss: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val tactical = LocalTacticalColors.current
    var searchQuery by remember { mutableStateOf("") }
    var expandedChapter by remember { mutableStateOf<Int?>(1) }

    val filteredChapters = remember(searchQuery) {
        if (searchQuery.isBlank()) {
            GUIDEBOOK_CHAPTERS
        } else {
            val q = searchQuery.trim()
            GUIDEBOOK_CHAPTERS.mapNotNull { chapter ->
                val matchingTopics = chapter.topics.filter { t ->
                    t.title.contains(q, true) ||
                        t.whatItDoes.contains(q, true) ||
                        t.exactButtons.contains(q, true) ||
                        t.realWorldExample.contains(q, true) ||
                        t.safetyTip.contains(q, true)
                }
                if (chapter.title.contains(q, true) || chapter.summary.contains(q, true)) {
                    chapter
                } else if (matchingTopics.isNotEmpty()) {
                    chapter.copy(topics = matchingTopics)
                } else {
                    null
                }
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 4.dp)
                .testTag("novice_tutorial_guide_sheet"),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // Header
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Filled.MenuBook,
                    contentDescription = "Tutorial Guidebook",
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(26.dp)
                )
                Spacer(Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Interactive Novice Tutor & Guidebook",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Plain-English manual explaining every button, shield & tool",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            // Live Search Bar
            OutlinedTextField(
                value = searchQuery,
                onValueChange = {
                    searchQuery = it
                    if (it.isNotBlank()) expandedChapter = null
                },
                placeholder = { Text("Search any feature (e.g. Lockdown, Ads, SIM 2, Pattern, WhatsApp)...") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = "Search guidebook") },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().testTag("tutorial_search_input")
            )

            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 320.dp, max = 560.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (searchQuery.isBlank()) {
                    // 60-Second Novice Quick-Start Card
                    item {
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = MaterialTheme.colorScheme.primary.copy(alpha = 0.10f),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Filled.TipsAndUpdates, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("60-SECOND NOVICE QUICK-START", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)
                                }
                                Text("1. Command Tab → Tap the big Shield Core circle to start protection & check the Smart Health Bar.", style = MaterialTheme.typography.bodySmall)
                                Text("2. Apps Tab → Big right-aligned buttons (Green = OPEN, Red = BLOCKED). HOLD any button to see what it does, or swipe Right to Block / Left to Isolate!", style = MaterialTheme.typography.bodySmall)
                                Text("3. Tools > Isolation Box → Lock apps or web links inside strict VPN + Firewall + HTTPS-Only rules that stay ON until you tap Turn OFF.", style = MaterialTheme.typography.bodySmall)
                                Text("4. Tools > RAM & SSD → Auto-scan live memory & storage, manually tick checkboxes before cleaning, and pin the 1-Click Home Screen Widget.", style = MaterialTheme.typography.bodySmall)
                                Text("5. Top Bar → Flip SIMPLE / PRO mode anytime, or open Settings for 10 Dark/Light themes & Vault Lock.", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }

                    // Visual Button & Color Legend
                    item {
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                            border = BorderStroke(1.dp, tactical.cardBorder),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("VISUAL BUTTON COLOR LEGEND", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    LegendChip("GREEN = OPEN / Allowed", tactical.safe)
                                    LegendChip("RED = BLOCKED / Secured", tactical.threat)
                                    LegendChip("S1 / S2 = Dual-SIM Data", MaterialTheme.colorScheme.primary)
                                    LegendChip("FG = App On Screen", tactical.safe)
                                    LegendChip("BG = Hidden Background", tactical.trackerAccent)
                                    LegendChip("Ads = AdBlocker", tactical.threat)
                                    LegendChip("Lock = Vault App Lock", tactical.warning)
                                    LegendChip("LD = Lockdown Whitelist", tactical.threat)
                                }
                            }
                        }
                    }
                }

                // Expandable Chapters
                itemsIndexed(filteredChapters, key = { _, ch -> ch.number }) { _, chapter ->
                    val isExpanded = searchQuery.isNotBlank() || expandedChapter == chapter.number
                    Card(
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        border = BorderStroke(
                            1.dp,
                            if (isExpanded) MaterialTheme.colorScheme.primary.copy(alpha = 0.6f) else tactical.cardBorder
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(16.dp))
                                    .clickable {
                                        expandedChapter = if (expandedChapter == chapter.number) null else chapter.number
                                    }
                                    .padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                                ) {
                                    Icon(
                                        imageVector = chapter.icon,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.padding(8.dp).size(20.dp)
                                    )
                                }
                                Spacer(Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "Chapter ${chapter.number}: ${chapter.title}",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Text(
                                        text = chapter.summary,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Icon(
                                    imageVector = if (isExpanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                                    contentDescription = if (isExpanded) "Collapse chapter" else "Expand chapter"
                                )
                            }

                            AnimatedVisibility(visible = isExpanded) {
                                Column(
                                    modifier = Modifier.padding(start = 14.dp, end = 14.dp, bottom = 14.dp),
                                    verticalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    HorizontalDivider(color = tactical.cardBorder)
                                    chapter.topics.forEach { topic ->
                                        Surface(
                                            shape = RoundedCornerShape(12.dp),
                                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Column(
                                                modifier = Modifier.padding(12.dp),
                                                verticalArrangement = Arrangement.spacedBy(6.dp)
                                            ) {
                                                Text(
                                                    text = topic.title,
                                                    style = MaterialTheme.typography.titleSmall,
                                                    color = MaterialTheme.colorScheme.primary,
                                                    fontWeight = FontWeight.Bold
                                                )
                                                GuideDetailLine("What it does:", topic.whatItDoes)
                                                GuideDetailLine("Exact buttons:", topic.exactButtons)
                                                GuideDetailLine("Example:", topic.realWorldExample)
                                                Surface(
                                                    shape = RoundedCornerShape(8.dp),
                                                    color = tactical.safe.copy(alpha = 0.12f),
                                                    modifier = Modifier.fillMaxWidth()
                                                ) {
                                                    Row(
                                                        modifier = Modifier.padding(8.dp),
                                                        verticalAlignment = Alignment.Top
                                                    ) {
                                                        Icon(Icons.Filled.HelpOutline, null, tint = tactical.safe, modifier = Modifier.size(15.dp))
                                                        Spacer(Modifier.width(6.dp))
                                                        Text(
                                                            text = "Tip: ${topic.safetyTip}",
                                                            style = MaterialTheme.typography.labelSmall,
                                                            color = MaterialTheme.colorScheme.onSurface
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if (filteredChapters.isEmpty()) {
                    item {
                        Text(
                            text = "No matching guide topic found for \"$searchQuery\". Try searching: Lockdown, SIM, Ads, DoH, Proxy, Pattern, Cleaner, or Uninstall.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }

                item { Spacer(Modifier.height(24.dp)) }
            }
        }
    }
}

@Composable
private fun LegendChip(text: String, tint: Color) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = tint.copy(alpha = 0.15f),
        border = BorderStroke(0.8.dp, tint.copy(alpha = 0.5f))
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = tint,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
        )
    }
}

@Composable
private fun GuideDetailLine(prefix: String, body: String) {
    Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
        Text(
            text = prefix,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onSurface
        )
        Text(
            text = body,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
