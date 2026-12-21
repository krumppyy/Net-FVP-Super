package com.example.ui.components

import android.annotation.SuppressLint
import android.net.Uri
import android.webkit.CookieManager
import android.webkit.GeolocationPermissions
import android.webkit.PermissionRequest
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.example.isolation.IsolationBoxRuntime
import com.example.isolation.IsolationSessionState
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoTelemetryStyle
import java.io.ByteArrayInputStream

private val SANDBOX_BLOCKED_HOST_FRAGMENTS = listOf(
    "doubleclick.net",
    "googlesyndication.com",
    "google-analytics.com",
    "googletagmanager.com",
    "facebook.net",
    "connect.facebook.net",
    "ads-twitter.com",
    "analytics.tiktok.com",
    "appsflyer.com",
    "adjust.com",
    "taboola.com",
    "outbrain.com",
    "adnxs.com",
    "criteo.com",
    "scorecardresearch.com",
    "quantserve.com",
    "amazon-adsystem.com",
    "moatads.com",
    "unityads.unity3d.com",
    "applovin.com",
    "api.ipify.org",
    "ipify.org",
    "ipinfo.io",
    "ip-api.com",
    "icanhazip.com",
    "ifconfig.me",
    "whoer.net",
    "ipleak.net",
    "browserleaks.com",
    "ipapi.co",
    "ipgeolocation.io",
    "location.services.mozilla.com",
    "izatcloud.net",
    "stunprotocol.org"
)

private val SANDBOX_PRIVACY_HEADERS = mapOf(
    "Referer" to "",
    "DNT" to "1",
    "Sec-GPC" to "1"
)

/**
 * Hardened multi-tab Isolated Private WebApp Sandbox.
 * Tabs persist in IsolationBoxRuntime even when you minimize the sheet or switch to other Android apps.
 * Only tapping "Clear Data" manually removes cookies, WebStorage, and sandbox cache.
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun IsolatedWebSandboxDialog(
    isolationState: IsolationSessionState,
    blockedDomains: Set<String>,
    blockCleartextHttp: Boolean = true,
    onDismissKeepRunning: () -> Unit,
    onShredSandboxData: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val fallbackTab = remember {
        com.example.data.model.IsolatedWebTab(
            id = "default_ddg",
            title = "DuckDuckGo (Isolated)",
            url = "https://duckduckgo.com/"
        )
    }
    val activeTab = isolationState.webTabs.firstOrNull { it.id == isolationState.activeWebTabId }
        ?: isolationState.webTabs.firstOrNull()
        ?: fallbackTab

    val currentActiveTab by androidx.compose.runtime.rememberUpdatedState(activeTab)
    val currentBlockedDomains by androidx.compose.runtime.rememberUpdatedState(blockedDomains)

    var addressInput by remember(activeTab.id) { mutableStateOf(activeTab.url) }
    var lastLoadedTabId by remember { mutableStateOf(activeTab.id) }
    var isLoading by remember { mutableStateOf(false) }
    var webViewRef by remember { mutableStateOf<WebView?>(null) }

    Dialog(
        onDismissRequest = onDismissKeepRunning,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxSize()
                .testTag("isolated_web_sandbox_dialog"),
            color = MaterialTheme.colorScheme.background
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                // Top Bar: Persistent Sandbox Banner + Keep-Alive Minimize + Manual Shred
                Surface(
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(0.8.dp, tactical.cyanAccent.copy(alpha = 0.45f))
                ) {
                    Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            IconButton(
                                onClick = onDismissKeepRunning,
                                modifier = Modifier.size(44.dp)
                            ) {
                                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Return keeping sandbox active")
                            }
                            Icon(
                                Icons.Filled.Shield,
                                contentDescription = null,
                                tint = tactical.cyanAccent,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "Isolated Web Sandbox · Stays Active",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    "${isolationState.totalWebTrackersBlocked} trackers/downloads blocked · HTTPS · Anti-Fingerprint",
                                    style = MonoTelemetryStyle,
                                    color = tactical.safe,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            FilledTonalButton(
                                onClick = {
                                    webViewRef?.apply {
                                        clearCache(true)
                                        clearHistory()
                                        clearFormData()
                                    }
                                    runCatching {
                                        CookieManager.getInstance().removeAllCookies(null)
                                        CookieManager.getInstance().flush()
                                        WebStorage.getInstance().deleteAllData()
                                    }
                                    onShredSandboxData()
                                },
                                colors = ButtonDefaults.filledTonalButtonColors(
                                    containerColor = tactical.threat.copy(alpha = 0.16f),
                                    contentColor = tactical.threat
                                ),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.height(48.dp).testTag("web_sandbox_shred_button")
                            ) {
                                Icon(Icons.Filled.DeleteForever, null, Modifier.size(15.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Clear Data", style = MaterialTheme.typography.labelSmall)
                            }
                        }

                        Spacer(Modifier.height(6.dp))

                        // URL / Search Bar
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            OutlinedTextField(
                                value = addressInput,
                                onValueChange = { addressInput = it },
                                singleLine = true,
                                leadingIcon = {
                                    Icon(Icons.Filled.Lock, null, tint = tactical.safe, modifier = Modifier.size(16.dp))
                                },
                                placeholder = { Text("Enter URL or private search...", style = MaterialTheme.typography.bodySmall) },
                                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                                keyboardActions = KeyboardActions(
                                    onGo = {
                                        val normalized = IsolationBoxRuntime.normalizeUrl(addressInput)
                                        val uri = android.net.Uri.parse(normalized)
                                        val scheme = uri.scheme?.lowercase().orEmpty()
                                        val host = uri.host?.lowercase().orEmpty()
                                        val blockedTarget = (scheme != "https" && (blockCleartextHttp || scheme != "http")) ||
                                            isBlockedSandboxHost(host, currentBlockedDomains) ||
                                            com.example.vpn.PacketInspector.isPrivateOrMetadataIp(host) ||
                                            com.example.vpn.PacketInspector.inspectUrlOrPayloadForExploit(normalized) != null
                                        if (!blockedTarget && !IsolationBoxRuntime.isBlockedDownloadUrl(normalized)) {
                                            addressInput = normalized
                                            IsolationBoxRuntime.updateWebTabMeta(activeTab.id, normalized, normalized)
                                            webViewRef?.loadUrl(normalized, SANDBOX_PRIVACY_HEADERS)
                                        } else {
                                            IsolationBoxRuntime.recordWebTrackerBlocked(activeTab.id)
                                        }
                                    }
                                ),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(
                                onClick = {
                                    val normalized = IsolationBoxRuntime.normalizeUrl(addressInput)
                                    val uri = android.net.Uri.parse(normalized)
                                    val scheme = uri.scheme?.lowercase().orEmpty()
                                    val host = uri.host?.lowercase().orEmpty()
                                    val blockedTarget = (scheme != "https" && (blockCleartextHttp || scheme != "http")) ||
                                        isBlockedSandboxHost(host, currentBlockedDomains) ||
                                        com.example.vpn.PacketInspector.isPrivateOrMetadataIp(host) ||
                                        com.example.vpn.PacketInspector.inspectUrlOrPayloadForExploit(normalized) != null
                                    if (!blockedTarget && !IsolationBoxRuntime.isBlockedDownloadUrl(normalized)) {
                                        addressInput = normalized
                                        IsolationBoxRuntime.updateWebTabMeta(activeTab.id, normalized, normalized)
                                        webViewRef?.loadUrl(normalized, SANDBOX_PRIVACY_HEADERS)
                                    } else {
                                        IsolationBoxRuntime.recordWebTrackerBlocked(activeTab.id)
                                    }
                                },
                                modifier = Modifier.minimumInteractiveComponentSize()
                            ) {
                                Icon(Icons.Filled.Refresh, contentDescription = "Go or reload")
                            }
                        }

                        Spacer(Modifier.height(6.dp))

                        // Persistent Multi-Tab Strip
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            isolationState.webTabs.forEach { tab ->
                                val selected = tab.id == activeTab.id
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = if (selected) tactical.cyanAccent.copy(alpha = 0.22f)
                                    else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                    border = BorderStroke(
                                        width = if (selected) 1.2.dp else 0.7.dp,
                                        color = if (selected) tactical.cyanAccent else tactical.cardBorder
                                    ),
                                    onClick = { IsolationBoxRuntime.selectWebTab(tab.id) }
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        modifier = Modifier.padding(start = 10.dp, end = 4.dp, top = 5.dp, bottom = 5.dp)
                                    ) {
                                        Text(
                                            text = tab.title.take(18),
                                            style = MaterialTheme.typography.labelSmall,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Spacer(Modifier.width(4.dp))
                                        IconButton(
                                            onClick = { IsolationBoxRuntime.closeWebTab(tab.id) },
                                            modifier = Modifier.minimumInteractiveComponentSize()
                                        ) {
                                            Icon(Icons.Filled.Close, contentDescription = "Close tab", modifier = Modifier.size(14.dp))
                                        }
                                    }
                                }
                            }
                            FilledTonalButton(
                                onClick = { IsolationBoxRuntime.openOrSelectWebTab("https://duckduckgo.com/", "New Isolated Tab") },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                modifier = Modifier.height(30.dp)
                            ) {
                                Icon(Icons.Filled.Add, null, Modifier.size(14.dp))
                                Text("Tab", style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }

                if (isLoading) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth().height(2.dp))
                }

                // Hardened Sandboxed WebView
                Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                    AndroidView(
                        modifier = Modifier.fillMaxSize(),
                        factory = { ctx ->
                            WebView(ctx).apply {
                                val cm = CookieManager.getInstance()
                                cm.setAcceptCookie(true)
                                cm.setAcceptThirdPartyCookies(this, false)

                                settings.javaScriptEnabled = true
                                settings.domStorageEnabled = true
                                settings.databaseEnabled = false
                                settings.allowFileAccess = false
                                settings.allowContentAccess = false
                                settings.saveFormData = false
                                settings.setGeolocationEnabled(false)
                                settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                                settings.cacheMode = WebSettings.LOAD_NO_CACHE
                                settings.setSupportMultipleWindows(false)
                                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                                    settings.safeBrowsingEnabled = false // Zero Google Safe Browsing network calls
                                }

                                // Hard-deny geolocation, camera, mic & protected media prompts
                                webChromeClient = object : WebChromeClient() {
                                    override fun onGeolocationPermissionsShowPrompt(
                                        origin: String?,
                                        callback: GeolocationPermissions.Callback?
                                    ) {
                                        IsolationBoxRuntime.recordWebTrackerBlocked(currentActiveTab.id)
                                        callback?.invoke(origin, false, false)
                                    }

                                    override fun onPermissionRequest(request: PermissionRequest?) {
                                        IsolationBoxRuntime.recordWebTrackerBlocked(currentActiveTab.id)
                                        request?.deny()
                                    }
                                }

                                // Block risky executable/script downloads inside Isolated Web Sandbox
                                setDownloadListener { url, _, _, _, _ ->
                                    if (!url.isNullOrBlank() && IsolationBoxRuntime.isBlockedDownloadUrl(url)) {
                                        IsolationBoxRuntime.recordWebTrackerBlocked(currentActiveTab.id)
                                    } else {
                                        // Deny silent file downloads inside isolated browser for safety
                                        IsolationBoxRuntime.recordWebTrackerBlocked(currentActiveTab.id)
                                    }
                                }

                                webViewClient = object : WebViewClient() {
                                    override fun shouldOverrideUrlLoading(
                                        view: WebView?,
                                        request: WebResourceRequest?
                                    ): Boolean {
                                        val uri = request?.url ?: return true
                                        val raw = uri.toString()
                                        if (IsolationBoxRuntime.isBlockedDownloadUrl(raw)) {
                                            IsolationBoxRuntime.recordWebTrackerBlocked(currentActiveTab.id)
                                            return true
                                        }
                                        val scheme = uri.scheme?.lowercase().orEmpty()
                                        if (scheme != "https" && scheme != "http") return true
                                        val host = uri.host?.lowercase().orEmpty()
                                        if (host.isNotBlank() && (
                                                com.example.vpn.PacketInspector.isPrivateOrMetadataIp(host) ||
                                                    isBlockedSandboxHost(host, currentBlockedDomains)
                                                )
                                        ) {
                                            IsolationBoxRuntime.recordWebTrackerBlocked(currentActiveTab.id)
                                            return true
                                        }
                                        val exploitSig = com.example.vpn.PacketInspector.inspectUrlOrPayloadForExploit(raw)
                                        if (exploitSig != null) {
                                            IsolationBoxRuntime.recordWebTrackerBlocked(currentActiveTab.id)
                                            return true
                                        }
                                        // HTTPS-Only auto-upgrade + tracking query param stripper
                                        val upgraded = if (blockCleartextHttp) {
                                            IsolationBoxRuntime.upgradeHttpToHttps(raw)
                                        } else raw
                                        val cleaned = IsolationBoxRuntime.stripTrackingParams(upgraded)
                                        if (cleaned != raw && request.isForMainFrame) {
                                            if (cleaned.length < raw.length) {
                                                IsolationBoxRuntime.recordWebTrackerBlocked(currentActiveTab.id)
                                            }
                                            view?.loadUrl(cleaned, SANDBOX_PRIVACY_HEADERS)
                                            return true
                                        }
                                        if (blockCleartextHttp && scheme == "http") {
                                            IsolationBoxRuntime.recordWebTrackerBlocked(currentActiveTab.id)
                                            return true
                                        }
                                        return false
                                    }

                                    override fun shouldInterceptRequest(
                                        view: WebView?,
                                        request: WebResourceRequest?
                                    ): WebResourceResponse? {
                                        val uri = request?.url
                                        val scheme = uri?.scheme?.lowercase().orEmpty()
                                        val host = uri?.host?.lowercase().orEmpty()
                                        val isBlockedScheme = blockCleartextHttp && scheme == "http"
                                        val isSsrfHost = host.isNotBlank() && (
                                            host == "localhost" ||
                                                com.example.vpn.PacketInspector.isPrivateOrMetadataIp(host)
                                            )
                                        val exploitSig = uri?.toString()
                                            ?.let { com.example.vpn.PacketInspector.inspectUrlOrPayloadForExploit(it) }
                                        if (isBlockedScheme || isSsrfHost || exploitSig != null ||
                                            (host.isNotBlank() && isBlockedSandboxHost(host, currentBlockedDomains))
                                        ) {
                                            IsolationBoxRuntime.recordWebTrackerBlocked(currentActiveTab.id)
                                            return WebResourceResponse(
                                                "text/plain",
                                                "utf-8",
                                                204,
                                                "Blocked by Net FVP Hardened Isolation Sandbox",
                                                emptyMap(),
                                                ByteArrayInputStream(ByteArray(0))
                                            )
                                        }
                                        return super.shouldInterceptRequest(view, request)
                                    }

                                    override fun onPageStarted(view: WebView?, url: String?, favicon: android.graphics.Bitmap?) {
                                        isLoading = true
                                        if (!url.isNullOrBlank()) {
                                            addressInput = url
                                        }
                                        // Hard-shield: strict no-referrer meta, WebRTC IP-leak block, Geolocation block & anti-fingerprinting normalization
                                        view?.evaluateJavascript(
                                            """
                                            (function(){
                                              try {
                                                var meta = document.querySelector('meta[name="referrer"]');
                                                if (!meta && document.head) {
                                                  meta = document.createElement('meta');
                                                  meta.name = 'referrer';
                                                  meta.content = 'no-referrer';
                                                  document.head.appendChild(meta);
                                                } else if (meta) {
                                                  meta.content = 'no-referrer';
                                                }
                                                Object.defineProperty(window, 'RTCPeerConnection', {value: undefined, configurable: false});
                                                Object.defineProperty(window, 'webkitRTCPeerConnection', {value: undefined, configurable: false});
                                                if (navigator) {
                                                  Object.defineProperty(navigator, 'hardwareConcurrency', {get: function(){ return 4; }, configurable: false});
                                                  Object.defineProperty(navigator, 'deviceMemory', {get: function(){ return 4; }, configurable: false});
                                                  Object.defineProperty(navigator, 'plugins', {get: function(){ return []; }, configurable: false});
                                                  Object.defineProperty(navigator, 'getBattery', {value: undefined, configurable: false});
                                                  if (navigator.geolocation) {
                                                    navigator.geolocation.getCurrentPosition = function(_, err){ if (err) err({code:1, message:'Blocked by Net FVP Sandbox'}); };
                                                    navigator.geolocation.watchPosition = function(_, err){ if (err) err({code:1, message:'Blocked by Net FVP Sandbox'}); return -1; };
                                                  }
                                                }
                                              } catch(e){}
                                            })();
                                            """.trimIndent(),
                                            null
                                        )
                                    }

                                    override fun onPageFinished(view: WebView?, url: String?) {
                                        isLoading = false
                                        if (!url.isNullOrBlank()) {
                                            IsolationBoxRuntime.updateWebTabMeta(
                                                tabId = currentActiveTab.id,
                                                url = url,
                                                title = view?.title.orEmpty()
                                            )
                                        }
                                    }
                                }
                                loadUrl(currentActiveTab.url, SANDBOX_PRIVACY_HEADERS)
                                webViewRef = this
                            }
                        },
                        update = { view ->
                            webViewRef = view
                            if (lastLoadedTabId != activeTab.id) {
                                lastLoadedTabId = activeTab.id
                                addressInput = activeTab.url
                                view.loadUrl(activeTab.url, SANDBOX_PRIVACY_HEADERS)
                            }
                        },
                        onRelease = { view ->
                            view.stopLoading()
                            view.webViewClient = WebViewClient()
                            view.destroy()
                            if (webViewRef === view) {
                                webViewRef = null
                            }
                        }
                    )
                }
            }
        }
    }
}

internal fun isBlockedSandboxHost(host: String, customBlockedDomains: Set<String>): Boolean {
    val clean = host.lowercase().trimEnd('.')
    if (SANDBOX_BLOCKED_HOST_FRAGMENTS.any { clean == it || clean.endsWith(".$it") }) {
        return true
    }
    return customBlockedDomains.any { rule ->
        val r = rule.lowercase().trimEnd('.')
        r.isNotBlank() && (clean == r || clean.endsWith(".$r"))
    }
}
