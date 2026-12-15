package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Backspace
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Dialpad
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.GridOn
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.model.FirewallPreferences
import com.example.ui.theme.LocalTacticalColors
import com.example.ui.theme.MonoMetricLargeStyle
import com.example.vpn.AppLockGuardMonitor
import com.example.vpn.BiometricAuthHelper
import kotlinx.coroutines.delay
import kotlin.math.hypot

private enum class VaultAuthTab { PATTERN, PIN }

@Composable
fun MultiModalVaultGate(
    title: String = "NET FVP SUPER VAULT",
    subtitle: String = "Verify identity to unlock security controls",
    prefs: FirewallPreferences,
    onVerifyPin: (String) -> Boolean,
    onVerifyPattern: (List<Int>) -> Boolean,
    onBiometricSuccess: () -> Unit
) {
    val context = LocalContext.current
    val tactical = LocalTacticalColors.current
    val biometricReady = remember { BiometricAuthHelper.isBiometricAvailable(context) && prefs.vaultUseBiometric }
    val hasPattern = prefs.vaultPatternEnabled && prefs.vaultPatternHash.isNotBlank()
    val hasPin = prefs.pinVaultEnabled && prefs.pinHash.isNotBlank()

    var activeTab by remember(hasPattern, hasPin) {
        mutableStateOf(if (hasPattern) VaultAuthTab.PATTERN else VaultAuthTab.PIN)
    }
    var enteredPin by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var cooldownSec by remember { mutableIntStateOf(AppLockGuardMonitor.remainingCooldownSeconds()) }

    LaunchedEffect(cooldownSec) {
        while (cooldownSec > 0) {
            delay(1000L)
            cooldownSec = AppLockGuardMonitor.remainingCooldownSeconds()
        }
    }

    val launchBiometric: () -> Unit = {
        if (cooldownSec <= 0) {
            BiometricAuthHelper.authenticate(
                context = context,
                title = title,
                subtitle = subtitle,
                onSuccess = {
                    AppLockGuardMonitor.resetFailedAttempts()
                    onBiometricSuccess()
                },
                onFailureOrCancel = { msg -> errorMsg = msg }
            )
        }
    }

    // Automatically prompt Fingerprint/Biometric on entry if enabled and available
    LaunchedEffect(biometricReady) {
        if (biometricReady && cooldownSec <= 0) {
            delay(180L)
            launchBiometric()
        }
    }

    Surface(
        color = MaterialTheme.colorScheme.background,
        modifier = Modifier
            .fillMaxSize()
            .systemBarsPadding()
            .testTag("pin_vault_gate")
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 24.dp, vertical = 18.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(68.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f))
            ) {
                Icon(
                    imageVector = Icons.Filled.Lock,
                    contentDescription = "Vault Locked",
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(32.dp)
                )
            }
            Spacer(Modifier.height(14.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onBackground
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = when {
                    cooldownSec > 0 -> "Too many failed attempts. Locked for ${cooldownSec}s"
                    errorMsg != null -> errorMsg!!
                    else -> subtitle
                },
                style = MaterialTheme.typography.bodyMedium,
                color = if (cooldownSec > 0 || errorMsg != null) tactical.threat else MaterialTheme.colorScheme.onSurfaceVariant
            )

            if (hasPattern && hasPin) {
                Spacer(Modifier.height(14.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    FilterChip(
                        selected = activeTab == VaultAuthTab.PATTERN,
                        onClick = { activeTab = VaultAuthTab.PATTERN; errorMsg = null },
                        leadingIcon = { Icon(Icons.Filled.GridOn, null, Modifier.size(16.dp)) },
                        label = { Text("Pattern") }
                    )
                    FilterChip(
                        selected = activeTab == VaultAuthTab.PIN,
                        onClick = { activeTab = VaultAuthTab.PIN; errorMsg = null },
                        leadingIcon = { Icon(Icons.Filled.Dialpad, null, Modifier.size(16.dp)) },
                        label = { Text("PIN") }
                    )
                }
            }

            Spacer(Modifier.height(18.dp))

            if (activeTab == VaultAuthTab.PATTERN && hasPattern) {
                PatternLockPad(
                    enabled = cooldownSec <= 0,
                    hidePatternLine = prefs.vaultHidePatternLine,
                    onPatternComplete = { nodes ->
                        if (nodes.size < 4) {
                            errorMsg = "Connect at least 4 dots"
                        } else {
                            val ok = onVerifyPattern(nodes)
                            if (!ok) {
                                cooldownSec = AppLockGuardMonitor.remainingCooldownSeconds()
                                errorMsg = if (cooldownSec > 0) "5 failed attempts · ${cooldownSec}s cooldown"
                                else "Incorrect pattern. Try again."
                            }
                        }
                    }
                )
            } else {
                // PIN dot indicators (up to 6 digits)
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    repeat(6) { idx ->
                        val filled = idx < enteredPin.length
                        Box(
                            modifier = Modifier
                                .size(13.dp)
                                .clip(CircleShape)
                                .background(
                                    if (filled) MaterialTheme.colorScheme.primary
                                    else MaterialTheme.colorScheme.surfaceVariant
                                )
                        )
                    }
                }
                Spacer(Modifier.height(20.dp))
                val rows = listOf(listOf("1", "2", "3"), listOf("4", "5", "6"), listOf("7", "8", "9"))
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    rows.forEach { row ->
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(18.dp),
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Spacer(Modifier.weight(1f))
                            row.forEach { digit ->
                                KeypadCircleButton(label = digit, enabled = cooldownSec <= 0) {
                                    if (enteredPin.length < 6) {
                                        enteredPin += digit
                                        errorMsg = null
                                    }
                                }
                            }
                            Spacer(Modifier.weight(1f))
                        }
                    }
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(18.dp),
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Spacer(Modifier.weight(1f))
                        Surface(
                            shape = CircleShape,
                            color = MaterialTheme.colorScheme.surface,
                            border = BorderStroke(1.dp, tactical.cardBorder),
                            modifier = Modifier
                                .size(64.dp)
                                .clip(CircleShape)
                                .clickable(enabled = cooldownSec <= 0) {
                                    if (enteredPin.isNotEmpty()) {
                                        enteredPin = enteredPin.dropLast(1)
                                        errorMsg = null
                                    }
                                }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.Backspace,
                                    contentDescription = "Delete digit",
                                    tint = MaterialTheme.colorScheme.onSurface
                                )
                            }
                        }
                        KeypadCircleButton(label = "0", enabled = cooldownSec <= 0) {
                            if (enteredPin.length < 6) {
                                enteredPin += "0"
                                errorMsg = null
                            }
                        }
                        Surface(
                            shape = CircleShape,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier
                                .size(64.dp)
                                .clip(CircleShape)
                                .clickable(enabled = cooldownSec <= 0) {
                                    if (enteredPin.length >= 4) {
                                        val ok = onVerifyPin(enteredPin)
                                        if (!ok) {
                                            cooldownSec = AppLockGuardMonitor.remainingCooldownSeconds()
                                            errorMsg = if (cooldownSec > 0) "5 failed attempts · ${cooldownSec}s cooldown"
                                            else "Incorrect PIN. Try again."
                                            enteredPin = ""
                                        }
                                    } else {
                                        errorMsg = "Enter at least 4 digits"
                                    }
                                }
                                .testTag("pin_submit_button")
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = Icons.Filled.Check,
                                    contentDescription = "Unlock vault",
                                    tint = MaterialTheme.colorScheme.onPrimary
                                )
                            }
                        }
                        Spacer(Modifier.weight(1f))
                    }
                }
            }

            if (biometricReady) {
                Spacer(Modifier.height(18.dp))
                Button(
                    onClick = launchBiometric,
                    enabled = cooldownSec <= 0,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.testTag("vault_biometric_button")
                ) {
                    Icon(Icons.Filled.Fingerprint, contentDescription = "Fingerprint unlock", modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Unlock with Fingerprint / Biometric", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

/**
 * Interactive 3x3 Android-style Canvas Pattern Lock pad with haptic feedback & stealth hide-line option.
 */
@Composable
fun PatternLockPad(
    enabled: Boolean = true,
    hidePatternLine: Boolean = false,
    onPatternComplete: (List<Int>) -> Unit
) {
    val haptic = LocalHapticFeedback.current
    val primaryColor = MaterialTheme.colorScheme.primary
    val inactiveColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f)
    val selectedNodes = remember { mutableStateListOf<Int>() }
    var activePointer by remember { mutableStateOf<Offset?>(null) }

    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .size(244.dp)
            .clip(RoundedCornerShape(20.dp))
            .background(MaterialTheme.colorScheme.surface)
            .pointerInput(enabled) {
                if (!enabled) return@pointerInput
                detectDragGestures(
                    onDragStart = { offset ->
                        selectedNodes.clear()
                        activePointer = offset
                        val hit = hitTestPatternNode(offset, size.width.toFloat(), size.height.toFloat())
                        if (hit != null) {
                            selectedNodes.add(hit)
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        }
                    },
                    onDrag = { change, _ ->
                        change.consume()
                        val pos = change.position
                        activePointer = pos
                        val hit = hitTestPatternNode(pos, size.width.toFloat(), size.height.toFloat())
                        if (hit != null && hit !in selectedNodes) {
                            // Auto-connect skipped midpoint node (e.g., 0 -> 2 connects 1)
                            val prev = selectedNodes.lastOrNull()
                            if (prev != null) {
                                val mid = midpointNode(prev, hit)
                                if (mid != null && mid !in selectedNodes) {
                                    selectedNodes.add(mid)
                                }
                            }
                            selectedNodes.add(hit)
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        }
                    },
                    onDragEnd = {
                        activePointer = null
                        val result = selectedNodes.toList()
                        selectedNodes.clear()
                        if (result.isNotEmpty()) {
                            onPatternComplete(result)
                        }
                    },
                    onDragCancel = {
                        activePointer = null
                        selectedNodes.clear()
                    }
                )
            }
            .testTag("pattern_lock_pad")
    ) {
        Canvas(modifier = Modifier.fillMaxSize().padding(22.dp)) {
            val centers = patternCenters(size.width, size.height)

            if (!hidePatternLine && selectedNodes.isNotEmpty()) {
                for (i in 0 until selectedNodes.size - 1) {
                    val start = centers[selectedNodes[i]]
                    val end = centers[selectedNodes[i + 1]]
                    drawLine(
                        color = primaryColor.copy(alpha = 0.72f),
                        start = start,
                        end = end,
                        strokeWidth = 9f,
                        cap = StrokeCap.Round
                    )
                }
                val pointer = activePointer
                if (pointer != null) {
                    val lastCenter = centers[selectedNodes.last()]
                    val padPx = 22.dp.toPx()
                    drawLine(
                        color = primaryColor.copy(alpha = 0.40f),
                        start = lastCenter,
                        end = Offset(pointer.x - padPx, pointer.y - padPx),
                        strokeWidth = 7f,
                        cap = StrokeCap.Round
                    )
                }
            }

            centers.forEachIndexed { idx, center ->
                val isSelected = idx in selectedNodes
                drawCircle(
                    color = if (isSelected && !hidePatternLine) primaryColor.copy(alpha = 0.22f) else inactiveColor.copy(alpha = 0.14f),
                    radius = if (isSelected && !hidePatternLine) 30f else 22f,
                    center = center
                )
                drawCircle(
                    color = if (isSelected && !hidePatternLine) primaryColor else inactiveColor,
                    radius = if (isSelected && !hidePatternLine) 12f else 9f,
                    center = center
                )
            }
        }
    }
}

private fun patternCenters(width: Float, height: Float): List<Offset> {
    val list = ArrayList<Offset>(9)
    val cellW = width / 3f
    val cellH = height / 3f
    for (row in 0..2) {
        for (col in 0..2) {
            list.add(Offset(cellW * (col + 0.5f), cellH * (row + 0.5f)))
        }
    }
    return list
}

private fun hitTestPatternNode(touch: Offset, totalW: Float, totalH: Float): Int? {
    val cellW = totalW / 3f
    val cellH = totalH / 3f
    val hitRadius = minOf(cellW, cellH) * 0.36f
    for (row in 0..2) {
        for (col in 0..2) {
            val cx = cellW * (col + 0.5f)
            val cy = cellH * (row + 0.5f)
            if (hypot((touch.x - cx).toDouble(), (touch.y - cy).toDouble()) <= hitRadius) {
                return row * 3 + col
            }
        }
    }
    return null
}

private fun midpointNode(a: Int, b: Int): Int? {
    val r1 = a / 3; val c1 = a % 3
    val r2 = b / 3; val c2 = b % 3
    return if ((r1 + r2) % 2 == 0 && (c1 + c2) % 2 == 0) {
        ((r1 + r2) / 2) * 3 + ((c1 + c2) / 2)
    } else null
}

@Composable
private fun KeypadCircleButton(label: String, enabled: Boolean = true, onClick: () -> Unit) {
    Surface(
        shape = CircleShape,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, LocalTacticalColors.current.cardBorder),
        modifier = Modifier
            .size(64.dp)
            .clip(CircleShape)
            .clickable(enabled = enabled, onClick = onClick)
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text = label,
                style = MonoMetricLargeStyle,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}
