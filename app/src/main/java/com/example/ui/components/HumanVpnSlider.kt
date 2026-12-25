package com.example.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.spring
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import com.example.ui.theme.LocalTacticalColors
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

/**
 * Tactile horizontal slide-to-toggle VPN control.
 * Requires a real continuous human drag past 82% of the track width to switch ON or OFF,
 * preventing accidental taps, automated clicks, or background toggles.
 */
@Composable
fun HumanVpnSlider(
    isVpnRunning: Boolean,
    humanOnlyLockEnabled: Boolean,
    onHumanSlideToState: (turnOn: Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val tactical = LocalTacticalColors.current
    val density = LocalDensity.current
    val haptics = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()

    val trackHeight = 56.dp
    val thumbSize = 48.dp
    val trackPadding = 4.dp

    val accent = if (isVpnRunning) tactical.safe else MaterialTheme.colorScheme.onSurfaceVariant
    val trackColor = if (isVpnRunning) {
        tactical.safe.copy(alpha = if (tactical.isDark) 0.16f else 0.12f)
    } else {
        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f)
    }
    val borderColor = if (isVpnRunning) tactical.safe.copy(alpha = 0.55f) else tactical.cardBorder

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .height(trackHeight)
                .testTag("human_vpn_slider_track")
                .semantics {
                    contentDescription = if (isVpnRunning) {
                        "VPN is ON. Slide left to turn VPN OFF."
                    } else {
                        "VPN is OFF. Slide right to turn VPN ON."
                    }
                }
        ) {
            val maxDragPx = with(density) {
                (maxWidth - thumbSize - trackPadding * 2).coerceAtLeast(0.dp).toPx()
            }
            val thumbOffset = remember { Animatable(if (isVpnRunning) maxDragPx else 0f) }
            var isDragging by remember { mutableStateOf(false) }

            LaunchedEffect(isVpnRunning, maxDragPx) {
                if (!isDragging) {
                    val target = if (isVpnRunning) maxDragPx else 0f
                    thumbOffset.animateTo(target, animationSpec = spring(stiffness = 500f))
                }
            }

            Surface(
                shape = RoundedCornerShape(28.dp),
                color = trackColor,
                border = BorderStroke(1.2.dp, borderColor),
                modifier = Modifier
                    .fillMaxWidth()
                    .fillMaxHeight()
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .fillMaxHeight()
                        .padding(trackPadding)
                ) {
                    // Center prompt label
                    Row(
                        modifier = Modifier.align(Alignment.Center),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        if (isVpnRunning) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = null,
                                tint = tactical.safe,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = "Slide left to turn OFF",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                color = tactical.safe
                            )
                        } else {
                            Text(
                                text = "Slide right to turn ON",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.width(6.dp))
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowForward,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }

                    // Draggable thumb (strictly requires continuous horizontal drag >= 82%)
                    Surface(
                        shape = CircleShape,
                        color = if (isVpnRunning) tactical.safe else MaterialTheme.colorScheme.primary,
                        contentColor = MaterialTheme.colorScheme.background,
                        modifier = Modifier
                            .offset { IntOffset(thumbOffset.value.roundToInt(), 0) }
                            .size(thumbSize)
                            .testTag("human_vpn_slider_thumb")
                            .pointerInput(isVpnRunning, maxDragPx) {
                                var startPx = 0f
                                var totalDragPx = 0f
                                detectHorizontalDragGestures(
                                    onDragStart = {
                                        isDragging = true
                                        startPx = thumbOffset.value
                                        totalDragPx = 0f
                                    },
                                    onDragEnd = {
                                        isDragging = false
                                        val current = thumbOffset.value
                                        val progress = if (maxDragPx > 0f) current / maxDragPx else 0f
                                        val draggedEnough = kotlin.math.abs(totalDragPx) >= maxDragPx * 0.55f
                                        if (!isVpnRunning && progress >= 0.82f && draggedEnough) {
                                            haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                            scope.launch {
                                                thumbOffset.animateTo(maxDragPx, spring(stiffness = 600f))
                                            }
                                            onHumanSlideToState(true)
                                        } else if (isVpnRunning && progress <= 0.18f && draggedEnough) {
                                            haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                            scope.launch {
                                                thumbOffset.animateTo(0f, spring(stiffness = 600f))
                                            }
                                            onHumanSlideToState(false)
                                        } else {
                                            val revertTarget = if (isVpnRunning) maxDragPx else 0f
                                            scope.launch {
                                                thumbOffset.animateTo(revertTarget, spring(stiffness = 500f))
                                            }
                                        }
                                    },
                                    onDragCancel = {
                                        isDragging = false
                                        val revertTarget = if (isVpnRunning) maxDragPx else 0f
                                        scope.launch {
                                            thumbOffset.animateTo(revertTarget, spring(stiffness = 500f))
                                        }
                                    },
                                    onHorizontalDrag = { change, dragAmount ->
                                        change.consume()
                                        totalDragPx += dragAmount
                                        val clamped = (thumbOffset.value + dragAmount).coerceIn(0f, maxDragPx)
                                        if (maxDragPx > 0f && kotlin.math.abs(clamped - startPx) > 4f) {
                                            scope.launch { thumbOffset.snapTo(clamped) }
                                        }
                                    }
                                )
                            }
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Filled.PowerSettingsNew,
                                contentDescription = null,
                                modifier = Modifier.size(22.dp)
                            )
                        }
                    }
                }
            }
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            modifier = Modifier.padding(horizontal = 4.dp)
        ) {
            Icon(
                imageVector = Icons.Filled.Lock,
                contentDescription = null,
                tint = if (humanOnlyLockEnabled) accent else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(14.dp)
            )
            Text(
                text = if (humanOnlyLockEnabled) {
                    "Human-Only Lock ON — no background app, boot rule, or Auto-Fix can toggle VPN"
                } else {
                    "Human-Only Lock OFF — auto-start & watchdog may restart VPN"
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
