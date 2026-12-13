package com.example.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.hoverable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PlainTooltip
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TooltipBox
import androidx.compose.material3.TooltipDefaults
import androidx.compose.material3.rememberTooltipState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.ui.theme.LocalTacticalColors

/**
 * Unambiguous two-sided pill toggle that explicitly prints BOTH states (e.g. OPEN vs BLOCKED)
 * directly on the left and right sides, highlights the active side with icon + color,
 * and shows a hover/long-press tooltip telling the user exactly what clicking will do.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DualStatePillToggle(
    isRightSelected: Boolean,
    leftLabel: String,
    rightLabel: String,
    leftColor: Color,
    rightColor: Color,
    leftIcon: ImageVector? = null,
    rightIcon: ImageVector? = null,
    hoverActionText: String,
    modifier: Modifier = Modifier,
    onToggle: (Boolean) -> Unit
) {
    val tactical = LocalTacticalColors.current
    val interactionSource = remember { MutableInteractionSource() }
    val isHovered by interactionSource.collectIsHoveredAsState()
    val tooltipState = rememberTooltipState()
    val activeColor = if (isRightSelected) rightColor else leftColor

    TooltipBox(
        positionProvider = TooltipDefaults.rememberPlainTooltipPositionProvider(),
        tooltip = {
            PlainTooltip(
                containerColor = MaterialTheme.colorScheme.inverseSurface,
                contentColor = MaterialTheme.colorScheme.inverseOnSurface
            ) {
                Text(hoverActionText, style = MaterialTheme.typography.labelSmall)
            }
        },
        state = tooltipState
    ) {
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = if (isHovered) 0.95f else 0.72f),
            border = BorderStroke(
                width = if (isHovered) 1.5.dp else 1.dp,
                color = if (isHovered) activeColor else activeColor.copy(alpha = 0.55f)
            ),
            modifier = modifier
                .heightIn(min = 38.dp)
                .clip(RoundedCornerShape(12.dp))
                .hoverable(interactionSource)
                .clickable(
                    interactionSource = interactionSource,
                    indication = androidx.compose.material3.ripple(),
                    role = Role.Switch,
                    onClick = { onToggle(!isRightSelected) }
                )
        ) {
            Row(
                modifier = Modifier.padding(3.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                DualSegmentHalf(
                    label = leftLabel,
                    icon = leftIcon,
                    selected = !isRightSelected,
                    accent = leftColor
                )
                DualSegmentHalf(
                    label = rightLabel,
                    icon = rightIcon,
                    selected = isRightSelected,
                    accent = rightColor
                )
            }
        }
    }
}

@Composable
private fun DualSegmentHalf(
    label: String,
    icon: ImageVector?,
    selected: Boolean,
    accent: Color
) {
    val bgColor = if (selected) accent.copy(alpha = 0.24f) else Color.Transparent
    val fgColor = if (selected) accent else MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.55f)
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .clip(RoundedCornerShape(9.dp))
            .background(bgColor)
            .padding(horizontal = 8.dp, vertical = 6.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            if (icon != null && selected) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = fgColor,
                    modifier = Modifier.size(12.dp)
                )
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                color = fgColor,
                maxLines = 1
            )
        }
    }
}

/**
 * Full-width interactive toggle row with:
 * - Title & description
 * - Explicit status + click-action line (e.g. "SECURED (Blocked) · Click to open" or "OPEN · Click to block")
 * - Dual-sided labeled pill toggle showing BOTH sides (e.g. [ OPEN | BLOCKED ])
 * - Hover highlight + tooltip for instant clarity on both touch and desktop/emulator pointers.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TacticalSwitchRow(
    title: String,
    subtitle: String,
    isRightSelected: Boolean,
    leftLabel: String = "OPEN",
    rightLabel: String = "BLOCKED",
    leftColor: Color? = null,
    rightColor: Color? = null,
    leftIcon: ImageVector? = Icons.Filled.LockOpen,
    rightIcon: ImageVector? = Icons.Filled.Lock,
    leftStatusHint: String = "Currently OPEN · Click to block",
    rightStatusHint: String = "Currently BLOCKED (Secured) · Click to open",
    modifier: Modifier = Modifier,
    onToggle: (Boolean) -> Unit
) {
    val tactical = LocalTacticalColors.current
    val resolvedLeftColor = leftColor ?: tactical.warning
    val resolvedRightColor = rightColor ?: tactical.safe
    val activeColor = if (isRightSelected) resolvedRightColor else resolvedLeftColor
    val currentHint = if (isRightSelected) rightStatusHint else leftStatusHint

    val interactionSource = remember { MutableInteractionSource() }
    val isHovered by interactionSource.collectIsHoveredAsState()

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = if (isHovered) activeColor.copy(alpha = 0.08f) else Color.Transparent,
        border = if (isHovered) BorderStroke(1.dp, activeColor.copy(alpha = 0.35f)) else null,
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .hoverable(interactionSource)
            .clickable(
                interactionSource = interactionSource,
                indication = androidx.compose.material3.ripple(),
                role = Role.Switch,
                onClick = { onToggle(!isRightSelected) }
            )
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                if (subtitle.isNotBlank()) {
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Spacer(Modifier.height(2.dp))
                Text(
                    text = currentHint,
                    style = MaterialTheme.typography.labelSmall,
                    color = activeColor,
                    fontWeight = if (isHovered) FontWeight.Bold else FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.width(10.dp))
            DualStatePillToggle(
                isRightSelected = isRightSelected,
                leftLabel = leftLabel,
                rightLabel = rightLabel,
                leftColor = resolvedLeftColor,
                rightColor = resolvedRightColor,
                leftIcon = leftIcon,
                rightIcon = rightIcon,
                hoverActionText = currentHint,
                onToggle = onToggle
            )
        }
    }
}

/**
 * Explicit Open/Blocked network channel chip (Wi-Fi, SIM 1, SIM 2, 2G–5G, Ethernet, Roaming)
 * showing channel name, unmistakable OPEN vs BLOCKED state, and live click/hover action line.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TacticalChannelChip(
    label: String,
    allowed: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val tactical = LocalTacticalColors.current
    val tint = if (allowed) tactical.safe else tactical.threat
    val interactionSource = remember { MutableInteractionSource() }
    val isHovered by interactionSource.collectIsHoveredAsState()
    val tooltipState = rememberTooltipState()
    val stateText = if (allowed) "OPEN" else "BLOCKED"
    val actionText = if (allowed) "Click to block" else "Click to open"
    val fullHint = "$label is $stateText — $actionText"

    TooltipBox(
        positionProvider = TooltipDefaults.rememberPlainTooltipPositionProvider(),
        tooltip = {
            PlainTooltip(
                containerColor = MaterialTheme.colorScheme.inverseSurface,
                contentColor = MaterialTheme.colorScheme.inverseOnSurface
            ) {
                Text(fullHint, style = MaterialTheme.typography.labelSmall)
            }
        },
        state = tooltipState
    ) {
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = tint.copy(alpha = if (isHovered) 0.26f else 0.14f),
            border = BorderStroke(if (isHovered) 1.5.dp else 1.dp, tint.copy(alpha = if (isHovered) 0.9f else 0.55f)),
            modifier = modifier
                .heightIn(min = 52.dp)
                .clip(RoundedCornerShape(12.dp))
                .hoverable(interactionSource)
                .clickable(
                    interactionSource = interactionSource,
                    indication = androidx.compose.material3.ripple(),
                    onClick = onClick
                )
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = if (allowed) Icons.Filled.Check else Icons.Filled.Block,
                    contentDescription = fullHint,
                    tint = tint,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(7.dp))
                Column {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = label,
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = stateText,
                            style = MaterialTheme.typography.labelSmall,
                            color = tint,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        text = actionText,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (isHovered) tint else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}
