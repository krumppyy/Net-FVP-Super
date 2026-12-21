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
import androidx.compose.foundation.shape.CircleShape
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
 * Minimal, zero-glow two-sided pill toggle that explicitly prints BOTH states (e.g. OPEN vs SECURED)
 * with neutral flat hairline border so the user never has to guess which side is safer.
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
            shape = RoundedCornerShape(10.dp),
            color = MaterialTheme.colorScheme.surfaceVariant,
            border = BorderStroke(1.dp, if (isHovered) MaterialTheme.colorScheme.outline else tactical.cardBorder),
            modifier = modifier
                .heightIn(min = 48.dp)
                .clip(RoundedCornerShape(10.dp))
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
    val bgColor = if (selected) accent else Color.Transparent
    val fgColor = if (selected) Color.White else MaterialTheme.colorScheme.onSurfaceVariant
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .heightIn(min = 42.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(bgColor)
            .padding(horizontal = 9.dp, vertical = 6.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            if (icon != null && selected) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = fgColor,
                    modifier = Modifier.size(13.dp)
                )
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                color = fgColor,
                maxLines = 1
            )
        }
    }
}

/**
 * Minimal, zero-glow toggle row with unmistakable novice guidance:
 * - Explicit dot + status text (e.g. "● SECURED · Right side is safer")
 * - Clean side labels directly printed inside the pill ([ OPEN | SECURED ])
 * - Flat surface highlight on hover, zero colored border glow.
 */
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
    leftStatusHint: String = "Currently OPEN (less safe) · Tap to protect",
    rightStatusHint: String = "Currently BLOCKED (safe) · Tap to open",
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
        shape = RoundedCornerShape(10.dp),
        color = if (isHovered) MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f) else Color.Transparent,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clip(RoundedCornerShape(10.dp))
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
                .padding(horizontal = 4.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.Medium
                )
                if (subtitle.isNotBlank()) {
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Spacer(Modifier.height(4.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(activeColor)
                    )
                    Text(
                        text = currentHint,
                        style = MaterialTheme.typography.labelSmall,
                        color = activeColor,
                        fontWeight = FontWeight.Medium,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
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
                hoverActionText = "$currentHint ($leftLabel / $rightLabel)",
                onToggle = onToggle
            )
        }
    }
}

/**
 * Clean, zero-glow segmented mode switcher used for Simple vs Pro and Non-Root vs Root.
 */
@Composable
fun MinimalModeSwitch(
    isRightSelected: Boolean,
    leftLabel: String,
    rightLabel: String,
    modifier: Modifier = Modifier,
    onSelectRight: (Boolean) -> Unit
) {
    val tactical = LocalTacticalColors.current
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        border = BorderStroke(1.dp, tactical.cardBorder),
        modifier = modifier.heightIn(min = 48.dp)
    ) {
        Row(
            modifier = Modifier.padding(3.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            listOf(false to leftLabel, true to rightLabel).forEach { (isRight, label) ->
                val selected = isRightSelected == isRight
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .heightIn(min = 42.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(
                            if (selected) MaterialTheme.colorScheme.primary
                            else Color.Transparent
                        )
                        .clickable(role = Role.RadioButton) { onSelectRight(isRight) }
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                        color = if (selected) MaterialTheme.colorScheme.onPrimary
                        else MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1
                    )
                }
            }
        }
    }
}

/**
 * Flat, zero-glow Open/Blocked network channel chip (Wi-Fi, SIM 1, SIM 2, 2G–5G, Ethernet, Roaming)
 * showing channel name, unmistakable OPEN vs BLOCKED state, and plain-English tap action.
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
    val actionText = if (allowed) "Tap to block" else "Tap to allow"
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
            shape = RoundedCornerShape(10.dp),
            color = if (isHovered) MaterialTheme.colorScheme.surfaceVariant else MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, tactical.cardBorder),
            modifier = modifier
                .heightIn(min = 52.dp)
                .clip(RoundedCornerShape(10.dp))
                .hoverable(interactionSource)
                .clickable(
                    interactionSource = interactionSource,
                    indication = androidx.compose.material3.ripple(),
                    onClick = onClick
                )
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(22.dp)
                        .clip(CircleShape)
                        .background(tint.copy(alpha = 0.14f))
                ) {
                    Icon(
                        imageVector = if (allowed) Icons.Filled.Check else Icons.Filled.Block,
                        contentDescription = fullHint,
                        tint = tint,
                        modifier = Modifier.size(13.dp)
                    )
                }
                Spacer(Modifier.width(8.dp))
                Column {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = label,
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            fontWeight = FontWeight.Medium
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = stateText,
                            style = MaterialTheme.typography.labelSmall,
                            color = tint,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    Text(
                        text = actionText,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}
