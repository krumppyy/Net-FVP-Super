package com.example.ui.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.Color
import com.example.data.model.AppThemeOption

@Immutable
data class TacticalExtendedColors(
    val safe: Color,
    val warning: Color,
    val threat: Color,
    val nearbyAccent: Color,
    val trackerAccent: Color,
    val cardBorder: Color,
    val isDark: Boolean
)

val ObsidianCyberScheme = darkColorScheme(
    primary = Color(0xFF00E5FF),
    onPrimary = Color(0xFF002026),
    primaryContainer = Color(0xFF003B47),
    onPrimaryContainer = Color(0xFFA6F7FF),
    secondary = Color(0xFF10B981),
    onSecondary = Color(0xFF002114),
    secondaryContainer = Color(0xFF064E3B),
    onSecondaryContainer = Color(0xFFA7F3D0),
    tertiary = Color(0xFFF59E0B),
    onTertiary = Color(0xFF2B1700),
    error = Color(0xFFFF3B5C),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFF4A0E1B),
    onErrorContainer = Color(0xFFFFB3BE),
    background = Color(0xFF090D16),
    onBackground = Color(0xFFE6EDF7),
    surface = Color(0xFF111827),
    onSurface = Color(0xFFE6EDF7),
    surfaceVariant = Color(0xFF1A2438),
    onSurfaceVariant = Color(0xFF94A3B8),
    outline = Color(0xFF2D3B55)
)

val EmeraldTerminalScheme = darkColorScheme(
    primary = Color(0xFF00FF88),
    onPrimary = Color(0xFF002914),
    primaryContainer = Color(0xFF074226),
    onPrimaryContainer = Color(0xFFA7FFCE),
    secondary = Color(0xFF34D399),
    onSecondary = Color(0xFF002619),
    secondaryContainer = Color(0xFF0B3B2B),
    onSecondaryContainer = Color(0xFFD1FAE5),
    tertiary = Color(0xFF38BDF8),
    onTertiary = Color(0xFF001F2E),
    error = Color(0xFFFF4D6D),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFF4C0D1D),
    onErrorContainer = Color(0xFFFFB8C6),
    background = Color(0xFF050D09),
    onBackground = Color(0xFFE2F7EC),
    surface = Color(0xFF0B1A12),
    onSurface = Color(0xFFE2F7EC),
    surfaceVariant = Color(0xFF13291D),
    onSurfaceVariant = Color(0xFF8AB89F),
    outline = Color(0xFF214A34)
)

val CobaltTacticalScheme = darkColorScheme(
    primary = Color(0xFF3B82F6),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF172F61),
    onPrimaryContainer = Color(0xFFDBEAFE),
    secondary = Color(0xFF38BDF8),
    onSecondary = Color(0xFF002030),
    secondaryContainer = Color(0xFF0F3552),
    onSecondaryContainer = Color(0xFFBAE6FD),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF291A00),
    error = Color(0xFFF43F5E),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFF4C0E1E),
    onErrorContainer = Color(0xFFFFC1CB),
    background = Color(0xFF0A1124),
    onBackground = Color(0xFFE8EFFB),
    surface = Color(0xFF131E3A),
    onSurface = Color(0xFFE8EFFB),
    surfaceVariant = Color(0xFF1D2C52),
    onSurfaceVariant = Color(0xFF9FB2D9),
    outline = Color(0xFF304473)
)

val CrimsonAlertScheme = darkColorScheme(
    primary = Color(0xFFFF3358),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF540E1E),
    onPrimaryContainer = Color(0xFFFFD6DD),
    secondary = Color(0xFF2DD4BF),
    onSecondary = Color(0xFF00241F),
    secondaryContainer = Color(0xFF0D423C),
    onSecondaryContainer = Color(0xFFCCFBF1),
    tertiary = Color(0xFFFB923C),
    onTertiary = Color(0xFF2B1200),
    error = Color(0xFFFF5C77),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFF5C1020),
    onErrorContainer = Color(0xFFFFD6DD),
    background = Color(0xFF14060A),
    onBackground = Color(0xFFFCE7EB),
    surface = Color(0xFF210C12),
    onSurface = Color(0xFFFCE7EB),
    surfaceVariant = Color(0xFF31141C),
    onSurfaceVariant = Color(0xFFC99BA6),
    outline = Color(0xFF522330)
)

val OledStealthScheme = darkColorScheme(
    primary = Color(0xFFE2E8F0),
    onPrimary = Color(0xFF000000),
    primaryContainer = Color(0xFF1E293B),
    onPrimaryContainer = Color(0xFFF8FAFC),
    secondary = Color(0xFF38BDF8),
    onSecondary = Color(0xFF001C2B),
    secondaryContainer = Color(0xFF0C2B3D),
    onSecondaryContainer = Color(0xFFBAE6FD),
    tertiary = Color(0xFF34D399),
    onTertiary = Color(0xFF002116),
    error = Color(0xFFEF4444),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFF450A0A),
    onErrorContainer = Color(0xFFFECACA),
    background = Color(0xFF000000),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF0B0C0F),
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF16181E),
    onSurfaceVariant = Color(0xFF94A3B8),
    outline = Color(0xFF292D38)
)

val CrispDaylightScheme = lightColorScheme(
    primary = Color(0xFF0284C7),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE0F2FE),
    onPrimaryContainer = Color(0xFF075985),
    secondary = Color(0xFF059669),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFD1FAE5),
    onSecondaryContainer = Color(0xFF065F46),
    tertiary = Color(0xFFD97706),
    onTertiary = Color(0xFFFFFFFF),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEE2E2),
    onErrorContainer = Color(0xFF991B1B),
    background = Color(0xFFF4F7FB),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFE8EEF6),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1)
)

fun colorSchemeForTheme(theme: AppThemeOption): ColorScheme = when (theme) {
    AppThemeOption.OBSIDIAN_CYBER -> ObsidianCyberScheme
    AppThemeOption.EMERALD_TERMINAL -> EmeraldTerminalScheme
    AppThemeOption.COBALT_TACTICAL -> CobaltTacticalScheme
    AppThemeOption.CRIMSON_ALERT -> CrimsonAlertScheme
    AppThemeOption.OLED_STEALTH -> OledStealthScheme
    AppThemeOption.CRISP_DAYLIGHT -> CrispDaylightScheme
}

fun extendedColorsForTheme(theme: AppThemeOption): TacticalExtendedColors =
    if (theme.isDark) {
        TacticalExtendedColors(
            safe = Color(0xFF10B981),
            warning = Color(0xFFF59E0B),
            threat = Color(0xFFFF3B5C),
            nearbyAccent = Color(0xFF38BDF8),
            trackerAccent = Color(0xFFA855F7),
            cardBorder = Color(0x28FFFFFF),
            isDark = true
        )
    } else {
        TacticalExtendedColors(
            safe = Color(0xFF059669),
            warning = Color(0xFFD97706),
            threat = Color(0xFFDC2626),
            nearbyAccent = Color(0xFF0284C7),
            trackerAccent = Color(0xFF7C3AED),
            cardBorder = Color(0x1F0F172A),
            isDark = false
        )
    }

fun themePreviewSwatches(theme: AppThemeOption): Triple<Color, Color, Color> {
    val scheme = colorSchemeForTheme(theme)
    return Triple(scheme.background, scheme.primary, scheme.secondary)
}
