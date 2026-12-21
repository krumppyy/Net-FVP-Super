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
    val isDark: Boolean,
    val cyanAccent: Color = if (isDark) Color(0xFF60A5FA) else Color(0xFF2563EB)
)

// Calm, minimal, zero-glow dark themes using muted semantic tones and flat neutral hairlines.
val ObsidianCyberScheme = darkColorScheme(
    primary = Color(0xFF60A5FA),
    onPrimary = Color(0xFF0A192F),
    primaryContainer = Color(0xFF1E293B),
    onPrimaryContainer = Color(0xFFDBEAFE),
    secondary = Color(0xFF34D399),
    onSecondary = Color(0xFF052E1E),
    secondaryContainer = Color(0xFF172B24),
    onSecondaryContainer = Color(0xFFD1FAE5),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF2D1A00),
    error = Color(0xFFF87171),
    onError = Color(0xFF2A0A0A),
    errorContainer = Color(0xFF3B1919),
    onErrorContainer = Color(0xFFFECACA),
    background = Color(0xFF0F1115),
    onBackground = Color(0xFFE5E7EB),
    surface = Color(0xFF161920),
    onSurface = Color(0xFFE5E7EB),
    surfaceVariant = Color(0xFF1E222B),
    onSurfaceVariant = Color(0xFF9CA3AF),
    outline = Color(0xFF2A2F3A)
)

val EmeraldTerminalScheme = darkColorScheme(
    primary = Color(0xFF4ADE80),
    onPrimary = Color(0xFF052E16),
    primaryContainer = Color(0xFF172B1F),
    onPrimaryContainer = Color(0xFFDCFCE7),
    secondary = Color(0xFF60A5FA),
    onSecondary = Color(0xFF0B1E33),
    secondaryContainer = Color(0xFF172433),
    onSecondaryContainer = Color(0xFFDBEAFE),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF2D1A00),
    error = Color(0xFFF87171),
    onError = Color(0xFF2A0A0A),
    errorContainer = Color(0xFF3B1919),
    onErrorContainer = Color(0xFFFECACA),
    background = Color(0xFF0E1311),
    onBackground = Color(0xFFE4ECE7),
    surface = Color(0xFF151C19),
    onSurface = Color(0xFFE4ECE7),
    surfaceVariant = Color(0xFF1D2622),
    onSurfaceVariant = Color(0xFF94A89D),
    outline = Color(0xFF293630)
)

val CobaltTacticalScheme = darkColorScheme(
    primary = Color(0xFF60A5FA),
    onPrimary = Color(0xFF091B33),
    primaryContainer = Color(0xFF1B2840),
    onPrimaryContainer = Color(0xFFDBEAFE),
    secondary = Color(0xFF34D399),
    onSecondary = Color(0xFF052E1E),
    secondaryContainer = Color(0xFF152923),
    onSecondaryContainer = Color(0xFFD1FAE5),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF2D1A00),
    error = Color(0xFFF87171),
    onError = Color(0xFF2A0A0A),
    errorContainer = Color(0xFF3B1919),
    onErrorContainer = Color(0xFFFECACA),
    background = Color(0xFF0F131B),
    onBackground = Color(0xFFE5EAF2),
    surface = Color(0xFF161C27),
    onSurface = Color(0xFFE5EAF2),
    surfaceVariant = Color(0xFF1F2736),
    onSurfaceVariant = Color(0xFF98A6BD),
    outline = Color(0xFF2C364A)
)

val CrimsonAlertScheme = darkColorScheme(
    primary = Color(0xFFF87171),
    onPrimary = Color(0xFF2E0B0B),
    primaryContainer = Color(0xFF341A1A),
    onPrimaryContainer = Color(0xFFFEE2E2),
    secondary = Color(0xFF34D399),
    onSecondary = Color(0xFF052E1E),
    secondaryContainer = Color(0xFF152923),
    onSecondaryContainer = Color(0xFFD1FAE5),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF2D1A00),
    error = Color(0xFFF87171),
    onError = Color(0xFF2E0B0B),
    errorContainer = Color(0xFF3B1919),
    onErrorContainer = Color(0xFFFECACA),
    background = Color(0xFF141111),
    onBackground = Color(0xFFECE6E6),
    surface = Color(0xFF1C1818),
    onSurface = Color(0xFFECE6E6),
    surfaceVariant = Color(0xFF262020),
    onSurfaceVariant = Color(0xFFAA9C9C),
    outline = Color(0xFF362E2E)
)

val OledStealthScheme = darkColorScheme(
    primary = Color(0xFFD1D5DB),
    onPrimary = Color(0xFF000000),
    primaryContainer = Color(0xFF1F242D),
    onPrimaryContainer = Color(0xFFF3F4F6),
    secondary = Color(0xFF34D399),
    onSecondary = Color(0xFF052E1E),
    secondaryContainer = Color(0xFF13261F),
    onSecondaryContainer = Color(0xFFD1FAE5),
    tertiary = Color(0xFFFBBF24),
    onTertiary = Color(0xFF2D1A00),
    error = Color(0xFFF87171),
    onError = Color(0xFF2A0A0A),
    errorContainer = Color(0xFF361818),
    onErrorContainer = Color(0xFFFECACA),
    background = Color(0xFF000000),
    onBackground = Color(0xFFE5E7EB),
    surface = Color(0xFF0C0D10),
    onSurface = Color(0xFFE5E7EB),
    surfaceVariant = Color(0xFF16181E),
    onSurfaceVariant = Color(0xFF9CA3AF),
    outline = Color(0xFF242830)
)

// Calm, minimal, zero-glow light themes with crisp readability and soft neutral borders.
val CrispDaylightScheme = lightColorScheme(
    primary = Color(0xFF2563EB),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFEFF6FF),
    onPrimaryContainer = Color(0xFF1E3A8A),
    secondary = Color(0xFF16A34A),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFECFDF5),
    onSecondaryContainer = Color(0xFF14532D),
    tertiary = Color(0xFFD97706),
    onTertiary = Color(0xFFFFFFFF),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEF2F2),
    onErrorContainer = Color(0xFF991B1B),
    background = Color(0xFFF6F7F9),
    onBackground = Color(0xFF111827),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF111827),
    surfaceVariant = Color(0xFFF0F2F5),
    onSurfaceVariant = Color(0xFF4B5563),
    outline = Color(0xFFE2E5EB)
)

val ArcticFrostScheme = lightColorScheme(
    primary = Color(0xFF0284C7),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFF0F9FF),
    onPrimaryContainer = Color(0xFF0C4A6E),
    secondary = Color(0xFF0D9488),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFF0FDFA),
    onSecondaryContainer = Color(0xFF134E4A),
    tertiary = Color(0xFF4F46E5),
    onTertiary = Color(0xFFFFFFFF),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEF2F2),
    onErrorContainer = Color(0xFF991B1B),
    background = Color(0xFFF5F8FA),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFEEF3F7),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFDEE5EC)
)

val WarmDaylightPaperScheme = lightColorScheme(
    primary = Color(0xFF9A3412),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFFFF7ED),
    onPrimaryContainer = Color(0xFF7C2D12),
    secondary = Color(0xFF15803D),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFF0FDF4),
    onSecondaryContainer = Color(0xFF14532D),
    tertiary = Color(0xFFB45309),
    onTertiary = Color(0xFFFFFFFF),
    error = Color(0xFFB91C1C),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEF2F2),
    onErrorContainer = Color(0xFF7F1D1D),
    background = Color(0xFFF8F6F2),
    onBackground = Color(0xFF1C1917),
    surface = Color(0xFFFFFEFC),
    onSurface = Color(0xFF1C1917),
    surfaceVariant = Color(0xFFF2EEE8),
    onSurfaceVariant = Color(0xFF57534E),
    outline = Color(0xFFE5DFD5)
)

val ClinicalMintWhiteScheme = lightColorScheme(
    primary = Color(0xFF047857),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFECFDF5),
    onPrimaryContainer = Color(0xFF064E3B),
    secondary = Color(0xFF0284C7),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFF0F9FF),
    onSecondaryContainer = Color(0xFF0C4A6E),
    tertiary = Color(0xFFD97706),
    onTertiary = Color(0xFFFFFFFF),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEF2F2),
    onErrorContainer = Color(0xFF991B1B),
    background = Color(0xFFF5F9F7),
    onBackground = Color(0xFF0F1F1A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F1F1A),
    surfaceVariant = Color(0xFFECF3F0),
    onSurfaceVariant = Color(0xFF425951),
    outline = Color(0xFFDCE6E2)
)

val SoftLavenderStudioScheme = lightColorScheme(
    primary = Color(0xFF4338CA),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFEEF2FF),
    onPrimaryContainer = Color(0xFF312E81),
    secondary = Color(0xFF16A34A),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFECFDF5),
    onSecondaryContainer = Color(0xFF14532D),
    tertiary = Color(0xFFD97706),
    onTertiary = Color(0xFFFFFFFF),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEF2F2),
    onErrorContainer = Color(0xFF991B1B),
    background = Color(0xFFF7F7FA),
    onBackground = Color(0xFF181826),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF181826),
    surfaceVariant = Color(0xFFF0F0F6),
    onSurfaceVariant = Color(0xFF52526B),
    outline = Color(0xFFE2E2EC)
)

fun colorSchemeForTheme(theme: AppThemeOption): ColorScheme = when (theme) {
    AppThemeOption.OBSIDIAN_CYBER -> ObsidianCyberScheme
    AppThemeOption.EMERALD_TERMINAL -> EmeraldTerminalScheme
    AppThemeOption.COBALT_TACTICAL -> CobaltTacticalScheme
    AppThemeOption.CRIMSON_ALERT -> CrimsonAlertScheme
    AppThemeOption.OLED_STEALTH -> OledStealthScheme
    AppThemeOption.CRISP_DAYLIGHT -> CrispDaylightScheme
    AppThemeOption.ARCTIC_FROST -> ArcticFrostScheme
    AppThemeOption.WARM_DAYLIGHT_PAPER -> WarmDaylightPaperScheme
    AppThemeOption.CLINICAL_MINT_WHITE -> ClinicalMintWhiteScheme
    AppThemeOption.SOFT_LAVENDER_STUDIO -> SoftLavenderStudioScheme
}

// Flat, neutral card borders — zero neon glow.
fun extendedColorsForTheme(theme: AppThemeOption): TacticalExtendedColors =
    if (theme.isDark) {
        TacticalExtendedColors(
            safe = Color(0xFF22C55E),
            warning = Color(0xFFF59E0B),
            threat = Color(0xFFEF4444),
            nearbyAccent = Color(0xFF60A5FA),
            trackerAccent = Color(0xFFA78BFA),
            cardBorder = Color(0xFF262A34),
            isDark = true
        )
    } else {
        when (theme) {
            AppThemeOption.WARM_DAYLIGHT_PAPER -> TacticalExtendedColors(
                safe = Color(0xFF15803D),
                warning = Color(0xFFB45309),
                threat = Color(0xFFB91C1C),
                nearbyAccent = Color(0xFF0369A1),
                trackerAccent = Color(0xFF6D28D9),
                cardBorder = Color(0xFFE5DFD5),
                isDark = false
            )
            AppThemeOption.CLINICAL_MINT_WHITE -> TacticalExtendedColors(
                safe = Color(0xFF047857),
                warning = Color(0xFFB45309),
                threat = Color(0xFFDC2626),
                nearbyAccent = Color(0xFF0284C7),
                trackerAccent = Color(0xFF6D28D9),
                cardBorder = Color(0xFFDCE6E2),
                isDark = false
            )
            AppThemeOption.SOFT_LAVENDER_STUDIO -> TacticalExtendedColors(
                safe = Color(0xFF16A34A),
                warning = Color(0xFFB45309),
                threat = Color(0xFFDC2626),
                nearbyAccent = Color(0xFF2563EB),
                trackerAccent = Color(0xFF5B21B6),
                cardBorder = Color(0xFFE2E2EC),
                isDark = false
            )
            else -> TacticalExtendedColors(
                safe = Color(0xFF16A34A),
                warning = Color(0xFFD97706),
                threat = Color(0xFFDC2626),
                nearbyAccent = Color(0xFF2563EB),
                trackerAccent = Color(0xFF6D28D9),
                cardBorder = Color(0xFFE2E5EB),
                isDark = false
            )
        }
    }

fun themePreviewSwatches(theme: AppThemeOption): Triple<Color, Color, Color> {
    val scheme = colorSchemeForTheme(theme)
    return Triple(scheme.background, scheme.primary, scheme.secondary)
}
