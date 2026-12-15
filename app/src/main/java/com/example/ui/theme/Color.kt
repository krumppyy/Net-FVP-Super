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
    val cyanAccent: Color = if (isDark) Color(0xFF22D3EE) else Color(0xFF0284C7)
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

// 4 Brand-New Curated Light Themes
val ArcticFrostScheme = lightColorScheme(
    primary = Color(0xFF0369A1),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD9EFFC),
    onPrimaryContainer = Color(0xFF083E61),
    secondary = Color(0xFF0D9488),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFCCFBF1),
    onSecondaryContainer = Color(0xFF115E59),
    tertiary = Color(0xFF2563EB),
    onTertiary = Color(0xFFFFFFFF),
    error = Color(0xFFE11D48),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFE4E6),
    onErrorContainer = Color(0xFF9F1239),
    background = Color(0xFFF1F6FA),
    onBackground = Color(0xFF0B192C),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0B192C),
    surfaceVariant = Color(0xFFE3EEF7),
    onSurfaceVariant = Color(0xFF3E566E),
    outline = Color(0xFFC2D7EA)
)

val WarmDaylightPaperScheme = lightColorScheme(
    primary = Color(0xFFC2410C),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFFFEDD5),
    onPrimaryContainer = Color(0xFF7C2D12),
    secondary = Color(0xFF15803D),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFDCFCE7),
    onSecondaryContainer = Color(0xFF14532D),
    tertiary = Color(0xFFB45309),
    onTertiary = Color(0xFFFFFFFF),
    error = Color(0xFFB91C1C),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEE2E2),
    onErrorContainer = Color(0xFF7F1D1D),
    background = Color(0xFFFAF6F0),
    onBackground = Color(0xFF1C1917),
    surface = Color(0xFFFFFDF9),
    onSurface = Color(0xFF1C1917),
    surfaceVariant = Color(0xFFF1E9DE),
    onSurfaceVariant = Color(0xFF57534E),
    outline = Color(0xFFDCD1C2)
)

val ClinicalMintWhiteScheme = lightColorScheme(
    primary = Color(0xFF047857),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD1FAE5),
    onPrimaryContainer = Color(0xFF064E3B),
    secondary = Color(0xFF0891B2),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFCFFAFE),
    onSecondaryContainer = Color(0xFF155E75),
    tertiary = Color(0xFFD97706),
    onTertiary = Color(0xFFFFFFFF),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEE2E2),
    onErrorContainer = Color(0xFF991B1B),
    background = Color(0xFFF2FAF7),
    onBackground = Color(0xFF0B251E),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0B251E),
    surfaceVariant = Color(0xFFE2F3EC),
    onSurfaceVariant = Color(0xFF3A5F54),
    outline = Color(0xFFBFE2D4)
)

val SoftLavenderStudioScheme = lightColorScheme(
    primary = Color(0xFF4F46E5),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE0E7FF),
    onPrimaryContainer = Color(0xFF312E81),
    secondary = Color(0xFF7C3AED),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFEDE9FE),
    onSecondaryContainer = Color(0xFF4C1D95),
    tertiary = Color(0xFF0284C7),
    onTertiary = Color(0xFFFFFFFF),
    error = Color(0xFFE11D48),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFE4E6),
    onErrorContainer = Color(0xFF881337),
    background = Color(0xFFF6F4FB),
    onBackground = Color(0xFF1E1B3A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1E1B3A),
    surfaceVariant = Color(0xFFEBE6F7),
    onSurfaceVariant = Color(0xFF524B75),
    outline = Color(0xFFD2C9EC)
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
        when (theme) {
            AppThemeOption.WARM_DAYLIGHT_PAPER -> TacticalExtendedColors(
                safe = Color(0xFF15803D),
                warning = Color(0xFFB45309),
                threat = Color(0xFFB91C1C),
                nearbyAccent = Color(0xFF0369A1),
                trackerAccent = Color(0xFF9333EA),
                cardBorder = Color(0x241C1917),
                isDark = false
            )
            AppThemeOption.CLINICAL_MINT_WHITE -> TacticalExtendedColors(
                safe = Color(0xFF047857),
                warning = Color(0xFFD97706),
                threat = Color(0xFFDC2626),
                nearbyAccent = Color(0xFF0891B2),
                trackerAccent = Color(0xFF6D28D9),
                cardBorder = Color(0x220B251E),
                isDark = false
            )
            AppThemeOption.SOFT_LAVENDER_STUDIO -> TacticalExtendedColors(
                safe = Color(0xFF059669),
                warning = Color(0xFFD97706),
                threat = Color(0xFFE11D48),
                nearbyAccent = Color(0xFF0284C7),
                trackerAccent = Color(0xFF7C3AED),
                cardBorder = Color(0x241E1B3A),
                isDark = false
            )
            else -> TacticalExtendedColors(
                safe = Color(0xFF059669),
                warning = Color(0xFFD97706),
                threat = Color(0xFFDC2626),
                nearbyAccent = Color(0xFF0284C7),
                trackerAccent = Color(0xFF7C3AED),
                cardBorder = Color(0x1F0F172A),
                isDark = false
            )
        }
    }

fun themePreviewSwatches(theme: AppThemeOption): Triple<Color, Color, Color> {
    val scheme = colorSchemeForTheme(theme)
    return Triple(scheme.background, scheme.primary, scheme.secondary)
}
