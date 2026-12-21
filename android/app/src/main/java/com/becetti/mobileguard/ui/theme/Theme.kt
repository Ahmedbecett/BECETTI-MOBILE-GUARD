package com.becetti.mobileguard.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

// Brand palette sampled from the BECETTI MOBILE GUARD icon artwork:
// deep navy field, electric cyan shield glow, GUARD green accent.
val BecettiNavy = Color(0xFF04152E)
val BecettiNavyLight = Color(0xFF0A2A52)
val BecettiCyan = Color(0xFF19B8FF)
val BecettiGreen = Color(0xFF35D435)
val AlertRed = Color(0xFFE5484D)
val AlertOrange = Color(0xFFF76B15)
val AlertYellow = Color(0xFFFFC53D)

private val DarkColors = darkColorScheme(
    primary = BecettiCyan,
    onPrimary = Color(0xFF001018),
    secondary = BecettiGreen,
    onSecondary = Color(0xFF04152E),
    background = BecettiNavy,
    onBackground = Color(0xFFEAF6FF),
    surface = BecettiNavyLight,
    onSurface = Color(0xFFEAF6FF),
    surfaceVariant = Color(0xFF11345F),
    onSurfaceVariant = Color(0xFFB9D4F2),
    error = AlertRed
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF0066B8),
    onPrimary = Color.White,
    secondary = Color(0xFF1A9E1A),
    onSecondary = Color.White,
    background = Color(0xFFF2F7FC),
    onBackground = Color(0xFF04152E),
    surface = Color.White,
    onSurface = Color(0xFF04152E),
    surfaceVariant = Color(0xFFDFECF8),
    onSurfaceVariant = Color(0xFF33506F),
    error = AlertRed
)

enum class ThemeMode { SYSTEM, LIGHT, DARK }

@Composable
fun BecettiGuardTheme(
    mode: ThemeMode = ThemeMode.SYSTEM,
    content: @Composable () -> Unit
) {
    val dark = when (mode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
    }
    MaterialTheme(
        colorScheme = if (dark) DarkColors else LightColors,
        typography = BecettiTypography,
        content = content
    )
}


/** Larger, high-contrast type scale: security text must be readable at a glance. */
val BecettiTypography = Typography(
    bodyLarge = TextStyle(fontSize = 18.sp, lineHeight = 26.sp),
    bodyMedium = TextStyle(fontSize = 16.sp, lineHeight = 23.sp),
    bodySmall = TextStyle(fontSize = 14.sp, lineHeight = 20.sp),
    titleMedium = TextStyle(fontSize = 19.sp, lineHeight = 25.sp, fontWeight = FontWeight.SemiBold),
    titleLarge = TextStyle(fontSize = 23.sp, lineHeight = 29.sp, fontWeight = FontWeight.Bold),
    headlineSmall = TextStyle(fontSize = 24.sp, lineHeight = 30.sp, fontWeight = FontWeight.Bold),
    labelLarge = TextStyle(fontSize = 15.sp, lineHeight = 20.sp, fontWeight = FontWeight.Bold)
)
