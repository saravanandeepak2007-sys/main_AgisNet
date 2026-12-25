package com.agisnet.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val LightColors = lightColorScheme(
    primary = AgisPrimary,
    onPrimary = Color.White,
    primaryContainer = AgisPrimaryContainer,
    onPrimaryContainer = AgisOnPrimaryContainer,
    secondary = AgisSecondary,
    onSecondary = Color.White,
    secondaryContainer = AgisSecondaryContainer,
    onSecondaryContainer = AgisOnSecondaryContainer,
    tertiary = AgisSafe,
    onTertiary = Color.White,
    tertiaryContainer = AgisSafeContainer,
    onTertiaryContainer = AgisOnSafeContainer,
    background = AgisBg,
    onBackground = AgisText,
    surface = AgisSurface,
    onSurface = AgisText,
    surfaceVariant = AgisSurfaceContainer,
    onSurfaceVariant = AgisTextMuted,
    outline = AgisOutline,
    outlineVariant = AgisOutlineSoft,
    error = AgisDanger,
    onError = Color.White,
    errorContainer = AgisDangerContainer,
    onErrorContainer = AgisOnDangerContainer,
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF7FE7F5),
    secondary = Color(0xFFD0BCFF),
    tertiary = Color(0xFF7DDBB4),
    background = DarkBackground,
    surface = DarkSurface,
    error = Color(0xFFFFB4AB),
)

@Composable
fun AgisNetTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
