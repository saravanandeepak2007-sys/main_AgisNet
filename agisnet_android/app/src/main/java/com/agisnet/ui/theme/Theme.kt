package com.agisnet.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable

private val LightColors = lightColorScheme(
    primary = Blue,
    onPrimary = androidx.compose.ui.graphics.Color.White,
    secondary = Teal,
    background = LightBackground,
    surface = androidx.compose.ui.graphics.Color.White,
    error = RiskRed,
)

private val DarkColors = darkColorScheme(
    primary = androidx.compose.ui.graphics.Color(0xFFADC6FF),
    secondary = androidx.compose.ui.graphics.Color(0xFF80D5CE),
    background = DarkBackground,
    surface = DarkSurface,
    error = androidx.compose.ui.graphics.Color(0xFFFFB4AB),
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
