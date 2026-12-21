package com.dohfrag.app.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val LightColors = lightColorScheme(
    primary = Color(0xFF0F5C9E),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD3E5FF),
    onPrimaryContainer = Color(0xFF001C38),
    secondary = Color(0xFF006B5A),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFF7AF8DC),
    onSecondaryContainer = Color(0xFF00201A),
    surface = Color(0xFFF7F9FC),
    background = Color(0xFFF2F5FA)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFFA2C9FF),
    onPrimary = Color(0xFF00315C),
    primaryContainer = Color(0xFF004882),
    onPrimaryContainer = Color(0xFFD3E5FF),
    secondary = Color(0xFF5ADBC0),
    onSecondary = Color(0xFF00382E),
    secondaryContainer = Color(0xFF005144),
    onSecondaryContainer = Color(0xFF7AF8DC),
    surface = Color(0xFF10141A),
    background = Color(0xFF0B0F14)
)

@Composable
fun DohFragTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val colorScheme = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            val context = LocalContext.current
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> DarkColors
        else -> LightColors
    }

    MaterialTheme(
        colorScheme = colorScheme,
        content = content
    )
}
