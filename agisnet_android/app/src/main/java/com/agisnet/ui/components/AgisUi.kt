package com.agisnet.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.agisnet.ui.theme.AgisBg
import com.agisnet.ui.theme.AgisCyanGlow
import com.agisnet.ui.theme.AgisDanger
import com.agisnet.ui.theme.AgisDangerBright
import com.agisnet.ui.theme.AgisDangerContainer
import com.agisnet.ui.theme.AgisOnDangerContainer
import com.agisnet.ui.theme.AgisOnPrimaryContainer
import com.agisnet.ui.theme.AgisOnSafeContainer
import com.agisnet.ui.theme.AgisOnWarningContainer
import com.agisnet.ui.theme.AgisOutline
import com.agisnet.ui.theme.AgisPrimary
import com.agisnet.ui.theme.AgisPrimaryBright
import com.agisnet.ui.theme.AgisPrimaryContainer
import com.agisnet.ui.theme.AgisPurpleGlow
import com.agisnet.ui.theme.AgisSafe
import com.agisnet.ui.theme.AgisSafeBright
import com.agisnet.ui.theme.AgisSafeContainer
import com.agisnet.ui.theme.AgisSurface
import com.agisnet.ui.theme.AgisText
import com.agisnet.ui.theme.AgisTextMuted
import com.agisnet.ui.theme.AgisWarning
import com.agisnet.ui.theme.AgisWarningBright
import com.agisnet.ui.theme.AgisWarningContainer

enum class GlowTone(val stroke: List<Color>, val glow: Color) {
    CYAN(listOf(AgisPrimaryBright, AgisPurpleGlow, AgisSafeBright, AgisPrimaryBright), AgisCyanGlow),
    SAFE(listOf(AgisSafeBright, AgisPrimaryBright, AgisSafeBright), AgisSafeBright),
    WARNING(listOf(AgisWarningBright, Color(0xFFFF7A00), AgisWarningBright), AgisWarningBright),
    DANGER(listOf(AgisDangerBright, AgisPurpleGlow, AgisDangerBright), AgisDangerBright),
    NEUTRAL(listOf(AgisOutline, Color(0xFFE2E8F0), AgisOutline), AgisOutline),
}

@Composable
fun CyberBackground(modifier: Modifier = Modifier, content: @Composable BoxScope.() -> Unit) {
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(AgisBg),
        content = content,
    )
}

@Composable
fun GlowCard(
    modifier: Modifier = Modifier,
    tone: GlowTone = GlowTone.CYAN,
    onClick: (() -> Unit)? = null,
    contentPadding: PaddingValues = PaddingValues(16.dp),
    content: @Composable ColumnScope.() -> Unit,
) {
    val shape = RoundedCornerShape(12.dp)
    val cardModifier = modifier
    val colors = CardDefaults.cardColors(containerColor = AgisSurface)
    val borderColor = when (tone) {
        GlowTone.DANGER -> AgisDanger.copy(alpha = 0.36f)
        GlowTone.WARNING -> AgisWarning.copy(alpha = 0.34f)
        GlowTone.SAFE -> AgisSafe.copy(alpha = 0.30f)
        GlowTone.CYAN -> AgisPrimaryBright.copy(alpha = 0.34f)
        GlowTone.NEUTRAL -> AgisOutline
    }
    if (onClick != null) {
        Card(onClick = onClick, modifier = cardModifier, shape = shape, colors = colors, border = BorderStroke(1.dp, borderColor), elevation = CardDefaults.cardElevation(defaultElevation = 1.dp)) {
            Column(modifier = Modifier.padding(contentPadding), content = content)
        }
    } else {
        Card(modifier = cardModifier, shape = shape, colors = colors, border = BorderStroke(1.dp, borderColor), elevation = CardDefaults.cardElevation(defaultElevation = 1.dp)) {
            Column(modifier = Modifier.padding(contentPadding), content = content)
        }
    }
}

@Composable
fun SectionTitle(title: String, modifier: Modifier = Modifier, subtitle: String? = null, trailing: @Composable (() -> Unit)? = null) {
    Row(modifier = modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold, color = AgisText)
            if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = AgisTextMuted)
        }
        if (trailing != null) {
            Spacer(Modifier.width(12.dp))
            trailing()
        }
    }
}

enum class AgisButtonVariant { PRIMARY, SECONDARY, SUCCESS, DANGER, GHOST }

@Composable
fun AgisButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    variant: AgisButtonVariant = AgisButtonVariant.PRIMARY,
    contentPadding: PaddingValues = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
    content: @Composable RowScope.() -> Unit,
) {
    val shape = RoundedCornerShape(14.dp)
    when (variant) {
        AgisButtonVariant.PRIMARY -> Button(
            onClick = onClick, enabled = enabled, modifier = modifier, shape = shape, contentPadding = contentPadding,
            colors = ButtonDefaults.buttonColors(containerColor = AgisPrimaryBright, contentColor = Color.White, disabledContainerColor = Color(0xFFE2E8F0)),
            content = content,
        )
        AgisButtonVariant.SUCCESS -> Button(
            onClick = onClick, enabled = enabled, modifier = modifier, shape = shape, contentPadding = contentPadding,
            colors = ButtonDefaults.buttonColors(containerColor = AgisSafeBright, contentColor = AgisText, disabledContainerColor = Color(0xFFE2E8F0)),
            content = content,
        )
        AgisButtonVariant.DANGER -> Button(
            onClick = onClick, enabled = enabled, modifier = modifier, shape = shape, contentPadding = contentPadding,
            colors = ButtonDefaults.buttonColors(containerColor = AgisDanger, contentColor = Color.White, disabledContainerColor = Color(0xFFE2E8F0)),
            content = content,
        )
        AgisButtonVariant.SECONDARY -> OutlinedButton(
            onClick = onClick, enabled = enabled, modifier = modifier, shape = shape, contentPadding = contentPadding,
            border = BorderStroke(1.dp, AgisPrimaryBright.copy(alpha = 0.65f)),
            colors = ButtonDefaults.outlinedButtonColors(containerColor = AgisSurface.copy(alpha = 0.95f), contentColor = AgisText),
            content = content,
        )
        AgisButtonVariant.GHOST -> OutlinedButton(
            onClick = onClick, enabled = enabled, modifier = modifier, shape = shape, contentPadding = contentPadding,
            border = BorderStroke(1.dp, AgisOutline),
            colors = ButtonDefaults.outlinedButtonColors(containerColor = Color.White.copy(alpha = 0.65f), contentColor = AgisTextMuted),
            content = content,
        )
    }
}

@Composable
fun StatusPill(text: String, tone: GlowTone, modifier: Modifier = Modifier, dot: Boolean = true) {
    val (bg, fg) = when (tone) {
        GlowTone.SAFE, GlowTone.CYAN -> AgisSafeContainer to AgisOnSafeContainer
        GlowTone.WARNING -> AgisWarningContainer to AgisOnWarningContainer
        GlowTone.DANGER -> AgisDangerContainer to AgisOnDangerContainer
        GlowTone.NEUTRAL -> AgisPrimaryContainer to AgisOnPrimaryContainer
    }
    val dotColor = when (tone) {
        GlowTone.SAFE, GlowTone.CYAN -> AgisSafe
        GlowTone.WARNING -> AgisWarning
        GlowTone.DANGER -> AgisDanger
        GlowTone.NEUTRAL -> AgisPrimary
    }
    Surface(modifier = modifier, shape = RoundedCornerShape(999.dp), color = bg, border = BorderStroke(1.dp, dotColor.copy(alpha = 0.25f))) {
        Row(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            if (dot) Box(Modifier.size(7.dp).background(dotColor, CircleShape))
            Text(text, style = MaterialTheme.typography.labelMedium, color = fg, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
fun MetricTile(label: String, value: String, tone: GlowTone, modifier: Modifier = Modifier) {
    val color = when (tone) {
        GlowTone.SAFE -> AgisSafe
        GlowTone.WARNING -> AgisWarning
        GlowTone.DANGER -> AgisDanger
        GlowTone.CYAN, GlowTone.NEUTRAL -> AgisPrimary
    }
    Surface(modifier = modifier, shape = RoundedCornerShape(14.dp), color = AgisSurface.copy(alpha = 0.9f), border = BorderStroke(1.dp, AgisOutline.copy(alpha = 0.8f))) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(value, style = MaterialTheme.typography.titleLarge, color = color, fontWeight = FontWeight.SemiBold)
            Text(label, style = MaterialTheme.typography.bodySmall, color = AgisTextMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable
fun IconBadge(text: String, tone: GlowTone, modifier: Modifier = Modifier, size: Dp = 38.dp) {
    val (bg, fg) = when (tone) {
        GlowTone.SAFE -> AgisSafeContainer to AgisSafe
        GlowTone.WARNING -> AgisWarningContainer to AgisWarning
        GlowTone.DANGER -> AgisDangerContainer to AgisDanger
        GlowTone.CYAN, GlowTone.NEUTRAL -> AgisPrimaryContainer to AgisPrimary
    }
    Surface(modifier = modifier.size(size), shape = RoundedCornerShape(12.dp), color = bg) {
        Box(contentAlignment = Alignment.Center) {
            Text(text, style = MaterialTheme.typography.labelMedium, color = fg, fontWeight = FontWeight.Bold)
        }
    }
}
