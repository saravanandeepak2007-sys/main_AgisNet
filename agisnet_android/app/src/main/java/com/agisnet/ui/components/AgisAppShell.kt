package com.agisnet.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.agisnet.navigation.Destination
import com.agisnet.ui.theme.AgisPrimary
import com.agisnet.ui.theme.AgisPrimaryBright
import com.agisnet.ui.theme.AgisPurpleGlow
import com.agisnet.ui.theme.AgisSurface
import com.agisnet.ui.theme.AgisText
import com.agisnet.ui.theme.AgisTextMuted

data class AgisNavItem(
    val destination: Destination,
    val label: String,
    val mark: String,
    val routeMatch: (String?) -> Boolean = { it == destination.route },
)

val primaryNavItems = listOf(
    AgisNavItem(Destination.HOME, "Home", "H") { it == Destination.HOME.route || it == Destination.ONBOARDING.route },
    AgisNavItem(Destination.SMS_PROTECTION, "SMS", "S"),
    AgisNavItem(Destination.GMAIL_PROTECTION, "Email", "M"),
    AgisNavItem(Destination.QR_SHIELD, "Scan", "Q"),
)
val utilityNavItems = listOf(
    AgisNavItem(Destination.HISTORY, "Saved", "V") { route ->
        route == Destination.HISTORY.route || route?.startsWith("saved-analysis") == true
    },
    AgisNavItem(Destination.SETTINGS, "Settings", "G"),
)

@Composable
fun AgisAppShell(
    currentRoute: String?,
    onNavigate: (Destination) -> Unit,
    topBar: @Composable (() -> Unit)? = null,
    connectionLabel: String = "Network status unavailable",
    content: @Composable () -> Unit,
) {
    val isWide = with(LocalDensity.current) { LocalWindowInfo.current.containerSize.width.toDp() >= 840.dp }
    CyberBackground {
        if (isWide) {
            Row(Modifier.fillMaxSize()) {
                Surface(
                    modifier = Modifier.width(220.dp).fillMaxHeight(),
                    color = AgisSurface.copy(alpha = 0.9f),
                    tonalElevation = 0.dp,
                    shadowElevation = 0.dp,
                ) {
                    Column(
                        modifier = Modifier.fillMaxHeight().padding(14.dp).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                            BrandMark(onClick = { onNavigate(Destination.HOME) })
                            NavSection("Main", primaryNavItems, currentRoute, onNavigate)
                        }
                        NavSection("Tools", utilityNavItems, currentRoute, onNavigate)
                    }
                }
                Column(Modifier.weight(1f).fillMaxHeight()) {
                    if (topBar != null) topBar() else ShellTopBar(currentRoute, connectionLabel)
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
                        Box(Modifier.widthIn(max = 1180.dp).fillMaxWidth().fillMaxHeight()) { content() }
                    }
                }
            }
        } else {
            Scaffold(
                containerColor = Color.Transparent,
                topBar = { if (topBar != null) topBar() else ShellTopBar(currentRoute, connectionLabel) },
                bottomBar = {
                    Surface(color = AgisSurface.copy(alpha = 0.96f), shadowElevation = 8.dp) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.SpaceAround,
                        ) {
                            (primaryNavItems + utilityNavItems).forEach { item ->
                                val selected = item.routeMatch(currentRoute)
                                BottomNavItem(item = item, selected = selected, onClick = { onNavigate(item.destination) })
                            }
                        }
                    }
                },
            ) { padding ->
                Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.TopCenter) {
                    Box(Modifier.widthIn(max = 1180.dp).fillMaxWidth().fillMaxHeight()) { content() }
                }
            }
        }
    }
}

@Composable
private fun ShellTopBar(currentRoute: String?, connectionLabel: String) {
    val title = when (currentRoute) {
        Destination.HOME.route -> "Overview"
        Destination.MESSAGE_ANALYZER.route -> "Message check"
        Destination.SMS_PROTECTION.route -> "SMS Shield"
        Destination.GMAIL_PROTECTION.route -> "Email Guard"
        Destination.QR_SHIELD.route -> "QR Shield"
        Destination.HISTORY.route, Destination.SAVED_ANALYSIS.route -> "Saved checks"
        Destination.SETTINGS.route -> "Settings"
        Destination.ABOUT.route -> "About AgisNet"
        else -> "Security workspace"
    }
    Surface(color = AgisSurface.copy(alpha = 0.94f), shadowElevation = 1.dp) {
        Row(
            modifier = Modifier.fillMaxWidth().height(62.dp).padding(horizontal = 20.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column {
                Text("Security workspace", style = MaterialTheme.typography.labelSmall, color = AgisTextMuted)
                Text(title, style = MaterialTheme.typography.titleMedium, color = AgisText, fontWeight = FontWeight.SemiBold)
            }
            Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.primaryContainer) {
                Text(connectionLabel, modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onPrimaryContainer)
            }
        }
    }
}

@Composable
private fun BrandMark(onClick: () -> Unit) {
    Row(modifier = Modifier.clickable(onClick = onClick).padding(4.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier.size(42.dp).background(Brush.linearGradient(listOf(AgisPrimaryBright.copy(alpha = 0.2f), AgisPurpleGlow.copy(alpha = 0.18f))), RoundedCornerShape(14.dp))
                .drawBehind { drawCircle(AgisPrimaryBright.copy(alpha = 0.18f), radius = size.minDimension * 0.9f, center = Offset(size.width * 0.3f, size.height * 0.3f)) },
            contentAlignment = Alignment.Center,
        ) {
            Text("A", color = AgisPrimary, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.width(10.dp))
        Column {
            Text("AgisNet", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, color = AgisText)
            Text("CYBER SHIELD", style = MaterialTheme.typography.labelSmall, color = AgisPrimary)
        }
    }
}

@Composable
private fun NavSection(title: String, items: List<AgisNavItem>, currentRoute: String?, onNavigate: (Destination) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title.uppercase(), style = MaterialTheme.typography.labelSmall, color = AgisTextMuted, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp))
        items.forEach { item ->
            val selected = item.routeMatch(currentRoute)
            val bg = if (selected) Brush.linearGradient(listOf(AgisPrimaryBright.copy(alpha = 0.16f), AgisPurpleGlow.copy(alpha = 0.12f))) else Brush.linearGradient(listOf(Color.White.copy(alpha = 0.7f), Color.White.copy(alpha = 0.7f)))
            Row(
                modifier = Modifier.fillMaxWidth().background(bg, RoundedCornerShape(14.dp)).clickable { onNavigate(item.destination) }.padding(horizontal = 12.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(item.mark, color = if (selected) AgisPrimary else AgisTextMuted, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold, modifier = Modifier.width(24.dp))
                Spacer(Modifier.width(10.dp))
                Text(item.label, color = if (selected) AgisText else AgisTextMuted, style = MaterialTheme.typography.bodyMedium, fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

@Composable
private fun BottomNavItem(item: AgisNavItem, selected: Boolean, onClick: () -> Unit) {
    Column(
        modifier = Modifier.clickable(onClick = onClick).padding(horizontal = 6.dp, vertical = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(item.mark, color = if (selected) AgisPrimary else AgisTextMuted, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
        Text(item.label, color = if (selected) AgisPrimary else AgisTextMuted, style = MaterialTheme.typography.labelSmall, maxLines = 1)
    }
}
