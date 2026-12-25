package com.agisnet.ui.about

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.agisnet.BuildConfig
import com.agisnet.ui.components.GlowCard
import com.agisnet.ui.components.GlowTone
import com.agisnet.ui.components.SectionTitle

@Composable
fun AboutScreen(onBack: () -> Unit) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            TextButton(onClick = onBack) { Text("Back") }
            Text("About AgisNet", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Text("Version ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        item {
            GlowCard(tone = GlowTone.CYAN) {
                SectionTitle("Security checks", subtitle = "AgisNet reports only results returned by its local rules or configured backend.")
                Spacer(Modifier.height(10.dp))
                Text("QR codes are decoded and classified on this device. No QR destination is opened automatically, and no QR URL is sent to an online reputation provider.", style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
                Text("Message checks use local rules when the device is confirmed offline. Online checks require the configured AgisNet backend and an operator-issued install token.", style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
                Text("A result with no known threat is not a guarantee of safety.", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            }
        }
        item {
            GlowCard(tone = GlowTone.NEUTRAL) {
                SectionTitle("Privacy", subtitle = "You control the checks you start and the permissions you grant.")
                Spacer(Modifier.height(10.dp))
                Text("AgisNet does not read your existing SMS inbox. Incoming SMS protection is opt-in. Gmail connection and cloud email analysis use separate consent choices.", style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
                Text("Saved message and QR history is stored on this device and can be removed from its history screen.", style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}
