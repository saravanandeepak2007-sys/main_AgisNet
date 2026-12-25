package com.agisnet.ui.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.local.AnalyzedMessageEntity
import com.agisnet.data.local.QrScanEntity
import com.agisnet.ui.analysis.AnalysisUiState
import com.agisnet.ui.components.AgisButton
import com.agisnet.ui.components.AgisButtonVariant
import com.agisnet.ui.components.GlowCard
import com.agisnet.ui.components.GlowTone
import com.agisnet.ui.components.IconBadge
import com.agisnet.ui.components.MetricTile
import com.agisnet.ui.components.SectionTitle
import com.agisnet.ui.components.StatusPill
import com.agisnet.ui.sms.SmsProtectionUiState
import java.text.DateFormat
import java.util.Date

@Composable
fun HomeDashboardScreen(
    analysisState: AnalysisUiState,
    smsState: SmsProtectionUiState,
    recentRecords: List<AnalyzedMessageEntity>,
    recentQrRecords: List<QrScanEntity> = emptyList(),
    onOpenManualCheck: () -> Unit,
    onOpenSmsProtection: () -> Unit,
    onOpenQrShield: () -> Unit,
    onOpenEmailProtection: () -> Unit,
    onOpenHistory: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenRecord: (String) -> Unit,
) {
    val qrThreats = recentQrRecords.count { it.category == "MALICIOUS" || it.category == "HIGH_RISK" }
    val threats = recentRecords.count { it.category == MessageCategory.THREAT && it.status == AnalysisStatus.COMPLETED } + qrThreats
    val completed = recentRecords.count { it.status == AnalysisStatus.COMPLETED } + recentQrRecords.size
    val savedTotal = recentRecords.size + recentQrRecords.size
    val protectionTone = when (smsState.status.name) {
        "ACTIVE", "ACTIVE_LOCAL_OFFLINE" -> GlowTone.SAFE
        "OFF" -> GlowTone.WARNING
        else -> GlowTone.WARNING
    }
    val protectionLabel = when (smsState.status.name) {
        "ACTIVE" -> "Protected"
        "ACTIVE_LOCAL_OFFLINE" -> "Protected (offline)"
        "OFF" -> "SMS guard off"
        else -> "Setup needed"
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Security Command", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(4.dp))
                    Text("Protection for messages, QR codes, and connected Gmail.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Spacer(Modifier.width(12.dp))
                StatusPill(text = protectionLabel, tone = protectionTone)
            }
        }

        item {
            GlowCard(tone = if (protectionTone == GlowTone.SAFE) GlowTone.SAFE else GlowTone.WARNING) {
                SectionTitle(
                    title = if (smsState.enabled) "Shield status" else "Shield needs attention",
                    subtitle = smsStatusSummary(smsState, analysisState),
                )
                Spacer(Modifier.height(14.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    MetricTile("Saved results", savedTotal.toString(), GlowTone.CYAN, Modifier.weight(1f))
                    MetricTile("Completed", completed.toString(), GlowTone.SAFE, Modifier.weight(1f))
                    MetricTile("Threats", threats.toString(), if (threats > 0) GlowTone.DANGER else GlowTone.SAFE, Modifier.weight(1f))
                }
                Spacer(Modifier.height(14.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    AgisButton(onClick = onOpenManualCheck, modifier = Modifier.weight(1f)) { Text("Message check") }
                    AgisButton(onClick = onOpenQrShield, modifier = Modifier.weight(1f), variant = AgisButtonVariant.SECONDARY) { Text("QR Shield") }
                }
            }
        }

        item {
            SectionTitle("Detection modules", subtitle = "Use the real AgisNet checks. No simulated verdicts.")
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                ModuleRow("SMS", "SMS Guard", moduleSubtitle(smsState), GlowTone.CYAN, onOpenSmsProtection)
                ModuleRow("MAIL", "Email Shield", "Gmail connection, consent, sync, and analysis.", GlowTone.NEUTRAL, onOpenEmailProtection)
                ModuleRow("QR", "QR & UPI Shield", "Offline payload verification. Links are never opened automatically.", GlowTone.SAFE, onOpenQrShield)
            }
        }

        item {
            GlowCard(tone = GlowTone.NEUTRAL) {
                SectionTitle("Connection", subtitle = "Manual checks use your configured AgisNet backend when online.")
                Spacer(Modifier.height(10.dp))
                val conn = when {
                    analysisState.offlineMode -> "Offline mode: local rules available on this device."
                    !analysisState.connectivityKnown -> "Connection status is being checked."
                    analysisState.isOnline && analysisState.tokenConfigured && analysisState.backendUrl.isNotBlank() -> "Online: backend configured."
                    analysisState.isOnline -> "Online, but backend URL or install token setup is required."
                    else -> "No internet connection detected."
                }
                Text(conn, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(10.dp))
                AgisButton(onClick = onOpenSettings, variant = AgisButtonVariant.SECONDARY) { Text("Open settings") }
            }
        }

        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                SectionTitle("Recent message checks", subtitle = "Local message analysis history.")
                TextButton(onClick = onOpenHistory) { Text("View all") }
            }
        }

        if (recentRecords.isEmpty() && recentQrRecords.isEmpty()) {
            item {
                GlowCard(tone = GlowTone.NEUTRAL) {
                    Text("No saved checks yet.", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(4.dp))
                    Text("Run a manual check, scan a QR code, or enable SMS protection to build local history.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        } else if (recentRecords.isEmpty()) {
            item { Text("No message checks yet.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        } else {
            items(recentRecords.take(5), key = { it.id }) { record ->
                RecentRecordRow(record = record, onOpen = { onOpenRecord(record.id) })
            }
        }

        if (recentQrRecords.isNotEmpty()) {
            item {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    SectionTitle("Recent QR scans", subtitle = "On-device QR classification history.")
                    TextButton(onClick = onOpenQrShield) { Text("View") }
                }
            }
            items(recentQrRecords.take(3), key = { "qr-${it.id}" }) { record ->
                RecentQrRecordRow(record = record, onOpen = onOpenQrShield)
            }
        }
    }
}

@Composable
private fun RecentQrRecordRow(record: QrScanEntity, onOpen: () -> Unit) {
    val category = record.category.uppercase()
    val tone = when (category) {
        "MALICIOUS", "HIGH_RISK" -> GlowTone.DANGER
        "SUSPICIOUS", "UNKNOWN", "UNVERIFIED" -> GlowTone.WARNING
        else -> GlowTone.SAFE
    }
    GlowCard(onClick = onOpen, tone = tone, contentPadding = PaddingValues(14.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
            Column(modifier = Modifier.weight(1f)) {
                Text("${record.payloadKind.replace('_', ' ')} QR", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Text(record.summary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
                Text(DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(record.scannedAtMillis)), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            StatusPill(category.replace('_', ' '), tone, dot = false)
        }
    }
}

@Composable
private fun ModuleRow(mark: String, title: String, subtitle: String, tone: GlowTone, onClick: () -> Unit) {
    GlowCard(onClick = onClick, tone = tone, contentPadding = PaddingValues(14.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            IconBadge(text = mark, tone = tone)
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text("Open", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelLarge)
        }
    }
}

@Composable
private fun RecentRecordRow(record: AnalyzedMessageEntity, onOpen: () -> Unit) {
    val tone = when {
        record.status != AnalysisStatus.COMPLETED -> GlowTone.WARNING
        record.category == MessageCategory.THREAT || record.category == MessageCategory.UNKNOWN -> GlowTone.DANGER
        record.category == MessageCategory.SUSPICIOUS || record.category == MessageCategory.UNCERTAIN -> GlowTone.WARNING
        else -> GlowTone.SAFE
    }
    val label = when {
        record.status == AnalysisStatus.FAILED -> "Failed"
        record.status == AnalysisStatus.PENDING -> "Pending"
        record.category == MessageCategory.THREAT -> "Threat"
        record.category == MessageCategory.SUSPICIOUS -> "Suspicious"
        record.category == MessageCategory.UNCERTAIN -> "Uncertain"
        record.category == MessageCategory.UNKNOWN -> "Unknown"
        else -> "Normal"
    }
    GlowCard(onClick = onOpen, tone = tone, contentPadding = PaddingValues(14.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
            Column(modifier = Modifier.weight(1f)) {
                Text(record.sender ?: record.source.name.lowercase().replaceFirstChar { it.uppercase() }, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(2.dp))
                Text(record.summary ?: record.messageText.take(90), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
                Spacer(Modifier.height(4.dp))
                Text(DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(record.receivedAtMillis)), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.width(10.dp))
            Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(6.dp)) {
                StatusPill(text = label, tone = tone, dot = false)
                Text(record.riskScore?.let { "$it/100" } ?: "--", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

private fun moduleSubtitle(state: SmsProtectionUiState): String = when (state.status.name) {
    "ACTIVE" -> "Automatic SMS scanning active."
    "ACTIVE_LOCAL_OFFLINE" -> "Local-only SMS scanning active while offline."
    "OFF" -> "Automatic SMS protection is off."
    "PERMISSION_REQUIRED" -> "SMS permission required."
    "NOTIFICATIONS_REQUIRED" -> "Active, but notification alerts are limited."
    else -> "Backend setup required for cloud SMS analysis."
}

private fun smsStatusSummary(smsState: SmsProtectionUiState, analysisState: AnalysisUiState): String {
    val sms = moduleSubtitle(smsState)
    val mode = when {
        analysisState.offlineMode -> "Device is offline; local rules are available."
        !analysisState.connectivityKnown -> "Checking connection status."
        analysisState.isOnline -> "Device is online."
        else -> "Device is offline."
    }
    return "$sms $mode"
}
