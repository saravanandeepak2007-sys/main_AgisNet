package com.agisnet.ui.inbox

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.local.AnalyzedMessageEntity
import com.agisnet.data.offline.AnalysisMode
import com.agisnet.ui.components.AgisButton
import com.agisnet.ui.components.AgisButtonVariant
import com.agisnet.ui.components.GlowCard
import com.agisnet.ui.components.GlowTone
import com.agisnet.ui.components.SectionTitle
import com.agisnet.ui.components.StatusPill
import com.agisnet.ui.theme.RiskAmber
import com.agisnet.ui.theme.RiskGreen
import com.agisnet.ui.theme.RiskRed
import java.text.DateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.roundToInt

@Composable
fun InboxScreen(
    records: List<AnalyzedMessageEntity>,
    onOpenRecord: (String) -> Unit,
    onDeleteRecord: (String) -> Unit,
    onClearAll: () -> Unit,
    onBack: () -> Unit,
) {
    var confirmClearAll by remember { mutableStateOf(false) }
    var selectedFilter by remember { mutableStateOf(InboxFilter.ALL) }
    var searchQuery by remember { mutableStateOf("") }
    val normalizedQuery = searchQuery.trim().lowercase(Locale.getDefault())
    val visibleRecords = records.filter { record ->
        val matchesQuery = normalizedQuery.isBlank() || listOfNotNull(
            record.sender,
            record.messageText,
            record.summary,
            record.errorKind,
            record.source.label(),
            record.status.label(),
            record.analysisMode.label(),
            record.category.label(),
        ).any { it.lowercase(Locale.getDefault()).contains(normalizedQuery) }
        matchesQuery && when (selectedFilter) {
            InboxFilter.ALL -> true
            InboxFilter.NORMAL -> record.status == AnalysisStatus.COMPLETED && record.category == MessageCategory.NORMAL
            InboxFilter.SUSPICIOUS -> record.status == AnalysisStatus.COMPLETED && record.category == MessageCategory.SUSPICIOUS
            InboxFilter.THREAT -> record.status == AnalysisStatus.COMPLETED && record.category == MessageCategory.THREAT
            InboxFilter.UNKNOWN -> record.status == AnalysisStatus.COMPLETED && record.category == MessageCategory.UNKNOWN
            InboxFilter.PENDING_OR_FAILED -> record.status != AnalysisStatus.COMPLETED
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
                SectionTitle("Saved checks", modifier = Modifier.weight(1f), subtitle = "On-device archive of SMS, shared, and manual verdicts.")
                TextButton(onClick = { confirmClearAll = true }, enabled = records.isNotEmpty()) { Text("Clear all") }
            }
        }
        item {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                label = { Text("Search saved checks") },
                placeholder = { Text("Message, sender, verdict, or status") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
        }
        item {
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                items(InboxFilter.entries, key = { it.name }) { filter ->
                    FilterChip(selected = selectedFilter == filter, onClick = { selectedFilter = filter }, label = { Text(filter.label) })
                }
            }
        }
        if (visibleRecords.isEmpty()) {
            item {
                GlowCard(tone = GlowTone.NEUTRAL) {
                    Text(
                        when {
                            records.isEmpty() -> "No saved checks yet. Analyze a message or share text with AgisNet to add one."
                            normalizedQuery.isNotBlank() -> "No saved checks match this search and filter."
                            else -> "No messages in this category."
                        },
                        style = MaterialTheme.typography.bodyLarge,
                    )
                }
            }
        }
        items(visibleRecords, key = { it.id }) { record ->
            SavedCheckCard(record = record, onOpen = { onOpenRecord(record.id) }, onDelete = { onDeleteRecord(record.id) })
        }
    }

    if (confirmClearAll) {
        AlertDialog(
            onDismissRequest = { confirmClearAll = false },
            title = { Text("Clear all saved checks?") },
            text = { Text("This deletes all locally saved analyses from this device. It cannot be undone.") },
            confirmButton = { TextButton(onClick = { onClearAll(); confirmClearAll = false }) { Text("Clear all") } },
            dismissButton = { TextButton(onClick = { confirmClearAll = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun SavedCheckCard(record: AnalyzedMessageEntity, onOpen: () -> Unit, onDelete: () -> Unit) {
    val tone = when {
        record.status != AnalysisStatus.COMPLETED -> GlowTone.WARNING
        record.category == MessageCategory.NORMAL -> GlowTone.SAFE
        record.category == MessageCategory.SUSPICIOUS || record.category == MessageCategory.UNCERTAIN -> GlowTone.WARNING
        else -> GlowTone.DANGER
    }
    GlowCard(tone = tone, contentPadding = PaddingValues(14.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(record.sender ?: record.source.label(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text(record.source.label(), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                StatusPill(record.status.label(), tone, dot = false)
            }
            Text(text = record.messageText, style = MaterialTheme.typography.bodyMedium, maxLines = 2)
            when (record.status) {
                AnalysisStatus.PENDING -> Text("Analysis is still in progress.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                AnalysisStatus.FAILED -> Text("Analysis failed: ${errorLabel(record.errorKind)}. No verdict was produced.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
                AnalysisStatus.COMPLETED -> {
                    val score = record.riskScore?.let { "$it/100" } ?: "not recorded"
                    Text(text = "${record.category.label()} - score $score", color = when (tone) { GlowTone.SAFE -> RiskGreen; GlowTone.WARNING -> RiskAmber; else -> RiskRed }, style = MaterialTheme.typography.titleSmall)
                    record.summary?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                }
            }
            Text(text = "Received ${formatTimestamp(record.receivedAtMillis)}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AgisButton(onClick = onOpen, variant = AgisButtonVariant.SECONDARY) { Text("Open") }
                AgisButton(onClick = onDelete, variant = AgisButtonVariant.GHOST) { Text("Delete") }
            }
        }
    }
}

@Composable
fun SavedAnalysisDetailScreen(record: AnalyzedMessageEntity?, onDelete: () -> Unit, onBack: () -> Unit) {
    LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = onBack) { Text("Back") }
                TextButton(onClick = onDelete, enabled = record != null) { Text("Delete") }
            }
        }
        if (record == null) {
            item { GlowCard(tone = GlowTone.NEUTRAL) { Text("This saved check is no longer available.", style = MaterialTheme.typography.headlineSmall); Spacer(Modifier.padding(top = 8.dp)); Text("It may have been deleted from local storage.") } }
        } else {
            item {
                GlowCard(tone = GlowTone.NEUTRAL) {
                    Text("Message", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.padding(top = 8.dp))
                    Text(record.messageText, style = MaterialTheme.typography.bodyLarge)
                    record.sender?.let { sender -> HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp)); Text("Sender (stored on this device only): $sender", style = MaterialTheme.typography.bodySmall) }
                }
            }
            item {
                val tone = when {
                    record.status != AnalysisStatus.COMPLETED -> GlowTone.WARNING
                    record.category == MessageCategory.NORMAL -> GlowTone.SAFE
                    record.category == MessageCategory.SUSPICIOUS || record.category == MessageCategory.UNCERTAIN -> GlowTone.WARNING
                    else -> GlowTone.DANGER
                }
                GlowCard(tone = tone) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("Analysis", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        StatusPill(record.status.label(), tone, dot = false)
                    }
                    Spacer(Modifier.padding(top = 8.dp))
                    Text("Source: ${record.source.label()}")
                    Text("Mode: ${record.analysisMode.label()}")
                    Text("Saved: ${formatTimestamp(record.receivedAtMillis)}")
                    record.analyzedAtMillis?.let { Text("Analyzed: ${formatTimestamp(it)}") }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 10.dp))
                    when (record.status) {
                        AnalysisStatus.PENDING -> Text("The analysis has not finished.")
                        AnalysisStatus.FAILED -> Text("No verdict was produced. ${errorLabel(record.errorKind)}", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyLarge)
                        AnalysisStatus.COMPLETED -> {
                            val color = when (record.category) { MessageCategory.NORMAL -> RiskGreen; MessageCategory.SUSPICIOUS, MessageCategory.UNCERTAIN -> RiskAmber; MessageCategory.THREAT, MessageCategory.UNKNOWN -> RiskRed }
                            Text(record.category.label(), color = color, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
                            Text("Backend risk score: ${record.riskScore?.let { "$it/100" } ?: "not recorded"}", style = MaterialTheme.typography.titleMedium)
                            record.confidence?.let { Text("Confidence: ${(it * 100).roundToInt()}%") }
                            record.summary?.let { Spacer(Modifier.padding(top = 6.dp)); Text(it, style = MaterialTheme.typography.bodyLarge) }
                            Spacer(Modifier.padding(top = 6.dp))
                            Text("Risk score is not a probability.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            if (record.category == MessageCategory.NORMAL) {
                                Text(if (record.analysisMode == AnalysisMode.OFFLINE_LOCAL_RULES) "No suspicious indicators found by local rules. This is not a guarantee of safety." else "No suspicious indicators reported by the checks that ran. This is not a guarantee of safety.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            if (record.category == MessageCategory.UNCERTAIN) {
                                Text("Needs review. Available evidence was not enough to classify this message.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun MessageSource.label(): String = when (this) { MessageSource.MANUAL -> "Manual check"; MessageSource.SHARE -> "Shared text"; MessageSource.SMS -> "SMS" }

private enum class InboxFilter(val label: String) { ALL("All"), NORMAL("Normal"), SUSPICIOUS("Suspicious"), THREAT("Threat"), UNKNOWN("Unknown"), PENDING_OR_FAILED("Pending / Failed") }

private fun AnalysisStatus.label(): String = when (this) { AnalysisStatus.PENDING -> "Pending"; AnalysisStatus.COMPLETED -> "Completed"; AnalysisStatus.FAILED -> "Failed" }

private fun AnalysisMode.label(): String = when (this) { AnalysisMode.ONLINE_CLOUD -> "Online (cloud backend)"; AnalysisMode.OFFLINE_LOCAL_RULES -> "Offline (local rules on this device)" }

private fun MessageCategory.label(): String = when (this) { MessageCategory.NORMAL -> "No suspicious indicators found"; MessageCategory.SUSPICIOUS -> "Suspicious indicators found"; MessageCategory.THREAT -> "High risk"; MessageCategory.UNCERTAIN -> "Needs review / Uncertain"; MessageCategory.UNKNOWN -> "Unknown risk - treat as high" }

private fun errorLabel(kind: String?): String = when (kind) {
    "OFFLINE", "NETWORK_FAILURE" -> "The backend could not be reached."
    "CONFIGURATION_REQUIRED" -> "Backend URL or install token is not configured."
    "AUTHENTICATION_REJECTED" -> "The install token was rejected."
    "RATE_LIMITED" -> "The backend rate limit was reached."
    "MESSAGE_TOO_LONG" -> "The message exceeded the backend limit."
    "INVALID_REQUEST" -> "The backend rejected the request."
    "SERVER_UNAVAILABLE", "BACKEND_FAILURE" -> "The backend could not complete the analysis."
    "CONTRACT_MISMATCH", "INVALID_RESPONSE" -> "The backend response could not be verified."
    "SECURE_STORAGE_FAILURE" -> "The saved token could not be accessed securely."
    "PROTECTION_DISABLED" -> "Automatic SMS Protection was turned off before analysis could run."
    else -> "No verdict was produced."
}

private fun formatTimestamp(timestampMillis: Long): String = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, Locale.getDefault()).format(Date(timestampMillis))
