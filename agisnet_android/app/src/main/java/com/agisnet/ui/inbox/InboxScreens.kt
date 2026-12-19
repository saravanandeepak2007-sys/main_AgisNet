package com.agisnet.ui.inbox

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.FilterChip
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.local.AnalyzedMessageEntity
import com.agisnet.ui.theme.RiskAmber
import com.agisnet.ui.theme.RiskGreen
import com.agisnet.ui.theme.RiskRed
import java.text.DateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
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
    val visibleRecords = records.filter { record ->
        when (selectedFilter) {
            InboxFilter.ALL -> true
            InboxFilter.NORMAL -> record.status == AnalysisStatus.COMPLETED &&
                record.category == MessageCategory.NORMAL
            InboxFilter.SUSPICIOUS -> record.status == AnalysisStatus.COMPLETED &&
                record.category == MessageCategory.SUSPICIOUS
            InboxFilter.THREAT -> record.status == AnalysisStatus.COMPLETED &&
                record.category == MessageCategory.THREAT
            InboxFilter.UNKNOWN -> record.status == AnalysisStatus.COMPLETED &&
                record.category == MessageCategory.UNKNOWN
            InboxFilter.PENDING_OR_FAILED -> record.status != AnalysisStatus.COMPLETED
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Saved checks") },
                navigationIcon = { TextButton(onClick = onBack) { Text("Back") } },
                actions = {
                    TextButton(
                        onClick = { confirmClearAll = true },
                        enabled = records.isNotEmpty(),
                    ) { Text("Clear all") }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            item {
                Text("Locally saved analyses", style = MaterialTheme.typography.headlineSmall)
                Text(
                    "Records stay on this device. Failed checks are shown as unknown, never as safe.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            item {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(InboxFilter.entries, key = { it.name }) { filter ->
                        FilterChip(
                            selected = selectedFilter == filter,
                            onClick = { selectedFilter = filter },
                            label = { Text(filter.label) },
                        )
                    }
                }
            }
            if (visibleRecords.isEmpty()) {
                item {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            if (records.isEmpty()) {
                                "No saved checks yet. Analyze a message or share text with AgisNet to add one."
                            } else {
                                "No messages in this category."
                            },
                            modifier = Modifier.padding(18.dp),
                            style = MaterialTheme.typography.bodyLarge,
                        )
                    }
                }
            }
            items(visibleRecords, key = { it.id }) { record ->
                SavedCheckCard(
                    record = record,
                    onOpen = { onOpenRecord(record.id) },
                    onDelete = { onDeleteRecord(record.id) },
                )
            }
        }
    }

    if (confirmClearAll) {
        AlertDialog(
            onDismissRequest = { confirmClearAll = false },
            title = { Text("Clear all saved checks?") },
            text = { Text("This deletes all locally saved analyses from this device. It cannot be undone.") },
            confirmButton = {
                TextButton(onClick = {
                    onClearAll()
                    confirmClearAll = false
                }) { Text("Clear all") }
            },
            dismissButton = { TextButton(onClick = { confirmClearAll = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun SavedCheckCard(
    record: AnalyzedMessageEntity,
    onOpen: () -> Unit,
    onDelete: () -> Unit,
) {
    val categoryColor = when (record.category) {
        MessageCategory.NORMAL -> RiskGreen
        MessageCategory.SUSPICIOUS -> RiskAmber
        MessageCategory.THREAT, MessageCategory.UNKNOWN -> RiskRed
    }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(record.sender ?: record.source.label(), style = MaterialTheme.typography.titleMedium)
                Text(record.status.label(), style = MaterialTheme.typography.bodyMedium)
            }
            Text(
                text = record.messageText,
                style = MaterialTheme.typography.bodyMedium,
                maxLines = 2,
            )
            when (record.status) {
                AnalysisStatus.PENDING -> Text("Analysis is still in progress.")
                AnalysisStatus.FAILED -> Text(
                    text = "Analysis failed: ${errorLabel(record.errorKind)}. No verdict was produced.",
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium,
                )
                AnalysisStatus.COMPLETED -> {
                    val score = record.riskScore?.let { "$it/100" } ?: "not recorded"
                    Text(
                        text = "${record.category.label()} - score $score",
                        color = categoryColor,
                        style = MaterialTheme.typography.titleSmall,
                    )
                    record.summary?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                }
            }
            Text(
                text = "Received ${formatTimestamp(record.receivedAtMillis)}",
                style = MaterialTheme.typography.bodySmall,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onOpen) { Text("Open") }
                TextButton(onClick = onDelete) { Text("Delete") }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SavedAnalysisDetailScreen(
    record: AnalyzedMessageEntity?,
    onDelete: () -> Unit,
    onBack: () -> Unit,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Saved analysis") },
                navigationIcon = { TextButton(onClick = onBack) { Text("Back") } },
                actions = {
                    TextButton(onClick = onDelete, enabled = record != null) { Text("Delete") }
                },
            )
        },
    ) { padding ->
        if (record == null) {
            Column(
                modifier = Modifier.fillMaxSize().padding(padding).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("This saved check is no longer available.", style = MaterialTheme.typography.headlineSmall)
                Text("It may have been deleted from local storage.")
            }
            return@Scaffold
        }
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(20.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Message", style = MaterialTheme.typography.titleMedium)
                    Text(record.messageText, style = MaterialTheme.typography.bodyLarge)
                    record.sender?.let { sender ->
                        HorizontalDivider()
                        Text("Sender (stored on this device only): $sender", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Analysis", style = MaterialTheme.typography.titleMedium)
                    Text("Source: ${record.source.label()}")
                    Text("Status: ${record.status.label()}")
                    Text("Saved: ${formatTimestamp(record.receivedAtMillis)}")
                    record.analyzedAtMillis?.let { Text("Analyzed: ${formatTimestamp(it)}") }
                    HorizontalDivider()
                    when (record.status) {
                        AnalysisStatus.PENDING -> Text("The analysis has not finished.")
                        AnalysisStatus.FAILED -> Text(
                            text = "No verdict was produced. ${errorLabel(record.errorKind)}",
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodyLarge,
                        )
                        AnalysisStatus.COMPLETED -> {
                            val color = when (record.category) {
                                MessageCategory.NORMAL -> RiskGreen
                                MessageCategory.SUSPICIOUS -> RiskAmber
                                MessageCategory.THREAT, MessageCategory.UNKNOWN -> RiskRed
                            }
                            Text(record.category.label(), color = color, style = MaterialTheme.typography.headlineSmall)
                            Text(
                                text = "Backend risk score: ${record.riskScore?.let { "$it/100" } ?: "not recorded"}",
                                style = MaterialTheme.typography.titleMedium,
                            )
                            record.confidence?.let {
                                Text("Confidence: ${(it * 100).roundToInt()}%")
                            }
                            record.summary?.let { Text(it, style = MaterialTheme.typography.bodyLarge) }
                            Text("Risk score is not a probability.", style = MaterialTheme.typography.bodySmall)
                            if (record.category == MessageCategory.NORMAL) {
                                Text(
                                    "No threat was found by the checks that ran. This is not a guarantee of safety.",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun MessageSource.label(): String = when (this) {
    MessageSource.MANUAL -> "Manual check"
    MessageSource.SHARE -> "Shared text"
    MessageSource.SMS -> "SMS"
}

private enum class InboxFilter(val label: String) {
    ALL("All"),
    NORMAL("Normal"),
    SUSPICIOUS("Suspicious"),
    THREAT("Threat"),
    UNKNOWN("Unknown"),
    PENDING_OR_FAILED("Pending / Failed"),
}

private fun AnalysisStatus.label(): String = when (this) {
    AnalysisStatus.PENDING -> "Pending"
    AnalysisStatus.COMPLETED -> "Completed"
    AnalysisStatus.FAILED -> "Failed"
}

private fun MessageCategory.label(): String = when (this) {
    MessageCategory.NORMAL -> "Low risk"
    MessageCategory.SUSPICIOUS -> "Medium risk"
    MessageCategory.THREAT -> "High risk"
    MessageCategory.UNKNOWN -> "Unknown risk - treat as high"
}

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

private fun formatTimestamp(timestampMillis: Long): String =
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, Locale.getDefault())
        .format(Date(timestampMillis))
