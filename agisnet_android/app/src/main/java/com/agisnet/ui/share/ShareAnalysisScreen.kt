package com.agisnet.ui.share

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.api.RiskLevel
import androidx.compose.ui.graphics.Color
import java.util.Locale
import kotlin.math.roundToInt

private val RiskGreen = Color(0xFF2E7D5B)
private val RiskAmber = Color(0xFFB26A00)
private val RiskRed = Color(0xFFB3261E)

private fun String.displayProviderVerdict(): String = when (lowercase(Locale.ROOT)) {
    "clean" -> "no signal"
    "suspicious" -> "suspicious"
    "malicious" -> "malicious"
    "unknown" -> "unknown"
    "unavailable" -> "unavailable"
    "not_configured" -> "not configured"
    "not_applicable" -> "not applicable"
    "rate_limited" -> "rate limited"
    "invalid_response" -> "invalid response"
    else -> replace('_', ' ')
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ShareAnalysisScreen(
    state: ShareUiState,
    onAnalyze: () -> Unit,
    onClear: () -> Unit,
    onClose: () -> Unit,
) {
    Scaffold(topBar = { TopAppBar(title = { Text("AgisNet shared check") }) }) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Content to analyze", style = MaterialTheme.typography.titleLarge)
                        Text("Source: ${state.sourceLabel.replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.getDefault()) else it.toString() }}")
                        state.subject?.takeIf { it.isNotBlank() }?.let {
                            Text("Subject: $it", style = MaterialTheme.typography.bodyMedium)
                        }
                        Text(
                            state.text.ifBlank { "No supported text content was shared." },
                            style = MaterialTheme.typography.bodyLarge,
                        )
                        if (state.urls.isNotEmpty()) {
                            HorizontalDivider()
                            Text("Detected URLs (not opened automatically)", style = MaterialTheme.typography.titleSmall)
                            state.urls.forEach { url -> Text(url, style = MaterialTheme.typography.bodySmall) }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            Button(onClick = onAnalyze, enabled = state.canAnalyze && !state.isAnalyzing) {
                                if (state.isAnalyzing) {
                                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                                    Spacer(Modifier.padding(horizontal = 6.dp))
                                }
                                Text(if (state.isAnalyzing) "Analyzing..." else "Analyze")
                            }
                            OutlinedButton(onClick = onClear, enabled = !state.isAnalyzing) { Text("Clear") }
                            OutlinedButton(onClick = onClose) { Text("Close") }
                        }
                    }
                }
            }

            state.error?.let { error ->
                item {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("No verdict produced", color = RiskRed, style = MaterialTheme.typography.titleMedium)
                            Text(shareErrorMessage(error), style = MaterialTheme.typography.bodyMedium)
                            Text("Failures are never shown as Normal/Safe.", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }

            state.result?.let { result ->
                item { SharedResultCard(result = result) }
            }

            item {
                Text(
                    "AgisNet only analyzes content you explicitly shared. It does not read messages, email, or notifications in the background.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

@Composable
private fun SharedResultCard(result: AnalysisResponseDto) {
    val risk = RiskLevel.fromApi(result.riskLevel)
    val (label, color) = when (risk) {
        RiskLevel.LOW -> "Normal" to RiskGreen
        RiskLevel.MEDIUM -> "Suspicious" to RiskAmber
        RiskLevel.HIGH -> "Threat" to RiskRed
        RiskLevel.UNKNOWN -> "Unknown (treat as high)" to RiskRed
    }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("Analysis result", style = MaterialTheme.typography.titleLarge)
            Text(label, color = color, style = MaterialTheme.typography.headlineMedium)
            Text("Risk score: ${result.riskScore}/100", style = MaterialTheme.typography.titleMedium)
            Text("Confidence: ${(result.confidence * 100).roundToInt()}%", style = MaterialTheme.typography.bodyMedium)
            Text(result.summary, style = MaterialTheme.typography.bodyLarge)
            if (result.reasons.isNotEmpty()) {
                HorizontalDivider()
                Text("Why this was flagged", style = MaterialTheme.typography.titleMedium)
                result.reasons.forEach { reason -> Text("- ${reason.title}: ${reason.message}") }
            }
            if (result.recommendedActions.isNotEmpty()) {
                HorizontalDivider()
                Text("Recommended actions", style = MaterialTheme.typography.titleMedium)
                result.recommendedActions.forEach { action -> Text("- $action") }
            }
            if (result.providerStatuses.isNotEmpty()) {
                HorizontalDivider()
                Text("Checks", style = MaterialTheme.typography.titleMedium)
                result.providerStatuses.forEach { provider ->
                    Text("${provider.provider}: ${provider.verdict.displayProviderVerdict()}", style = MaterialTheme.typography.bodySmall)
                }
            }
            if (risk == RiskLevel.LOW) {
                Text(
                    "No threat was found by the checks that ran. This is not a guarantee of safety.",
                    style = MaterialTheme.typography.bodySmall,
                )
            } else if (risk == RiskLevel.HIGH) {
                Text(
                    "Do not open suspicious links or respond to suspicious requests.",
                    style = MaterialTheme.typography.bodySmall,
                    color = RiskRed,
                )
            }
        }
    }
}

private fun shareErrorMessage(code: String): String = when (code) {
    "OFFLINE", "NETWORK_FAILURE" -> "The backend could not be reached. No verdict was produced."
    "CONFIGURATION_REQUIRED" -> "Backend URL or install token is not configured."
    "AUTHENTICATION_REJECTED" -> "The install token was rejected. Request a valid token from the operator."
    "RATE_LIMITED" -> "The backend rate limit was reached. Wait before trying again."
    "MESSAGE_TOO_LONG" -> "The shared content is too long for the backend limit."
    "INVALID_REQUEST" -> "The backend rejected the request."
    "SERVER_UNAVAILABLE", "BACKEND_FAILURE" -> "The backend could not complete the analysis."
    "CONTRACT_MISMATCH", "INVALID_RESPONSE" -> "The backend response could not be verified."
    "SECURE_STORAGE_FAILURE" -> "The saved token could not be accessed securely."
    else -> code
}
