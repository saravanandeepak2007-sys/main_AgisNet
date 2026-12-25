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
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.api.RiskLevel
import com.agisnet.data.share.SharedItemCategory
import com.agisnet.data.share.SharedItemStatus
import com.agisnet.ui.components.AgisButton
import com.agisnet.ui.components.AgisButtonVariant
import com.agisnet.ui.components.GlowCard
import com.agisnet.ui.components.GlowTone
import com.agisnet.ui.components.SectionTitle
import com.agisnet.ui.components.StatusPill
import com.agisnet.ui.theme.RiskAmber
import com.agisnet.ui.theme.RiskGreen
import com.agisnet.ui.theme.RiskRed
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlin.math.roundToInt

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

@Composable
fun ShareAnalysisScreen(
    state: ShareUiState,
    onAnalyze: () -> Unit,
    onClear: () -> Unit,
    onClose: () -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Text("Shared check", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(4.dp))
            Text("AgisNet only analyzes content you explicitly shared.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        item {
            GlowCard(tone = GlowTone.NEUTRAL) {
                SectionTitle("Content to analyze", subtitle = "Preview only. Nothing is sent until you tap Analyze.")
                Spacer(Modifier.height(10.dp))
                InfoLine("Analysis mode", if (state.analysisMode == com.agisnet.data.offline.AnalysisMode.OFFLINE_LOCAL_RULES) "Offline (local rules on this device)" else "Online (cloud backend)")
                InfoLine("Entry point", state.entryPoint.replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.getDefault()) else it.toString() })
                InfoLine("Source app", state.sourceApp?.takeIf { it.isNotBlank() } ?: "Unknown application")
                InfoLine("Content type", state.sourceLabel.replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.getDefault()) else it.toString() })
                state.receivedAtMillis?.let { InfoLine("Received", formatReceivedTime(it)) }
                InfoLine("Content length", "${state.contentLength} characters")
                state.subject?.takeIf { it.isNotBlank() }?.let {
                    Spacer(Modifier.height(8.dp)); HorizontalDivider(); Spacer(Modifier.height(8.dp))
                    Text("Subject: $it", style = MaterialTheme.typography.bodyMedium)
                }
                Spacer(Modifier.height(8.dp)); HorizontalDivider(); Spacer(Modifier.height(8.dp))
                Text(state.text.ifBlank { "No supported text content was shared." }, style = MaterialTheme.typography.bodyLarge)
                if (state.urls.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp)); HorizontalDivider(); Spacer(Modifier.height(8.dp))
                    Text("Detected URLs (not opened automatically)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    state.urls.forEach { url -> Text(url, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                }
                val statusLabel = when (state.previewStatus) {
                    SharePreviewStatus.SUPPORTED -> "SUPPORTED"
                    SharePreviewStatus.UNSUPPORTED -> "UNSUPPORTED - Not supported yet."
                    SharePreviewStatus.REJECTED -> "REJECTED - Cannot be accepted."
                    SharePreviewStatus.NONE -> null
                }
                statusLabel?.let {
                    Spacer(Modifier.height(8.dp))
                    StatusPill(it, when (state.previewStatus) { SharePreviewStatus.SUPPORTED -> GlowTone.SAFE; SharePreviewStatus.REJECTED -> GlowTone.DANGER; else -> GlowTone.WARNING }, dot = false)
                }
                state.previewMessage?.takeIf { it.isNotBlank() }?.let { Spacer(Modifier.height(6.dp)); Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                if (state.attachmentCount > 0) {
                    Spacer(Modifier.height(10.dp)); HorizontalDivider(); Spacer(Modifier.height(8.dp))
                    Text("Attachments", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    Text("Attachments are not opened, read, uploaded, or analyzed in this version.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    state.items.filter { it.category != SharedItemCategory.TEXT }.forEach { item ->
                        val label = when (item.category) {
                            SharedItemCategory.IMAGE -> "Image attachment"
                            SharedItemCategory.PDF -> "PDF attachment"
                            SharedItemCategory.ATTACHMENT -> "Attachment"
                            SharedItemCategory.UNKNOWN -> "Unknown attachment"
                            SharedItemCategory.TEXT -> "Text"
                        }
                        val itemStatus = when (item.status) {
                            SharedItemStatus.SUPPORTED -> "SUPPORTED"
                            SharedItemStatus.UNSUPPORTED -> "UNSUPPORTED"
                            SharedItemStatus.REJECTED -> "REJECTED"
                        }
                        Text("$label - $itemStatus", style = MaterialTheme.typography.bodySmall)
                        item.mimeType?.takeIf { it.isNotBlank() }?.let { mime -> Text("MIME type: $mime", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                        item.reason?.takeIf { it.isNotBlank() }?.let { reason -> Text(reason, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    }
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    if (state.analysisMode == com.agisnet.data.offline.AnalysisMode.OFFLINE_LOCAL_RULES) "If you tap Analyze, this content will be checked locally on this device using local rules only. No message content is sent to the backend."
                    else "AgisNet sends this content for analysis only if you tap Analyze.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    AgisButton(onClick = onAnalyze, enabled = state.canAnalyze && !state.isAnalyzing, modifier = Modifier.weight(1f)) {
                        if (state.isAnalyzing) { CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary); Spacer(Modifier.size(8.dp)) }
                        Text(if (state.isAnalyzing) "Analyzing..." else "Analyze")
                    }
                    AgisButton(onClick = onClear, enabled = !state.isAnalyzing, variant = AgisButtonVariant.GHOST) { Text("Clear") }
                    AgisButton(onClick = onClose, enabled = !state.isAnalyzing, variant = AgisButtonVariant.GHOST) { Text("Cancel") }
                }
            }
        }

        state.error?.let { error ->
            if (state.previewStatus != SharePreviewStatus.UNSUPPORTED && state.previewStatus != SharePreviewStatus.REJECTED) {
                item {
                    GlowCard(tone = GlowTone.DANGER) {
                        Text("No verdict produced", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(4.dp))
                        Text(shareErrorMessage(error), style = MaterialTheme.typography.bodyMedium)
                        Spacer(Modifier.height(4.dp))
                        Text("Failures are never shown as Normal/Safe.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }

        state.result?.let { result -> item { SharedResultCard(result = result) } }

        if (state.offlineSummary != null) {
            item { ShareOfflineResultCard(categoryLabel = state.offlineCategoryLabel, summary = state.offlineSummary, indicators = state.offlineIndicators) }
        }
        item {
            Text("AgisNet does not read messages, email, or notifications in the background.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun InfoLine(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.size(12.dp))
        Text(value, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun ShareOfflineResultCard(categoryLabel: String?, summary: String, indicators: List<com.agisnet.data.offline.OfflineIndicator>) {
    val isSuspicious = categoryLabel == com.agisnet.data.analysis.MessageCategory.SUSPICIOUS.name
    val isUncertain = categoryLabel == com.agisnet.data.analysis.MessageCategory.UNCERTAIN.name
    val tone = when { isSuspicious || isUncertain -> GlowTone.WARNING; else -> GlowTone.SAFE }
    val title = when { isSuspicious -> "Suspicious indicators found"; isUncertain -> "Needs review / Uncertain"; else -> "No suspicious indicators found" }
    GlowCard(tone = tone) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Local rules result (offline)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            StatusPill(if (tone == GlowTone.SAFE) "Offline" else "Review", tone)
        }
        Spacer(Modifier.height(8.dp))
        Text(title, color = if (tone == GlowTone.SAFE) RiskGreen else RiskAmber, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
        Text("Analysis mode: Offline (local rules on this device)", style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        Text(summary, style = MaterialTheme.typography.bodyLarge)
        if (indicators.isNotEmpty()) {
            Spacer(Modifier.height(10.dp)); HorizontalDivider(); Spacer(Modifier.height(10.dp))
            Text("Detected indicators", style = MaterialTheme.typography.titleMedium)
            indicators.forEach { indicator -> Text("• ${indicator.title}: ${indicator.message}", style = MaterialTheme.typography.bodyMedium) }
        }
        Spacer(Modifier.height(10.dp)); HorizontalDivider(); Spacer(Modifier.height(8.dp))
        Text("This result was produced by local rules on this device. No message content was sent to the backend. This is not a guarantee of safety.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun SharedResultCard(result: AnalysisResponseDto) {
    val risk = RiskLevel.fromApi(result.riskLevel)
    val (label, color, tone) = when (risk) {
        RiskLevel.LOW -> Triple("Normal", RiskGreen, GlowTone.SAFE)
        RiskLevel.MEDIUM -> Triple("Suspicious", RiskAmber, GlowTone.WARNING)
        RiskLevel.HIGH -> Triple("Threat", RiskRed, GlowTone.DANGER)
        RiskLevel.UNKNOWN -> Triple("Unknown (treat as high)", RiskRed, GlowTone.DANGER)
    }
    GlowCard(tone = tone) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Analysis result", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            StatusPill(label, tone)
        }
        Spacer(Modifier.height(8.dp))
        Text("Risk score: ${result.riskScore}/100", style = MaterialTheme.typography.titleMedium, color = color, fontWeight = FontWeight.SemiBold)
        Text("Confidence: ${(result.confidence * 100).roundToInt()}%", style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(8.dp))
        Text(result.summary, style = MaterialTheme.typography.bodyLarge)
        if (result.reasons.isNotEmpty()) {
            Spacer(Modifier.height(10.dp)); HorizontalDivider(); Spacer(Modifier.height(10.dp))
            Text("Why this was flagged", style = MaterialTheme.typography.titleMedium)
            result.reasons.forEach { reason -> Text("• ${reason.title}: ${reason.message}", style = MaterialTheme.typography.bodyMedium) }
        }
        if (result.recommendedActions.isNotEmpty()) {
            Spacer(Modifier.height(10.dp)); HorizontalDivider(); Spacer(Modifier.height(10.dp))
            Text("Recommended actions", style = MaterialTheme.typography.titleMedium)
            result.recommendedActions.forEach { action -> Text("• $action", style = MaterialTheme.typography.bodyMedium) }
        }
        if (result.providerStatuses.isNotEmpty()) {
            Spacer(Modifier.height(10.dp)); HorizontalDivider(); Spacer(Modifier.height(10.dp))
            Text("Checks", style = MaterialTheme.typography.titleMedium)
            result.providerStatuses.forEach { provider -> Text("${provider.provider}: ${provider.verdict.displayProviderVerdict()}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        if (risk == RiskLevel.LOW) {
            Spacer(Modifier.height(8.dp))
            Text("No suspicious indicators were reported by the checks that ran. This is not a guarantee of safety.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        } else if (risk == RiskLevel.HIGH) {
            Spacer(Modifier.height(8.dp))
            Text("Do not open suspicious links or respond to suspicious requests.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
    }
}

private fun formatReceivedTime(epochMillis: Long): String {
    return runCatching {
        Instant.ofEpochMilli(epochMillis)
            .atZone(ZoneId.systemDefault())
            .format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z"))
    }.getOrElse { epochMillis.toString() }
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
