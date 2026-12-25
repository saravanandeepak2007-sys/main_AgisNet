package com.agisnet.ui.analysis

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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.api.RiskLevel
import com.agisnet.ui.components.AgisButton
import com.agisnet.ui.components.AgisButtonVariant
import com.agisnet.ui.components.CyberBackground
import com.agisnet.ui.components.GlowCard
import com.agisnet.ui.components.GlowTone
import com.agisnet.ui.components.SectionTitle
import com.agisnet.ui.components.StatusPill
import com.agisnet.ui.theme.RiskAmber
import com.agisnet.ui.theme.RiskGreen
import com.agisnet.ui.theme.RiskRed
import java.util.Locale
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OnboardingScreen(onContinue: () -> Unit) {
    CyberBackground {
        Scaffold(
            containerColor = Color.Transparent,
            topBar = {
                TopAppBar(
                    title = { Text("AgisNet") },
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent),
                )
            },
        ) { contentPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(contentPadding)
                    .padding(24.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                GlowCard(tone = GlowTone.CYAN) {
                    StatusPill("Cyber Shield", GlowTone.CYAN, dot = false)
                    Spacer(Modifier.height(12.dp))
                    Text("Check before you trust", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(10.dp))
                    Text(
                        "AgisNet sends a message to your configured backend only when you submit it, or when Automatic SMS Protection is on and a new SMS arrives. Submitted message text and SMS sender details are saved locally in Saved checks until you delete them. The sender is not sent to the backend.",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(10.dp))
                    Text(
                        "A low risk score is not a guarantee of safety. Risk score and confidence are different measures.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(18.dp))
                    AgisButton(onClick = onContinue, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AnalysisScreen(
    state: AnalysisUiState,
    onMessageChange: (String) -> Unit,
    onKindChange: (MessageKind) -> Unit,
    onAnalyze: () -> Unit,
    onClearMessage: () -> Unit,
    onOpenHistory: () -> Unit,
    onOpenSavedResult: (String) -> Unit,
    onOpenSettings: () -> Unit,
    onOpenSmsProtection: () -> Unit,
    onOpenQrShield: () -> Unit,
    onOpenEmailProtection: () -> Unit,
    smsStatusLabel: String = "Open SMS protection",
    smsStatusTone: GlowTone = GlowTone.WARNING,
    smsStatusMessage: String = "Manage automatic SMS scanning, permissions, and consent.",
    onToggleSmsProtection: (() -> Unit)? = null,
    smsToggleLabel: String? = null,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Text("SMS Shield", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(4.dp))
            Text("Inspect suspicious texts safely. Links are checked, never opened.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        item {
            GlowCard(tone = smsStatusTone) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    SectionTitle("Auto SMS Guard", subtitle = smsStatusMessage, modifier = Modifier.weight(1f))
                    Spacer(Modifier.size(8.dp))
                    StatusPill(smsStatusLabel, smsStatusTone)
                }
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    AgisButton(onClick = onOpenSmsProtection, variant = AgisButtonVariant.SECONDARY, modifier = Modifier.weight(1f)) { Text("SMS settings") }
                    if (onToggleSmsProtection != null && smsToggleLabel != null) {
                        AgisButton(onClick = onToggleSmsProtection, variant = AgisButtonVariant.SUCCESS, modifier = Modifier.weight(1f)) { Text(smsToggleLabel) }
                    }
                }
            }
        }

        if (state.offlineMode) {
            item { StatusCard("Offline mode (local rules available)", "No internet connection detected. You can still tap Analyze: this message will be checked locally on this device using local rules only. No message content is sent to the backend and cloud reputation checks are not performed. Local results are not a guarantee of safety.", GlowTone.WARNING) }
        } else if (!state.connectivityKnown) {
            item { StatusCard("Checking connection...", "Connection status is being checked. If you tap Analyze, AgisNet will try the cloud analysis path. If the network is unavailable, the normal network failure message will be shown.", GlowTone.CYAN) }
        }
        if (!state.offlineMode && state.connectivityKnown && (!state.tokenConfigured || state.backendUrl.isBlank())) {
            item { StatusCard("Backend setup required", "Configure the backend URL and an operator-issued install token in Settings. AgisNet cannot create or bypass authentication.", GlowTone.WARNING) }
        }

        item {
            GlowCard(tone = GlowTone.CYAN) {
                SectionTitle("Manual message check", subtitle = "Choose a message type, then paste the text below.")
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MessageKind.entries.forEach { kind ->
                        FilterChip(selected = state.kind == kind, onClick = { onKindChange(kind) }, label = { Text(kind.label) })
                    }
                }
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = state.message,
                    onValueChange = onMessageChange,
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Message text") },
                    placeholder = { Text("Paste or type a suspicious message...") },
                    minLines = 5,
                    maxLines = 10,
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences),
                    supportingText = { Text("Sent only when you tap Analyze. Results are saved in Saved checks.") },
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    AgisButton(onClick = onClearMessage, enabled = state.message.isNotBlank() && !state.isAnalyzing, variant = AgisButtonVariant.GHOST) { Text("Clear") }
                    AgisButton(onClick = onAnalyze, enabled = state.canAnalyze, modifier = Modifier.weight(1f)) {
                        if (state.isAnalyzing) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                            Spacer(Modifier.size(8.dp))
                            Text("Analyzing...")
                        } else {
                            Text("Analyze message")
                        }
                    }
                }
            }
        }

        state.error?.let { error ->
            item { StatusCard("Analysis unavailable", error.userMessage(), GlowTone.DANGER) }
        }
        state.result?.let { result ->
            item { AnalysisResultCard(result) }
        }
        if (state.offlineSummary != null) {
            item {
                OfflineResultCard(
                    categoryLabel = state.offlineCategoryLabel,
                    summary = state.offlineSummary,
                    indicators = state.offlineIndicators,
                )
            }
        }
        state.lastSavedRecordId?.let { savedRecordId ->
            item {
                GlowCard(tone = GlowTone.NEUTRAL) {
                    Text("Saved on this device", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(6.dp))
                    Text("This analysis is in Saved checks until you delete it.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        AgisButton(onClick = { onOpenSavedResult(savedRecordId) }, variant = AgisButtonVariant.SECONDARY, modifier = Modifier.weight(1f)) { Text("Open saved check") }
                        AgisButton(onClick = onOpenHistory, variant = AgisButtonVariant.GHOST, modifier = Modifier.weight(1f)) { Text("All saved checks") }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectionSettingsScreen(
    state: AnalysisUiState,
    onSave: (backendUrl: String, token: String) -> Unit,
    onClearToken: () -> Unit,
    onClearMessage: () -> Unit,
    onBack: () -> Unit,
    smsProtectionEnabled: Boolean = false,
    smsProtectionStatus: String = "Unknown",
    onOpenSmsProtection: () -> Unit = {},
    onOpenAbout: () -> Unit = {},
) {
    var backendUrl by rememberSaveable { mutableStateOf(state.backendUrl) }
    var token by remember { mutableStateOf("") }
    LaunchedEffect(state.backendUrl) { backendUrl = state.backendUrl }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Text("Shield settings", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(4.dp))
            Text("Configure your trusted AgisNet backend and install token.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        item {
            GlowCard(tone = GlowTone.NEUTRAL) {
                SectionTitle("SMS protection", subtitle = "Automatic SMS scanning uses real device permissions and consent. Manage it from SMS Protection.")
                Spacer(Modifier.height(8.dp))
                Text("Status: $smsProtectionStatus", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                Text(if (smsProtectionEnabled) "Automatic protection is enabled." else "Automatic protection is off.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(10.dp))
                AgisButton(onClick = onOpenSmsProtection, variant = AgisButtonVariant.SECONDARY, modifier = Modifier.fillMaxWidth()) { Text("Open SMS protection") }
            }
        }
        item {
            GlowCard(tone = GlowTone.CYAN) {
                SectionTitle("Connection", subtitle = "The backend does not provide app enrollment yet. Enter an install token issued through your approved operator process.")
                Spacer(Modifier.height(10.dp))
                Text(if (state.tokenConfigured) "Install token: configured" else "Install token: not configured", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = backendUrl,
                    onValueChange = { backendUrl = it; onClearMessage() },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Backend base URL") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None),
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = token,
                    onValueChange = { token = it; onClearMessage() },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Operator-issued install token") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None),
                )
                Spacer(Modifier.height(8.dp))
                Text("Only enter a trusted AgisNet backend URL; your token is sent to that host. Never enter the signing secret here. Tokens are encrypted with Android Keystore.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(12.dp))
                AgisButton(onClick = { val enteredToken = token; token = ""; onSave(backendUrl, enteredToken) }, modifier = Modifier.fillMaxWidth()) { Text("Save settings") }
                if (state.tokenConfigured) {
                    Spacer(Modifier.height(8.dp))
                    AgisButton(onClick = onClearToken, modifier = Modifier.fillMaxWidth(), variant = AgisButtonVariant.GHOST) { Text("Remove install token") }
                }
                state.settingsError?.let { Spacer(Modifier.height(8.dp)); Text(it, color = MaterialTheme.colorScheme.error) }
                if (state.settingsSaved) { Spacer(Modifier.height(8.dp)); Text("Connection settings saved.", color = MaterialTheme.colorScheme.primary) }
            }
        }
        item {
            GlowCard(tone = GlowTone.NEUTRAL) {
                SectionTitle("About AgisNet", subtitle = "Application version, security behavior, and privacy information.")
                Spacer(Modifier.height(10.dp))
                AgisButton(onClick = onOpenAbout, variant = AgisButtonVariant.SECONDARY) { Text("View app information") }
            }
        }
    }
}

@Composable
private fun AnalysisResultCard(result: AnalysisResponseDto) {
    val risk = RiskLevel.fromApi(result.riskLevel)
    val tone = when (risk) {
        RiskLevel.LOW -> GlowTone.SAFE
        RiskLevel.MEDIUM -> GlowTone.WARNING
        RiskLevel.HIGH, RiskLevel.UNKNOWN -> GlowTone.DANGER
    }
    val color = when (risk) {
        RiskLevel.LOW -> RiskGreen
        RiskLevel.MEDIUM -> RiskAmber
        RiskLevel.HIGH, RiskLevel.UNKNOWN -> RiskRed
    }
    GlowCard(tone = tone) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Analysis result", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            StatusPill(risk.label(), tone)
        }
        Spacer(Modifier.height(10.dp))
        Text("Score ${result.riskScore}/100", style = MaterialTheme.typography.headlineSmall, color = color, fontWeight = FontWeight.SemiBold)
        Text("Confidence ${formatPercent(result.confidence)} (${result.confidenceLevel.displayEnum()})", style = MaterialTheme.typography.bodyMedium)
        Text("Risk score is not a probability.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(10.dp))
        Text(result.summary, style = MaterialTheme.typography.bodyLarge)
        if (result.reasons.isNotEmpty()) {
            Spacer(Modifier.height(10.dp)); HorizontalDivider(); Spacer(Modifier.height(10.dp))
            Text("Why this result", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(6.dp))
            result.reasons.forEach { reason ->
                Text(reason.title, style = MaterialTheme.typography.titleSmall)
                Text(reason.message, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(6.dp))
            }
        }
        if (result.recommendedActions.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Text("Recommended actions", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(4.dp))
            result.recommendedActions.forEach { action -> Text("• $action", style = MaterialTheme.typography.bodyMedium) }
        }
        if (result.providerStatuses.isNotEmpty()) {
            Spacer(Modifier.height(10.dp)); HorizontalDivider(); Spacer(Modifier.height(10.dp))
            Text("Checks", style = MaterialTheme.typography.titleMedium)
            result.providerStatuses.forEach { provider ->
                Text("${provider.provider}: ${provider.verdict.displayProviderVerdict()}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (risk == RiskLevel.LOW) {
            Spacer(Modifier.height(8.dp))
            Text(
                when (result.lowRiskAssurance?.lowercase(Locale.ROOT)) {
                    "reasonable" -> "No threat was found by the checks that ran. This is not a guarantee of safety."
                    else -> "Checks were limited. Treat unexpected requests cautiously."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun OfflineResultCard(categoryLabel: String?, summary: String, indicators: List<com.agisnet.data.offline.OfflineIndicator>) {
    val isSuspicious = categoryLabel == com.agisnet.data.analysis.MessageCategory.SUSPICIOUS.name
    val isUncertain = categoryLabel == com.agisnet.data.analysis.MessageCategory.UNCERTAIN.name
    val tone = when {
        isSuspicious || isUncertain -> GlowTone.WARNING
        else -> GlowTone.SAFE
    }
    val title = when {
        isSuspicious -> "Suspicious indicators found"
        isUncertain -> "Needs review / Uncertain"
        else -> "No suspicious indicators found"
    }
    GlowCard(tone = tone) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Local rules result", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
            StatusPill(if (tone == GlowTone.SAFE) "Offline safe-ish" else "Review", tone)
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
private fun StatusCard(title: String, message: String, tone: GlowTone) {
    GlowCard(tone = tone) {
        Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(4.dp))
        Text(message, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

private fun AnalysisError.userMessage(): String = when (this) {
    AnalysisError.OFFLINE -> "No internet connection detected. Local analysis is available for supported checks when offline."
    AnalysisError.CONFIGURATION_REQUIRED -> "Set a backend URL and valid operator-issued install token in Settings."
    AnalysisError.AUTHENTICATION_REJECTED -> "The install token was rejected. Stop and obtain a valid token from your AgisNet operator."
    AnalysisError.RATE_LIMITED -> "The backend rate limit was reached. Wait before trying again."
    AnalysisError.MESSAGE_TOO_LONG -> "The message exceeds the backend limit. Shorten it and submit it again."
    AnalysisError.INVALID_REQUEST -> "The backend rejected the request. Check the message type and try again."
    AnalysisError.SERVER_UNAVAILABLE -> "The backend is temporarily unavailable. No verdict was produced."
    AnalysisError.CONTRACT_MISMATCH -> "The backend API version is missing or unsupported. Update the app or contact the operator."
    AnalysisError.INVALID_RESPONSE -> "The backend response could not be verified. No verdict was produced."
    AnalysisError.NETWORK_FAILURE -> "The backend could not be reached. No verdict was produced."
    AnalysisError.SECURE_STORAGE_FAILURE -> "The saved token could not be accessed securely. Re-enter it in Settings."
    AnalysisError.PROTECTION_DISABLED -> "Automatic SMS Protection was turned off before this message could be analyzed."
    AnalysisError.BACKEND_FAILURE -> "The backend could not complete the analysis. No verdict was produced."
    AnalysisError.LOCAL_ANALYSIS_FAILED -> "Local rules analysis could not be completed on this device."
}

private fun RiskLevel.label(): String = when (this) {
    RiskLevel.LOW -> "Low risk"
    RiskLevel.MEDIUM -> "Medium risk"
    RiskLevel.HIGH -> "High risk"
    RiskLevel.UNKNOWN -> "Unknown risk - treat as high"
}

private fun String.displayEnum(): String = when (lowercase(Locale.ROOT)) {
    "low" -> "low"
    "medium" -> "medium"
    "high" -> "high"
    else -> "unknown"
}

private fun String.displayProviderVerdict(): String = when (lowercase(Locale.ROOT)) {
    "listed", "suspicious" -> "flagged"
    "clean" -> "nothing found (not a safety guarantee)"
    "not_listed" -> "not on this list"
    "skipped_privacy" -> "not checked to protect your privacy"
    "not_configured" -> "not configured"
    else -> "could not be checked"
}

private fun formatPercent(value: Double): String = "${(value * 100).roundToInt()}%"
