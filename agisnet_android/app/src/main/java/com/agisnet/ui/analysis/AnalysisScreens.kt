package com.agisnet.ui.analysis

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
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
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.api.RiskLevel
import com.agisnet.ui.theme.RiskAmber
import com.agisnet.ui.theme.RiskGreen
import com.agisnet.ui.theme.RiskRed
import java.util.Locale
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OnboardingScreen(onContinue: () -> Unit) {
    Scaffold(
        topBar = { TopAppBar(title = { Text("AgisNet") }) },
    ) { contentPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(contentPadding)
                .padding(24.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.Center,
        ) {
            Text("Check before you trust", style = MaterialTheme.typography.headlineMedium)
            Spacer(Modifier.height(12.dp))
            Text(
                "AgisNet sends a message to your configured backend only when you submit it, or when Automatic SMS Protection is on and a new SMS arrives. Submitted message text and SMS sender details are saved locally in Saved checks until you delete them. The sender is not sent to the backend.",
                style = MaterialTheme.typography.bodyLarge,
            )
            Spacer(Modifier.height(12.dp))
            Text(
                "A low risk score is not a guarantee of safety. Risk score and confidence are different measures.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(Modifier.height(24.dp))
            Button(onClick = onContinue) { Text("Continue") }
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
    onOpenSettings: () -> Unit,
    onOpenSmsProtection: () -> Unit,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("AgisNet") },
                actions = {
                    TextButton(onClick = onOpenHistory) { Text("Saved checks") }
                    TextButton(onClick = onOpenSettings) { Text("Settings") }
                },
            )
        },
    ) { contentPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(contentPadding),
            contentPadding = androidx.compose.foundation.layout.PaddingValues(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            item {
                Text("Check a message", style = MaterialTheme.typography.headlineMedium)
                Text(
                    "Submit only messages you are allowed to share. Links in the text are checked by the backend; the app never opens them.",
                    modifier = Modifier.padding(top = 8.dp),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            item {
                OutlinedButton(
                    onClick = onOpenSmsProtection,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Automatic SMS Protection")
                }
            }
            if (!state.isOnline) {
                item {
                    StatusCard(
                        title = "No internet connection",
                        message = "Reconnect to the internet before requesting an analysis. No result is available while offline.",
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
            if (!state.tokenConfigured || state.backendUrl.isBlank()) {
                item {
                    StatusCard(
                        title = "Backend setup required",
                        message = "Configure the backend URL and an operator-issued install token in Settings. AgisNet cannot create or bypass authentication.",
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
            item {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Message type", style = MaterialTheme.typography.titleMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MessageKind.entries.forEach { kind ->
                            FilterChip(
                                selected = state.kind == kind,
                                onClick = { onKindChange(kind) },
                                label = { Text(kind.label) },
                            )
                        }
                    }
                    OutlinedTextField(
                        value = state.message,
                        onValueChange = onMessageChange,
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Message text") },
                        placeholder = { Text("Paste or type a message to check") },
                        minLines = 5,
                        maxLines = 10,
                        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences),
                        supportingText = {
                            Text("Text is sent when you tap Analyse and saved locally in Saved checks. Clear the entry or delete its saved record when finished.")
                        },
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(onClick = onClearMessage, enabled = state.message.isNotBlank() && !state.isAnalyzing) {
                            Text("Clear")
                        }
                        Button(
                            onClick = onAnalyze,
                            enabled = !state.isAnalyzing &&
                                state.message.isNotBlank() &&
                                state.isOnline &&
                                state.tokenConfigured &&
                                state.backendUrl.isNotBlank(),
                            modifier = Modifier.weight(1f),
                        ) {
                            if (state.isAnalyzing) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.onPrimary,
                                )
                                Text("  Analysing.")
                            } else {
                                Text("Analyse message")
                            }
                        }
                    }
                }
            }
            state.error?.let { error ->
                item {
                    StatusCard(
                        title = "Analysis unavailable",
                        message = error.userMessage(),
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
            state.result?.let { result ->
                item { AnalysisResultCard(result) }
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
) {
    var backendUrl by rememberSaveable { mutableStateOf(state.backendUrl) }
    var token by remember { mutableStateOf("") }
    LaunchedEffect(state.backendUrl) {
        backendUrl = state.backendUrl
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Connection settings") },
                navigationIcon = { TextButton(onClick = onBack) { Text("Back") } },
            )
        },
    ) { contentPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(contentPadding)
                .padding(20.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(
                "Authentication",
                style = MaterialTheme.typography.titleLarge,
            )
            Text(
                "The backend does not provide app enrollment yet. Enter an install token issued through your approved operator process. Only enter a trusted AgisNet backend URL; your token is sent to that host. Never enter the signing secret here.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                if (state.tokenConfigured) "Install token: configured" else "Install token: not configured",
                style = MaterialTheme.typography.bodyMedium,
            )
            OutlinedTextField(
                value = backendUrl,
                onValueChange = {
                    backendUrl = it
                    onClearMessage()
                },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("Backend base URL") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None),
            )
            OutlinedTextField(
                value = token,
                onValueChange = {
                    token = it
                    onClearMessage()
                },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("Operator-issued install token") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None),
            )
            Text(
                "Tokens are encrypted with Android Keystore and sent only in the Authorization header. Analyzed text is kept in Saved checks on this device and can be deleted there.",
                style = MaterialTheme.typography.bodySmall,
            )
            Button(
                onClick = {
                    val enteredToken = token
                    token = ""
                    onSave(backendUrl, enteredToken)
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Save settings")
            }
            if (state.tokenConfigured) {
                OutlinedButton(
                    onClick = onClearToken,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Remove install token")
                }
            }
            state.settingsError?.let {
                Text(it, color = MaterialTheme.colorScheme.error)
            }
            if (state.settingsSaved) {
                Text("Connection settings saved.", color = MaterialTheme.colorScheme.primary)
            }
        }
    }
}

@Composable
private fun AnalysisResultCard(result: AnalysisResponseDto) {
    val risk = RiskLevel.fromApi(result.riskLevel)
    val color = when (risk) {
        RiskLevel.LOW -> RiskGreen
        RiskLevel.MEDIUM -> RiskAmber
        RiskLevel.HIGH, RiskLevel.UNKNOWN -> RiskRed
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Backend analysis", style = MaterialTheme.typography.titleLarge)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = risk.label(),
                    color = color,
                    style = MaterialTheme.typography.headlineSmall,
                )
                Text("Score ${result.riskScore}/100", style = MaterialTheme.typography.titleMedium)
            }
            Text(
                "Confidence ${formatPercent(result.confidence)} (${result.confidenceLevel.displayEnum()})",
                style = MaterialTheme.typography.bodyLarge,
            )
            Text("Risk score is not a probability.", style = MaterialTheme.typography.bodySmall)
            HorizontalDivider()
            Text(result.summary, style = MaterialTheme.typography.bodyLarge)
            if (result.reasons.isNotEmpty()) {
                Text("Why this result", style = MaterialTheme.typography.titleMedium)
                result.reasons.forEach { reason ->
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(reason.title, style = MaterialTheme.typography.titleSmall)
                        Text(reason.message, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            if (result.recommendedActions.isNotEmpty()) {
                Text("Recommended actions", style = MaterialTheme.typography.titleMedium)
                result.recommendedActions.forEach { action ->
                    Text("• $action", style = MaterialTheme.typography.bodyMedium)
                }
            }
            if (result.providerStatuses.isNotEmpty()) {
                HorizontalDivider()
                Text("Checks", style = MaterialTheme.typography.titleMedium)
                result.providerStatuses.forEach { provider ->
                    Text(
                        "${provider.provider}: ${provider.verdict.displayProviderVerdict()}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
            if (risk == RiskLevel.LOW) {
                Text(
                    when (result.lowRiskAssurance?.lowercase(Locale.ROOT)) {
                        "reasonable" -> "No threat was found by the checks that ran. This is not a guarantee of safety."
                        else -> "Checks were limited. Treat unexpected requests cautiously."
                    },
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

@Composable
private fun StatusCard(title: String, message: String, color: Color) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(title, color = color, style = MaterialTheme.typography.titleMedium)
            Text(message, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

private fun AnalysisError.userMessage(): String = when (this) {
    AnalysisError.OFFLINE -> "Reconnect to the internet, then try again."
    AnalysisError.CONFIGURATION_REQUIRED ->
        "Set a backend URL and valid operator-issued install token in Settings."
    AnalysisError.AUTHENTICATION_REJECTED ->
        "The install token was rejected. Stop and obtain a valid token from your AgisNet operator."
    AnalysisError.RATE_LIMITED -> "The backend rate limit was reached. Wait before trying again."
    AnalysisError.MESSAGE_TOO_LONG -> "The message exceeds the backend limit. Shorten it and submit it again."
    AnalysisError.INVALID_REQUEST -> "The backend rejected the request. Check the message type and try again."
    AnalysisError.SERVER_UNAVAILABLE -> "The backend is temporarily unavailable. No verdict was produced."
    AnalysisError.CONTRACT_MISMATCH ->
        "The backend API version is missing or unsupported. Update the app or contact the operator."
    AnalysisError.INVALID_RESPONSE -> "The backend response could not be verified. No verdict was produced."
    AnalysisError.NETWORK_FAILURE -> "The backend could not be reached. No verdict was produced."
    AnalysisError.SECURE_STORAGE_FAILURE ->
        "The saved token could not be accessed securely. Re-enter it in Settings."
    AnalysisError.PROTECTION_DISABLED ->
        "Automatic SMS Protection was turned off before this message could be analyzed."
    AnalysisError.BACKEND_FAILURE -> "The backend could not complete the analysis. No verdict was produced."
}

private fun RiskLevel.label(): String = when (this) {
    RiskLevel.LOW -> "Low risk"
    RiskLevel.MEDIUM -> "Medium risk"
    RiskLevel.HIGH -> "High risk"
    RiskLevel.UNKNOWN -> "Unknown risk — treat as high"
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
