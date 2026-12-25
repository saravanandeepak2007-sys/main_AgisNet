package com.agisnet.ui.email

import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.agisnet.AgisNetApplication
import com.agisnet.data.api.GmailAnalysisResultDto
import com.agisnet.data.api.GmailAnalysisResultParser
import com.agisnet.data.api.GmailConnectionDto
import com.agisnet.data.api.GmailMessageDto
import com.agisnet.data.api.GmailRiskClassification
import com.agisnet.ui.components.AgisButton
import com.agisnet.ui.components.AgisButtonVariant
import com.agisnet.ui.components.GlowCard
import com.agisnet.ui.components.GlowTone
import com.agisnet.ui.components.SectionTitle
import com.agisnet.ui.components.StatusPill

@Composable
fun GmailProtectionRoute(onBack: () -> Unit, onOpenSettings: () -> Unit) {
    val context = LocalContext.current
    val application = context.applicationContext as AgisNetApplication
    val factory = remember(application) { GmailProtectionViewModelFactory(application) }
    val viewModel: GmailProtectionViewModel = viewModel(factory = factory)
    val state by viewModel.state.collectAsStateWithLifecycle()
    val lifecycleOwner = LocalLifecycleOwner.current

    androidx.compose.runtime.DisposableEffect(lifecycleOwner, viewModel) {
        val observer = LifecycleEventObserver { _, event -> if (event == Lifecycle.Event.ON_RESUME) viewModel.refresh() }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    LaunchedEffect(state.authorizationUrl) {
        state.authorizationUrl?.let { url ->
            context.startActivity(Intent(Intent.ACTION_VIEW, url.toUri()))
            viewModel.authorizationLaunched()
        }
    }

    GmailProtectionScreen(
        state = state,
        onRefresh = viewModel::refresh,
        onConnect = viewModel::connect,
        onFullContentConsentChanged = viewModel::setFullContentConsent,
        onCloudAiConsentChanged = viewModel::setCloudConsent,
        onExternalUrlConsentChanged = viewModel::setExternalUrlConsent,
        onSync = viewModel::sync,
        onLoadMoreMessages = viewModel::loadMoreMessages,
        onAnalyzeMessage = viewModel::analyzeMessage,
        onDisconnect = viewModel::disconnect,
        onOpenSettings = onOpenSettings,
    )
}

@Composable
fun GmailProtectionScreen(
    state: GmailProtectionState,
    onRefresh: () -> Unit,
    onConnect: () -> Unit,
    onFullContentConsentChanged: (String, Boolean) -> Unit,
    onCloudAiConsentChanged: (String, Boolean) -> Unit,
    onExternalUrlConsentChanged: (String, Boolean) -> Unit,
    onSync: (String) -> Unit,
    onLoadMoreMessages: (String) -> Unit,
    onAnalyzeMessage: (String, String) -> Unit,
    onDisconnect: (String) -> Unit,
    onOpenSettings: () -> Unit,
) {
    var gmailConsent by rememberSaveable { mutableStateOf(false) }
    var messageSearch by rememberSaveable { mutableStateOf("") }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Email Guard", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(4.dp))
                    Text("Connect Gmail with read-only Google authorization. AgisNet never asks for your Google password.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                TextButton(onClick = onRefresh) { Text("Refresh") }
            }
        }
        item {
            GlowCard(tone = GlowTone.NEUTRAL) {
                Text("Sync stores metadata only. Body analysis is off by default on the server. With full-content consent, tapping Analyze checks the message structure before requesting text. Attachment isolation depends on Gmail correctly identifying and returning only the requested parts. Links are never opened.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(12.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Switch(checked = gmailConsent, onCheckedChange = { gmailConsent = it })
                    Text("I agree to connect this Gmail account for read-only message synchronization.", style = MaterialTheme.typography.bodyMedium)
                }
                Spacer(Modifier.height(10.dp))
                AgisButton(
                    onClick = onConnect,
                    enabled = gmailConsent && !state.loading && state.connectivityKnown && state.online,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Connect Gmail") }
                if (!state.connectivityKnown) {
                    Spacer(Modifier.height(8.dp))
                    Text("Checking internet connection before enabling Gmail authorization.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else if (!state.online) {
                    Spacer(Modifier.height(8.dp))
                    Text("Connecting or synchronizing Gmail requires internet access. No local fallback will be presented as a Gmail scan.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        state.error?.let { error ->
            item {
                GlowCard(tone = GlowTone.DANGER) {
                    Text(error, color = MaterialTheme.colorScheme.error)
                    Spacer(Modifier.height(8.dp))
                    AgisButton(onClick = onOpenSettings, variant = AgisButtonVariant.SECONDARY) { Text("Open connection settings") }
                }
            }
        }
        state.message?.let { msg -> item { GlowCard(tone = GlowTone.SAFE) { Text(msg, color = MaterialTheme.colorScheme.primary) } } }
        if (state.loading) item {
            GlowCard(tone = GlowTone.CYAN) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(modifier = Modifier.height(22.dp))
                    Text("Checking Gmail and updating message status...")
                }
            }
        }
        if (state.connections.isEmpty()) {
            item { GlowCard(tone = GlowTone.NEUTRAL) { Text("No Gmail accounts are connected.", style = MaterialTheme.typography.bodyMedium) } }
        }
        if (state.connections.isNotEmpty()) item {
            OutlinedTextField(
                value = messageSearch,
                onValueChange = { messageSearch = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("Search synchronized sender and subject") },
                singleLine = true,
            )
        }
        items(state.connections, key = { it.id }) { connection ->
            val filteredMessages = state.messagesByConnection[connection.id].orEmpty().filter { message ->
                val needle = messageSearch.trim().lowercase()
                needle.isEmpty() || "${message.sender.orEmpty()} ${message.subject.orEmpty()}".lowercase().contains(needle)
            }
            GmailConnectionCard(
                connection = connection,
                messages = filteredMessages,
                canLoadMore = state.nextMessagePageByConnection.containsKey(connection.id),
                online = state.online,
                onFullContentConsentChanged = { enabled -> onFullContentConsentChanged(connection.id, enabled) },
                onCloudAiConsentChanged = { enabled -> onCloudAiConsentChanged(connection.id, enabled) },
                onExternalUrlConsentChanged = { enabled -> onExternalUrlConsentChanged(connection.id, enabled) },
                onReconnect = onConnect,
                onSync = { onSync(connection.id) },
                onLoadMoreMessages = { onLoadMoreMessages(connection.id) },
                onAnalyzeMessage = { messageId -> onAnalyzeMessage(connection.id, messageId) },
                onDisconnect = { onDisconnect(connection.id) },
                busy = state.loading,
            )
        }
    }
}

@Composable
private fun GmailConnectionCard(
    connection: GmailConnectionDto,
    messages: List<GmailMessageDto>,
    canLoadMore: Boolean,
    online: Boolean,
    onFullContentConsentChanged: (Boolean) -> Unit,
    onCloudAiConsentChanged: (Boolean) -> Unit,
    onExternalUrlConsentChanged: (Boolean) -> Unit,
    onReconnect: () -> Unit,
    onSync: () -> Unit,
    onLoadMoreMessages: () -> Unit,
    onAnalyzeMessage: (String) -> Unit,
    onDisconnect: () -> Unit,
    busy: Boolean,
) {
    GlowCard(tone = GlowTone.NEUTRAL) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(connection.accountEmail, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text("Connection: ${connection.status} • Sync: ${connection.syncStatus}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                StatusPill(if (connection.fullContentConsent) "Full content access" else "Metadata only", if (connection.fullContentConsent) GlowTone.CYAN else GlowTone.NEUTRAL, dot = false)
            }
            connection.lastErrorCode?.let { Text("Latest status code: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            if (connection.status == "reauth_required") {
                Text("Google authorization must be renewed before Gmail can be read.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                AgisButton(onClick = onReconnect, enabled = online && !busy, variant = AgisButtonVariant.SECONDARY) {
                    Text("Reconnect Gmail")
                }
            }
            HorizontalDivider()
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Switch(checked = connection.fullContentConsent, onCheckedChange = onFullContentConsentChanged,
                    enabled = !busy && online && connection.status == "connected")
                Column {
                    Text("Allow full message reads")
                    Text("Off by default. When on, message text is fetched only after you tap Analyze.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Switch(
                    checked = connection.cloudAnalysisConsent,
                    onCheckedChange = onCloudAiConsentChanged,
                    enabled = !busy && online && connection.status == "connected" && connection.fullContentConsent,
                )
                Column {
                    Text("Allow Gemini email-text analysis")
                    Text(
                        "Requires full-content access. If enabled and Gemini is active, message text is sent to Google Gemini.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Switch(
                    checked = connection.externalUrlAnalysisConsent,
                    onCheckedChange = onExternalUrlConsentChanged,
                    enabled = !busy && online && connection.status == "connected" && connection.fullContentConsent,
                )
                Column {
                    Text("Allow external URL reputation checks")
                    Text(
                        "Requires full-content access. If enabled, URLs extracted from a message you analyze may be sent to configured reputation providers. Message text is not sent by this setting.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AgisButton(onClick = onSync, enabled = online && !busy && connection.status == "connected", variant = AgisButtonVariant.SECONDARY) { Text("Sync now") }
                AgisButton(onClick = onDisconnect, enabled = !busy, variant = AgisButtonVariant.GHOST) { Text("Disconnect and delete") }
            }
            if (messages.isEmpty()) Text("No synchronized message metadata.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            messages.forEach { email ->
                GmailMessageCard(
                    email = email,
                    canAnalyze = connection.fullContentConsent && connection.status == "connected",
                    online = online,
                    busy = busy,
                    onAnalyze = { onAnalyzeMessage(email.id) },
                )
            }
            if (canLoadMore) {
                AgisButton(onClick = onLoadMoreMessages, enabled = online && !busy, variant = AgisButtonVariant.SECONDARY) {
                    Text("Load more messages")
                }
            }
        }
    }
}

@Composable
private fun GmailMessageCard(email: GmailMessageDto, canAnalyze: Boolean, online: Boolean, busy: Boolean, onAnalyze: () -> Unit) {
    GlowCard(tone = GlowTone.NEUTRAL, contentPadding = PaddingValues(12.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(email.subject?.takeIf { it.isNotBlank() } ?: "(no subject)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            email.sender?.takeIf { it.isNotBlank() }?.let { Text("From: $it", style = MaterialTheme.typography.bodySmall) }
            email.receivedAt?.let { Text("Received: $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            Text("Analysis status: ${email.analysisStatus}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (canAnalyze) {
                AgisButton(onClick = onAnalyze, enabled = online && !busy, variant = AgisButtonVariant.SECONDARY) {
                    Text(if (email.analysisStatus == "completed") "Analyze again" else "Analyze email")
                }
            } else {
                Text("Enable full-content access above to request an analysis.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }

            val result = GmailAnalysisResultParser.parse(email.analysisResult.takeIf { email.analysisStatus == "completed" })
            when {
                email.analysisResult == null -> Text(analysisUnavailableMessage(email.analysisStatus), style = MaterialTheme.typography.bodySmall)
                result == null -> Text("Analysis details could not be displayed. Refresh to try again.", color = MaterialTheme.colorScheme.error)
                else -> GmailAnalysisResultCard(result)
            }
        }
    }
}

@Composable
private fun GmailAnalysisResultCard(result: GmailAnalysisResultDto) {
    val classification = GmailRiskClassification.fromApi(result.riskLevel)
    val tone = when (classification) {
        GmailRiskClassification.LOW -> GlowTone.SAFE
        GmailRiskClassification.SUSPICIOUS -> GlowTone.WARNING
        GmailRiskClassification.HIGH -> GlowTone.DANGER
        GmailRiskClassification.UNKNOWN -> GlowTone.NEUTRAL
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            StatusPill(
                text = classification.label,
                tone = tone,
                modifier = Modifier.semantics { contentDescription = "Email risk: ${classification.label}" },
            )
            result.riskScore?.takeIf { it in 0..100 }?.let { Text("Risk score: $it/100", style = MaterialTheme.typography.bodyMedium) }
        }
        result.confidenceLevel?.let { Text("Confidence: ${it.replace('_', ' ')}", style = MaterialTheme.typography.bodySmall) }
        result.confidence?.takeIf { it in 0.0..1.0 }?.let { Text("Confidence score: ${(it * 100).toInt()}%", style = MaterialTheme.typography.bodySmall) }
        result.coverage?.value?.takeIf { it in 0.0..1.0 }?.let { Text("Check coverage: ${(it * 100).toInt()}%", style = MaterialTheme.typography.bodySmall) }
        result.summary?.takeIf { it.isNotBlank() }?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
        if (classification == GmailRiskClassification.UNKNOWN) {
            Text("This response has no recognized risk classification. Do not treat it as a safe result.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        if (classification == GmailRiskClassification.LOW) {
            Text("No strong threat indicators detected; this is not proof that the email is safe.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (result.lowRiskAssurance in setOf("limited", "none")) {
                Text("Some checks were incomplete.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        val reasons = result.reasons.filter { !it.title.isNullOrBlank() || !it.message.isNullOrBlank() }
        if (reasons.isNotEmpty()) {
            Text("Why this was flagged", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            reasons.forEach { reason ->
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    reason.title?.takeIf { it.isNotBlank() }?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
                    reason.message?.takeIf { it.isNotBlank() }?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    listOfNotNull(reason.category, reason.source).takeIf { it.isNotEmpty() }?.let { labels ->
                        Text(labels.joinToString(" • ") { it.replace('_', ' ') }, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        val actions = result.recommendedActions.filter { it.isNotBlank() }
        if (actions.isNotEmpty()) {
            Text("Recommended actions", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            actions.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
        }
        result.providerStatuses
            .filter { !it.provider.isNullOrBlank() || !it.verdict.isNullOrBlank() }
            .forEach { provider ->
                Text(
                    listOfNotNull(provider.provider, provider.verdict, provider.detail?.takeIf { it.isNotBlank() }).joinToString(" • ") { it.replace('_', ' ') },
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
    }
}

private fun analysisUnavailableMessage(status: String): String = when (status.lowercase()) {
    "not_consented", "not_requested" -> "Metadata is available. Email content has not been analyzed."
    "no_body" -> "No readable email text was available for analysis."
    "mime_unsupported" -> "This message contains unsupported MIME parts. Body data was not requested."
    "content_too_large" -> "Message text exceeds the safe analysis limit. No result was produced."
    "mime_malformed" -> "The message MIME structure could not be read safely. No result was produced."
    "analysis_unavailable" -> "Email analysis is currently unavailable."
    else -> "No analysis result is available. This message has not been marked safe."
}

private class GmailProtectionViewModelFactory(
    private val application: AgisNetApplication,
) : androidx.lifecycle.ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : androidx.lifecycle.ViewModel> create(modelClass: Class<T>): T {
        if (modelClass.isAssignableFrom(GmailProtectionViewModel::class.java)) {
            val container = application.container
            return GmailProtectionViewModel(
                repository = com.agisnet.data.email.GmailConnectionRepository(
                    container.apiClient, container.tokenStore, container.settingsStore,
                ),
                connectivity = container.connectivityObserver,
            ) as T
        }
        throw IllegalArgumentException("Unknown ViewModel class")
    }
}
