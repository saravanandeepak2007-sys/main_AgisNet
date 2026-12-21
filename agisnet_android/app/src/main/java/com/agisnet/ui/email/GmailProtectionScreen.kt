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
fun GmailProtectionRoute(onBack: () -> Unit) {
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
        onConsentChanged = viewModel::setCloudConsent,
        onSync = viewModel::sync,
        onDisconnect = viewModel::disconnect,
    )
}

@Composable
fun GmailProtectionScreen(
    state: GmailProtectionState,
    onRefresh: () -> Unit,
    onConnect: () -> Unit,
    onConsentChanged: (String, Boolean) -> Unit,
    onSync: (String) -> Unit,
    onDisconnect: (String) -> Unit,
) {
    var gmailConsent by rememberSaveable { mutableStateOf(false) }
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
                Text("Gmail access and permission to analyze email content in AgisNet's backend are separate choices. Attachments are not downloaded and links are never opened.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(12.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Switch(checked = gmailConsent, onCheckedChange = { gmailConsent = it })
                    Text("I agree to connect this Gmail account for read-only message synchronization.", style = MaterialTheme.typography.bodyMedium)
                }
                Spacer(Modifier.height(10.dp))
                AgisButton(onClick = onConnect, enabled = gmailConsent && !state.loading && state.online, modifier = Modifier.fillMaxWidth()) { Text("Connect Gmail") }
                if (!state.online) {
                    Spacer(Modifier.height(8.dp))
                    Text("Connecting or synchronizing Gmail requires internet access. No local fallback will be presented as a Gmail scan.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        state.error?.let { error -> item { GlowCard(tone = GlowTone.DANGER) { Text(error, color = MaterialTheme.colorScheme.error) } } }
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
        items(state.connections, key = { it.id }) { connection ->
            GmailConnectionCard(
                connection = connection,
                messages = state.messagesByConnection[connection.id].orEmpty(),
                online = state.online,
                onConsentChanged = { enabled -> onConsentChanged(connection.id, enabled) },
                onSync = { onSync(connection.id) },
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
    online: Boolean,
    onConsentChanged: (Boolean) -> Unit,
    onSync: () -> Unit,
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
                StatusPill(if (connection.cloudAnalysisConsent) "Cloud analysis on" else "Metadata only", if (connection.cloudAnalysisConsent) GlowTone.CYAN else GlowTone.NEUTRAL, dot = false)
            }
            connection.lastErrorCode?.let { Text("Latest status code: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            HorizontalDivider()
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Switch(checked = connection.cloudAnalysisConsent, onCheckedChange = onConsentChanged, enabled = !busy)
                Column {
                    Text("Allow cloud email analysis")
                    Text("Off means metadata only. When on, email text is sent to AgisNet's backend for analysis.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AgisButton(onClick = onSync, enabled = online && !busy, variant = AgisButtonVariant.SECONDARY) { Text("Sync now") }
                AgisButton(onClick = onDisconnect, enabled = !busy, variant = AgisButtonVariant.GHOST) { Text("Disconnect and delete") }
            }
            if (messages.isEmpty()) Text("No synchronized message metadata.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            messages.forEach { email -> GmailMessageCard(email) }
        }
    }
}

@Composable
private fun GmailMessageCard(email: GmailMessageDto) {
    GlowCard(tone = GlowTone.NEUTRAL, contentPadding = PaddingValues(12.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(email.subject?.takeIf { it.isNotBlank() } ?: "(no subject)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            email.sender?.takeIf { it.isNotBlank() }?.let { Text("From: $it", style = MaterialTheme.typography.bodySmall) }
            email.receivedAt?.let { Text("Received: $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            Text("Analysis status: ${email.analysisStatus}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

            val result = GmailAnalysisResultParser.parse(email.analysisResult)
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
        if (classification == GmailRiskClassification.LOW && result.lowRiskAssurance in setOf("limited", "none")) {
            Text("Some checks were incomplete; a low score is not a guarantee of safety.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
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
