package com.agisnet.ui.email

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.agisnet.data.connectivity.ConnectivitySource
import com.agisnet.data.connectivity.ConnectivityState
import com.agisnet.data.email.GmailConnectionDataSource
import com.agisnet.data.api.GmailConnectionDto
import com.agisnet.data.api.GmailMessageDto
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class GmailProtectionState(
    val loading: Boolean = false,
    val online: Boolean = false,
    val connectivityKnown: Boolean = false,
    val connections: List<GmailConnectionDto> = emptyList(),
    val messagesByConnection: Map<String, List<GmailMessageDto>> = emptyMap(),
    val nextMessagePageByConnection: Map<String, String> = emptyMap(),
    val authorizationUrl: String? = null,
    val message: String? = null,
    val error: String? = null,
)

class GmailProtectionViewModel(
    private val repository: GmailConnectionDataSource,
    connectivity: ConnectivitySource,
) : ViewModel() {
    private val mutableState = MutableStateFlow(GmailProtectionState())
    val state = mutableState.asStateFlow()
    private var operationInFlight = false

    init {
        viewModelScope.launch {
            connectivity.observe().collect { value ->
                mutableState.update {
                    it.copy(online = value == ConnectivityState.ONLINE, connectivityKnown = value != ConnectivityState.UNKNOWN)
                }
            }
        }
        refresh()
    }

    fun refresh() {
        if (!beginOperation()) return
        viewModelScope.launch {
            mutableState.update { it.copy(loading = true, error = null) }
            try {
                val connections = repository.connections()
                // A reconnect or pending revocation must not block the other accounts.
                mutableState.update { it.copy(connections = connections, messagesByConnection = emptyMap(),
                    nextMessagePageByConnection = emptyMap()) }
                val pages = if (mutableState.value.online) connections.filter { it.status == "connected" }
                    .associate { it.id to repository.messagePage(it.id) } else emptyMap()
                mutableState.update { it.copy(
                    loading = false, connections = connections,
                    messagesByConnection = pages.mapValues { it.value.messages },
                    nextMessagePageByConnection = pages.mapNotNull { (id, page) -> page.nextPageToken?.let { id to it } }.toMap(),
                ) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                mutableState.update { it.copy(loading = false, error = safeMessage(error),
                    connections = emptyList(), messagesByConnection = emptyMap(),
                    nextMessagePageByConnection = emptyMap(), authorizationUrl = null) }
            } finally {
                endOperation()
            }
        }
    }

    fun connect() {
        if (!beginOperation()) return
        viewModelScope.launch {
            mutableState.update { it.copy(loading = true, error = null, message = null) }
            try {
                val url = repository.startOAuth()
                mutableState.update { it.copy(loading = false, authorizationUrl = url) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                mutableState.update { it.copy(loading = false, error = safeMessage(error)) }
            } finally {
                endOperation()
            }
        }
    }

    fun authorizationLaunched() { mutableState.update { it.copy(authorizationUrl = null) } }

    fun setCloudConsent(id: String, enabled: Boolean) =
        changeConsent(id) { repository.consent(id, enabled) }

    fun setExternalUrlConsent(id: String, enabled: Boolean) =
        changeConsent(id) { repository.externalUrlConsent(id, enabled) }

    fun setFullContentConsent(id: String, enabled: Boolean) =
        changeConsent(id) { repository.fullContentConsent(id, enabled) }

    private fun changeConsent(id: String, updateConsent: suspend () -> GmailConnectionDto) {
        if (!beginOperation()) return
        viewModelScope.launch {
            mutableState.update { it.copy(loading = true, error = null) }
            try {
                val updated = updateConsent()
                if (updated.id != id) throw com.agisnet.data.api.InvalidBackendResponseException()
                // Apply the confirmed choice even when the following metadata request fails.
                mutableState.update { state -> state.copy(
                    connections = state.connections.map { if (it.id == id) updated else it },
                    messagesByConnection = state.messagesByConnection - id,
                    nextMessagePageByConnection = state.nextMessagePageByConnection - id,
                ) }
                val page = repository.messagePage(id)
                mutableState.update { state -> state.copy(
                    messagesByConnection = state.messagesByConnection + (id to page.messages),
                    nextMessagePageByConnection = mergePageToken(state.nextMessagePageByConnection, id, page.nextPageToken),
                ) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                mutableState.update { it.copy(error = safeMessage(error)) }
            } finally {
                mutableState.update { it.copy(loading = false) }
                endOperation()
            }
        }
    }

    fun analyzeMessage(connectionId: String, messageId: String) {
        if (!mutableState.value.online) {
            mutableState.update { it.copy(error = "Email analysis needs an internet connection. No local result is being presented as a Gmail scan.") }
            return
        }
        if (!beginOperation()) return
        viewModelScope.launch {
            mutableState.update { state -> state.copy(
                loading = true, error = null, message = null,
                messagesByConnection = state.messagesByConnection.mapValues { (id, messages) ->
                    if (id != connectionId) messages else messages.map {
                        if (it.id == messageId) it.copy(analysisResult = null, analysisStatus = "not_requested") else it
                    }
                },
            ) }
            try {
                val analyzed = repository.analyzeMessage(connectionId, messageId)
                mutableState.update { state -> state.copy(
                    loading = false,
                    messagesByConnection = state.messagesByConnection.mapValues { (id, messages) ->
                        if (id == connectionId) messages.map { if (it.id == messageId) analyzed else it } else messages
                    },
                ) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                mutableState.update { it.copy(loading = false, error = safeMessage(error)) }
            } finally {
                endOperation()
            }
        }
    }

    fun loadMoreMessages(connectionId: String) {
        val pageToken = mutableState.value.nextMessagePageByConnection[connectionId] ?: return
        if (!mutableState.value.online || !beginOperation()) return
        viewModelScope.launch {
            mutableState.update { it.copy(loading = true, error = null) }
            try {
                val page = repository.messagePage(connectionId, pageToken)
                mutableState.update { state -> state.copy(
                    loading = false,
                    messagesByConnection = state.messagesByConnection +
                        (connectionId to (state.messagesByConnection[connectionId].orEmpty() + page.messages)),
                    nextMessagePageByConnection = mergePageToken(state.nextMessagePageByConnection, connectionId, page.nextPageToken),
                ) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                mutableState.update { it.copy(loading = false, error = safeMessage(error)) }
            } finally {
                endOperation()
            }
        }
    }

    fun sync(id: String) {
        viewModelScope.launch {
            if (!mutableState.value.online) {
                mutableState.update { it.copy(error = "Gmail synchronization needs an internet connection. Saved metadata remains available.") }
                return@launch
            }
            if (!beginOperation()) return@launch
            mutableState.update { it.copy(loading = true, error = null) }
            try {
                repository.sync(id)
                val updatedConnections = repository.connections()
                val activeIds = updatedConnections.filter { it.status == "connected" }.map { it.id }.toSet()
                mutableState.update { state -> state.copy(
                    connections = updatedConnections,
                    messagesByConnection = state.messagesByConnection.filterKeys { it in activeIds && it != id },
                    nextMessagePageByConnection = state.nextMessagePageByConnection.filterKeys { it in activeIds && it != id },
                ) }
                if (id !in activeIds) {
                    mutableState.update { it.copy(loading = false, error = "Gmail connection unavailable. Refresh or reconnect.") }
                    return@launch
                }
                val page = repository.messagePage(id)
                mutableState.update { it.copy(loading = false, connections = updatedConnections,
                    messagesByConnection = it.messagesByConnection + (id to page.messages),
                    nextMessagePageByConnection = mergePageToken(it.nextMessagePageByConnection, id, page.nextPageToken)) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                mutableState.update { it.copy(loading = false, error = safeMessage(error)) }
            } finally {
                endOperation()
            }
        }
    }

    fun disconnect(id: String) {
        if (!beginOperation()) return
        viewModelScope.launch {
            var refreshConnections = false
            mutableState.update { it.copy(loading = true, error = null) }
            try {
                val result = repository.disconnect(id)
                mutableState.update { it.copy(loading = false,
                    connections = it.connections.filterNot { connection -> connection.id == id },
                    messagesByConnection = it.messagesByConnection - id,
                    nextMessagePageByConnection = it.nextMessagePageByConnection - id,
                    message = if (result == "disconnected")
                    "Gmail disconnected and local email records deleted." else "Disconnected locally; Google token revocation will need another attempt.") }
                refreshConnections = true
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                mutableState.update { it.copy(loading = false, error = safeMessage(error)) }
            } finally {
                endOperation()
                if (refreshConnections) refresh()
            }
        }
    }

    fun clearMessages() { mutableState.update { it.copy(message = null, error = null) } }

    private fun beginOperation(): Boolean {
        if (operationInFlight) return false
        operationInFlight = true
        return true
    }

    private fun endOperation() {
        operationInFlight = false
    }

    private fun mergePageToken(current: Map<String, String>, connectionId: String, next: String?): Map<String, String> =
        if (next == null) current - connectionId else current + (connectionId to next)

    private fun safeMessage(error: Exception): String = when {
        error is com.agisnet.data.api.InvalidBackendResponseException ->
            "AgisNet returned an unreadable Gmail response. Refresh and try again."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 401 ->
            if (error.errorCode == "google_reauth_required") "Google Gmail access expired or was revoked. Reconnect this Gmail account to continue."
            else "AgisNet authorization expired. Check the install token in Settings, then try again."
        error is com.agisnet.data.api.BackendApiException && error.errorCode == "gmail_message_not_found" ->
            "This message is no longer available. Sync Gmail metadata again."
        error is com.agisnet.data.api.BackendApiException && error.errorCode == "gmail_consent_changed" ->
            "Your Gmail sharing choices changed. Refresh and review them before analyzing again."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 403 && error.errorCode == "gmail_read_scope_not_granted" ->
            "Google did not grant AgisNet the requested read-only Gmail permission. Return to Google authorization and approve that permission to connect."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 403 && error.errorCode == "gmail_full_content_consent_required" ->
            "Enable full-content access for this Gmail account before analyzing message content."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 503 && error.errorCode == "gmail_body_analysis_disabled" ->
            "Gmail body analysis is disabled by the AgisNet operator. Metadata synchronization is still available."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 403 && error.errorCode == "gmail_api_permission_denied" ->
            "Google denied Gmail access. Check the granted read-only permission and any Google Workspace administrator restrictions."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 403 ->
            "AgisNet denied this Gmail action. Check the connected account and consent settings."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 400 &&
            error.errorCode in setOf("oauth_callback_invalid", "oauth_state_invalid_or_expired") ->
            "Google authorization did not complete or has expired. Start Connect Gmail again and finish the Google consent screen."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 503 && error.errorCode == "gmail_not_configured" ->
            "Gmail is not enabled on this AgisNet backend. An operator must configure PostgreSQL, Google OAuth, and Pub/Sub before you can connect an account."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 404 && error.errorCode == "not_found" ->
            "This AgisNet backend does not provide the Gmail API route. The backend may need an update; contact your AgisNet operator."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 503 && error.errorCode == "auth_not_configured" ->
            "AgisNet backend authorization is not configured. Contact your AgisNet operator; do not enter a Google password here."
        error is com.agisnet.data.api.BackendApiException &&
            error.statusCode >= 500 && error.errorCode in setOf("email_sync_failed", "google_unavailable", "google_timeout") ->
            "Google did not complete Gmail synchronization. No successful sync is being reported; check the connection and retry."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 429 ->
            "Gmail requests are temporarily rate limited. Wait a moment and try again."
        error is com.agisnet.data.api.BackendApiException && error.statusCode >= 500 ->
            "The AgisNet backend could not complete this Gmail request. Try again later."
        error is java.io.IOException -> "Network connection was interrupted. Check your connection and retry."
        error.message?.contains("install token", ignoreCase = true) == true -> "Set up the AgisNet backend and install token in Settings first."
        error.message?.contains("backend URL", ignoreCase = true) == true -> "Set a valid AgisNet backend URL in Settings first."
        else -> "Gmail could not be updated. Check your connection and AgisNet backend settings, then try again."
    }
}
