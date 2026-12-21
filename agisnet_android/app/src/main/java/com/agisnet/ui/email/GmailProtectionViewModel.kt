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
    val connections: List<GmailConnectionDto> = emptyList(),
    val messagesByConnection: Map<String, List<GmailMessageDto>> = emptyMap(),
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
            connectivity.observe().collect { value -> mutableState.update { it.copy(online = value == ConnectivityState.ONLINE) } }
        }
        refresh()
    }

    fun refresh() {
        if (!beginOperation()) return
        viewModelScope.launch {
            mutableState.update { it.copy(loading = true, error = null) }
            try {
                val connections = repository.connections()
                val messages = if (mutableState.value.online) connections.associate { it.id to repository.messages(it.id) } else emptyMap()
                mutableState.update { it.copy(loading = false, connections = connections, messagesByConnection = messages) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                mutableState.update { it.copy(loading = false, error = safeMessage(error)) }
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

    fun setCloudConsent(id: String, enabled: Boolean) {
        if (!beginOperation()) return
        viewModelScope.launch {
            mutableState.update { it.copy(loading = true, error = null) }
            try {
                val updated = repository.consent(id, enabled)
                mutableState.update { state -> state.copy(connections = state.connections.map { if (it.id == id) updated else it }) }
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
                val messages = repository.messages(id)
                mutableState.update { it.copy(loading = false, connections = updatedConnections,
                    messagesByConnection = it.messagesByConnection + (id to messages)) }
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
                mutableState.update { it.copy(loading = false, message = if (result == "disconnected")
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

    private fun safeMessage(error: Exception): String = when {
        error is com.agisnet.data.api.InvalidBackendResponseException ->
            "AgisNet returned an unreadable Gmail response. Refresh and try again."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 401 ->
            "AgisNet authorization expired. Check the install token in Settings, then try again."
        error is com.agisnet.data.api.BackendApiException && error.statusCode == 403 ->
            "AgisNet denied this Gmail action. Check the connected account and consent settings."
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
