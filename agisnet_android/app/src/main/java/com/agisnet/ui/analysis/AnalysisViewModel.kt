package com.agisnet.ui.analysis

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.agisnet.BuildConfig
import com.agisnet.data.api.AgisNetApiClient
import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.api.BackendApiException
import com.agisnet.data.api.BackendContractException
import com.agisnet.data.api.AnalyzeRequestDto
import com.agisnet.data.api.InvalidBackendResponseException
import com.agisnet.data.connectivity.ConnectivityObserver
import com.agisnet.data.security.KeystoreTokenStore
import com.agisnet.data.settings.BackendUrlPolicy
import com.agisnet.data.settings.ConnectionSettingsStore
import io.ktor.client.plugins.HttpRequestTimeoutException
import java.io.IOException
import java.security.GeneralSecurityException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class MessageKind(val apiValue: String, val label: String) {
    SMS("sms", "SMS"),
    EMAIL("email", "Email"),
    TEXT("text", "Other"),
}

enum class AnalysisError {
    OFFLINE,
    CONFIGURATION_REQUIRED,
    AUTHENTICATION_REJECTED,
    RATE_LIMITED,
    MESSAGE_TOO_LONG,
    INVALID_REQUEST,
    SERVER_UNAVAILABLE,
    CONTRACT_MISMATCH,
    INVALID_RESPONSE,
    NETWORK_FAILURE,
    SECURE_STORAGE_FAILURE,
    BACKEND_FAILURE,
}

data class AnalysisUiState(
    val message: String = "",
    val kind: MessageKind = MessageKind.SMS,
    val backendUrl: String = defaultBackendUrl(),
    val tokenConfigured: Boolean = false,
    val isOnline: Boolean = false,
    val isAnalyzing: Boolean = false,
    val result: AnalysisResponseDto? = null,
    val error: AnalysisError? = null,
    val settingsError: String? = null,
    val settingsSaved: Boolean = false,
)

class AnalysisViewModel(
    private val apiClient: AgisNetApiClient,
    private val tokenStore: KeystoreTokenStore,
    private val settingsStore: ConnectionSettingsStore,
    private val connectivityObserver: ConnectivityObserver,
) : ViewModel() {
    private val mutableState = MutableStateFlow(
        AnalysisUiState(tokenConfigured = tokenStore.hasToken()),
    )
    val state = mutableState.asStateFlow()

    init {
        viewModelScope.launch {
            settingsStore.backendUrl.collect { savedUrl ->
                mutableState.update { current ->
                    current.copy(
                        backendUrl = BackendUrlPolicy.resolveBaseUrl(
                            savedUrl = savedUrl,
                            defaultUrl = defaultBackendUrl(),
                            allowEmulatorHttp = BuildConfig.DEBUG,
                        ),
                    )
                }
            }
        }
        viewModelScope.launch {
            connectivityObserver.observe().collect { online ->
                mutableState.update { it.copy(isOnline = online) }
            }
        }
    }

    fun updateMessage(value: String) {
        mutableState.update { it.copy(message = value, result = null, error = null) }
    }

    fun updateKind(value: MessageKind) {
        mutableState.update { it.copy(kind = value, result = null, error = null) }
    }

    fun analyze() {
        val initial = mutableState.value
        if (initial.isAnalyzing) return
        if (!initial.isOnline) {
            mutableState.update { it.copy(error = AnalysisError.OFFLINE, result = null) }
            return
        }
        if (initial.message.isBlank() || !initial.tokenConfigured || initial.backendUrl.isBlank()) {
            mutableState.update {
                it.copy(error = AnalysisError.CONFIGURATION_REQUIRED, result = null)
            }
            return
        }
        val submittedMessage = initial.message
        val requestUrl = initial.backendUrl
        val requestKind = initial.kind

        viewModelScope.launch {
            val token = try {
                withContext(Dispatchers.IO) { tokenStore.readToken() }
            } catch (_: GeneralSecurityException) {
                mutableState.update {
                    it.copy(
                        error = AnalysisError.SECURE_STORAGE_FAILURE,
                        result = null,
                    )
                }
                return@launch
            } catch (_: IOException) {
                mutableState.update {
                    it.copy(error = AnalysisError.SECURE_STORAGE_FAILURE, result = null)
                }
                return@launch
            } catch (_: SecurityException) {
                mutableState.update {
                    it.copy(error = AnalysisError.SECURE_STORAGE_FAILURE, result = null)
                }
                return@launch
            }

            if (token.isNullOrBlank()) {
                mutableState.update {
                    it.copy(
                        tokenConfigured = false,
                        error = AnalysisError.CONFIGURATION_REQUIRED,
                        result = null,
                    )
                }
                return@launch
            }

            mutableState.update {
                it.copy(
                    message = "",
                    isAnalyzing = true,
                    result = null,
                    error = null,
                )
            }
            try {
                val response = apiClient.analyze(
                    baseUrl = requestUrl,
                    token = token,
                    request = AnalyzeRequestDto(
                        text = submittedMessage,
                        kind = requestKind.apiValue,
                    ),
                )
                mutableState.update { it.copy(result = response) }
            } catch (error: CancellationException) {
                throw error
            } catch (error: BackendApiException) {
                mutableState.update {
                    it.copy(error = error.toUiError())
                }
            } catch (_: BackendContractException) {
                mutableState.update { it.copy(error = AnalysisError.CONTRACT_MISMATCH) }
            } catch (_: InvalidBackendResponseException) {
                mutableState.update { it.copy(error = AnalysisError.INVALID_RESPONSE) }
            } catch (_: HttpRequestTimeoutException) {
                mutableState.update { it.copy(error = AnalysisError.NETWORK_FAILURE) }
            } catch (_: IOException) {
                mutableState.update { it.copy(error = AnalysisError.NETWORK_FAILURE) }
            } finally {
                mutableState.update { it.copy(isAnalyzing = false) }
            }
        }
    }

    fun saveConnectionSettings(backendUrl: String, token: String) {
        val normalizedUrl = backendUrl.trim().trimEnd('/')
        if (!BackendUrlPolicy.isValid(normalizedUrl, allowEmulatorHttp = BuildConfig.DEBUG)) {
            mutableState.update {
                it.copy(
                    settingsError = "Use HTTPS, or in a debug build use the emulator URL or a private IPv4 backend address.",
                    settingsSaved = false,
                )
            }
            return
        }

        viewModelScope.launch {
            try {
                settingsStore.saveBackendUrl(normalizedUrl)
                if (token.isNotBlank()) {
                    withContext(Dispatchers.IO) { tokenStore.saveToken(token.trim()) }
                }
                mutableState.update {
                    it.copy(
                        backendUrl = normalizedUrl,
                        tokenConfigured = tokenStore.hasToken(),
                        settingsError = null,
                        settingsSaved = true,
                    )
                }
            } catch (_: GeneralSecurityException) {
                mutableState.update {
                    it.copy(settingsError = "Could not securely save the install token.", settingsSaved = false)
                }
            } catch (_: IOException) {
                mutableState.update {
                    it.copy(settingsError = "Could not save connection settings.", settingsSaved = false)
                }
            } catch (_: SecurityException) {
                mutableState.update {
                    it.copy(settingsError = "Could not access secure token storage.", settingsSaved = false)
                }
            }
        }
    }

    fun clearToken() {
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { tokenStore.clearToken() }
                mutableState.update {
                    it.copy(tokenConfigured = false, settingsError = null, settingsSaved = false)
                }
            } catch (_: GeneralSecurityException) {
                mutableState.update {
                    it.copy(settingsError = "Could not securely remove the install token.")
                }
            } catch (_: IOException) {
                mutableState.update {
                    it.copy(settingsError = "Could not remove the install token.")
                }
            } catch (_: SecurityException) {
                mutableState.update {
                    it.copy(settingsError = "Could not access secure token storage.")
                }
            }
        }
    }

    fun clearSettingsMessage() {
        mutableState.update { it.copy(settingsError = null, settingsSaved = false) }
    }

    private fun BackendApiException.toUiError(): AnalysisError = when {
        statusCode == 401 -> AnalysisError.AUTHENTICATION_REJECTED
        statusCode == 429 -> AnalysisError.RATE_LIMITED
        statusCode == 413 -> AnalysisError.MESSAGE_TOO_LONG
        statusCode == 400 || statusCode == 422 -> AnalysisError.INVALID_REQUEST
        statusCode == 503 -> AnalysisError.SERVER_UNAVAILABLE
        errorCode == "internal_error" -> AnalysisError.SERVER_UNAVAILABLE
        else -> AnalysisError.BACKEND_FAILURE
    }

}

private fun defaultBackendUrl(): String {
    val configuredUrl = BuildConfig.BACKEND_BASE_URL.trim().trimEnd('/')
    if (BackendUrlPolicy.isValid(configuredUrl, allowEmulatorHttp = BuildConfig.DEBUG)) {
        return configuredUrl
    }
    return if (BuildConfig.DEBUG) "http://10.0.2.2:8000" else ""
}
