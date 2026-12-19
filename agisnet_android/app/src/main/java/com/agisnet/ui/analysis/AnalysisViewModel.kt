package com.agisnet.ui.analysis

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.agisnet.BuildConfig
import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.AnalysisRepository
import com.agisnet.data.analysis.FailureKind
import com.agisnet.data.analysis.InputValidator
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.api.AgisNetApiClient
import com.agisnet.data.connectivity.ConnectivityObserver
import com.agisnet.data.local.AnalyzedMessageRepository
import com.agisnet.data.security.KeystoreTokenStore
import com.agisnet.data.settings.BackendUrlPolicy
import com.agisnet.data.settings.ConnectionSettingsStore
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
    PROTECTION_DISABLED,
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
    private val tokenStore: KeystoreTokenStore,
    private val settingsStore: ConnectionSettingsStore,
    private val connectivityObserver: ConnectivityObserver,
    private val analysisRepository: AnalysisRepository,
    private val messageRepository: AnalyzedMessageRepository,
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

    fun clearMessage() {
        mutableState.update { it.copy(message = "", result = null, error = null) }
    }

    fun analyze() {
        val initial = mutableState.value
        if (initial.isAnalyzing) return
        if (!initial.isOnline) {
            mutableState.update { it.copy(error = AnalysisError.OFFLINE, result = null) }
            return
        }
        val validationError = InputValidator.validate(initial.message)
        if (validationError != null || !initial.tokenConfigured || initial.backendUrl.isBlank()) {
            val error = when {
                validationError == null -> AnalysisError.CONFIGURATION_REQUIRED
                initial.message.trim().length > InputValidator.MAX_MESSAGE_CHARS -> AnalysisError.MESSAGE_TOO_LONG
                else -> AnalysisError.INVALID_REQUEST
            }
            mutableState.update { it.copy(error = error, result = null) }
            return
        }
        val submittedMessage = initial.message.trim()
        val requestUrl = initial.backendUrl
        val requestKind = initial.kind

        viewModelScope.launch {
            mutableState.update { it.copy(isAnalyzing = true, result = null, error = null) }
            try {
                when (val result = analysisRepository.analyze(
                    message = submittedMessage,
                    kind = requestKind.apiValue,
                    backendUrl = requestUrl,
                    allowEmulatorHttp = BuildConfig.DEBUG,
                )) {
                    is AnalysisExecutionResult.Success -> {
                        saveManualResult(submittedMessage, result)
                        mutableState.update { it.copy(result = result.response, error = null) }
                    }
                    is AnalysisExecutionResult.Failure -> {
                        saveManualFailure(submittedMessage, result)
                        mutableState.update { it.copy(result = null, error = result.kind.toUiError()) }
                    }
                }
            } catch (error: CancellationException) {
                throw error
            } catch (_: GeneralSecurityException) {
                mutableState.update { it.copy(result = null, error = AnalysisError.SECURE_STORAGE_FAILURE) }
            } catch (_: IOException) {
                mutableState.update { it.copy(result = null, error = AnalysisError.SECURE_STORAGE_FAILURE) }
            } catch (_: SecurityException) {
                mutableState.update { it.copy(result = null, error = AnalysisError.SECURE_STORAGE_FAILURE) }
            } finally {
                mutableState.update { it.copy(isAnalyzing = false) }
            }
        }
    }

    private suspend fun saveManualResult(message: String, result: AnalysisExecutionResult.Success) {
        val now = System.currentTimeMillis()
        val entity = messageRepository.createPending(
            source = MessageSource.MANUAL,
            messageText = message,
            sender = null,
            receivedAtMillis = now,
            dedupeKey = AnalyzedMessageRepository.dedupeKey(MessageSource.MANUAL, null, message),
        ) ?: return
        withContext(Dispatchers.IO) {
            messageRepository.applyResult(entity.id, result, now)
        }
    }

    private suspend fun saveManualFailure(message: String, result: AnalysisExecutionResult.Failure) {
        val now = System.currentTimeMillis()
        val entity = messageRepository.createPending(
            source = MessageSource.MANUAL,
            messageText = message,
            sender = null,
            receivedAtMillis = now,
            dedupeKey = AnalyzedMessageRepository.dedupeKey(MessageSource.MANUAL, null, message),
        ) ?: return
        withContext(Dispatchers.IO) {
            messageRepository.applyResult(entity.id, result, now)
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
}

private fun FailureKind.toUiError(): AnalysisError = when (this) {
    FailureKind.CONFIGURATION_REQUIRED -> AnalysisError.CONFIGURATION_REQUIRED
    FailureKind.AUTHENTICATION_REJECTED -> AnalysisError.AUTHENTICATION_REJECTED
    FailureKind.RATE_LIMITED -> AnalysisError.RATE_LIMITED
    FailureKind.MESSAGE_TOO_LONG -> AnalysisError.MESSAGE_TOO_LONG
    FailureKind.INVALID_REQUEST -> AnalysisError.INVALID_REQUEST
    FailureKind.SERVER_UNAVAILABLE -> AnalysisError.SERVER_UNAVAILABLE
    FailureKind.CONTRACT_MISMATCH -> AnalysisError.CONTRACT_MISMATCH
    FailureKind.INVALID_RESPONSE -> AnalysisError.INVALID_RESPONSE
    FailureKind.NETWORK_FAILURE -> AnalysisError.NETWORK_FAILURE
    FailureKind.SECURE_STORAGE_FAILURE -> AnalysisError.SECURE_STORAGE_FAILURE
    FailureKind.PROTECTION_DISABLED -> AnalysisError.PROTECTION_DISABLED
    FailureKind.BACKEND_FAILURE -> AnalysisError.BACKEND_FAILURE
}

private fun defaultBackendUrl(): String {
    val configuredUrl = BuildConfig.BACKEND_BASE_URL.trim().trimEnd('/')
    if (BackendUrlPolicy.isValid(configuredUrl, allowEmulatorHttp = BuildConfig.DEBUG)) {
        return configuredUrl
    }
    return if (BuildConfig.DEBUG) "http://10.0.2.2:8000" else ""
}
