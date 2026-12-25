package com.agisnet.ui.analysis

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.agisnet.BuildConfig
import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.AnalysisRunner
import com.agisnet.data.analysis.FailureKind
import com.agisnet.data.analysis.InputValidator
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.api.AgisNetApiClient
import com.agisnet.data.connectivity.ConnectivityState
import com.agisnet.data.connectivity.ConnectivitySource
import com.agisnet.data.local.AnalyzedMessageRepository
import com.agisnet.data.offline.LocalRulesEngine
import com.agisnet.data.offline.OfflineAnalysisEngine
import com.agisnet.data.offline.OfflineAnalysisPolicy
import com.agisnet.data.offline.OfflineAnalysisResult
import com.agisnet.data.offline.OfflineIndicator
import com.agisnet.data.security.InstallTokenStore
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
import kotlin.coroutines.CoroutineContext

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
    LOCAL_ANALYSIS_FAILED,
}

internal enum class ManualAnalysisRoute {
    OFFLINE_LOCAL_RULES,
    CLOUD,
}

internal fun resolveManualAnalysisRoute(connectivity: ConnectivityState): ManualAnalysisRoute =
    if (OfflineAnalysisPolicy.shouldUseOfflineLocalRules(connectivity)) {
        ManualAnalysisRoute.OFFLINE_LOCAL_RULES
    } else {
        ManualAnalysisRoute.CLOUD
    }

data class AnalysisUiState(
    val message: String = "",
    val kind: MessageKind = MessageKind.SMS,
    val backendUrl: String = defaultBackendUrl(),
    val tokenConfigured: Boolean = false,
    val isOnline: Boolean = false,
    val connectivityKnown: Boolean = false,
    val isAnalyzing: Boolean = false,
    val result: AnalysisResponseDto? = null,
    val error: AnalysisError? = null,
    val settingsError: String? = null,
    val settingsSaved: Boolean = false,
    val offlineMode: Boolean = false,
    val offlineSummary: String? = null,
    val offlineIndicators: List<OfflineIndicator> = emptyList(),
    val offlineCategoryLabel: String? = null,
    val lastSavedRecordId: String? = null,
) {
    val canAnalyze: Boolean
        get() = !isAnalyzing &&
            message.isNotBlank() &&
            message.trim().length <= InputValidator.MAX_MESSAGE_CHARS &&
            (offlineMode || (connectivityKnown && !isOnline) || !connectivityKnown || (isOnline && tokenConfigured && backendUrl.isNotBlank()))
}

class AnalysisViewModel(
    private val tokenStore: InstallTokenStore,
    private val settingsStore: ConnectionSettingsStore,
    private val connectivityObserver: ConnectivitySource,
    private val analysisRepository: AnalysisRunner,
    private val messageRepository: AnalyzedMessageRepository,
    private val offlineEngine: OfflineAnalysisEngine = LocalRulesEngine(),
    private val offlineDispatcher: CoroutineContext = Dispatchers.Default,
    private val ioDispatcher: CoroutineContext = Dispatchers.IO,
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
            connectivityObserver.observe().collect { connectivity ->
                mutableState.update {
                    it.copy(
                        isOnline = connectivity == ConnectivityState.ONLINE,
                        connectivityKnown = connectivity != ConnectivityState.UNKNOWN,
                        offlineMode = OfflineAnalysisPolicy.shouldUseOfflineLocalRules(connectivity),
                    )
                }
            }
        }
    }

    fun updateMessage(value: String) {
        mutableState.update {
            it.copy(
                message = value,
                result = null,
                error = null,
                offlineSummary = null,
                offlineIndicators = emptyList(),
                offlineCategoryLabel = null,
                lastSavedRecordId = null,
            )
        }
    }

    fun updateKind(value: MessageKind) {
        mutableState.update { it.copy(kind = value, result = null, error = null) }
    }

    fun clearMessage() {
        mutableState.update {
            it.copy(
                message = "",
                result = null,
                error = null,
                offlineSummary = null,
                offlineIndicators = emptyList(),
                offlineCategoryLabel = null,
                lastSavedRecordId = null,
            )
        }
    }

    fun analyze() {
        val initial = mutableState.value
        if (initial.isAnalyzing) return
        val validationError = InputValidator.validate(initial.message)
        if (validationError != null) {
            val error = if (initial.message.trim().length > InputValidator.MAX_MESSAGE_CHARS) {
                AnalysisError.MESSAGE_TOO_LONG
            } else {
                AnalysisError.INVALID_REQUEST
            }
            mutableState.update { it.copy(error = error, result = null, lastSavedRecordId = null) }
            return
        }
        // The connectivity flow can be stale after sleep/resume. Re-check immediately. Unknown
        // connectivity retains the cloud path and falls back to local rules on a network failure.
        val liveConnectivity = connectivityObserver.connectivityState()
        val liveOfflineMode = OfflineAnalysisPolicy.shouldUseOfflineLocalRules(liveConnectivity)
        mutableState.update {
            it.copy(
                isOnline = liveConnectivity == ConnectivityState.ONLINE,
                connectivityKnown = liveConnectivity != ConnectivityState.UNKNOWN,
                offlineMode = liveOfflineMode,
            )
        }
        when (resolveManualAnalysisRoute(liveConnectivity)) {
            ManualAnalysisRoute.OFFLINE_LOCAL_RULES -> {
                runOfflineAnalysis(initial.message.trim())
                return
            }
            ManualAnalysisRoute.CLOUD -> Unit
        }
        if (!initial.tokenConfigured || initial.backendUrl.isBlank()) {
            mutableState.update { it.copy(error = AnalysisError.CONFIGURATION_REQUIRED, result = null, lastSavedRecordId = null) }
            return
        }
        val submittedMessage = initial.message.trim()
        val requestUrl = initial.backendUrl
        val requestKind = initial.kind

        viewModelScope.launch {
            mutableState.update {
                it.copy(
                    isAnalyzing = true,
                    result = null,
                    error = null,
                    offlineSummary = null,
                    offlineIndicators = emptyList(),
                    offlineCategoryLabel = null,
                    lastSavedRecordId = null,
                )
            }
            try {
                when (val result = analysisRepository.analyze(
                    message = submittedMessage,
                    kind = requestKind.apiValue,
                    backendUrl = requestUrl,
                    allowEmulatorHttp = BuildConfig.DEBUG,
                )) {
                    is AnalysisExecutionResult.Success -> {
                        val savedRecordId = saveManualResult(submittedMessage, result)
                        mutableState.update { it.copy(result = result.response, error = null, lastSavedRecordId = savedRecordId) }
                    }
                    is AnalysisExecutionResult.Failure -> {
                        if (OfflineAnalysisPolicy.shouldFallbackToLocalRules(result.kind)) {
                            val (offlineResult, savedRecordId) = analyzeAndSaveOffline(submittedMessage, System.currentTimeMillis())
                            publishOfflineResult(offlineResult, savedRecordId)
                        } else {
                            val savedRecordId = saveManualFailure(submittedMessage, result)
                            mutableState.update { it.copy(result = null, error = result.kind.toUiError(), lastSavedRecordId = savedRecordId) }
                        }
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

    private fun runOfflineAnalysis(submittedMessage: String) {
        val now = System.currentTimeMillis()
        viewModelScope.launch {
            mutableState.update {
                it.copy(
                    isAnalyzing = true,
                    result = null,
                    error = null,
                    offlineSummary = null,
                    offlineIndicators = emptyList(),
                    offlineCategoryLabel = null,
                    lastSavedRecordId = null,
                )
            }
            try {
                val (offlineResult, savedRecordId) = analyzeAndSaveOffline(submittedMessage, now)
                publishOfflineResult(offlineResult, savedRecordId)
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                mutableState.update { it.copy(error = AnalysisError.LOCAL_ANALYSIS_FAILED) }
            } finally {
                mutableState.update { it.copy(isAnalyzing = false) }
            }
        }
    }

    private suspend fun analyzeAndSaveOffline(message: String, receivedAtMillis: Long): Pair<OfflineAnalysisResult, String> {
        val result = withContext(offlineDispatcher) { offlineEngine.analyze(message) }
        val savedRecordId = withContext(ioDispatcher) {
            messageRepository.saveOfflineRulesResult(
                source = MessageSource.MANUAL,
                messageText = message,
                sender = null,
                receivedAtMillis = receivedAtMillis,
                dedupeKey = AnalyzedMessageRepository.dedupeKey(MessageSource.MANUAL, null, message),
                result = result,
                analyzedAtMillis = System.currentTimeMillis(),
            ).id
        }
        return result to savedRecordId
    }

    private fun publishOfflineResult(result: OfflineAnalysisResult, savedRecordId: String) {
        mutableState.update {
            it.copy(
                result = null,
                error = null,
                offlineMode = true,
                offlineSummary = result.summary,
                offlineIndicators = result.indicators,
                offlineCategoryLabel = result.category.name,
                lastSavedRecordId = savedRecordId,
            )
        }
    }

    private suspend fun saveManualResult(message: String, result: AnalysisExecutionResult.Success): String? {
        val now = System.currentTimeMillis()
        val entity = messageRepository.createPending(
            source = MessageSource.MANUAL,
            messageText = message,
            sender = null,
            receivedAtMillis = now,
            dedupeKey = AnalyzedMessageRepository.dedupeKey(MessageSource.MANUAL, null, message),
        ) ?: return null
        withContext(ioDispatcher) {
            messageRepository.applyResult(entity.id, result, now)
        }
        return entity.id
    }

    private suspend fun saveManualFailure(message: String, result: AnalysisExecutionResult.Failure): String? {
        val now = System.currentTimeMillis()
        val entity = messageRepository.createPending(
            source = MessageSource.MANUAL,
            messageText = message,
            sender = null,
            receivedAtMillis = now,
            dedupeKey = AnalyzedMessageRepository.dedupeKey(MessageSource.MANUAL, null, message),
        ) ?: return null
        withContext(ioDispatcher) {
            messageRepository.applyResult(entity.id, result, now)
        }
        return entity.id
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
