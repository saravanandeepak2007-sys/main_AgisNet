package com.agisnet.ui.share

import android.content.Intent
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.agisnet.BuildConfig
import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.AnalysisRunner
import com.agisnet.data.analysis.FailureKind
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.local.AnalyzedMessageRepository
import com.agisnet.data.settings.BackendUrlPolicy
import com.agisnet.data.settings.ConnectionSettingsStore
import com.agisnet.data.share.ShareIntentHandler
import com.agisnet.data.share.ShareIntentKey
import com.agisnet.data.share.SharedIntentPayload
import com.agisnet.data.share.SharedContentExtractor
import com.agisnet.data.share.SharedContentFingerprint
import com.agisnet.data.share.SharedContentValidator
import com.agisnet.data.share.SharedContentValidationResult
import java.io.IOException
import java.security.GeneralSecurityException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

class ShareAnalysisViewModel(
    private val analysisRunner: AnalysisRunner,
    private val messageRepository: AnalyzedMessageRepository,
    private val settingsStore: ConnectionSettingsStore,
) : ViewModel() {
    private val mutableState = MutableStateFlow(ShareUiState())
    val state = mutableState.asStateFlow()

    private var lastHandledIntentKey: ShareIntentKey? = null
    private var lastSubmittedFingerprint: String? = null

    fun handleUnsupportedIntent() {
        mutableState.value = ShareUiState(error = "Unsupported shared content type. Only text content can be analyzed.", canAnalyze = false)
    }

    fun handleIncomingIntent(intent: Intent) {
        handleIncomingPayload(
            ShareIntentHandler.payload(intent),
            intent.component?.flattenToString(),
        )
    }

    internal fun handleIncomingPayload(payload: SharedIntentPayload, component: String? = null) {
        val key = ShareIntentHandler.keyForPayload(payload, component)
        if (key == lastHandledIntentKey) return
        lastHandledIntentKey = key

        val extracted = SharedContentExtractor.extract(payload)
        val validation = SharedContentValidator.validate(extracted)
        when (validation) {
            is SharedContentValidationResult.Invalid -> {
                mutableState.value = ShareUiState(
                    text = extracted.normalizedText,
                    subject = extracted.subject,
                    urls = extracted.urls,
                    sourceLabel = extracted.sourceCategory.name.lowercase(),
                    error = validation.reason,
                    canAnalyze = false,
                )
            }

            is SharedContentValidationResult.Valid -> {
                val content = validation.content
                mutableState.value = ShareUiState(
                    text = content.normalizedText,
                    subject = content.subject,
                    urls = content.urls,
                    sourceLabel = content.sourceCategory.name.lowercase(),
                    canAnalyze = true,
                )
            }
        }
    }

    fun analyze() {
        val current = mutableState.value
        if (!current.canAnalyze || current.isAnalyzing) return
        val fingerprint = SharedContentFingerprint.fingerprint(
            sourceLabel = current.sourceLabel,
            subject = current.subject,
            normalizedText = current.text,
        )
        if (fingerprint == lastSubmittedFingerprint && (current.result != null || current.savedRecordId != null) && current.error == null) return
        lastSubmittedFingerprint = fingerprint
        viewModelScope.launch {
            mutableState.update { it.copy(isAnalyzing = true, error = null, result = null) }
            val backendUrl = BackendUrlPolicy.resolveBaseUrl(
                savedUrl = settingsStore.backendUrl.first(),
                defaultUrl = defaultBackendUrl(),
                allowEmulatorHttp = BuildConfig.DEBUG,
            )
            val now = System.currentTimeMillis()
            val dedupe = AnalyzedMessageRepository.dedupeKey(MessageSource.SHARE, null, current.text)
            val pending = try {
                messageRepository.createPending(
                    source = MessageSource.SHARE,
                    messageText = current.text,
                    sender = null,
                    receivedAtMillis = now,
                    dedupeKey = dedupe,
                )
            } catch (_: GeneralSecurityException) {
                secureStorageFailure()
                return@launch
            } catch (_: IOException) {
                secureStorageFailure()
                return@launch
            } catch (_: SecurityException) {
                secureStorageFailure()
                return@launch
            }
            when (val result = analysisRunner.analyze(current.text, "text", backendUrl, BuildConfig.DEBUG)) {
                is AnalysisExecutionResult.Success -> {
                    if (pending != null) messageRepository.applyResult(pending.id, result, System.currentTimeMillis())
                    mutableState.update {
                        it.copy(
                            isAnalyzing = false,
                            result = result.response,
                            error = null,
                            savedRecordId = pending?.id,
                        )
                    }
                }

                is AnalysisExecutionResult.Failure -> {
                    if (pending != null) messageRepository.applyResult(pending.id, result, System.currentTimeMillis())
                    mutableState.update {
                        it.copy(
                            isAnalyzing = false,
                            result = null,
                            error = result.kind.name,
                            savedRecordId = pending?.id,
                        )
                    }
                }
            }
        }
    }

    fun clear() {
        lastHandledIntentKey = null
        lastSubmittedFingerprint = null
        mutableState.value = ShareUiState()
    }

    private fun secureStorageFailure() {
        mutableState.update {
            it.copy(isAnalyzing = false, error = FailureKind.SECURE_STORAGE_FAILURE.name)
        }
    }
}

class ShareAnalysisViewModelFactory(
    private val analysisRunner: AnalysisRunner,
    private val messageRepository: AnalyzedMessageRepository,
    private val settingsStore: ConnectionSettingsStore,
) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        return ShareAnalysisViewModel(analysisRunner, messageRepository, settingsStore) as T
    }
}

private fun defaultBackendUrl(): String {
    val configuredUrl = BuildConfig.BACKEND_BASE_URL.trim().trimEnd('/')
    if (BackendUrlPolicy.isValid(configuredUrl, allowEmulatorHttp = BuildConfig.DEBUG)) {
        return configuredUrl
    }
    return if (BuildConfig.DEBUG) "http://10.0.2.2:8000" else ""
}
