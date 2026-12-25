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
import com.agisnet.data.connectivity.ConnectivitySource
import com.agisnet.data.connectivity.ConnectivityState
import com.agisnet.data.local.AnalyzedMessageRepository
import com.agisnet.data.offline.AnalysisMode
import com.agisnet.data.offline.OfflineAnalysisEngine
import com.agisnet.data.offline.LocalRulesEngine
import com.agisnet.data.offline.OfflineAnalysisPolicy
import com.agisnet.data.settings.BackendUrlPolicy
import com.agisnet.data.settings.ConnectionSettingsStore
import com.agisnet.data.share.ShareAttachmentMetadataResolver
import com.agisnet.data.share.ShareIntentHandler
import com.agisnet.data.share.ShareIntentKey
import com.agisnet.data.share.SharedIntentPayload
import com.agisnet.data.share.SharedContentExtractor
import com.agisnet.data.share.SharedContentFingerprint
import com.agisnet.data.share.SharedContentValidator
import com.agisnet.data.share.SharedContentValidationResult
import com.agisnet.data.share.SharedItemStatus
import java.io.IOException
import java.security.GeneralSecurityException
import kotlinx.coroutines.Job
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.coroutines.CoroutineContext

class ShareAnalysisViewModel(
    private val analysisRunner: AnalysisRunner,
    private val messageRepository: AnalyzedMessageRepository,
    private val settingsStore: ConnectionSettingsStore,
    private val connectivityObserver: ConnectivitySource? = null,
    private val offlineEngine: OfflineAnalysisEngine = LocalRulesEngine(),
    private val offlineDispatcher: CoroutineContext = Dispatchers.Default,
) : ViewModel() {
    private val mutableState = MutableStateFlow(ShareUiState())
    val state = mutableState.asStateFlow()

    private var lastHandledIntentKey: ShareIntentKey? = null
    private var lastSubmittedFingerprint: String? = null
    private var analysisJob: Job? = null

    init {
        val observer = connectivityObserver
        if (observer != null) {
            viewModelScope.launch {
                observer.observe().collect { connectivity ->
                    mutableState.update {
                        it.copy(
                            isOnline = connectivity == ConnectivityState.ONLINE,
                            analysisMode = if (OfflineAnalysisPolicy.shouldUseOfflineLocalRules(connectivity)) {
                                AnalysisMode.OFFLINE_LOCAL_RULES
                            } else {
                                AnalysisMode.ONLINE_CLOUD
                            },
                        )
                    }
                }
            }
        }
    }

    fun handleUnsupportedIntent(reason: String = "Unsupported shared content type. Not supported yet.") {
        analysisJob?.cancel()
        analysisJob = null
        lastHandledIntentKey = null
        lastSubmittedFingerprint = null
        mutableState.value = ShareUiState(
            previewStatus = SharePreviewStatus.UNSUPPORTED,
            previewMessage = reason,
            error = reason,
            canAnalyze = false,
            isOnline = mutableState.value.isOnline,
            analysisMode = mutableState.value.analysisMode,
        )
    }

    fun handleIncomingIntent(
        intent: Intent,
        metadataResolver: ShareAttachmentMetadataResolver? = null,
    ) {
        val payload = if (metadataResolver == null) {
            ShareIntentHandler.payload(intent)
        } else {
            ShareIntentHandler.payload(intent, metadataResolver)
        }
        handleIncomingPayload(payload, intent.component?.flattenToString())
    }

    internal fun handleIncomingPayload(payload: SharedIntentPayload, component: String? = null) {
        val key = ShareIntentHandler.keyForPayload(payload, component)
        if (key == lastHandledIntentKey) return
        analysisJob?.cancel()
        analysisJob = null
        lastHandledIntentKey = key
        lastSubmittedFingerprint = null

        val extracted = SharedContentExtractor.extract(payload)
        val validation = SharedContentValidator.validate(extracted)
        val receivedAtMillis = System.currentTimeMillis()
        val entryPoint = when (payload.action) {
            Intent.ACTION_PROCESS_TEXT -> "text selection"
            Intent.ACTION_SEND_MULTIPLE -> "share (multiple)"
            else -> "share"
        }
        val base = mutableState.value
        when (validation) {
            is SharedContentValidationResult.Invalid -> {
                val status = when {
                    extracted.normalizedText.isBlank() && extracted.items.none { it.status == SharedItemStatus.SUPPORTED } ->
                        SharePreviewStatus.UNSUPPORTED
                    else -> SharePreviewStatus.REJECTED
                }
                mutableState.value = ShareUiState(
                    text = extracted.normalizedText,
                    subject = extracted.subject,
                    urls = extracted.urls,
                    sourceLabel = extracted.sourceCategory.name.lowercase(),
                    sourceApp = payload.packageName,
                    entryPoint = entryPoint,
                    receivedAtMillis = receivedAtMillis,
                    error = validation.reason,
                    canAnalyze = false,
                    previewStatus = status,
                    previewMessage = validation.reason,
                    items = extracted.items,
                    isOnline = base.isOnline,
                    analysisMode = base.analysisMode,
                )
            }

            is SharedContentValidationResult.Valid -> {
                val content = validation.content
                mutableState.value = ShareUiState(
                    text = content.normalizedText,
                    subject = content.subject,
                    urls = content.urls,
                    sourceLabel = content.sourceCategory.name.lowercase(),
                    sourceApp = payload.packageName,
                    entryPoint = entryPoint,
                    receivedAtMillis = receivedAtMillis,
                    canAnalyze = true,
                    previewStatus = SharePreviewStatus.SUPPORTED,
                    previewMessage = "Supported text content is ready for review.",
                    items = content.items,
                    isOnline = base.isOnline,
                    analysisMode = base.analysisMode,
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
            items = current.items,
        )
        if (fingerprint == lastSubmittedFingerprint &&
            (current.result != null || current.offlineSummary != null || current.savedRecordId != null) &&
            current.error == null
        ) return
        lastSubmittedFingerprint = fingerprint
        val requestFingerprint = fingerprint
        val requestText = current.text
        analysisJob?.cancel()
        analysisJob = viewModelScope.launch {
            mutableState.update {
                it.copy(
                    isAnalyzing = true,
                    error = null,
                    result = null,
                    offlineSummary = null,
                    offlineIndicators = emptyList(),
                    offlineCategoryLabel = null,
                )
            }
            val connectivity = connectivityObserver?.connectivityState() ?: ConnectivityState.UNKNOWN
            mutableState.update {
                it.copy(
                    isOnline = connectivity == ConnectivityState.ONLINE,
                    analysisMode = if (OfflineAnalysisPolicy.shouldUseOfflineLocalRules(connectivity)) {
                        AnalysisMode.OFFLINE_LOCAL_RULES
                    } else {
                        AnalysisMode.ONLINE_CLOUD
                    },
                )
            }
            val now = System.currentTimeMillis()
            val dedupe = AnalyzedMessageRepository.dedupeKey(MessageSource.SHARE, null, requestText)

            if (OfflineAnalysisPolicy.shouldUseOfflineLocalRules(connectivity)) {
                val offlineResult = try {
                    withContext(offlineDispatcher) { offlineEngine.analyze(requestText) }
                } catch (_: CancellationException) {
                    return@launch
                } catch (_: Exception) {
                    mutableState.update { it.copy(isAnalyzing = false, error = "LOCAL_ANALYSIS_FAILED") }
                    return@launch
                }

                val activeFingerprint = mutableState.value.let {
                    SharedContentFingerprint.fingerprint(it.sourceLabel, it.subject, it.text, it.items)
                }
                if (activeFingerprint != requestFingerprint) return@launch

                val saved = try {
                    messageRepository.saveOfflineRulesResult(
                        source = MessageSource.SHARE,
                        messageText = requestText,
                        sender = null,
                        receivedAtMillis = now,
                        dedupeKey = dedupe,
                        result = offlineResult,
                        analyzedAtMillis = System.currentTimeMillis(),
                    )
                } catch (_: GeneralSecurityException) {
                    secureStorageFailure(); return@launch
                } catch (_: IOException) {
                    secureStorageFailure(); return@launch
                } catch (_: SecurityException) {
                    secureStorageFailure(); return@launch
                } catch (_: CancellationException) {
                    return@launch
                }
                mutableState.update {
                    it.copy(
                        isAnalyzing = false,
                        result = null,
                        error = null,
                        savedRecordId = saved.id,
                        analysisMode = AnalysisMode.OFFLINE_LOCAL_RULES,
                        offlineSummary = offlineResult.summary,
                        offlineIndicators = offlineResult.indicators,
                        offlineCategoryLabel = offlineResult.category.name,
                    )
                }
                return@launch
            }

            val backendUrl = BackendUrlPolicy.resolveBaseUrl(
                savedUrl = settingsStore.backendUrl.first(),
                defaultUrl = defaultBackendUrl(),
                allowEmulatorHttp = BuildConfig.DEBUG,
            )
            val pending = try {
                messageRepository.createPending(
                    source = MessageSource.SHARE,
                    messageText = requestText,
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
            } catch (_: CancellationException) {
                return@launch
            }
            val result = try {
                analysisRunner.analyze(requestText, "text", backendUrl, BuildConfig.DEBUG)
            } catch (_: CancellationException) {
                return@launch
            }

            // Ignore stale completion if a newer share replaced this one.
            val activeFingerprint = mutableState.value.let {
                SharedContentFingerprint.fingerprint(it.sourceLabel, it.subject, it.text, it.items)
            }
            if (activeFingerprint != requestFingerprint) {
                return@launch
            }

            when (result) {
                is AnalysisExecutionResult.Success -> {
                    if (pending != null) messageRepository.applyResult(pending.id, result, System.currentTimeMillis())
                    mutableState.update {
                        it.copy(
                            isAnalyzing = false,
                            result = result.response,
                            error = null,
                            savedRecordId = pending?.id,
                            analysisMode = AnalysisMode.ONLINE_CLOUD,
                            offlineSummary = null,
                            offlineIndicators = emptyList(),
                            offlineCategoryLabel = null,
                        )
                    }
                }

                is AnalysisExecutionResult.Failure -> {
                    if (OfflineAnalysisPolicy.shouldFallbackToLocalRules(result.kind)) {
                        val offlineResult = try {
                            withContext(offlineDispatcher) { offlineEngine.analyze(requestText) }
                        } catch (_: CancellationException) {
                            return@launch
                        } catch (_: Exception) {
                            if (pending != null) messageRepository.applyResult(pending.id, result, System.currentTimeMillis())
                            mutableState.update {
                                it.copy(isAnalyzing = false, result = null, error = "LOCAL_ANALYSIS_FAILED")
                            }
                            return@launch
                        }
                        val saved = try {
                            messageRepository.saveOfflineRulesResult(
                                source = MessageSource.SHARE,
                                messageText = requestText,
                                sender = null,
                                receivedAtMillis = now,
                                dedupeKey = dedupe,
                                result = offlineResult,
                                analyzedAtMillis = System.currentTimeMillis(),
                            )
                        } catch (_: CancellationException) {
                            return@launch
                        } catch (_: Exception) {
                            mutableState.update {
                                it.copy(isAnalyzing = false, result = null, error = FailureKind.SECURE_STORAGE_FAILURE.name)
                            }
                            return@launch
                        }
                        mutableState.update {
                            it.copy(
                                isAnalyzing = false,
                                result = null,
                                error = null,
                                savedRecordId = saved.id,
                                analysisMode = AnalysisMode.OFFLINE_LOCAL_RULES,
                                offlineSummary = offlineResult.summary,
                                offlineIndicators = offlineResult.indicators,
                                offlineCategoryLabel = offlineResult.category.name,
                            )
                        }
                    } else {
                        if (pending != null) messageRepository.applyResult(pending.id, result, System.currentTimeMillis())
                        mutableState.update {
                            it.copy(
                                isAnalyzing = false,
                                result = null,
                                error = result.kind.name,
                                savedRecordId = pending?.id,
                                analysisMode = AnalysisMode.ONLINE_CLOUD,
                                offlineSummary = null,
                                offlineIndicators = emptyList(),
                                offlineCategoryLabel = null,
                            )
                        }
                    }
                }
            }
        }
    }

    fun clear() {
        analysisJob?.cancel()
        analysisJob = null
        lastHandledIntentKey = null
        lastSubmittedFingerprint = null
        val base = mutableState.value
        mutableState.value = ShareUiState(isOnline = base.isOnline, analysisMode = base.analysisMode)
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
    private val connectivityObserver: ConnectivitySource? = null,
    private val offlineEngine: OfflineAnalysisEngine = LocalRulesEngine(),
    private val offlineDispatcher: CoroutineContext = Dispatchers.Default,
) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        return ShareAnalysisViewModel(
            analysisRunner = analysisRunner,
            messageRepository = messageRepository,
            settingsStore = settingsStore,
            connectivityObserver = connectivityObserver,
            offlineEngine = offlineEngine,
            offlineDispatcher = offlineDispatcher,
        ) as T
    }
}

private fun defaultBackendUrl(): String {
    val configuredUrl = BuildConfig.BACKEND_BASE_URL.trim().trimEnd('/')
    if (BackendUrlPolicy.isValid(configuredUrl, allowEmulatorHttp = BuildConfig.DEBUG)) {
        return configuredUrl
    }
    return if (BuildConfig.DEBUG) "http://10.0.2.2:8000" else ""
}
