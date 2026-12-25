package com.agisnet.data.sms

import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.FailureKind
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.connectivity.ConnectivityState
import com.agisnet.data.local.AnalyzedMessageEntity
import com.agisnet.data.offline.OfflineAnalysisEngine
import com.agisnet.data.offline.OfflineAnalysisPolicy
import kotlinx.coroutines.CancellationException

sealed interface SmsProcessingOutcome {
    data object Finished : SmsProcessingOutcome
    data object Retry : SmsProcessingOutcome
}

class SmsAnalysisProcessor(
    private val getRecord: suspend (String) -> AnalyzedMessageEntity?,
    private val protectionEnabled: suspend () -> Boolean,
    private val getBackendUrl: suspend () -> String,
    private val analyze: suspend (String, String) -> AnalysisExecutionResult,
    private val persistResult: suspend (String, AnalysisExecutionResult) -> Unit,
    private val connectivityState: (suspend () -> ConnectivityState)? = null,
    private val offlineEngine: OfflineAnalysisEngine? = null,
    private val persistOfflineResult: (suspend (String, com.agisnet.data.offline.OfflineAnalysisResult) -> Unit)? = null,
) {
    suspend fun process(recordId: String, attempt: Int): SmsProcessingOutcome {
        val record = getRecord(recordId) ?: return SmsProcessingOutcome.Finished
        if (record.source != MessageSource.SMS || record.status != AnalysisStatus.PENDING) {
            return SmsProcessingOutcome.Finished
        }

        if (!protectionEnabled()) {
            persistResult(
                recordId,
                AnalysisExecutionResult.Failure(FailureKind.PROTECTION_DISABLED),
            )
            return SmsProcessingOutcome.Finished
        }

        val connectivity = connectivityState?.invoke() ?: ConnectivityState.UNKNOWN
        if (OfflineAnalysisPolicy.shouldUseOfflineLocalRules(connectivity)) {
            val engine = offlineEngine
            val saveOffline = persistOfflineResult
            if (engine == null || saveOffline == null) {
                persistResult(recordId, AnalysisExecutionResult.Failure(FailureKind.BACKEND_FAILURE))
                return SmsProcessingOutcome.Finished
            }
            val offlineResult = try {
                engine.analyze(record.messageText)
            } catch (error: CancellationException) {
                throw error
            } catch (_: Exception) {
                persistResult(recordId, AnalysisExecutionResult.Failure(FailureKind.BACKEND_FAILURE))
                return SmsProcessingOutcome.Finished
            }
            saveOffline(recordId, offlineResult)
            return SmsProcessingOutcome.Finished
        }

        val result = try {
            analyze(record.messageText, getBackendUrl())
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            AnalysisExecutionResult.Failure(FailureKind.BACKEND_FAILURE)
        }
        if (result is AnalysisExecutionResult.Failure &&
            OfflineAnalysisPolicy.shouldFallbackToLocalRules(result.kind)
        ) {
            val engine = offlineEngine
            val saveOffline = persistOfflineResult
            if (engine != null && saveOffline != null) {
                try {
                    saveOffline(recordId, engine.analyze(record.messageText))
                    return SmsProcessingOutcome.Finished
                } catch (error: CancellationException) {
                    throw error
                } catch (_: Exception) {
                    // Keep the network failure available to the existing bounded retry path.
                }
            }
        }
        if (result is AnalysisExecutionResult.Failure &&
            SmsAnalysisWorkerRetryPolicy.shouldRetry(result, attempt)
        ) {
            return SmsProcessingOutcome.Retry
        }

        persistResult(recordId, result)
        return SmsProcessingOutcome.Finished
    }
}

object SmsAnalysisWorkerRetryPolicy {
    const val MAX_RETRIES = 4

    fun shouldRetry(failure: AnalysisExecutionResult.Failure, attempt: Int): Boolean =
        failure.retryable && attempt < MAX_RETRIES
}
