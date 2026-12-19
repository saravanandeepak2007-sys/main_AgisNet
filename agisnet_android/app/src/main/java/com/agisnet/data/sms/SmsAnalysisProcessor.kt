package com.agisnet.data.sms

import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.FailureKind
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.local.AnalyzedMessageEntity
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

        val result = try {
            analyze(record.messageText, getBackendUrl())
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            AnalysisExecutionResult.Failure(FailureKind.BACKEND_FAILURE)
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
