package com.agisnet.data.sms

import androidx.work.NetworkType
import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.FailureKind
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.local.AnalyzedMessageEntity
import com.agisnet.worker.SmsAnalysisWorker
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class SmsAnalysisProcessorTest {
    @Test
    fun disabledProtectionFailsClosedWithoutCallingBackend() = runBlocking {
        var analyzeCalled = false
        var persisted: AnalysisExecutionResult? = null
        val processor = processor(
            protectionEnabled = false,
            analyze = { _, _ ->
                analyzeCalled = true
                failure(FailureKind.BACKEND_FAILURE)
            },
            persistResult = { _, result -> persisted = result },
        )

        assertEquals(SmsProcessingOutcome.Finished, processor.process("id", attempt = 0))
        assertFalse(analyzeCalled)
        assertEquals(
            FailureKind.PROTECTION_DISABLED,
            (persisted as AnalysisExecutionResult.Failure).kind,
        )
    }

    @Test
    fun retryableFailureRemainsPendingUntilRetryBudgetIsExhausted() = runBlocking {
        var persistCount = 0
        val processor = processor(
            analyze = { _, _ -> failure(FailureKind.NETWORK_FAILURE, retryable = true) },
            persistResult = { _, _ -> persistCount++ },
        )

        assertEquals(SmsProcessingOutcome.Retry, processor.process("id", attempt = 0))
        assertEquals(0, persistCount)
        assertEquals(SmsProcessingOutcome.Finished, processor.process("id", attempt = 4))
        assertEquals(1, persistCount)
    }

    @Test
    fun nonRetryableAuthenticationFailureIsPersistedAsFailure() = runBlocking {
        var persisted: AnalysisExecutionResult? = null
        val processor = processor(
            analyze = { _, _ -> failure(FailureKind.AUTHENTICATION_REJECTED) },
            persistResult = { _, result -> persisted = result },
        )

        assertEquals(SmsProcessingOutcome.Finished, processor.process("id", attempt = 0))
        assertEquals(
            FailureKind.AUTHENTICATION_REJECTED,
            (persisted as AnalysisExecutionResult.Failure).kind,
        )
    }

    @Test
    fun unexpectedWorkerExceptionIsStoredAsUnknownFailure() = runBlocking {
        var persisted: AnalysisExecutionResult? = null
        val processor = processor(
            analyze = { _, _ -> throw IllegalStateException("synthetic worker failure") },
            persistResult = { _, result -> persisted = result },
        )

        assertEquals(SmsProcessingOutcome.Finished, processor.process("id", attempt = 0))
        assertEquals(
            FailureKind.BACKEND_FAILURE,
            (persisted as AnalysisExecutionResult.Failure).kind,
        )
    }

    @Test
    fun workRequestPersistsOnlyRecordIdAndRequiresConnectedNetwork() {
        val request = SmsAnalysisWorker.request("record-id")

        assertEquals(setOf(SmsAnalysisWorker.KEY_RECORD_ID), request.workSpec.input.keyValueMap.keys)
        assertEquals(NetworkType.CONNECTED, request.workSpec.constraints.requiredNetworkType)
    }

    private fun processor(
        protectionEnabled: Boolean = true,
        analyze: suspend (String, String) -> AnalysisExecutionResult =
            { _, _ -> failure(FailureKind.BACKEND_FAILURE) },
        persistResult: suspend (String, AnalysisExecutionResult) -> Unit = { _, _ -> },
    ) = SmsAnalysisProcessor(
        getRecord = { id -> if (id == "id") pendingSms() else null },
        protectionEnabled = { protectionEnabled },
        getBackendUrl = { "https://api.example.test" },
        analyze = analyze,
        persistResult = persistResult,
    )

    private fun pendingSms() = AnalyzedMessageEntity(
        id = "id",
        source = MessageSource.SMS,
        sender = "private-local-sender",
        messageText = "synthetic message",
        receivedAtMillis = 100L,
        analyzedAtMillis = null,
        status = AnalysisStatus.PENDING,
        category = MessageCategory.UNKNOWN,
        riskScore = null,
        confidence = null,
        riskLevel = null,
        summary = null,
        errorKind = null,
        dedupeKey = "dedupe",
    )

    private fun failure(
        kind: FailureKind,
        retryable: Boolean = false,
    ) = AnalysisExecutionResult.Failure(kind = kind, retryable = retryable)
}
