package com.agisnet.data.sms

import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.AnalysisStatus
import com.agisnet.data.analysis.FailureKind
import com.agisnet.data.analysis.MessageCategory
import com.agisnet.data.analysis.MessageSource
import com.agisnet.data.connectivity.ConnectivityState
import com.agisnet.data.local.AnalyzedMessageEntity
import com.agisnet.data.offline.OfflineAnalysisEngine
import com.agisnet.data.offline.OfflineAnalysisResult
import com.agisnet.data.offline.OfflineIndicator
import com.agisnet.worker.SmsAnalysisWorker
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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
    fun workRequestPersistsOnlyRecordIdAndHasNoNetworkConstraint() {
        val request = SmsAnalysisWorker.request("record-id")

        assertEquals(setOf(SmsAnalysisWorker.KEY_RECORD_ID), request.workSpec.input.keyValueMap.keys)
        // Offline SMS local analysis must be able to run without waiting for internet.
        assertEquals(
            androidx.work.NetworkType.NOT_REQUIRED,
            request.workSpec.constraints.requiredNetworkType,
        )
    }

    @Test
    fun confirmedOfflineUsesLocalRulesAndDoesNotCallBackend() = runBlocking {
        var analyzeCalled = false
        var backendPersisted: AnalysisExecutionResult? = null
        var offlinePersisted: OfflineAnalysisResult? = null
        val processor = SmsAnalysisProcessor(
            getRecord = { id -> if (id == "id") pendingSms() else null },
            protectionEnabled = { true },
            getBackendUrl = { "https://api.example.test" },
            analyze = { _, _ ->
                analyzeCalled = true
                failure(FailureKind.BACKEND_FAILURE)
            },
            persistResult = { _, result -> backendPersisted = result },
            connectivityState = { ConnectivityState.OFFLINE },
            offlineEngine = OfflineAnalysisEngine {
                OfflineAnalysisResult(
                    category = MessageCategory.SUSPICIOUS,
                    summary = "Suspicious indicators were found by local rules.",
                    indicators = listOf(OfflineIndicator("otp", "OTP request", "Requests OTP")),
                )
            },
            persistOfflineResult = { _, result -> offlinePersisted = result },
        )

        assertEquals(SmsProcessingOutcome.Finished, processor.process("id", attempt = 0))
        assertFalse("backend must not be called when confirmed offline", analyzeCalled)
        assertNull(backendPersisted)
        assertEquals(MessageCategory.SUSPICIOUS, offlinePersisted?.category)
    }

    @Test
    fun networkFailureFallsBackToLocalRulesWhenConnectivityWasUnknown() = runBlocking {
        var analyzeCalled = false
        var offlineCalled = false
        val processor = SmsAnalysisProcessor(
            getRecord = { id -> if (id == "id") pendingSms() else null },
            protectionEnabled = { true },
            getBackendUrl = { "https://api.example.test" },
            analyze = { _, _ ->
                analyzeCalled = true
                failure(FailureKind.NETWORK_FAILURE, retryable = false)
            },
            persistResult = { _, _ -> },
            connectivityState = { ConnectivityState.UNKNOWN },
            offlineEngine = OfflineAnalysisEngine {
                offlineCalled = true
                OfflineAnalysisResult(category = MessageCategory.NORMAL, summary = "NO SUSPICIOUS INDICATORS FOUND")
            },
            persistOfflineResult = { _, _ -> offlineCalled = true },
        )

        assertEquals(SmsProcessingOutcome.Finished, processor.process("id", attempt = 0))
        assertTrue(analyzeCalled)
        assertTrue("network failure should be analyzed locally", offlineCalled)
    }

    @Test
    fun confirmedOnlinePreservesCloudPath() = runBlocking {
        var analyzeCalled = false
        var offlineCalled = false
        val processor = SmsAnalysisProcessor(
            getRecord = { id -> if (id == "id") pendingSms() else null },
            protectionEnabled = { true },
            getBackendUrl = { "https://api.example.test" },
            analyze = { _, _ ->
                analyzeCalled = true
                AnalysisExecutionResult.Success(
                    response = com.agisnet.data.api.AnalysisResponseDto(
                        contractVersion = "1.0",
                        riskScore = 5,
                        riskLevel = "low",
                        confidence = 0.9,
                        confidenceLevel = "high",
                        coverage = kotlinx.serialization.json.buildJsonObject { },
                        summary = "No threat found by checks that ran.",
                    ),
                    mapping = com.agisnet.data.analysis.AnalysisMapping(
                        category = MessageCategory.NORMAL,
                        riskScore = 5,
                        confidence = 0.9,
                        riskLevel = "low",
                        summary = "No threat found by checks that ran.",
                    ),
                )
            },
            persistResult = { _, _ -> },
            connectivityState = { ConnectivityState.ONLINE },
            offlineEngine = OfflineAnalysisEngine {
                offlineCalled = true
                OfflineAnalysisResult(category = MessageCategory.NORMAL, summary = "x")
            },
            persistOfflineResult = { _, _ -> offlineCalled = true },
        )

        assertEquals(SmsProcessingOutcome.Finished, processor.process("id", attempt = 0))
        assertTrue(analyzeCalled)
        assertFalse(offlineCalled)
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
