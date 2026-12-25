package com.agisnet.worker

import androidx.work.NetworkType
import com.agisnet.data.analysis.AnalysisExecutionResult
import com.agisnet.data.analysis.FailureKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SmsAnalysisWorkerTest {
    @Test
    fun workRequestContainsOnlyTheLocalRecordIdAndHasNoNetworkConstraint() {
        val request = SmsAnalysisWorker.request("local-record-id")

        assertEquals(
            setOf(SmsAnalysisWorker.KEY_RECORD_ID),
            request.workSpec.input.keyValueMap.keys,
        )
        assertEquals(
            "local-record-id",
            request.workSpec.input.getString(SmsAnalysisWorker.KEY_RECORD_ID),
        )
        // Confirmed-offline local SMS analysis must be able to run without waiting for internet.
        assertEquals(NetworkType.NOT_REQUIRED, request.workSpec.constraints.requiredNetworkType)
    }

    @Test
    fun retryPolicyRetriesOnlyRetryableFailuresWithinTheAttemptLimit() {
        val networkFailure = AnalysisExecutionResult.Failure(
            FailureKind.NETWORK_FAILURE,
            retryable = true,
        )
        val authenticationFailure = AnalysisExecutionResult.Failure(
            FailureKind.AUTHENTICATION_REJECTED,
            retryable = false,
        )

        assertTrue(SmsAnalysisWorker.shouldRetry(networkFailure, attempt = 0))
        assertTrue(SmsAnalysisWorker.shouldRetry(networkFailure, attempt = 3))
        assertFalse(SmsAnalysisWorker.shouldRetry(networkFailure, attempt = 4))
        assertFalse(SmsAnalysisWorker.shouldRetry(authenticationFailure, attempt = 0))
    }
}
