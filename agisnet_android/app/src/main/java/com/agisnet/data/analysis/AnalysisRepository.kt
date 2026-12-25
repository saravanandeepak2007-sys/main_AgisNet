package com.agisnet.data.analysis

import com.agisnet.data.api.AgisNetApiClient
import com.agisnet.data.api.AnalyzeRequestDto
import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.api.BackendApiException
import com.agisnet.data.api.BackendContractException
import com.agisnet.data.api.InvalidBackendResponseException
import com.agisnet.data.security.InstallTokenStore
import com.agisnet.data.settings.BackendUrlPolicy
import io.ktor.client.plugins.HttpRequestTimeoutException
import java.io.IOException
import java.security.GeneralSecurityException

sealed interface AnalysisExecutionResult {
    data class Success(val response: AnalysisResponseDto, val mapping: AnalysisMapping) : AnalysisExecutionResult

    data class Failure(
        val kind: FailureKind,
        val statusCode: Int? = null,
        val errorCode: String? = null,
        val retryable: Boolean = false,
    ) : AnalysisExecutionResult
}

enum class FailureKind {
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
    PROTECTION_DISABLED,
}

interface AnalysisRunner {
    suspend fun analyze(
        message: String,
        kind: String,
        backendUrl: String,
        allowEmulatorHttp: Boolean,
    ): AnalysisExecutionResult
}

class AnalysisRepository(
    private val apiClient: AgisNetApiClient,
    private val tokenStore: InstallTokenStore,
) : AnalysisRunner {
    override suspend fun analyze(
        message: String,
        kind: String,
        backendUrl: String,
        allowEmulatorHttp: Boolean,
    ): AnalysisExecutionResult {
        val normalizedUrl = BackendUrlPolicy.resolveBaseUrl(backendUrl, backendUrl, allowEmulatorHttp)
        if (normalizedUrl.isBlank() || !BackendUrlPolicy.isValid(normalizedUrl, allowEmulatorHttp)) {
            return AnalysisExecutionResult.Failure(FailureKind.CONFIGURATION_REQUIRED)
        }
        val text = InputValidator.normalize(message)
        val validationError = InputValidator.validate(text)
        if (validationError != null) {
            val tooLong = text.length > InputValidator.MAX_MESSAGE_CHARS
            return AnalysisExecutionResult.Failure(
                if (tooLong) FailureKind.MESSAGE_TOO_LONG else FailureKind.INVALID_REQUEST,
            )
        }

        val token = try {
            tokenStore.readToken()
        } catch (_: GeneralSecurityException) {
            return AnalysisExecutionResult.Failure(FailureKind.SECURE_STORAGE_FAILURE)
        } catch (_: IOException) {
            return AnalysisExecutionResult.Failure(FailureKind.SECURE_STORAGE_FAILURE)
        } catch (_: SecurityException) {
            return AnalysisExecutionResult.Failure(FailureKind.SECURE_STORAGE_FAILURE)
        }

        if (token.isNullOrBlank()) {
            return AnalysisExecutionResult.Failure(FailureKind.CONFIGURATION_REQUIRED)
        }

        return try {
            val response = apiClient.analyze(
                baseUrl = normalizedUrl,
                token = token,
                request = AnalyzeRequestDto(text = text, kind = kind),
            )
            AnalysisExecutionResult.Success(response, AnalysisResultMapper.map(response))
        } catch (error: BackendApiException) {
            error.toFailure()
        } catch (_: BackendContractException) {
            AnalysisExecutionResult.Failure(FailureKind.CONTRACT_MISMATCH)
        } catch (_: InvalidBackendResponseException) {
            AnalysisExecutionResult.Failure(FailureKind.INVALID_RESPONSE)
        } catch (_: HttpRequestTimeoutException) {
            AnalysisExecutionResult.Failure(FailureKind.NETWORK_FAILURE, retryable = true)
        } catch (_: IOException) {
            AnalysisExecutionResult.Failure(FailureKind.NETWORK_FAILURE, retryable = true)
        }
    }

    private fun BackendApiException.toFailure(): AnalysisExecutionResult.Failure {
        val kind = when {
            statusCode == 401 -> FailureKind.AUTHENTICATION_REJECTED
            statusCode == 429 -> FailureKind.RATE_LIMITED
            statusCode == 413 -> FailureKind.MESSAGE_TOO_LONG
            statusCode == 400 || statusCode == 422 -> FailureKind.INVALID_REQUEST
            statusCode == 503 -> FailureKind.SERVER_UNAVAILABLE
            errorCode == "internal_error" -> FailureKind.SERVER_UNAVAILABLE
            else -> FailureKind.BACKEND_FAILURE
        }
        return AnalysisExecutionResult.Failure(
            kind = kind,
            statusCode = statusCode,
            errorCode = errorCode,
            retryable = retryable,
        )
    }
}
