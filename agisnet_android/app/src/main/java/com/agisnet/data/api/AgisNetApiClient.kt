package com.agisnet.data.api

import com.agisnet.BuildConfig
import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.android.Android
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.HttpRequestTimeoutException
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.request.header
import io.ktor.client.request.get
import io.ktor.client.request.put
import io.ktor.client.request.delete
import io.ktor.client.request.post
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.contentType
import io.ktor.http.isSuccess
import io.ktor.serialization.kotlinx.json.json
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.IOException
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import kotlin.random.Random
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay

class AgisNetApiClient(engine: HttpClientEngine? = null) : AutoCloseable {
    private val pinnedOrigin = BuildConfig.BACKEND_BASE_URL.takeIf { BuildConfig.STAGING && engine == null }

    private fun checkedOrigin(value: String): String = value.trimEnd('/').also {
        require(pinnedOrigin == null || it == pinnedOrigin) { "Invalid staging backend URL" }
    }

    private val jsonParser = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
        coerceInputValues = true
        encodeDefaults = true
    }

    private val client = if (engine == null) {
        HttpClient(Android) { configureClient() }
    } else {
        HttpClient(engine) { configureClient() }
    }

    suspend fun analyze(
        baseUrl: String,
        token: String,
        request: AnalyzeRequestDto,
    ): AnalysisResponseDto {
        var retries = 0
        while (true) {
            try {
                return performAnalysis(baseUrl, token, request)
            } catch (error: CancellationException) {
                throw error
            } catch (error: BackendApiException) {
                if (!error.retryable || retries >= error.retryLimit) throw error
                delay(retryDelayMillis(retries, error.retryAfterMillis))
                retries++
            } catch (error: HttpRequestTimeoutException) {
                if (retries >= MAX_RETRIES) throw error
                delay(retryDelayMillis(retries, null))
                retries++
            } catch (error: IOException) {
                if (retries >= MAX_RETRIES) throw error
                delay(retryDelayMillis(retries, null))
                retries++
            }
        }
    }

    suspend fun startGmailOAuth(baseUrl: String, token: String): GmailOAuthStartResponseDto =
        gmailRequest(baseUrl, token, HttpMethod.Post, "/v1/email/oauth/start", buildJsonObject { put("consent", true) })

    suspend fun getGmailConnections(baseUrl: String, token: String): GmailConnectionListDto =
        gmailRequest(baseUrl, token, HttpMethod.Get, "/v1/email/connections")

    suspend fun setGmailFullContentConsent(baseUrl: String, token: String, id: String, enabled: Boolean): GmailConnectionDto =
        gmailRequest(baseUrl, token, HttpMethod.Put,
            "/v1/email/connections/${safeConnectionId(id)}/full-content-consent", buildJsonObject { put("enabled", enabled) })

    suspend fun setGmailCloudConsent(baseUrl: String, token: String, id: String, enabled: Boolean): GmailConnectionDto =
        gmailRequest(baseUrl, token, HttpMethod.Put,
            "/v1/email/connections/${safeConnectionId(id)}/cloud-analysis-consent", buildJsonObject { put("enabled", enabled) })

    suspend fun setGmailExternalUrlConsent(baseUrl: String, token: String, id: String, enabled: Boolean): GmailConnectionDto =
        gmailRequest(baseUrl, token, HttpMethod.Put,
            "/v1/email/connections/${safeConnectionId(id)}/external-url-analysis-consent", buildJsonObject { put("enabled", enabled) })

    suspend fun syncGmail(baseUrl: String, token: String, id: String): GmailSyncResponseDto =
        gmailRequest(baseUrl, token, HttpMethod.Post, "/v1/email/connections/${safeConnectionId(id)}/sync")

    suspend fun getGmailMessages(baseUrl: String, token: String, id: String, pageToken: String? = null): GmailMessageListDto =
        gmailRequest(baseUrl, token, HttpMethod.Get,
            "/v1/email/connections/${safeConnectionId(id)}/messages" +
                (pageToken?.let { "?page_token=${java.net.URLEncoder.encode(it, Charsets.UTF_8.name())}" } ?: ""))

    suspend fun analyzeGmailMessage(baseUrl: String, token: String, connectionId: String, messageId: String): GmailMessageDto =
        gmailRequest<GmailMessageDto>(baseUrl, token, HttpMethod.Post,
            "/v1/email/connections/${safeConnectionId(connectionId)}/messages/${safeMessageId(messageId)}/analyze").also {
            if (it.id != messageId || (it.analysisStatus == "completed") != (it.analysisResult != null)) {
                throw InvalidBackendResponseException()
            }
        }

    suspend fun disconnectGmail(baseUrl: String, token: String, id: String): GmailDisconnectResponseDto =
        gmailRequest(baseUrl, token, HttpMethod.Delete, "/v1/email/connections/${safeConnectionId(id)}")

    private suspend inline fun <reified T> gmailRequest(
        baseUrl: String,
        token: String,
        method: HttpMethod,
        path: String,
        body: JsonObject? = null,
    ): T {
        val response = client.request("${checkedOrigin(baseUrl)}$path") {
            this.method = method
            header(HttpHeaders.Authorization, "Bearer $token")
            if (body != null) {
                contentType(ContentType.Application.Json)
                setBody(body)
            }
        }
        if (!response.status.isSuccess()) {
            val code = try {
                jsonParser.decodeFromString<ErrorEnvelopeDto>(response.bodyAsText()).error.code
            } catch (_: SerializationException) {
                null
            }
            throw BackendApiException(response.status.value, code, response.headers["Retry-After"].toRetryAfterMillis())
        }
        validateVersionHeaders(response.headers["X-AgisNet-Api-Version"], response.headers["X-AgisNet-Contract-Version"])
        return try {
            jsonParser.decodeFromString<T>(response.bodyAsText())
        } catch (error: SerializationException) {
            throw InvalidBackendResponseException(error)
        }
    }

    private fun safeConnectionId(id: String): String {
        require(id.matches(Regex("[0-9a-fA-F-]{36}"))) { "Invalid Gmail connection id" }
        return id
    }

    private fun safeMessageId(id: String): String {
        require(id.matches(Regex("[A-Za-z0-9_-]{1,128}"))) { "Invalid Gmail message id" }
        return id
    }

    private suspend fun performAnalysis(
        baseUrl: String,
        token: String,
        request: AnalyzeRequestDto,
    ): AnalysisResponseDto {
        val response = client.post("${checkedOrigin(baseUrl)}/v1/analyze") {
            header(HttpHeaders.Authorization, "Bearer $token")
            contentType(ContentType.Application.Json)
            setBody(request)
        }

        if (!response.status.isSuccess()) {
            val errorCode = try {
                jsonParser.decodeFromString<ErrorEnvelopeDto>(response.bodyAsText()).error.code
            } catch (_: SerializationException) {
                null
            }
            throw BackendApiException(
                statusCode = response.status.value,
                errorCode = errorCode,
                retryAfterMillis = response.headers["Retry-After"].toRetryAfterMillis(),
            )
        }

        validateVersionHeaders(
            apiVersion = response.headers["X-AgisNet-Api-Version"],
            contractVersion = response.headers["X-AgisNet-Contract-Version"],
        )

        val result = try {
            jsonParser.decodeFromString<AnalysisResponseDto>(response.bodyAsText())
        } catch (error: SerializationException) {
            throw InvalidBackendResponseException(error)
        }

        if (result.contractVersion.substringBefore('.') != SUPPORTED_CONTRACT_MAJOR) {
            throw BackendContractException("Unsupported response contract version")
        }
        if (result.riskScore !in 0..100 || !result.confidence.isFinite() || result.confidence !in 0.0..1.0) {
            throw InvalidBackendResponseException()
        }
        return result
    }

    override fun close() {
        client.close()
    }

    private fun validateVersionHeaders(apiVersion: String?, contractVersion: String?) {
        if (apiVersion != SUPPORTED_API_MAJOR ||
            contractVersion?.substringBefore('.') != SUPPORTED_CONTRACT_MAJOR
        ) {
            throw BackendContractException("Missing or unsupported backend version headers")
        }
    }

    private fun retryDelayMillis(retry: Int, retryAfterMillis: Long?): Long {
        if (retryAfterMillis != null) return retryAfterMillis
        val upperBound = (1_000L shl retry).coerceAtMost(MAX_RETRY_DELAY_MILLIS)
        val lowerBound = (upperBound / 2).coerceAtLeast(1)
        return Random.nextLong(lowerBound, upperBound + 1)
    }

    private fun String?.toRetryAfterMillis(): Long? {
        if (this == null) return null
        toLongOrNull()?.let { seconds ->
            if (seconds >= 0) {
                return seconds.coerceAtMost(MAX_RETRY_DELAY_MILLIS / 1_000) * 1_000
            }
        }
        val retryAt = try {
            ZonedDateTime.parse(this, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli()
        } catch (_: DateTimeParseException) {
            return null
        }
        return (retryAt - System.currentTimeMillis()).coerceIn(0, MAX_RETRY_DELAY_MILLIS)
    }

    private fun io.ktor.client.HttpClientConfig<*>.configureClient() {
        expectSuccess = false
        followRedirects = false
        install(ContentNegotiation) {
            json(jsonParser)
        }
        install(HttpTimeout) {
            connectTimeoutMillis = 5_000
            socketTimeoutMillis = 15_000
            requestTimeoutMillis = 15_000
        }
    }

    companion object {
        private const val SUPPORTED_API_MAJOR = "1"
        private const val SUPPORTED_CONTRACT_MAJOR = "1"
        private const val MAX_RETRIES = 2
        private const val MAX_RETRY_DELAY_MILLIS = 30_000L
    }
}

class BackendApiException(
    val statusCode: Int,
    val errorCode: String?,
    val retryAfterMillis: Long?,
) : Exception("Backend rejected the analysis request") {
    val retryable: Boolean
        get() = statusCode == 429 || statusCode == 502 ||
            (statusCode == 503 && errorCode in setOf("busy", "auth_not_configured")) ||
            (statusCode == 500 && errorCode == "internal_error")
    val retryLimit: Int
        get() = if (statusCode == 500 && errorCode == "internal_error") 1 else 2
}

class BackendContractException(message: String) : Exception(message)

class InvalidBackendResponseException(cause: Throwable? = null) :
    Exception("Backend returned an invalid analysis response", cause)
