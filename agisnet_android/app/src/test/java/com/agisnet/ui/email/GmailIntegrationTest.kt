package com.agisnet.ui.email

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.emptyPreferences
import com.agisnet.data.api.AgisNetApiClient
import com.agisnet.data.api.BackendApiException
import com.agisnet.data.api.GmailConnectionDto
import com.agisnet.data.api.GmailAnalysisResultParser
import com.agisnet.data.api.GmailMessageDto
import com.agisnet.data.api.GmailRiskClassification
import com.agisnet.data.connectivity.ConnectivitySource
import com.agisnet.data.connectivity.ConnectivityState
import com.agisnet.data.email.GmailConnectionRepository
import com.agisnet.data.email.GmailConnectionDataSource
import com.agisnet.data.security.InstallTokenStore
import com.agisnet.data.settings.ConnectionSettingsStore
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpRequestData
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import java.io.IOException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class GmailIntegrationTest {
    @Test
    fun analysisResultParserMapsBackendRiskLevelsWithoutCallingLowRiskSafe() {
        fun classify(level: String) = GmailRiskClassification.fromApi(
            GmailAnalysisResultParser.parse(
                Json.parseToJsonElement("""{"risk_level":"$level","risk_score":35,"summary":"Synthetic result"}"""),
            )?.riskLevel,
        )

        assertEquals(GmailRiskClassification.LOW, classify("low"))
        assertEquals("Low risk", classify("low").label)
        assertEquals(GmailRiskClassification.SUSPICIOUS, classify("medium"))
        assertEquals(GmailRiskClassification.HIGH, classify("high"))
        // Current backend contract does not emit critical; keep an unknown future value cautious.
        assertEquals(GmailRiskClassification.UNKNOWN, classify("critical"))
    }

    @Test
    fun analysisResultParserHandlesUnknownFieldsOptionalFieldsAndMalformedValues() {
        val result = GmailAnalysisResultParser.parse(
            Json.parseToJsonElement("""{"risk_level":"high","future_field":{"value":1},"reasons":[{"title":"Synthetic reason","message":"Check the sender","future_reason_field":true}]}"""),
        )
        assertEquals("high", result?.riskLevel)
        assertEquals("Synthetic reason", result?.reasons?.single()?.title)
        assertNull(result?.riskScore)
        assertNull(GmailAnalysisResultParser.parse(Json.parseToJsonElement("""{"risk_score":"not-a-number"}""")))
        assertNull(GmailAnalysisResultParser.parse(Json.parseToJsonElement("null")))
    }

    @Test
    fun repositoryRejectsMissingInstallTokenBeforeMakingARequest() = runTest {
        var requests = 0
        val repository = repository(MockEngine {
            requests++
            respond("{}", HttpStatusCode.OK, responseHeaders())
        }, token = null)

        val error = assertThrows(IllegalArgumentException::class.java) {
            kotlinx.coroutines.runBlocking { repository.connections() }
        }
        assertTrue(error.message.orEmpty().contains("install token"))
        assertEquals(0, requests)
    }

    @Test
    fun repositorySurfacesBackendAuthenticationAndApiErrors() = runTest {
        val unauthorized = repository(MockEngine {
            respond("""{"error":{"code":"unauthorized"}}""", HttpStatusCode.Unauthorized, responseHeaders())
        })
        val serverError = repository(MockEngine {
            respond("""{"error":{"code":"gmail_unavailable"}}""", HttpStatusCode.BadGateway, responseHeaders())
        })
        val authError = assertThrows(BackendApiException::class.java) {
            kotlinx.coroutines.runBlocking { unauthorized.connections() }
        }
        assertEquals(401, authError.statusCode)
        assertEquals("unauthorized", authError.errorCode)

        val apiError = assertThrows(BackendApiException::class.java) {
            kotlinx.coroutines.runBlocking { serverError.connections() }
        }
        assertEquals(502, apiError.statusCode)
        assertEquals("gmail_unavailable", apiError.errorCode)
    }

    @Test
    fun repositoryPropagatesNetworkFailureWithoutInventingAnEmailResult() = runTest {
        val repository = repository(MockEngine { throw IOException("synthetic network failure") })

        val error = assertThrows(IOException::class.java) {
            kotlinx.coroutines.runBlocking { repository.messages(CONNECTION_ID) }
        }
        assertEquals("synthetic network failure", error.message)
    }

    @Test
    fun viewModelExposesLoadingThenSuccessfulConnectionsAndMessages() = runTest {
        val response = CompletableDeferred<Unit>()
        val repository = FakeGmailDataSource(connectionGate = response)
        repository.connectionResponses.addLast(listOf(connectionDto()))
        repository.messageResponse = listOf(messageDto())
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            assertTrue(viewModel.state.value.loading)
            viewModel.refresh()
            viewModel.connect()
            runCurrent()
            assertEquals(1, repository.connectionCalls)
            assertEquals(0, repository.oauthCalls)

            response.complete(Unit)
            advanceUntilIdle()
            assertFalse(viewModel.state.value.toString(), viewModel.state.value.loading)
            assertEquals(CONNECTION_ID, viewModel.state.value.connections.single().id)
            assertEquals("message-1", viewModel.state.value.messagesByConnection[CONNECTION_ID]?.single()?.id)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelShowsEmptyAndErrorStates() = runTest {
        val emptyRepository = FakeGmailDataSource()
        val errorRepository = FakeGmailDataSource().apply {
            connectionFailure = BackendApiException(401, "unauthorized", null)
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val emptyViewModel = viewModel(emptyRepository)
            runCurrent()
            advanceUntilIdle()
            assertFalse(emptyViewModel.state.value.toString(), emptyViewModel.state.value.loading)
            assertTrue(emptyViewModel.state.value.connections.isEmpty())
            assertNull(emptyViewModel.state.value.error)

            val errorViewModel = viewModel(errorRepository)
            runCurrent()
            advanceUntilIdle()
            assertFalse(errorViewModel.state.value.loading)
            assertTrue(errorViewModel.state.value.error.orEmpty().contains("authorization expired"))
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun disconnectReportsSuccessAndRefreshesToEmptyConnectionState() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionResponses.addLast(listOf(connectionDto()))
            connectionResponses.addLast(emptyList())
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()
            assertEquals(1, viewModel.state.value.connections.size)

            viewModel.disconnect(CONNECTION_ID)
            advanceUntilIdle()
            assertTrue(viewModel.state.value.connections.isEmpty())
            assertEquals("Gmail disconnected and local email records deleted.", viewModel.state.value.message)
            assertEquals(2, repository.connectionCalls)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun disconnectReportsPendingRemoteRevocation() = runTest {
        val repository = FakeGmailDataSource(disconnectResult = "revocation_pending").apply {
            connectionResponses.addLast(listOf(connectionDto()))
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()
            viewModel.disconnect(CONNECTION_ID)
            advanceUntilIdle()
            assertEquals("Disconnected locally; Google token revocation will need another attempt.", viewModel.state.value.message)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun accessConsentAndCloudAnalysisConsentUseSeparateRequests() = runTest {
        val requests = mutableListOf<HttpRequestData>()
        val repository = repository(MockEngine { request ->
            requests += request
            when (request.url.encodedPath) {
                "/v1/email/oauth/start" -> respond(
                    """{"authorization_url":"https://accounts.google.com/o/oauth2/v2/auth?state=synthetic"}""",
                    HttpStatusCode.OK, responseHeaders(),
                )
                "/v1/email/connections/$CONNECTION_ID/cloud-analysis-consent" -> respond(
                    connection(cloudConsent = true), HttpStatusCode.OK, responseHeaders(),
                )
                else -> error("Unexpected synthetic path: ${request.url.encodedPath}")
            }
        })
        assertTrue(repository.startOAuth().startsWith("https://accounts.google.com/"))
        assertTrue(repository.consent(CONNECTION_ID, true).cloudAnalysisConsent)
        assertEquals(listOf("/v1/email/oauth/start", "/v1/email/connections/$CONNECTION_ID/cloud-analysis-consent"),
            requests.map { it.url.encodedPath })
        assertEquals("true", Json.parseToJsonElement((requests[0].body as io.ktor.http.content.TextContent).text)
            .jsonObject.getValue("consent").jsonPrimitive.content)
        assertEquals("true", Json.parseToJsonElement((requests[1].body as io.ktor.http.content.TextContent).text)
            .jsonObject.getValue("enabled").jsonPrimitive.content)
        assertTrue(requests.all { it.headers[HttpHeaders.Authorization] == "Bearer synthetic-install-token" })
    }

    @Test
    fun unconsentedConnectionReadsOnlyMetadataEndpointAndDoesNotSubmitAnalysisContent() = runTest {
        val paths = mutableListOf<String>()
        val repository = repository(MockEngine { request ->
            paths += request.url.encodedPath
            when (request.url.encodedPath) {
                "/v1/email/connections" -> respond(connectionList(), HttpStatusCode.OK, responseHeaders())
                "/v1/email/connections/$CONNECTION_ID/messages" -> respond(messageList(), HttpStatusCode.OK, responseHeaders())
                else -> error("Unexpected synthetic path: ${request.url.encodedPath}")
            }
        })

        assertFalse(repository.connections().single().cloudAnalysisConsent)
        assertEquals("message-1", repository.messages(CONNECTION_ID).single().id)
        assertEquals(listOf("/v1/email/connections", "/v1/email/connections/$CONNECTION_ID/messages"), paths)
        assertTrue(paths.none { it == "/v1/analyze" })
    }

    @Test
    fun mockedOAuthBrowserReturnCanRefreshConnectionsButDoesNotTestGoogleTokenExchange() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionResponses.addLast(emptyList())
            connectionResponses.addLast(listOf(connectionDto()))
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()
            viewModel.connect()
            advanceUntilIdle()
            val authUrl = viewModel.state.value.authorizationUrl
            assertNotNull(viewModel.state.value.toString(), authUrl)
            assertTrue(authUrl.orEmpty().startsWith("https://accounts.google.com/"))

            // Mirrors the route's browser launch/ON_RESUME path with synthetic backend responses.
            viewModel.authorizationLaunched()
            viewModel.refresh()
            advanceUntilIdle()
            assertNull(viewModel.state.value.authorizationUrl)
            assertEquals(CONNECTION_ID, viewModel.state.value.connections.single().id)
        } finally {
            Dispatchers.resetMain()
        }
    }

    private fun repository(engine: MockEngine, token: String? = "synthetic-install-token"): GmailConnectionRepository =
        GmailConnectionRepository(
            AgisNetApiClient(engine),
            object : InstallTokenStore {
                override fun hasToken() = token != null
                override fun readToken() = token
                override fun saveToken(token: String) = Unit
                override fun clearToken() = Unit
            },
            ConnectionSettingsStore(InMemoryPreferencesDataStore()),
        )

    private fun viewModel(repository: GmailConnectionDataSource): GmailProtectionViewModel = GmailProtectionViewModel(
        repository,
        object : ConnectivitySource {
            override fun observe(): Flow<ConnectivityState> = flowOf(ConnectivityState.ONLINE)
            override fun connectivityState() = ConnectivityState.ONLINE
        },
    )

    private class FakeGmailDataSource(
        private val disconnectResult: String = "disconnected",
        private val connectionGate: CompletableDeferred<Unit>? = null,
    ) : GmailConnectionDataSource {
        val connectionResponses = ArrayDeque<List<GmailConnectionDto>>()
        var connectionFailure: Exception? = null
        var connectionCalls = 0
        var oauthCalls = 0
        var messageResponse: List<GmailMessageDto> = emptyList()

        override suspend fun startOAuth(): String {
            oauthCalls++
            return "https://accounts.google.com/o/oauth2/v2/auth?state=synthetic"
        }

        override suspend fun connections(): List<GmailConnectionDto> {
            connectionCalls++
            connectionGate?.await()
            connectionFailure?.let { throw it }
            return connectionResponses.removeFirstOrNull() ?: emptyList()
        }

        override suspend fun consent(connectionId: String, enabled: Boolean): GmailConnectionDto =
            GmailConnectionDto(
                id = CONNECTION_ID,
                accountEmail = "synthetic@example.test",
                status = "connected",
                syncStatus = "metadata_only",
                cloudAnalysisConsent = enabled,
            )

        override suspend fun sync(connectionId: String) = Unit

        override suspend fun messages(connectionId: String): List<GmailMessageDto> = messageResponse

        override suspend fun disconnect(connectionId: String): String = disconnectResult
    }

    private fun connectionDto(cloudConsent: Boolean = false) = GmailConnectionDto(
        id = CONNECTION_ID,
        accountEmail = "synthetic@example.test",
        status = "connected",
        syncStatus = "metadata_only",
        cloudAnalysisConsent = cloudConsent,
    )

    private fun messageDto() = GmailMessageDto(
        id = "message-1",
        sender = "synthetic sender",
        subject = "synthetic subject",
        completeness = "metadata_only",
        analysisStatus = "not_requested",
    )

    private class InMemoryPreferencesDataStore : DataStore<Preferences> {
        private val preferences = MutableStateFlow(emptyPreferences())
        override val data: Flow<Preferences> = preferences
        override suspend fun updateData(transform: suspend (Preferences) -> Preferences): Preferences {
            val updated = transform(preferences.value)
            preferences.value = updated
            return updated
        }
    }

    private fun responseHeaders() = headersOf(
        HttpHeaders.ContentType to listOf("application/json"),
        "X-AgisNet-Api-Version" to listOf("1"),
        "X-AgisNet-Contract-Version" to listOf("1.0"),
    )

    private fun connection(cloudConsent: Boolean = false) =
        """{"id":"$CONNECTION_ID","account_email":"synthetic@example.test","status":"connected","sync_status":"metadata_only","cloud_analysis_consent":$cloudConsent}"""

    private fun connectionList() = """{"connections":[${connection()}]}"""

    private fun messageList() = """{"messages":[{"id":"message-1","sender":"synthetic sender","subject":"synthetic subject","completeness":"metadata_only","analysis_status":"not_requested"}]}"""

    private companion object {
        const val CONNECTION_ID = "11111111-1111-1111-1111-111111111111"
    }
}
