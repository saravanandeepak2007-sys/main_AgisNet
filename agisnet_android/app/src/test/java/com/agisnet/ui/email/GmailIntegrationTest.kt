package com.agisnet.ui.email

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.emptyPreferences
import com.agisnet.data.api.AgisNetApiClient
import com.agisnet.data.api.BackendApiException
import com.agisnet.data.api.GmailConnectionDto
import com.agisnet.data.api.GmailAnalysisResultParser
import com.agisnet.data.api.GmailMessageDto
import com.agisnet.data.api.GmailMessageListDto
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

@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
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
    fun viewModelLoadsTheNextGmailMessagePageWithoutReplacingExistingMessages() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionResponses.addLast(listOf(connectionDto(fullConsent = true)))
            messagePages.addLast(GmailMessageListDto(listOf(messageDto().copy(id = "message-1")), "synthetic-cursor"))
            messagePages.addLast(GmailMessageListDto(listOf(messageDto().copy(id = "message-2")), null))
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()
            assertEquals("synthetic-cursor", viewModel.state.value.nextMessagePageByConnection[CONNECTION_ID])
            viewModel.loadMoreMessages(CONNECTION_ID)
            advanceUntilIdle()
            assertEquals(listOf("message-1", "message-2"),
                viewModel.state.value.messagesByConnection[CONNECTION_ID]?.map { it.id })
            assertFalse(viewModel.state.value.nextMessagePageByConnection.containsKey(CONNECTION_ID))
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
    fun viewModelExplainsMissingGmailBackendRoute() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionFailure = BackendApiException(404, "not_found", null)
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()

            assertTrue(viewModel.state.value.error.orEmpty().contains("does not provide the Gmail API route"))
            assertTrue(viewModel.state.value.error.orEmpty().contains("backend may need an update"))
            assertFalse(viewModel.state.value.error.orEmpty().contains("synthetic"))
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelExplainsExplicitGmailConfigurationFailure() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionFailure = BackendApiException(503, "gmail_not_configured", null)
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()

            assertTrue(viewModel.state.value.error.orEmpty().contains("Gmail is not enabled"))
            assertTrue(viewModel.state.value.error.orEmpty().contains("configure PostgreSQL, Google OAuth, and Pub/Sub"))
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelExplainsGoogleAuthorizationAndReadScopeFailures() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionFailure = BackendApiException(403, "gmail_read_scope_not_granted", null)
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()

            assertTrue(viewModel.state.value.error.orEmpty().contains("requested read-only Gmail permission"))
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelExplainsBackendAuthorizationConfigurationFailure() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionFailure = BackendApiException(503, "auth_not_configured", null)
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()

            assertTrue(viewModel.state.value.error.orEmpty().contains("backend authorization is not configured"))
            assertTrue(viewModel.state.value.error.orEmpty().contains("operator"))
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelReportsGmailSyncFailureWithoutClaimingSuccess() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionResponses.addLast(listOf(connectionDto()))
            syncFailure = BackendApiException(503, "email_sync_failed", null)
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()
            viewModel.sync(CONNECTION_ID)
            advanceUntilIdle()

            assertFalse(viewModel.state.value.loading)
            assertTrue(viewModel.state.value.error.orEmpty().contains("did not complete Gmail synchronization"))
            assertNull(viewModel.state.value.message)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelExplainsOperatorBodyAnalysisGateWithoutShowingAResult() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionResponses.addLast(listOf(connectionDto(fullConsent = true)))
            messageResponse = listOf(messageDto())
            analysisFailure = BackendApiException(503, "gmail_body_analysis_disabled", null)
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()
            viewModel.analyzeMessage(CONNECTION_ID, "message-1")
            advanceUntilIdle()

            assertTrue(viewModel.state.value.error.orEmpty().contains("disabled by the AgisNet operator"))
            assertNull(viewModel.state.value.messagesByConnection[CONNECTION_ID]?.single()?.analysisResult)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelKeepsUnknownConnectivityDistinctFromOffline() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(
                FakeGmailDataSource(),
                connectivityValues = flowOf(ConnectivityState.UNKNOWN),
                currentConnectivity = ConnectivityState.UNKNOWN,
            )
            runCurrent()
            advanceUntilIdle()

            assertFalse(viewModel.state.value.online)
            assertFalse(viewModel.state.value.connectivityKnown)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun repositoryRejectsConflictingConsentAndPartialVerdicts() = runTest {
        fun source(json: String) = repository(MockEngine { respond(json, HttpStatusCode.OK, responseHeaders()) })
        val invalid = com.agisnet.data.api.InvalidBackendResponseException::class.java
        val account = source("""{"connections":[${connection(cloudConsent = true)}]}""")
        assertTrue(invalid.isInstance(runCatching { account.connections() }.exceptionOrNull()))
        val duplicate = source("""{"connections":[${connection()},${connection()}]}""")
        assertTrue(invalid.isInstance(runCatching { duplicate.connections() }.exceptionOrNull()))
        val sync = source("""{"processed":2,"metadata_only":1}""")
        assertTrue(invalid.isInstance(runCatching { sync.sync(CONNECTION_ID) }.exceptionOrNull()))
        val partial = """{"id":"message-1","completeness":"metadata_only","analysis_status":"completed","analysis_result":{"risk_level":"low"}}"""
        assertTrue(invalid.isInstance(runCatching { source(partial).analyzeMessage(CONNECTION_ID, "message-1") }.exceptionOrNull()))
        val page = source("""{"messages":[$partial]}""")
        assertTrue(invalid.isInstance(runCatching { page.messages(CONNECTION_ID) }.exceptionOrNull()))
    }

    @Test
    fun oauthRejectsOtherGooglePathsAndPorts() = runTest {
        for (path in listOf("/unrelated", ":9443/o/oauth2/v2/auth", "/o/oauth2/v2/auth?state=x#invalid")) {
            val source = repository(MockEngine {
                respond("""{"authorization_url":"https://accounts.google.com$path"}""", HttpStatusCode.OK, responseHeaders())
            })
            assertTrue(runCatching { source.startOAuth() }.exceptionOrNull() is IllegalArgumentException)
        }
    }

    @Test
    fun refreshSkipsUnavailableAccountsAndClearsMetadataOnSessionFailure() = runTest {
        val source = FakeGmailDataSource().apply {
            connectionResponses.addLast(listOf(connectionDto(),
                connectionDto().copy(id = "revoked", status = "reauth_required"),
                connectionDto().copy(id = "pending", status = "revocation_pending")))
            messageResponse = listOf(messageDto())
        }
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            val vm = viewModel(source)
            advanceUntilIdle()
            assertEquals(3, vm.state.value.connections.size)
            assertEquals(setOf(CONNECTION_ID), vm.state.value.messagesByConnection.keys)
            source.connectionFailure = java.io.IOException()
            vm.refresh()
            advanceUntilIdle()
            assertTrue(vm.state.value.messagesByConnection.isEmpty())
            assertTrue(vm.state.value.connections.isEmpty())
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun revokedConsentRemainsVisibleIfReloadFails() = runTest {
        val source = FakeGmailDataSource().apply {
            connectionResponses.addLast(listOf(connectionDto(fullConsent = true)))
            messageResponse = listOf(messageDto())
        }
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            val vm = viewModel(source)
            advanceUntilIdle()
            source.pageFailure = java.io.IOException()
            vm.setFullContentConsent(CONNECTION_ID, false)
            advanceUntilIdle()
            assertFalse(vm.state.value.connections.single().fullContentConsent)
            assertTrue(vm.state.value.messagesByConnection.isEmpty())
            assertNotNull(vm.state.value.error)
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
    fun gmailContentGeminiAndExternalUrlConsentsUseSeparateRequests() = runTest {
        val requests = mutableListOf<HttpRequestData>()
        val repository = repository(MockEngine { request ->
            requests += request
            when (request.url.encodedPath) {
                "/v1/email/oauth/start" -> respond(
                    """{"authorization_url":"https://accounts.google.com/o/oauth2/v2/auth?state=synthetic"}""",
                    HttpStatusCode.OK, responseHeaders(),
                )
                "/v1/email/connections/$CONNECTION_ID/cloud-analysis-consent" -> respond(
                    connection(cloudConsent = true, fullConsent = true), HttpStatusCode.OK, responseHeaders(),
                )
                "/v1/email/connections/$CONNECTION_ID/full-content-consent" -> respond(
                    connection(fullConsent = true), HttpStatusCode.OK, responseHeaders(),
                )
                "/v1/email/connections/$CONNECTION_ID/external-url-analysis-consent" -> respond(
                    connection(fullConsent = true, externalUrlConsent = true), HttpStatusCode.OK, responseHeaders(),
                )
                else -> error("Unexpected synthetic path: ${request.url.encodedPath}")
            }
        })
        assertTrue(repository.startOAuth().startsWith("https://accounts.google.com/"))
        assertTrue(repository.fullContentConsent(CONNECTION_ID, true).fullContentConsent)
        assertTrue(repository.consent(CONNECTION_ID, true).cloudAnalysisConsent)
        assertTrue(repository.externalUrlConsent(CONNECTION_ID, true).externalUrlAnalysisConsent)
        assertEquals(listOf("/v1/email/oauth/start", "/v1/email/connections/$CONNECTION_ID/full-content-consent",
            "/v1/email/connections/$CONNECTION_ID/cloud-analysis-consent",
            "/v1/email/connections/$CONNECTION_ID/external-url-analysis-consent"),
            requests.map { it.url.encodedPath })
        assertEquals("true", Json.parseToJsonElement((requests[0].body as io.ktor.http.content.TextContent).text)
            .jsonObject.getValue("consent").jsonPrimitive.content)
        assertEquals("true", Json.parseToJsonElement((requests[1].body as io.ktor.http.content.TextContent).text)
            .jsonObject.getValue("enabled").jsonPrimitive.content)
        assertEquals("true", Json.parseToJsonElement((requests[2].body as io.ktor.http.content.TextContent).text)
            .jsonObject.getValue("enabled").jsonPrimitive.content)
        assertEquals("true", Json.parseToJsonElement((requests[3].body as io.ktor.http.content.TextContent).text)
            .jsonObject.getValue("enabled").jsonPrimitive.content)
        assertTrue(requests.all { it.headers[HttpHeaders.Authorization] == "Bearer synthetic-install-token" })
    }

    @Test
    fun analyzeMessageUsesTheAuthenticatedGmailEndpointAndParsesSharedRiskResult() = runTest {
        val paths = mutableListOf<String>()
        val repository = repository(MockEngine { request ->
            paths += request.url.encodedPath
            respond(
                """{"id":"message-1","completeness":"full_text","analysis_status":"completed","analysis_result":{"risk_level":"low","risk_score":8,"summary":"Synthetic low risk"}}""",
                HttpStatusCode.OK, responseHeaders(),
            )
        })

        val result = repository.analyzeMessage(CONNECTION_ID, "message-1")
        assertEquals("completed", result.analysisStatus)
        assertEquals(GmailRiskClassification.LOW,
            GmailRiskClassification.fromApi(GmailAnalysisResultParser.parse(result.analysisResult)?.riskLevel))
        assertEquals("/v1/email/connections/$CONNECTION_ID/messages/message-1/analyze", paths.single())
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

        val connection = repository.connections().single()
        assertFalse(connection.cloudAnalysisConsent)
        assertFalse(connection.fullContentConsent)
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

    @Test
    fun viewModelAnalyzesOnlyAfterUserActionAndReplacesMessageWithBackendResult() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionResponses.addLast(listOf(connectionDto(fullConsent = true)))
            messageResponse = listOf(messageDto())
            analyzedMessage = messageDto().copy(
                completeness = "full_text",
                analysisStatus = "completed",
                analysisResult = Json.parseToJsonElement("""{"risk_level":"low","risk_score":8,"summary":"Synthetic result"}"""),
            )
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()
            assertEquals("not_requested", viewModel.state.value.messagesByConnection[CONNECTION_ID]?.single()?.analysisStatus)

            viewModel.analyzeMessage(CONNECTION_ID, "message-1")
            advanceUntilIdle()
            assertEquals("completed", viewModel.state.value.messagesByConnection[CONNECTION_ID]?.single()?.analysisStatus)
            assertEquals(listOf("$CONNECTION_ID:message-1"), repository.analysisRequests)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun viewModelExplainsRevokedGoogleRefreshToken() = runTest {
        val repository = FakeGmailDataSource().apply {
            connectionResponses.addLast(listOf(connectionDto()))
            syncFailure = BackendApiException(401, "google_reauth_required", null)
        }
        val dispatcher = StandardTestDispatcher(testScheduler)
        Dispatchers.setMain(dispatcher)
        try {
            val viewModel = viewModel(repository)
            runCurrent()
            advanceUntilIdle()
            viewModel.sync(CONNECTION_ID)
            advanceUntilIdle()
            assertTrue(viewModel.state.value.error.orEmpty().contains("expired or was revoked"))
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

    private fun viewModel(
        repository: GmailConnectionDataSource,
        connectivityValues: Flow<ConnectivityState> = flowOf(ConnectivityState.ONLINE),
        currentConnectivity: ConnectivityState = ConnectivityState.ONLINE,
    ): GmailProtectionViewModel = GmailProtectionViewModel(
        repository,
        object : ConnectivitySource {
            override fun observe(): Flow<ConnectivityState> = connectivityValues
            override fun connectivityState() = currentConnectivity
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
        var pageFailure: Exception? = null
        var syncFailure: Exception? = null
        var fullConsent = false
        var externalUrlConsentEnabled = false
        var analysisFailure: Exception? = null
        val messagePages = ArrayDeque<GmailMessageListDto>()
        var analyzedMessage: GmailMessageDto? = null
        val analysisRequests = mutableListOf<String>()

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
                fullContentConsent = fullConsent,
            )

        override suspend fun externalUrlConsent(connectionId: String, enabled: Boolean): GmailConnectionDto {
            externalUrlConsentEnabled = enabled
            return GmailConnectionDto(
                id = CONNECTION_ID, accountEmail = "synthetic@example.test", status = "connected",
                syncStatus = "metadata_only", cloudAnalysisConsent = false, fullContentConsent = fullConsent,
                externalUrlAnalysisConsent = enabled,
            )
        }

        override suspend fun fullContentConsent(connectionId: String, enabled: Boolean): GmailConnectionDto {
            fullConsent = enabled
            return GmailConnectionDto(
                id = CONNECTION_ID, accountEmail = "synthetic@example.test", status = "connected",
                syncStatus = "metadata_only", cloudAnalysisConsent = false, fullContentConsent = enabled,
            )
        }

        override suspend fun sync(connectionId: String) {
            syncFailure?.let { throw it }
        }

        override suspend fun messages(connectionId: String): List<GmailMessageDto> = messageResponse

        override suspend fun messagePage(connectionId: String, pageToken: String?): GmailMessageListDto {
            pageFailure?.let { throw it }
            return messagePages.removeFirstOrNull() ?: GmailMessageListDto(messageResponse, null)
        }

        override suspend fun analyzeMessage(connectionId: String, messageId: String): GmailMessageDto {
            analysisFailure?.let { throw it }
            analysisRequests += "$connectionId:$messageId"
            return analyzedMessage ?: GmailMessageDto(
                id = messageId, sender = "synthetic sender", subject = "synthetic subject",
                completeness = "metadata_only", analysisStatus = "not_requested",
            )
        }

        override suspend fun disconnect(connectionId: String): String = disconnectResult
    }

    private fun connectionDto(cloudConsent: Boolean = false, fullConsent: Boolean = false, externalUrlConsent: Boolean = false) = GmailConnectionDto(
        id = CONNECTION_ID,
        accountEmail = "synthetic@example.test",
        status = "connected",
        syncStatus = "metadata_only",
        cloudAnalysisConsent = cloudConsent,
        fullContentConsent = fullConsent,
        externalUrlAnalysisConsent = externalUrlConsent,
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

    private fun connection(cloudConsent: Boolean = false, fullConsent: Boolean = false, externalUrlConsent: Boolean = false) =
        """{"id":"$CONNECTION_ID","account_email":"synthetic@example.test","status":"connected","sync_status":"metadata_only","full_content_consent":$fullConsent,"cloud_analysis_consent":$cloudConsent,"external_url_analysis_consent":$externalUrlConsent}"""

    private fun connectionList() = """{"connections":[${connection()}]}"""

    private fun messageList() = """{"messages":[{"id":"message-1","sender":"synthetic sender","subject":"synthetic subject","completeness":"metadata_only","analysis_status":"not_requested"}]}"""

    private companion object {
        const val CONNECTION_ID = "11111111-1111-1111-1111-111111111111"
    }
}
