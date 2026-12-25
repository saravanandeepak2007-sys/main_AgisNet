package com.agisnet.data.api

import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpRequestData
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.http.content.TextContent
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

class AgisNetApiIntegrationTest {
    @Test
    fun invalidGmailMessageCannotSupplyAVerdict() {
        for (response in listOf(
            """{"id":"different","completeness":"full_text","analysis_status":"completed","analysis_result":{}}""",
            """{"id":"expected","completeness":"metadata_only","analysis_status":"rejected","analysis_result":{}}""",
            """{"id":"expected","completeness":"full_text","analysis_status":"completed"}""",
        )) {
            val client = AgisNetApiClient(MockEngine { respond(response, HttpStatusCode.OK, versionHeaders()) })
            try {
                assertThrows(InvalidBackendResponseException::class.java) {
                    runBlocking {
                        client.analyzeGmailMessage("https://api.example.test", "synthetic",
                            "11111111-1111-1111-1111-111111111111", "expected")
                    }
                }
            } finally {
                client.close()
            }
        }
    }

    @Test
    fun gmailRoutesUseExistingInstallBearerAndKeepCloudConsentSeparate() = runBlocking {
        val requests = mutableListOf<HttpRequestData>()
        val client = AgisNetApiClient(
            MockEngine { request ->
                requests += request
                val response = when (request.url.encodedPath) {
                    "/v1/email/oauth/start" -> """{"authorization_url":"https://accounts.google.com/o/oauth2/v2/auth?state=synthetic"}"""
                    "/v1/email/connections/11111111-1111-1111-1111-111111111111/cloud-analysis-consent" -> """{"id":"11111111-1111-1111-1111-111111111111","account_email":"synthetic@example.test","status":"connected","sync_status":"metadata_only","cloud_analysis_consent":true}"""
                    else -> error("Unexpected synthetic Gmail API path")
                }
                respond(response, HttpStatusCode.OK, versionHeaders())
            },
        )
        try {
            val token = "agt1.synthetic.install.signature"
            val authorization = client.startGmailOAuth("https://api.example.test", token)
            val connection = client.setGmailCloudConsent(
                "https://api.example.test", token, "11111111-1111-1111-1111-111111111111", true,
            )

            assertEquals("https://accounts.google.com/o/oauth2/v2/auth?state=synthetic", authorization.authorizationUrl)
            assertTrue(connection.cloudAnalysisConsent)
            assertEquals(listOf(HttpMethod.Post, HttpMethod.Put), requests.map { it.method })
            assertEquals(listOf("/v1/email/oauth/start", "/v1/email/connections/11111111-1111-1111-1111-111111111111/cloud-analysis-consent"),
                requests.map { it.url.encodedPath })
            assertTrue(requests.all { it.headers[HttpHeaders.Authorization] == "Bearer $token" })
            assertEquals("true", Json.parseToJsonElement((requests[0].body as TextContent).text).jsonObject.getValue("consent").jsonPrimitive.content)
            assertEquals("true", Json.parseToJsonElement((requests[1].body as TextContent).text).jsonObject.getValue("enabled").jsonPrimitive.content)
        } finally {
            client.close()
        }
    }

    @Test
    fun fullContentConsentAndPerMessageAnalyzeUseAuthenticatedGmailRoutes() = runBlocking {
        val connectionId = "11111111-1111-1111-1111-111111111111"
        val messageId = "message_123-abc"
        val requests = mutableListOf<HttpRequestData>()
        val client = AgisNetApiClient(
            MockEngine { request ->
                requests += request
                val response = when (request.url.encodedPath) {
                    "/v1/email/connections/$connectionId/full-content-consent" ->
                        """{"id":"$connectionId","account_email":"synthetic@example.test","status":"connected","sync_status":"metadata_only","full_content_consent":true,"cloud_analysis_consent":false}"""
                    "/v1/email/connections/$connectionId/messages/$messageId/analyze" ->
                        """{"id":"$messageId","sender":"synthetic@example.test","subject":"Synthetic subject","completeness":"full_text","analysis_status":"completed","analysis_result":{"risk_level":"medium","risk_score":50}}"""
                    else -> error("Unexpected synthetic Gmail API path")
                }
                respond(response, HttpStatusCode.OK, versionHeaders())
            },
        )
        try {
            val token = "agt1.synthetic.install.signature"
            val consent = client.setGmailFullContentConsent("https://api.example.test", token, connectionId, true)
            val analyzed = client.analyzeGmailMessage("https://api.example.test", token, connectionId, messageId)

            assertTrue(consent.fullContentConsent)
            assertFalse(consent.cloudAnalysisConsent)
            assertEquals(messageId, analyzed.id)
            assertEquals(listOf(HttpMethod.Put, HttpMethod.Post), requests.map { it.method })
            assertEquals(
                listOf(
                    "/v1/email/connections/$connectionId/full-content-consent",
                    "/v1/email/connections/$connectionId/messages/$messageId/analyze",
                ),
                requests.map { it.url.encodedPath },
            )
            assertTrue(requests.all { it.headers[HttpHeaders.Authorization] == "Bearer $token" })
            val consentBody = Json.parseToJsonElement((requests[0].body as TextContent).text).jsonObject
            assertEquals("true", consentBody.getValue("enabled").jsonPrimitive.content)
        } finally {
            client.close()
        }
    }

    @Test
    fun perMessageAnalyzeRejectsUnsafeMessageIdBeforeSendingRequest() {
        val client = AgisNetApiClient(MockEngine { error("Unsafe message ID must not trigger a request") })
        try {
            assertThrows(IllegalArgumentException::class.java) {
                runBlocking {
                    client.analyzeGmailMessage(
                        "https://api.example.test",
                        "agt1.synthetic.install.signature",
                        "11111111-1111-1111-1111-111111111111",
                        "../outside",
                    )
                }
            }
        } finally {
            client.close()
        }
    }

    @Test
    fun sendsAuthenticatedStrictRequestAndParsesBackendResult() = runBlocking {
        lateinit var captured: HttpRequestData
        val client = AgisNetApiClient(
            MockEngine { request ->
                captured = request
                respond(
                    content = validResponse(),
                    status = HttpStatusCode.OK,
                    headers = versionHeaders(),
                )
            },
        )
        try {
            val result = client.analyze(
                baseUrl = "https://api.example.test/",
                token = "agt1.install.exp.signature",
                request = AnalyzeRequestDto(text = "synthetic message", kind = "sms"),
            )

            assertEquals(HttpMethod.Post, captured.method)
            assertEquals("/v1/analyze", captured.url.encodedPath)
            assertEquals(
                "Bearer agt1.install.exp.signature",
                captured.headers[HttpHeaders.Authorization],
            )
            val body = (captured.body as TextContent).text
            val requestJson = Json.parseToJsonElement(body).jsonObject
            assertEquals(setOf("text", "kind"), requestJson.keys)
            assertEquals("synthetic message", requestJson.getValue("text").jsonPrimitive.content)
            assertEquals("sms", requestJson.getValue("kind").jsonPrimitive.content)
            assertEquals(42, result.riskScore)
            assertEquals(0.82, result.confidence, 0.0)
            assertEquals("A backend summary", result.summary)
            assertEquals("MEDIUM", RiskLevel.fromApi(result.riskLevel).name)
        } finally {
            client.close()
        }
    }

    @Test
    fun rejectsUnauthorizedResponsesInsteadOfReturningALowRiskResult() {
        val requestCount = AtomicInteger()
        val client = AgisNetApiClient(
            MockEngine {
                requestCount.incrementAndGet()
                respond(
                    content = """{"error":{"code":"unauthorized","message":"Authentication is required.","request_id":"r-1"}}""",
                    status = HttpStatusCode.Unauthorized,
                    headers = versionHeaders(),
                )
            },
        )
        try {
            val error = assertThrows(BackendApiException::class.java) {
                runBlocking {
                    client.analyze(
                        baseUrl = "https://api.example.test",
                        token = "rejected",
                        request = AnalyzeRequestDto(text = "test"),
                    )
                }
            }
            assertEquals(401, error.statusCode)
            assertEquals("unauthorized", error.errorCode)
            assertEquals(1, requestCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun rejectsForbiddenResponsesWithoutRetryingOrReturningAResult() {
        val requestCount = AtomicInteger()
        val client = AgisNetApiClient(
            MockEngine {
                requestCount.incrementAndGet()
                respond(
                    content = """{"error":{"code":"forbidden","message":"Forbidden.","request_id":"r-2"}}""",
                    status = HttpStatusCode.Forbidden,
                    headers = versionHeaders(),
                )
            },
        )
        try {
            val error = assertThrows(BackendApiException::class.java) {
                runBlocking {
                    client.analyze(
                        baseUrl = "https://api.example.test",
                        token = "test",
                        request = AnalyzeRequestDto(text = "synthetic message"),
                    )
                }
            }
            assertEquals(403, error.statusCode)
            assertFalse(error.retryable)
            assertEquals(1, requestCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun retriesRateLimitedRequestsAfterRetryAfter() = runBlocking {
        val requestCount = AtomicInteger()
        val client = AgisNetApiClient(
            MockEngine {
                if (requestCount.incrementAndGet() == 1) {
                    respond(
                        content = """{"error":{"code":"rate_limited"}}""",
                        status = HttpStatusCode.TooManyRequests,
                        headers = versionHeaders(retryAfter = "0"),
                    )
                } else {
                    respond(validResponse(), HttpStatusCode.OK, versionHeaders())
                }
            },
        )
        try {
            val result = client.analyze(
                baseUrl = "https://api.example.test",
                token = "test",
                request = AnalyzeRequestDto(text = "synthetic message"),
            )
            assertEquals(42, result.riskScore)
            assertEquals(2, requestCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun exhaustsRateLimitRetriesWithoutReturningAResult() {
        val requestCount = AtomicInteger()
        val client = AgisNetApiClient(
            MockEngine {
                requestCount.incrementAndGet()
                respond(
                    content = """{"error":{"code":"rate_limited","message":"Wait.","request_id":"r-429"}}""",
                    status = HttpStatusCode.TooManyRequests,
                    headers = versionHeaders(retryAfter = "0"),
                )
            },
        )
        try {
            val error = assertThrows(BackendApiException::class.java) {
                runBlocking {
                    client.analyze(
                        baseUrl = "https://api.example.test",
                        token = "test",
                        request = AnalyzeRequestDto(text = "synthetic message"),
                    )
                }
            }
            assertEquals(429, error.statusCode)
            assertEquals("rate_limited", error.errorCode)
            assertEquals(3, requestCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun retriesTransientNetworkFailures() = runBlocking {
        val requestCount = AtomicInteger()
        val client = AgisNetApiClient(
            MockEngine {
                if (requestCount.incrementAndGet() == 1) {
                    throw IOException("synthetic transport failure")
                }
                respond(validResponse(), HttpStatusCode.OK, versionHeaders())
            },
        )
        try {
            val result = client.analyze(
                baseUrl = "https://api.example.test",
                token = "test",
                request = AnalyzeRequestDto(text = "synthetic message"),
            )
            assertEquals(42, result.riskScore)
            assertEquals(2, requestCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun exhaustsNetworkRetriesWithoutReturningAResult() {
        val requestCount = AtomicInteger()
        val client = AgisNetApiClient(
            MockEngine {
                requestCount.incrementAndGet()
                throw IOException("synthetic offline transport")
            },
        )
        try {
            assertThrows(IOException::class.java) {
                runBlocking {
                    client.analyze(
                        baseUrl = "https://api.example.test",
                        token = "test",
                        request = AnalyzeRequestDto(text = "synthetic message"),
                    )
                }
            }
            assertEquals(3, requestCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun exhaustsInternalServerErrorRetryLimitWithoutReturningAResult() {
        val requestCount = AtomicInteger()
        val client = AgisNetApiClient(
            MockEngine {
                requestCount.incrementAndGet()
                respond(
                    content = """{"error":{"code":"internal_error","message":"Unavailable.","request_id":"r-500"}}""",
                    status = HttpStatusCode.InternalServerError,
                    headers = versionHeaders(retryAfter = "0"),
                )
            },
        )
        try {
            val error = assertThrows(BackendApiException::class.java) {
                runBlocking {
                    client.analyze(
                        baseUrl = "https://api.example.test",
                        token = "test",
                        request = AnalyzeRequestDto(text = "synthetic message"),
                    )
                }
            }
            assertEquals(500, error.statusCode)
            assertEquals("internal_error", error.errorCode)
            assertEquals(2, requestCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun doesNotRetryUnavailableServerResponsesOrReturnAResult() {
        val requestCount = AtomicInteger()
        val client = AgisNetApiClient(
            MockEngine {
                requestCount.incrementAndGet()
                respond(
                    content = """{"error":{"code":"server_unavailable","message":"Unavailable.","request_id":"r-503"}}""",
                    status = HttpStatusCode.ServiceUnavailable,
                    headers = versionHeaders(),
                )
            },
        )
        try {
            val error = assertThrows(BackendApiException::class.java) {
                runBlocking {
                    client.analyze(
                        baseUrl = "https://api.example.test",
                        token = "test",
                        request = AnalyzeRequestDto(text = "synthetic message"),
                    )
                }
            }
            assertEquals(503, error.statusCode)
            assertFalse(error.retryable)
            assertEquals(1, requestCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun retriesGatewayFailureWithoutAgisNetVersionHeaders() = runBlocking {
        val requestCount = AtomicInteger()
        val client = AgisNetApiClient(
            MockEngine {
                if (requestCount.incrementAndGet() == 1) {
                    respond(
                        content = "Bad Gateway",
                        status = HttpStatusCode.BadGateway,
                        headers = headersOf(HttpHeaders.ContentType, "text/html"),
                    )
                } else {
                    respond(validResponse(), HttpStatusCode.OK, versionHeaders())
                }
            },
        )
        try {
            val result = client.analyze(
                baseUrl = "https://api.example.test",
                token = "test",
                request = AnalyzeRequestDto(text = "synthetic message"),
            )

            assertEquals(42, result.riskScore)
            assertEquals(2, requestCount.get())
        } finally {
            client.close()
        }
    }

    @Test
    fun rejectsMalformedSuccessJsonInsteadOfReturningAResult() {
        val client = AgisNetApiClient(
            MockEngine {
                respond(
                    content = """{"contract_version":""",
                    status = HttpStatusCode.OK,
                    headers = versionHeaders(),
                )
            },
        )
        try {
            assertThrows(InvalidBackendResponseException::class.java) {
                runBlocking {
                    client.analyze(
                        baseUrl = "https://api.example.test",
                        token = "test",
                        request = AnalyzeRequestDto(text = "synthetic message"),
                    )
                }
            }
        } finally {
            client.close()
        }
    }

    @Test
    fun rejectsResponsesWithoutVersionHeaders() {
        val client = AgisNetApiClient(
            MockEngine {
                respond(
                    content = validResponse(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/json"),
                )
            },
        )
        try {
            val error = assertThrows(BackendContractException::class.java) {
                runBlocking {
                    client.analyze(
                        baseUrl = "https://api.example.test",
                        token = "test",
                        request = AnalyzeRequestDto(text = "test"),
                    )
                }
            }
            assertNotNull(error.message)
        } finally {
            client.close()
        }
    }

    @Test
    fun toleratesUnknownRiskValuesWithoutTreatingThemAsLow() = runBlocking {
        val response = validResponse().replace("\"risk_level\": \"medium\"", "\"risk_level\": \"future_value\"")
        val client = AgisNetApiClient(
            MockEngine {
                respond(response, HttpStatusCode.OK, versionHeaders())
            },
        )
        try {
            val result = client.analyze(
                baseUrl = "https://api.example.test",
                token = "test",
                request = AnalyzeRequestDto(text = "test"),
            )
            assertEquals(RiskLevel.UNKNOWN, RiskLevel.fromApi(result.riskLevel))
            assertTrue(result.riskScore > 0)
        } finally {
            client.close()
        }
    }

    private fun versionHeaders(retryAfter: String? = null): Headers {
        val entries = mutableListOf(
            HttpHeaders.ContentType to listOf("application/json"),
            "X-AgisNet-Api-Version" to listOf("1"),
            "X-AgisNet-Contract-Version" to listOf("1.0"),
            "X-Request-ID" to listOf("request-test"),
        )
        if (retryAfter != null) {
            entries += "Retry-After" to listOf(retryAfter)
        }
        return headersOf(*entries.toTypedArray())
    }

    private fun validResponse(): String = """
        {
          "contract_version": "1.0",
          "risk_score": 42,
          "risk_level": "medium",
          "confidence": 0.82,
          "confidence_level": "high",
          "coverage": {"value": 0.75, "answered": [], "failed": {}, "missing": []},
          "primary_category": null,
          "category_scores": {},
          "reasons": [{"code":"TEST_REASON","severity":"warning","title":"Synthetic reason","message":"Synthetic explanation"}],
          "summary": "A backend summary",
          "recommended_actions": ["Verify directly with the sender"],
          "provider_statuses": [{"provider":"local","verdict":"not_configured","detail":"Not configured","latency_ms":null}],
          "floors_applied": [],
          "caps_applied": [],
          "low_risk_assurance": null,
          "future_additive_field": "ignored"
        }
    """.trimIndent()
}
