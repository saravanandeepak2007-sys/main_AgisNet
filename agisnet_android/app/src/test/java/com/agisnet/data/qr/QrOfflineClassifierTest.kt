package com.agisnet.data.qr

import com.agisnet.data.qr.intel.QrLocalThreatLookup
import com.agisnet.data.qr.intel.QrThreatLookup
import com.agisnet.data.qr.intel.QrThreatDatabaseUnavailableReason
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class QrOfflineClassifierTest {
    @Test
    fun missingDatabaseProducesUnavailableStateAndPreservesLocalAnalysis() = runTest {
        val result = QrOfflineClassifier(null).classify("https://example.org/ordinary")

        assertEquals(QrSecurityCategory.NO_KNOWN_THREAT_DETECTED, result.category)
        assertEquals(QrResultState.THREAT_INTELLIGENCE_UNAVAILABLE, result.resultState)
        assertEquals(QrThreatIntelligenceState.UNAVAILABLE, result.threatIntelligenceState)
        assertEquals(QrOnlineVerificationState.NOT_PERFORMED, result.onlineVerificationState)
        assertTrue(result.summary.contains("database is missing"))
    }

    @Test
    fun currentDatabaseNoMatchHasExplicitNonSafeState() = runTest {
        val result = QrOfflineClassifier(FakeLookup { QrLocalThreatLookup.NoMatch })
            .classify("https://example.org/ordinary")

        assertEquals(QrResultState.NO_KNOWN_THREAT_DETECTED, result.resultState)
        assertEquals(QrThreatIntelligenceState.CURRENT, result.threatIntelligenceState)
        assertTrue(result.summary.contains("not a safety guarantee"))
        assertEquals(QrOnlineVerificationState.NOT_PERFORMED, result.onlineVerificationState)
    }

    @Test
    fun expiredOrUnavailableDatabaseDoesNotEraseSuspiciousLocalIndicators() = runTest {
        val result = QrOfflineClassifier(FakeLookup { QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.EXPIRED) })
            .classify("https://login-paypal.example@evil.test:8443/update")

        assertEquals(QrSecurityCategory.SUSPICIOUS, result.category)
        assertEquals(QrResultState.SUSPICIOUS_LOCAL_INDICATORS, result.resultState)
        assertEquals(QrThreatIntelligenceState.EXPIRED, result.threatIntelligenceState)
        assertTrue(result.summary.contains("database is expired"))
    }

    @Test
    fun signedExactAndDomainMatchesBecomeConfirmedThreatResults() = runTest {
        for (matchType in listOf(QrThreatMatchType.EXACT_URL, QrThreatMatchType.DOMAIN)) {
            val result = QrOfflineClassifier(
                FakeLookup {
                    QrLocalThreatLookup.Match(
                        QrThreatMatch("synthetic-source", "synthetic-hash", 1_800_000_000_000L, matchType),
                    )
                },
            ).classify("https://synthetic.example/check")

            assertEquals(QrSecurityCategory.MALICIOUS, result.category)
            assertEquals(QrResultState.CONFIRMED_THREAT_MATCH, result.resultState)
            assertEquals(QrThreatIntelligenceState.CURRENT, result.threatIntelligenceState)
            assertEquals("synthetic-source", result.threatSource)
            assertEquals(matchType, result.threatMatchType)
            assertTrue(result.evidence.any { it.code == "signed_threat_database_match" })
        }
    }

    @Test
    fun embeddedUrlIsCheckedWithoutSendingTheWholeQrTextToLookup() = runTest {
        var lookedUp = ""
        val result = QrOfflineClassifier(FakeLookup {
            lookedUp = it
            QrLocalThreatLookup.NoMatch
        }).classify("Scan this link: https://example.org/path.")

        assertEquals("https://example.org/path", lookedUp)
        assertEquals(QrPayloadKind.TEXT, result.payloadKind)
        assertEquals(QrResultState.NO_KNOWN_THREAT_DETECTED, result.resultState)
        assertTrue(result.summary.contains("not a safety guarantee"))
    }

    @Test
    fun lookupFailureReportsUnavailableAndKeepsLocalWebsiteResult() = runTest {
        val result = QrOfflineClassifier(FakeLookup { error("synthetic database failure") })
            .classify("https://example.org/ordinary")

        assertEquals(QrSecurityCategory.NO_KNOWN_THREAT_DETECTED, result.category)
        assertEquals(QrResultState.THREAT_INTELLIGENCE_UNAVAILABLE, result.resultState)
        assertEquals(QrThreatIntelligenceState.UNAVAILABLE, result.threatIntelligenceState)
    }

    @Test
    fun expiredDatabaseHasASeparateStateFromMissingDatabase() = runTest {
        val result = QrOfflineClassifier(
            FakeLookup { QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.EXPIRED) },
        ).classify("https://example.org/ordinary")

        assertEquals(QrResultState.THREAT_DATABASE_EXPIRED, result.resultState)
        assertEquals(QrThreatIntelligenceState.EXPIRED, result.threatIntelligenceState)
        assertTrue(result.summary.contains("database is expired"))
    }

    @Test
    fun nonWebsiteQrKeepsExistingClassificationAndDoesNotCallLookup() = runTest {
        var called = false
        val result = QrOfflineClassifier(FakeLookup {
            called = true
            QrLocalThreatLookup.Unavailable(QrThreatDatabaseUnavailableReason.MISSING)
        })
            .classify("upi://pay?pa=merchant@upi")

        assertEquals(QrPayloadKind.UPI_PAYMENT, result.payloadKind)
        assertEquals(QrSecurityCategory.UNKNOWN, result.category)
        assertEquals(QrResultState.ONLINE_VERIFICATION_NOT_PERFORMED, result.resultState)
        assertEquals(QrThreatIntelligenceState.NOT_APPLICABLE, result.threatIntelligenceState)
        assertEquals(false, called)
    }

    private class FakeLookup(
        private val block: suspend (String) -> QrLocalThreatLookup,
    ) : QrThreatLookup {
        override suspend fun lookupUrl(rawUrl: String): QrLocalThreatLookup = block(rawUrl)
    }
}
