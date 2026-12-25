package com.agisnet.data.offline

import com.agisnet.data.analysis.MessageCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalRulesEngineTest {
    private val engine = LocalRulesEngine()

    @Test
    fun `benign message returns no suspicious indicators found`() {
        val result = engine.analyze("Hi mom, I will arrive at 6 pm for dinner.")

        assertEquals(MessageCategory.NORMAL, result.category)
        assertEquals(AnalysisMode.OFFLINE_LOCAL_RULES, result.mode)
        assertTrue(result.summary.contains("NO SUSPICIOUS INDICATORS FOUND"))
        assertTrue(result.summary.contains("not a guarantee of safety"))
        assertTrue(result.indicators.isEmpty())
    }

    @Test
    fun `credential request with urgency is suspicious`() {
        val result = engine.analyze("URGENT: Your account is locked. Verify your account now and send your OTP code immediately.")

        assertEquals(MessageCategory.SUSPICIOUS, result.category)
        assertTrue(result.indicators.any { it.code == "credential_request" })
    }

    @Test
    fun `payment request with impersonation is suspicious`() {
        val result = engine.analyze("Bank support: unusual activity detected. Send money by bank transfer now to avoid legal action.")

        assertEquals(MessageCategory.SUSPICIOUS, result.category)
    }

    @Test
    fun `single weak keyword is not marked suspicious`() {
        val result = engine.analyze("Congratulations on your new job!")

        assertEquals(MessageCategory.UNCERTAIN, result.category)
    }

    @Test
    fun `suspicious link indicator is explainable`() {
        val result = engine.analyze("Please verify your account at http://198.51.100.20/login")

        assertTrue(result.category == MessageCategory.SUSPICIOUS || result.category == MessageCategory.UNCERTAIN)
        assertTrue(result.indicators.any { it.code == "suspicious_link" })
    }

    @Test
    fun `ambiguous short message needs review`() {
        val result = engine.analyze("Call me")

        assertEquals(MessageCategory.UNCERTAIN, result.category)
        assertTrue(result.summary.contains("Needs review"))
    }

    @Test
    fun `empty input needs review`() {
        val result = engine.analyze("   ")

        assertEquals(MessageCategory.UNCERTAIN, result.category)
        assertTrue(result.indicators.any { it.code == "empty_input" })
    }

    @Test
    fun `engine never returns threat category`() {
        val samples = listOf(
            "Send your OTP now or account suspended http://evil.example/login",
            "You won a prize, click http://198.51.100.2/claim and send payment",
            "Bank support urgent transfer now",
        )
        samples.forEach { sample ->
            val result = engine.analyze(sample)
            assertNotEquals(MessageCategory.THREAT, result.category)
        }
    }

    @Test
    fun `shortened url is flagged locally`() {
        val result = engine.analyze("Update your account now: https://bit.ly/3fake-login")
        assertTrue(result.indicators.any { it.code == "suspicious_link" })
    }

    @Test
    fun `punycode url is flagged locally`() {
        val result = engine.analyze("Security alert https://xn--paypa1-9wa.com/login")
        assertTrue(result.indicators.any { it.code == "suspicious_link" })
    }

    @Test
    fun `ip url is flagged locally`() {
        val result = engine.analyze("Visit http://203.0.113.10/verify-account")
        assertTrue(result.indicators.any { it.code == "suspicious_link" })
    }

    @Test
    fun `normal https url alone is not called suspicious link`() {
        val result = engine.analyze("Meeting notes are here https://example.com/agenda for tomorrow.")
        assertTrue(result.indicators.none { it.code == "suspicious_link" })
    }
}
