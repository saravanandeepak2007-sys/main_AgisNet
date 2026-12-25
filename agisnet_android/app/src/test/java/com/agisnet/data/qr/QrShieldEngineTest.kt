package com.agisnet.data.qr

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class QrShieldEngineTest {
    @Test
    fun websiteUrlUsesLocalRulesWithoutOpeningDestination() {
        val result = QrShieldEngine.classify("https://login-paypal.example@evil.test:8443/update")

        assertEquals(QrPayloadKind.WEBSITE, result.payloadKind)
        assertEquals(QrSecurityCategory.SUSPICIOUS, result.category)
        assertTrue(result.evidence.any { it.code == "url_userinfo" })
        assertTrue(result.evidence.none { it.authoritative })
    }

    @Test
    fun maliciousUrlIndicatorsRemainSeparated() {
        val result = WebsiteQrAnalyzer.analyze("http://192.168.1.10/login/account/verify")

        assertTrue(result.evidence.any { it.code == "ip_host" })
        assertTrue(result.evidence.any { it.code == "no_tls" })
        assertTrue(result.evidence.any { it.code == "suspicious_url_terms" })
    }

    @Test
    fun malformedUpiIsHighRiskNotVerified() {
        val result = QrShieldEngine.classify("upi://pay?pa=bad-vpa&am=-1")

        assertEquals(QrPayloadKind.INVALID, result.payloadKind)
        assertEquals(QrSecurityCategory.HIGH_RISK, result.category)
        assertTrue(result.evidence.any { it.code == "invalid_upi" })
    }

    @Test
    fun unsupportedPayloadNeverGetsSafeVerdict() {
        val result = QrShieldEngine.classify("BEGIN:VCARD\nFN:Synthetic")

        assertEquals(QrSecurityCategory.UNKNOWN, result.category)
        assertTrue(result.evidence.any { it.code == "unsupported_payload" })
    }

    @Test
    fun ordinaryHttpsResultDoesNotClaimVerifiedSafety() {
        val result = QrShieldEngine.classify("https://example.org/about")

        assertEquals(QrSecurityCategory.NO_KNOWN_THREAT_DETECTED, result.category)
        assertEquals(QrVerificationStatus.NO_KNOWN_MATCH, result.verificationStatus)
        assertTrue(result.summary.contains("not a verified-safe result"))
        assertEquals(QrAnalysisMode.LOCAL_RULES, result.analysisMode)
    }

    @Test
    fun authoritativeThreatMatchIsRequiredForMaliciousVerdict() {
        val localOnly = WebsiteQrAnalyzer.analyze("http://192.0.2.4/login/verify")
        val matched = WebsiteQrAnalyzer.analyze(
            "https://example.org/",
            QrThreatMatch("synthetic-test-feed", "synthetic-indicator", 1710000000000),
        )

        assertTrue(localOnly.category != QrSecurityCategory.MALICIOUS)
        assertEquals(QrSecurityCategory.MALICIOUS, matched.category)
        assertEquals(QrVerificationStatus.AUTHORITATIVE_THREAT_MATCH, matched.verificationStatus)
        assertEquals("synthetic-test-feed", matched.threatSource)
    }

    @Test
    fun classifiesActionAndConfigurationPayloadsWithoutExecutingThem() {
        assertEquals(QrPayloadKind.PHONE, QrShieldEngine.classify("tel:+15550101010").payloadKind)
        assertEquals(QrPayloadKind.SMS, QrShieldEngine.classify("sms:+15550101010?body=synthetic").payloadKind)
        assertEquals(QrPayloadKind.EMAIL, QrShieldEngine.classify("mailto:test@example.org").payloadKind)
        assertEquals(QrPayloadKind.WIFI, QrShieldEngine.classify("WIFI:T:WPA;S:synthetic;P:secret;;").payloadKind)
        assertEquals(QrPayloadKind.APP_LINK, QrShieldEngine.classify("market://details?id=synthetic").payloadKind)
        assertEquals(QrSecurityCategory.UNKNOWN, QrShieldEngine.classify("WIFI:T:WPA;S:synthetic;P:secret;;").category)
    }

    @Test
    fun embeddedUrlIsAnalyzedLocallyAndResultRetainsNoHistoryPersistenceContract() {
        val result = QrShieldEngine.classify("Scan https://bit.ly/synthetic")

        assertEquals(QrPayloadKind.TEXT, result.payloadKind)
        assertTrue(result.evidence.any { it.code == "shortened_destination" })
        assertEquals("Scan https://bit.ly/synthetic", result.rawContent)
    }

    @Test
    fun urlRuleCoverageIncludesLookalikeRedirectAndDownloadSignals() {
        val lookalike = WebsiteQrAnalyzer.analyze("https://paypa1-login.example/verify")
        val redirect = WebsiteQrAnalyzer.analyze("https://example.org/?redirect=https%3A%2F%2Fevil.test")
        val download = WebsiteQrAnalyzer.analyze("https://example.org/apps/installer.apk")

        assertTrue(lookalike.evidence.any { it.code == "brand_lookalike" })
        assertTrue(redirect.evidence.any { it.code == "external_redirect_parameter" })
        assertTrue(download.evidence.any { it.code == "app_download" })
    }
}
