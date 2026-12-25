package com.agisnet.data.qr

enum class QrPayloadKind {
    UPI_PAYMENT,
    WEBSITE,
    PHONE,
    SMS,
    EMAIL,
    WIFI,
    APP_LINK,
    TEXT,
    OTHER,
    INVALID,
}

enum class QrSecurityCategory {
    VERIFIED,
    NO_KNOWN_THREAT_DETECTED,
    SAFE,
    SUSPICIOUS,
    HIGH_RISK,
    MALICIOUS,
    UNVERIFIED,
    UNKNOWN,
}

enum class QrConfidence {
    LIMITED,
    MODERATE,
    AUTHORITATIVE,
}

enum class QrVerificationStatus {
    LOCAL_RULES_ONLY,
    NO_KNOWN_MATCH,
    AUTHORITATIVE_THREAT_MATCH,
    INSUFFICIENT_INFORMATION,
}

enum class QrAnalysisMode {
    LOCAL_RULES,
    LOCAL_RULES_WITH_THREAT_INTELLIGENCE,
}

enum class QrResultState {
    CONFIRMED_THREAT_MATCH,
    SUSPICIOUS_LOCAL_INDICATORS,
    NO_KNOWN_THREAT_DETECTED,
    THREAT_INTELLIGENCE_UNAVAILABLE,
    THREAT_DATABASE_EXPIRED,
    ONLINE_VERIFICATION_NOT_PERFORMED,
    ANALYSIS_ERROR,
}

enum class QrOnlineVerificationState {
    NOT_PERFORMED,
}

enum class QrThreatIntelligenceState {
    CURRENT,
    UNAVAILABLE,
    EXPIRED,
    NOT_APPLICABLE,
}

enum class QrThreatMatchType {
    EXACT_URL,
    LEGACY_EXACT_URL,
    DOMAIN,
}

data class QrEvidence(
    val code: String,
    val title: String,
    val detail: String,
    val weight: Int = 0,
    val source: String = "local_rule",
    val authoritative: Boolean = false,
)

data class QrThreatMatch(
    val source: String,
    val matchedIndicator: String,
    val updatedAtMillis: Long?,
    val matchType: QrThreatMatchType = QrThreatMatchType.EXACT_URL,
)

data class UpiPaymentPayload(
    val payeeVpa: String,
    val payeeName: String?,
    val amount: String?,
    val currency: String?,
    val transactionNote: String?,
    val transactionReference: String?,
)

sealed interface QrPayload {
    data class Upi(val payment: UpiPaymentPayload) : QrPayload
    data class Website(val url: String) : QrPayload
    data class Other(val rawValue: String) : QrPayload
    data class Invalid(val reason: String) : QrPayload
}

data class QrShieldResult(
    val payloadKind: QrPayloadKind,
    val category: QrSecurityCategory,
    val summary: String,
    val evidence: List<QrEvidence>,
    val upiPayload: UpiPaymentPayload? = null,
    val rawContent: String = "",
    val riskScore: Int = 0,
    val confidence: QrConfidence = QrConfidence.LIMITED,
    val verificationStatus: QrVerificationStatus = QrVerificationStatus.INSUFFICIENT_INFORMATION,
    val analysisMode: QrAnalysisMode = QrAnalysisMode.LOCAL_RULES,
    val threatSource: String? = null,
    val threatDatabaseUpdatedAtMillis: Long? = null,
    val threatMatchType: QrThreatMatchType? = null,
    val resultState: QrResultState = QrResultState.ONLINE_VERIFICATION_NOT_PERFORMED,
    val onlineVerificationState: QrOnlineVerificationState = QrOnlineVerificationState.NOT_PERFORMED,
    val threatIntelligenceState: QrThreatIntelligenceState = QrThreatIntelligenceState.NOT_APPLICABLE,
)

object QrRiskScorer {
    fun classify(
        rawContent: String,
        payloadKind: QrPayloadKind,
        evidence: List<QrEvidence>,
        upiPayload: UpiPaymentPayload? = null,
        threatMatch: QrThreatMatch? = null,
        threatDatabaseUpdatedAtMillis: Long? = null,
    ): QrShieldResult {
        val distinct = evidence.distinctBy { it.code }
        val authoritativeMatch = threatMatch ?: distinct.firstNotNullOfOrNull { indicator ->
            if (indicator.authoritative) {
                QrThreatMatch(indicator.source, indicator.code, threatDatabaseUpdatedAtMillis)
            } else {
                null
            }
        }
        val score = if (authoritativeMatch != null) 100 else distinct.sumOf { it.weight.coerceAtLeast(0) }.coerceIn(0, 79)
        val unsupported = payloadKind in setOf(
            QrPayloadKind.INVALID,
            QrPayloadKind.OTHER,
            QrPayloadKind.TEXT,
            QrPayloadKind.UPI_PAYMENT,
            QrPayloadKind.PHONE,
            QrPayloadKind.SMS,
            QrPayloadKind.EMAIL,
            QrPayloadKind.WIFI,
            QrPayloadKind.APP_LINK,
        )
        val category = when {
            authoritativeMatch != null -> QrSecurityCategory.MALICIOUS
            score >= 50 -> QrSecurityCategory.HIGH_RISK
            score >= 25 -> QrSecurityCategory.SUSPICIOUS
            unsupported -> QrSecurityCategory.UNKNOWN
            else -> QrSecurityCategory.NO_KNOWN_THREAT_DETECTED
        }
        val verification = when {
            authoritativeMatch != null -> QrVerificationStatus.AUTHORITATIVE_THREAT_MATCH
            unsupported -> QrVerificationStatus.INSUFFICIENT_INFORMATION
            distinct.isEmpty() -> QrVerificationStatus.NO_KNOWN_MATCH
            else -> QrVerificationStatus.LOCAL_RULES_ONLY
        }
        val confidence = when {
            authoritativeMatch != null -> QrConfidence.AUTHORITATIVE
            distinct.size >= 2 -> QrConfidence.MODERATE
            else -> QrConfidence.LIMITED
        }
        val summary = when (category) {
            QrSecurityCategory.MALICIOUS -> "An authoritative threat source matched this QR destination. Do not open it."
            QrSecurityCategory.HIGH_RISK -> "Multiple strong local indicators were found. Do not open or trust this QR content."
            QrSecurityCategory.SUSPICIOUS -> "Local security indicators need review. The destination was not opened or verified."
            QrSecurityCategory.NO_KNOWN_THREAT_DETECTED ->
                "No known threat was detected by local checks. This is not a verified-safe result; live reputation and certificate status were not checked."
            else -> "The QR content could not be fully assessed. Treat it as unknown and do not execute its actions automatically."
        }
        return QrShieldResult(
            payloadKind = payloadKind,
            category = category,
            summary = summary,
            evidence = distinct,
            upiPayload = upiPayload,
            rawContent = rawContent,
            riskScore = score,
            confidence = confidence,
            verificationStatus = verification,
            analysisMode = if (authoritativeMatch != null) QrAnalysisMode.LOCAL_RULES_WITH_THREAT_INTELLIGENCE else QrAnalysisMode.LOCAL_RULES,
            threatSource = authoritativeMatch?.source,
            threatDatabaseUpdatedAtMillis = authoritativeMatch?.updatedAtMillis ?: threatDatabaseUpdatedAtMillis,
            threatMatchType = authoritativeMatch?.matchType,
            resultState = when {
                authoritativeMatch != null -> QrResultState.CONFIRMED_THREAT_MATCH
                category == QrSecurityCategory.SUSPICIOUS || category == QrSecurityCategory.HIGH_RISK ->
                    QrResultState.SUSPICIOUS_LOCAL_INDICATORS
                else -> QrResultState.ONLINE_VERIFICATION_NOT_PERFORMED
            },
        )
    }
}
