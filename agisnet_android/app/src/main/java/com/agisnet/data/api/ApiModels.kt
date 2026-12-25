package com.agisnet.data.api

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.decodeFromJsonElement
import java.util.Locale

@Serializable
data class AnalyzeRequestDto(
    val text: String,
    val kind: String = "sms",
    val sender: String? = null,
)

@Serializable
data class AnalysisResponseDto(
    @SerialName("contract_version") val contractVersion: String,
    @SerialName("risk_score") val riskScore: Int,
    @SerialName("risk_level") val riskLevel: String,
    val confidence: Double,
    @SerialName("confidence_level") val confidenceLevel: String,
    val coverage: JsonObject,
    @SerialName("primary_category") val primaryCategory: String? = null,
    @SerialName("category_scores") val categoryScores: Map<String, Int> = emptyMap(),
    val reasons: List<AnalysisReasonDto> = emptyList(),
    val summary: String,
    @SerialName("recommended_actions") val recommendedActions: List<String> = emptyList(),
    @SerialName("provider_statuses") val providerStatuses: List<ProviderStatusDto> = emptyList(),
    @SerialName("floors_applied") val floorsApplied: List<String> = emptyList(),
    @SerialName("caps_applied") val capsApplied: List<String> = emptyList(),
    @SerialName("low_risk_assurance") val lowRiskAssurance: String? = null,
)

@Serializable
data class AnalysisReasonDto(
    val code: String,
    val severity: String,
    val title: String,
    val message: String,
    val source: String? = null,
    val category: String? = null,
)

@Serializable
data class ProviderStatusDto(
    val provider: String,
    val verdict: String,
    val detail: String,
    @SerialName("latency_ms") val latencyMs: Long? = null,
)

@Serializable
data class ErrorEnvelopeDto(
    val error: BackendErrorDto,
)

@Serializable
data class GmailOAuthStartRequestDto(val consent: Boolean = true)

@Serializable
data class GmailOAuthStartResponseDto(
    @SerialName("authorization_url") val authorizationUrl: String,
)

@Serializable
data class GmailConnectionListDto(val connections: List<GmailConnectionDto> = emptyList())

@Serializable
data class GmailConnectionDto(
    val id: String,
    @SerialName("account_email") val accountEmail: String,
    val status: String,
    @SerialName("sync_status") val syncStatus: String,
    @SerialName("full_content_consent") val fullContentConsent: Boolean = false,
    @SerialName("cloud_analysis_consent") val cloudAnalysisConsent: Boolean,
    @SerialName("external_url_analysis_consent") val externalUrlAnalysisConsent: Boolean = false,
    @SerialName("last_synced_at") val lastSyncedAt: String? = null,
    @SerialName("watch_expiration_at") val watchExpirationAt: String? = null,
    @SerialName("last_error_code") val lastErrorCode: String? = null,
)

@Serializable
data class GmailCloudConsentRequestDto(val enabled: Boolean)

@Serializable
data class GmailSyncResponseDto(val processed: Int, @SerialName("metadata_only") val metadataOnly: Int)

@Serializable
data class GmailDisconnectResponseDto(val status: String)

@Serializable
data class GmailMessageListDto(
    val messages: List<GmailMessageDto> = emptyList(),
    @SerialName("next_page_token") val nextPageToken: String? = null,
)

@Serializable
data class GmailMessageDto(
    val id: String,
    val sender: String? = null,
    val subject: String? = null,
    @SerialName("received_at") val receivedAt: String? = null,
    val completeness: String,
    @SerialName("analysis_status") val analysisStatus: String,
    @SerialName("analysis_result") val analysisResult: JsonElement? = null,
)

@Serializable
data class GmailAnalysisResultDto(
    @SerialName("contract_version") val contractVersion: String? = null,
    @SerialName("risk_score") val riskScore: Int? = null,
    @SerialName("risk_level") val riskLevel: String? = null,
    val confidence: Double? = null,
    @SerialName("confidence_level") val confidenceLevel: String? = null,
    val coverage: GmailCoverageDto? = null,
    @SerialName("primary_category") val primaryCategory: String? = null,
    @SerialName("category_scores") val categoryScores: Map<String, Int> = emptyMap(),
    val reasons: List<GmailAnalysisReasonDto> = emptyList(),
    val summary: String? = null,
    @SerialName("recommended_actions") val recommendedActions: List<String> = emptyList(),
    @SerialName("provider_statuses") val providerStatuses: List<GmailProviderStatusDto> = emptyList(),
    @SerialName("low_risk_assurance") val lowRiskAssurance: String? = null,
)

@Serializable
data class GmailCoverageDto(
    val value: Double? = null,
    val answered: List<String> = emptyList(),
    val failed: Map<String, String> = emptyMap(),
    val missing: List<String> = emptyList(),
    @SerialName("not_applicable") val notApplicable: List<String> = emptyList(),
    @SerialName("by_group") val byGroup: Map<String, Double> = emptyMap(),
)

@Serializable
data class GmailAnalysisReasonDto(
    val code: String? = null,
    val severity: String? = null,
    val title: String? = null,
    val message: String? = null,
    val source: String? = null,
    val category: String? = null,
)

@Serializable
data class GmailProviderStatusDto(
    val provider: String? = null,
    val verdict: String? = null,
    val detail: String? = null,
    @SerialName("latency_ms") val latencyMs: Long? = null,
)

enum class GmailRiskClassification(val label: String) {
    LOW("Low risk"),
    SUSPICIOUS("Suspicious"),
    HIGH("High risk"),
    UNKNOWN("Risk classification unavailable");

    companion object {
        fun fromApi(value: String?): GmailRiskClassification = when (value?.lowercase(Locale.ROOT)) {
            "low" -> LOW
            "medium" -> SUSPICIOUS
            "high" -> HIGH
            else -> UNKNOWN
        }
    }
}

object GmailAnalysisResultParser {
    private val parser = Json {
        ignoreUnknownKeys = true
        coerceInputValues = true
        explicitNulls = false
    }

    fun parse(value: JsonElement?): GmailAnalysisResultDto? {
        if (value !is JsonObject) return null
        return runCatching { parser.decodeFromJsonElement<GmailAnalysisResultDto>(value) }.getOrNull()
    }
}

@Serializable
data class BackendErrorDto(
    val code: String,
    val message: String? = null,
    @SerialName("request_id") val requestId: String? = null,
)

enum class RiskLevel {
    LOW,
    MEDIUM,
    HIGH,
    UNKNOWN;

    companion object {
        fun fromApi(value: String): RiskLevel = when (value.lowercase(Locale.ROOT)) {
            "low" -> LOW
            "medium" -> MEDIUM
            "high" -> HIGH
            else -> UNKNOWN
        }
    }
}
