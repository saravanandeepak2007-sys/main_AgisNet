package com.agisnet.data.api

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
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
