package com.agisnet.data.analysis

import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.api.RiskLevel

data class AnalysisMapping(
    val category: MessageCategory,
    val riskScore: Int?,
    val confidence: Double?,
    val riskLevel: String?,
    val summary: String?,
)

object AnalysisResultMapper {
    fun map(response: AnalysisResponseDto): AnalysisMapping {
        val level = RiskLevel.fromApi(response.riskLevel)
        val category = when (level) {
            RiskLevel.HIGH -> MessageCategory.THREAT
            RiskLevel.MEDIUM -> MessageCategory.SUSPICIOUS
            RiskLevel.LOW -> MessageCategory.NORMAL
            RiskLevel.UNKNOWN -> MessageCategory.UNKNOWN
        }
        return AnalysisMapping(
            category = category,
            riskScore = response.riskScore,
            confidence = response.confidence,
            riskLevel = response.riskLevel,
            summary = response.summary,
        )
    }

    fun failureCategory(): MessageCategory = MessageCategory.UNKNOWN
}
