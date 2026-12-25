package com.agisnet.data.analysis

import com.agisnet.data.api.AnalysisResponseDto
import com.agisnet.data.api.ProviderStatusDto
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Test

class AnalysisResultMapperTest {
    @Test
    fun mapsBackendRiskLevelsToLocalCategories() {
        assertEquals(MessageCategory.NORMAL, map("low").category)
        assertEquals(MessageCategory.SUSPICIOUS, map("medium").category)
        assertEquals(MessageCategory.THREAT, map("high").category)
        assertEquals(MessageCategory.UNKNOWN, map("something-else").category)
    }

    @Test
    fun failureCategoryIsUnknown() {
        assertEquals(MessageCategory.UNKNOWN, AnalysisResultMapper.failureCategory())
    }

    private fun map(riskLevel: String): AnalysisMapping = AnalysisResultMapper.map(
        AnalysisResponseDto(
            contractVersion = "1.0",
            riskScore = 42,
            riskLevel = riskLevel,
            confidence = 0.8,
            confidenceLevel = "high",
            coverage = JsonObject(emptyMap()),
            primaryCategory = null,
            categoryScores = emptyMap(),
            reasons = emptyList(),
            summary = "summary",
            recommendedActions = listOf("action"),
            providerStatuses = listOf(ProviderStatusDto("urlhaus", "clean", "ok", 1)),
            floorsApplied = emptyList(),
            capsApplied = emptyList(),
            lowRiskAssurance = "reasonable",
        )
    )
}
