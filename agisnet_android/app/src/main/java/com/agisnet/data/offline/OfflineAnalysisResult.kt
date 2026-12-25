package com.agisnet.data.offline

import com.agisnet.data.analysis.MessageCategory

data class OfflineIndicator(
    val code: String,
    val title: String,
    val message: String,
)

data class OfflineAnalysisResult(
    val mode: AnalysisMode = AnalysisMode.OFFLINE_LOCAL_RULES,
    val category: MessageCategory,
    val summary: String,
    val indicators: List<OfflineIndicator> = emptyList(),
)
