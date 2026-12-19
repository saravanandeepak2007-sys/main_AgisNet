package com.agisnet.ui.share

import com.agisnet.data.api.AnalysisResponseDto

data class ShareUiState(
    val text: String = "",
    val subject: String? = null,
    val urls: List<String> = emptyList(),
    val sourceLabel: String = "text",
    val isAnalyzing: Boolean = false,
    val result: AnalysisResponseDto? = null,
    val error: String? = null,
    val savedRecordId: String? = null,
    val canAnalyze: Boolean = false,
)
