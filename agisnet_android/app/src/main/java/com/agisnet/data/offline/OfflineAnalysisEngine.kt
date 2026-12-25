package com.agisnet.data.offline

fun interface OfflineAnalysisEngine {
    fun analyze(text: String): OfflineAnalysisResult
}
