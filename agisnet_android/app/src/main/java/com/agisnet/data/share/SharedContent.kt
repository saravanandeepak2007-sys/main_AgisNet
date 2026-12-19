package com.agisnet.data.share

data class SharedContent(
    val rawText: String,
    val normalizedText: String,
    val subject: String?,
    val urls: List<String>,
    val sourceCategory: SharedSourceCategory,
    val sourceApp: String?,
    val contentFingerprint: String,
)

enum class SharedSourceCategory {
    MESSAGE,
    EMAIL,
    URL,
    TEXT,
}
