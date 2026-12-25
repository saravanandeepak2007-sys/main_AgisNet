package com.agisnet.data.share

enum class SharedItemCategory {
    TEXT,
    IMAGE,
    PDF,
    ATTACHMENT,
    UNKNOWN,
}

enum class SharedItemStatus {
    SUPPORTED,
    UNSUPPORTED,
    REJECTED,
}

data class SharedContentItem(
    val id: String,
    val category: SharedItemCategory,
    val mimeType: String?,
    val displayName: String?,
    val uri: String?,
    val text: String?,
    val status: SharedItemStatus,
    val reason: String? = null,
) {
    override fun toString(): String =
        "SharedContentItem(id=$id, category=$category, mimeType=$mimeType, " +
            "displayName=${displayName?.let { "<redacted>" }}, uri=${uri?.let { "<redacted>" }}, " +
            "textLength=${text?.length ?: 0}, status=$status, reason=$reason)"
}

data class SharedContent(
    val rawText: String,
    val normalizedText: String,
    val subject: String?,
    val urls: List<String>,
    val sourceCategory: SharedSourceCategory,
    val sourceApp: String?,
    val contentFingerprint: String,
    val items: List<SharedContentItem> = emptyList(),
) {
    override fun toString(): String =
        "SharedContent(sourceCategory=$sourceCategory, sourceApp=${sourceApp?.let { "<redacted>" }}, " +
            "subject=${subject?.let { "<redacted>" }}, textLength=${normalizedText.length}, " +
            "urlCount=${urls.size}, items=${items.size}, fingerprint=<redacted>)"
}

enum class SharedSourceCategory {
    MESSAGE,
    EMAIL,
    URL,
    TEXT,
}
