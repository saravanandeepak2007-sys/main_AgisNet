package com.agisnet.data.share

import com.agisnet.data.analysis.InputValidator

sealed interface SharedContentValidationResult {
    data class Valid(val content: SharedContent) : SharedContentValidationResult
    data class Invalid(val reason: String) : SharedContentValidationResult
}

object SharedContentValidator {
    const val MAX_CHARS = InputValidator.MAX_MESSAGE_CHARS

    fun validate(content: SharedContent): SharedContentValidationResult {
        val text = content.normalizedText.trim()
        if (text.isBlank()) {
            return SharedContentValidationResult.Invalid("No supported text content was shared.")
        }
        if (text.length > MAX_CHARS) {
            return SharedContentValidationResult.Invalid(
                "Shared content is too long. Limit to $MAX_CHARS characters before submitting.",
            )
        }
        if (content.urls.any { !isSafeHttpUrl(it) }) {
            return SharedContentValidationResult.Invalid("A shared URL is malformed or unsupported.")
        }
        return SharedContentValidationResult.Valid(
            SharedContent(
                rawText = content.rawText,
                normalizedText = text,
                subject = content.subject,
                urls = content.urls,
                sourceCategory = content.sourceCategory,
                sourceApp = content.sourceApp,
                contentFingerprint = content.contentFingerprint,
                items = content.items,
            ),
        )
    }

    private fun isSafeHttpUrl(value: String): Boolean {
        return try {
            val uri = java.net.URI(value)
            val scheme = uri.scheme?.lowercase() ?: return false
            (scheme == "http" || scheme == "https") && !uri.host.isNullOrBlank()
        } catch (_: Exception) {
            false
        }
    }
}
