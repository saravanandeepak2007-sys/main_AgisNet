package com.agisnet.data.analysis

object InputValidator {
    const val MAX_MESSAGE_CHARS = 5_000

    fun normalize(text: String?): String = text.orEmpty().trim()

    fun validate(text: String?): String? {
        val normalized = normalize(text)
        if (normalized.isBlank()) return "Message is empty."
        if (normalized.length > MAX_MESSAGE_CHARS) {
            return "Message is too long. Limit to $MAX_MESSAGE_CHARS characters."
        }
        return null
    }
}
