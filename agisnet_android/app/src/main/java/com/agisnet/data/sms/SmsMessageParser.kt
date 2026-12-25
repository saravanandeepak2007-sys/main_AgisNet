package com.agisnet.data.sms

data class SmsSegment(
    val sender: String?,
    val body: String?,
    val timestampMillis: Long,
)

data class ParsedSms(
    val sender: String?,
    val body: String,
    val receivedAtMillis: Long,
)

object SmsMessageParser {
    fun combine(segments: List<SmsSegment>): ParsedSms? {
        if (segments.isEmpty() || segments.any { it.body.isNullOrEmpty() }) return null

        val sender = segments.first().sender
        if (segments.any { it.sender != sender }) return null

        val body = segments.joinToString(separator = "") { it.body.orEmpty() }
        if (body.isBlank()) return null

        return ParsedSms(
            sender = sender,
            body = body,
            receivedAtMillis = segments.maxOf { it.timestampMillis }.takeIf { it > 0L }
                ?: System.currentTimeMillis(),
        )
    }
}
