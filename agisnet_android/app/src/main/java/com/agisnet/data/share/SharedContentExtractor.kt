package com.agisnet.data.share

import java.net.URI
import java.security.MessageDigest
import java.util.Locale

data class SharedIntentPayload(
    val action: String?,
    val type: String?,
    val packageName: String?,
    val subject: String?,
    val textParts: List<String>,
)

object SharedContentExtractor {
    fun extract(payload: SharedIntentPayload): SharedContent {
        val subject = payload.subject
            ?.trim()
            ?.takeIf { it.isNotEmpty() }

        val normalizedParts = payload.textParts
            .map { normalizeText(it) }
            .filter { it.isNotBlank() }
            .distinct()

        val urlParts = extractUrls(normalizedParts)
        val bodyText = normalizedParts.joinToString(separator = "\n\n").trim()

        val combined = buildList {
            subject?.let { add("Subject: $it") }
            if (bodyText.isNotBlank()) add(bodyText)
        }.joinToString(separator = "\n\n").trim()

        val sourceCategory = classify(payload, subject = subject, urls = urlParts, bodyText = bodyText)

        return SharedContent(
            rawText = payload.textParts.joinToString("\n\n"),
            normalizedText = combined,
            subject = subject,
            urls = urlParts,
            sourceCategory = sourceCategory,
            sourceApp = payload.packageName?.trim()?.takeIf { it.isNotEmpty() },
            contentFingerprint = fingerprint(sourceCategory, subject, combined),
        )
    }

    fun normalizeText(value: String): String = value
        .replace("\u0000", "")
        .replace("\r\n", "\n")
        .replace('\r', '\n')
        .trim()

    internal fun extractUrls(parts: List<String>): List<String> {
        val seen = linkedSetOf<String>()
        for (part in parts) {
            URL_REGEX.findAll(part).forEach { match ->
                val cleaned = cleanUrlCandidate(match.value) ?: return@forEach
                val normalized = normalizeUrl(cleaned) ?: cleaned
                seen += normalized
            }
        }
        return seen.toList()
    }

    private fun cleanUrlCandidate(candidate: String): String? {
        var value = candidate.trim().trimEnd('.', ',', ';', ':', ')', ']', '>', '"', '\'', '!')
        if (value.startsWith('(') || value.startsWith('[') || value.startsWith('<')) {
            value = value.drop(1)
        }
        return value.takeIf { it.isNotBlank() }
    }

    private fun normalizeUrl(value: String): String? {
        return try {
            val uri = URI(value)
            val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return null
            if (scheme != "http" && scheme != "https") return null
            val host = uri.host?.lowercase(Locale.ROOT) ?: return null
            URI(scheme, uri.userInfo, host, uri.port, uri.rawPath, uri.rawQuery, null).toString()
        } catch (_: Exception) {
            null
        }
    }

    private fun classify(payload: SharedIntentPayload, subject: String?, urls: List<String>, bodyText: String): SharedSourceCategory {
        val type = payload.type?.lowercase(Locale.ROOT).orEmpty()
        val pkg = payload.packageName.orEmpty().lowercase(Locale.ROOT)
        val looksLikeUrlOnly = bodyText.isNotBlank() && urls.isNotEmpty() && bodyText.trim() == urls.joinToString("\n").trim()
        return when {
            subject != null || type.startsWith("message/rfc822") || pkg.contains("mail") || pkg.contains("gm") || pkg.contains("outlook") -> SharedSourceCategory.EMAIL
            looksLikeUrlOnly && subject == null -> SharedSourceCategory.URL
            pkg.contains("whatsapp") || pkg.contains("mmssms") || pkg.contains("messaging") || pkg.contains("mms") || pkg.contains("sms") -> SharedSourceCategory.MESSAGE
            else -> SharedSourceCategory.TEXT
        }
    }

    private fun fingerprint(source: SharedSourceCategory, subject: String?, normalizedText: String): String {
        val value = "${source.name}|${subject.orEmpty()}|$normalizedText"
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }
    }

    // Conservative URL matcher; extraction is for display/analysis context only (never auto-opened).
    private val URL_REGEX = Regex("""(?i)\bhttps?://[^\s<>"']+""")
}
