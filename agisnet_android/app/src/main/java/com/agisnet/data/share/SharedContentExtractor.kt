package com.agisnet.data.share

import java.net.URI
import java.util.Locale

data class SharedIntentAttachment(
    val uri: String?,
    val declaredMimeType: String?,
    val displayNameHint: String?,
    // Fail closed: callers must affirmatively report metadata access.
    val metadataReadable: Boolean = false,
)

data class SharedIntentPayload(
    val action: String?,
    val type: String?,
    val packageName: String?,
    val subject: String?,
    val textParts: List<String>,
    val attachments: List<SharedIntentAttachment> = emptyList(),
    val items: List<SharedIntentItem> = emptyList(),
) {
    override fun toString(): String =
        "SharedIntentPayload(action=$action, type=$type, packageName=${packageName?.let { "<redacted>" }}, " +
            "hasSubject=${!subject.isNullOrBlank()}, textParts=${textParts.size}, attachments=${attachments.size}, items=${items.size})"
}

enum class SharedIntentItemKind { TEXT, ATTACHMENT }

data class SharedIntentItem(
    val kind: SharedIntentItemKind,
    val text: String? = null,
    val attachment: SharedIntentAttachment? = null,
) {
    override fun toString(): String = when (kind) {
        SharedIntentItemKind.TEXT -> "SharedIntentItem(kind=TEXT, textLength=${text?.length ?: 0})"
        SharedIntentItemKind.ATTACHMENT -> "SharedIntentItem(kind=ATTACHMENT, mimeType=${attachment?.declaredMimeType}, hasUri=${!attachment?.uri.isNullOrBlank()}, displayName=<redacted>)"
    }
}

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
        val items = buildItems(payload)

        return SharedContent(
            rawText = payload.textParts.joinToString("\n\n"),
            normalizedText = combined,
            subject = subject,
            urls = urlParts,
            sourceCategory = sourceCategory,
            sourceApp = payload.packageName?.trim()?.takeIf { it.isNotEmpty() },
            contentFingerprint = SharedContentFingerprint.fingerprint(
                sourceLabel = sourceCategory.name.lowercase(Locale.ROOT),
                subject = subject,
                normalizedText = combined,
                items = items,
            ),
            items = items,
        )
    }

    private fun buildItems(payload: SharedIntentPayload): List<SharedContentItem> {
        val items = mutableListOf<SharedContentItem>()
        val seenAttachmentUris = mutableSetOf<String>()
        var index = 0

        val sourceItems = if (payload.items.isNotEmpty()) {
            payload.items
        } else {
            buildList {
                payload.textParts.forEach { add(SharedIntentItem(SharedIntentItemKind.TEXT, text = it)) }
                payload.attachments.forEach { add(SharedIntentItem(SharedIntentItemKind.ATTACHMENT, attachment = it)) }
            }
        }

        sourceItems.forEach { item ->
            when (item.kind) {
                SharedIntentItemKind.TEXT -> {
                    val normalized = normalizeText(item.text.orEmpty())
                    if (normalized.isNotBlank()) {
                        items += SharedContentItem(
                            id = "text-${index++}",
                            category = SharedItemCategory.TEXT,
                            mimeType = payload.type?.takeIf { it.startsWith("text/") } ?: "text/plain",
                            displayName = null,
                            uri = null,
                            text = normalized,
                            status = SharedItemStatus.SUPPORTED,
                        )
                    }
                }

                SharedIntentItemKind.ATTACHMENT -> {
                    val attachment = item.attachment ?: return@forEach
                    val uri = attachment.uri?.trim()?.takeIf { it.isNotEmpty() }
                    val declaredMime = attachment.declaredMimeType?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
                    val category = when {
                        declaredMime == null -> SharedItemCategory.UNKNOWN
                        declaredMime.startsWith("image/") -> SharedItemCategory.IMAGE
                        declaredMime == "application/pdf" -> SharedItemCategory.PDF
                        else -> SharedItemCategory.ATTACHMENT
                    }
                    val normalizedUriKey = uri?.lowercase(Locale.ROOT)
                    val statusReason = when {
                        uri == null -> SharedItemStatus.REJECTED to "Attachment is missing a URI."
                        !isSafeContentUri(uri) -> SharedItemStatus.REJECTED to "Attachment URI scheme is not allowed."
                        normalizedUriKey != null && !seenAttachmentUris.add(normalizedUriKey) ->
                            SharedItemStatus.REJECTED to "Duplicate attachment was ignored."
                        !attachment.metadataReadable -> SharedItemStatus.REJECTED to
                            "Attachment metadata is unavailable or permission may have been revoked."
                        isSupportedAttachmentMime(declaredMime) ->
                            SharedItemStatus.UNSUPPORTED to "Attachment type is recognized but not supported for analysis yet."
                        else -> SharedItemStatus.UNSUPPORTED to "Attachment type is not supported."
                    }
                    items += SharedContentItem(
                        id = "attachment-${index++}",
                        category = category,
                        mimeType = declaredMime,
                        displayName = attachment.displayNameHint?.takeIf { it.isNotBlank() }?.take(120),
                        uri = uri,
                        text = null,
                        status = statusReason.first,
                        reason = statusReason.second,
                    )
                }
            }
        }
        return items
    }

    private fun isSupportedAttachmentMime(mime: String?): Boolean {
        if (mime == null) return false
        return mime.startsWith("image/") || mime == "application/pdf" || mime == "text/plain" || mime == "text/html"
    }

    private fun isSafeContentUri(uri: String): Boolean {
        val parsed = runCatching { URI(uri) }.getOrNull() ?: return false
        val scheme = parsed.scheme?.lowercase(Locale.ROOT) ?: return false
        return scheme == "content"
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

    // Conservative URL matcher; extraction is for display/analysis context only (never auto-opened).
    private val URL_REGEX = Regex("""(?i)\bhttps?://[^\s<>"']+""")
}
