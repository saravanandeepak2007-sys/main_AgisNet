package com.agisnet.data.share

import android.content.ClipData
import android.content.Intent
import android.net.Uri

data class ShareAttachmentMetadata(
    val mimeType: String?,
    val displayName: String?,
    val metadataReadable: Boolean,
)

interface ShareAttachmentMetadataResolver {
    fun inspect(uri: String): ShareAttachmentMetadata
}

object NoOpShareAttachmentMetadataResolver : ShareAttachmentMetadataResolver {
    override fun inspect(uri: String): ShareAttachmentMetadata =
        ShareAttachmentMetadata(mimeType = null, displayName = null, metadataReadable = false)
}

data class ShareIntentClipEntry(
    val text: String?,
    val uri: String?,
    val mimeTypes: List<String> = emptyList(),
)

object ShareIntentNormalizer {
    fun buildPayload(
        action: String?,
        type: String?,
        packageName: String?,
        subject: String?,
        baseTexts: List<String>,
        clipEntries: List<ShareIntentClipEntry>,
        streamUris: List<String>,
        metadataResolver: ShareAttachmentMetadataResolver,
    ): SharedIntentPayload {
        val items = mutableListOf<SharedIntentItem>()
        baseTexts.forEach { items += SharedIntentItem(SharedIntentItemKind.TEXT, text = it) }

        clipEntries.forEach { entry ->
            entry.text?.trim()?.takeIf { it.isNotEmpty() }?.let { text ->
                items += SharedIntentItem(SharedIntentItemKind.TEXT, text = text)
            }
            val uri = entry.uri?.trim()?.takeIf { it.isNotEmpty() }
            if (uri != null && (entry.mimeTypes.any { it !in setOf("text/plain", "text/html") } ||
                    uri.startsWith("content:", ignoreCase = true))) {
                items += attachmentItem(uri, metadataResolver)
            }
        }

        streamUris.forEach { uri ->
            items += attachmentItem(uri, metadataResolver)
        }

        return SharedIntentPayload(
            action = action,
            type = type,
            packageName = packageName,
            subject = subject,
            textParts = items.filter { it.kind == SharedIntentItemKind.TEXT }.mapNotNull { it.text },
            attachments = items.filter { it.kind == SharedIntentItemKind.ATTACHMENT }.mapNotNull { it.attachment },
            items = items,
        )
    }

    private fun attachmentItem(
        uri: String,
        metadataResolver: ShareAttachmentMetadataResolver,
    ): SharedIntentItem {
        val metadata = runCatching { metadataResolver.inspect(uri) }.getOrNull()
        return SharedIntentItem(
            kind = SharedIntentItemKind.ATTACHMENT,
            attachment = SharedIntentAttachment(
                uri = uri,
                declaredMimeType = metadata?.mimeType,
                displayNameHint = metadata?.displayName,
                metadataReadable = metadata?.metadataReadable ?: false,
            ),
        )
    }
}

data class ShareIntentKey(
    val action: String?,
    val type: String?,
    val component: String?,
    val textSignature: String,
    val subject: String?,
) {
    override fun toString(): String =
        "ShareIntentKey(action=$action, type=$type, component=${component?.let { "<redacted>" }}, " +
            "hasSubject=${!subject.isNullOrBlank()}, textSignatureLength=${textSignature.length})"
}

object ShareIntentHandler {
    fun canHandle(intent: Intent?): Boolean = isSupportedAction(intent?.action)

    fun isSupportedAction(action: String?): Boolean =
        action == Intent.ACTION_SEND ||
            action == Intent.ACTION_SEND_MULTIPLE ||
            action == Intent.ACTION_PROCESS_TEXT

    fun key(intent: Intent): ShareIntentKey = keyForPayload(payload(intent), intent.component?.flattenToString())

    fun keyForPayload(payload: SharedIntentPayload, component: String?): ShareIntentKey {
        val signature = buildList {
            payload.textParts.forEach { add("text:${it.trim()}") }
            payload.attachments.forEach { attachment ->
                add("uri:${attachment.uri?.let(SharedContentFingerprint::hashToken).orEmpty()}")
                add("mime:${attachment.declaredMimeType.orEmpty()}")
            }
        }.joinToString("\u001f").take(4_000)
        return ShareIntentKey(
            action = payload.action,
            type = payload.type,
            component = component,
            textSignature = signature,
            subject = payload.subject,
        )
    }

    fun payload(intent: Intent): SharedIntentPayload = payload(intent, NoOpShareAttachmentMetadataResolver)

    fun payload(intent: Intent, metadataResolver: ShareAttachmentMetadataResolver): SharedIntentPayload {
        val texts = when (intent.action) {
            Intent.ACTION_SEND_MULTIPLE -> intent.getStringArrayListExtra(Intent.EXTRA_TEXT)
                ?.filterNotNull()
                ?: emptyList()

            Intent.ACTION_PROCESS_TEXT -> listOfNotNull(
                intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString(),
                intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString(),
            )

            else -> listOfNotNull(
                intent.getStringExtra(Intent.EXTRA_TEXT),
                // Fallback only when plain text is missing; never execute/render HTML.
                intent.getStringExtra(Intent.EXTRA_HTML_TEXT),
            )
        }

        val clipEntries = mutableListOf<ShareIntentClipEntry>()
        intent.clipData?.let { clipData ->
            val description = clipData.description
            val clipMimeTypes = (0 until description.mimeTypeCount)
                .mapNotNull { index -> description.getMimeType(index) }
            for (index in 0 until clipData.itemCount) {
                val clipItem = clipData.getItemAt(index) ?: continue
                clipEntries += ShareIntentClipEntry(
                    text = clipItem.text?.toString(),
                    uri = clipItem.uri?.toString(),
                    mimeTypes = clipMimeTypes,
                )
            }
        }
        val streamUris = mutableListOf<String>()
        // EXTRA_STREAM may be a single Uri or an ArrayList<Uri>; the mismatched
        // typed getter throws ClassCastException, so probe each defensively.
        runCatching {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)?.let { streamUris += it.toString() }
        }
        runCatching {
            @Suppress("DEPRECATION")
            intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)?.let { extras ->
                streamUris += extras.filterNotNull().map { it.toString() }
            }
        }

        return ShareIntentNormalizer.buildPayload(
            action = intent.action,
            type = intent.type,
            packageName = intent.`package` ?: intent.component?.packageName,
            subject = intent.getStringExtra(Intent.EXTRA_SUBJECT)?.trim()?.takeIf { it.isNotEmpty() },
            baseTexts = texts,
            clipEntries = clipEntries,
            streamUris = streamUris,
            metadataResolver = metadataResolver,
        )
    }
}
