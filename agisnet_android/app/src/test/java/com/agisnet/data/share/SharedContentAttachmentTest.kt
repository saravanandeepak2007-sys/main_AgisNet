package com.agisnet.data.share

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SharedContentAttachmentTest {
    private fun attachment(
        uri: String? = "content://com.example.provider/doc/1",
        mime: String? = "image/png",
        name: String? = "synthetic.png",
        readable: Boolean = true,
    ) = SharedIntentAttachment(
        uri = uri,
        declaredMimeType = mime,
        displayNameHint = name,
        metadataReadable = readable,
    )

    private fun payload(
        texts: List<String> = listOf("Synthetic analyzable text"),
        attachments: List<SharedIntentAttachment> = emptyList(),
    ): SharedIntentPayload {
        val ordered = buildList {
            texts.forEach { add(SharedIntentItem(SharedIntentItemKind.TEXT, text = it)) }
            attachments.forEach { add(SharedIntentItem(SharedIntentItemKind.ATTACHMENT, attachment = it)) }
        }
        return SharedIntentPayload(
            action = "android.intent.action.SEND_MULTIPLE",
            type = "text/plain",
            packageName = "com.example.app",
            subject = null,
            textParts = texts,
            attachments = attachments,
            items = ordered,
        )
    }

    private fun extractedItems(result: SharedContent): List<SharedContentItem> =
        result.items.filter { it.category != SharedItemCategory.TEXT }

    @Test
    fun contentUriAttachmentIsUnsupportedForAnalysisAndTextStaysValid() {
        val content = SharedContentExtractor.extract(payload(attachments = listOf(attachment())))
        val item = extractedItems(content).single()

        assertEquals(SharedItemCategory.IMAGE, item.category)
        assertEquals("image/png", item.mimeType)
        assertEquals(SharedItemStatus.UNSUPPORTED, item.status)
        assertTrue(item.reason!!.contains("not supported"))
        assertTrue(SharedContentValidator.validate(content) is SharedContentValidationResult.Valid)
    }

    @Test
    fun multipleAttachmentsKeepTheirOrder() {
        val uris = listOf(
            "content://com.example.provider/doc/1",
            "content://com.example.provider/doc/2",
            "content://com.example.provider/doc/3",
        )
        val content = SharedContentExtractor.extract(
            payload(attachments = uris.map { attachment(uri = it) }),
        )

        assertEquals(3, extractedItems(content).size)
        assertEquals(uris, extractedItems(content).map { it.uri })
    }

    @Test
    fun mixedTextAndAttachmentOrderIsPreservedInItems() {
        val firstAttachment = attachment(uri = "content://com.example.provider/doc/1")
        val secondAttachment = attachment(uri = "content://com.example.provider/doc/2", mime = "application/pdf")
        val content = SharedContentExtractor.extract(
            SharedIntentPayload(
                action = "android.intent.action.SEND_MULTIPLE",
                type = "text/plain",
                packageName = "com.example.app",
                subject = null,
                textParts = listOf("first text", "second text"),
                attachments = listOf(firstAttachment, secondAttachment),
                items = listOf(
                    SharedIntentItem(SharedIntentItemKind.TEXT, text = "first text"),
                    SharedIntentItem(SharedIntentItemKind.ATTACHMENT, attachment = firstAttachment),
                    SharedIntentItem(SharedIntentItemKind.TEXT, text = "second text"),
                    SharedIntentItem(SharedIntentItemKind.ATTACHMENT, attachment = secondAttachment),
                ),
            ),
        )

        assertEquals(
            listOf(
                SharedItemCategory.TEXT,
                SharedItemCategory.IMAGE,
                SharedItemCategory.TEXT,
                SharedItemCategory.PDF,
            ),
            content.items.map { it.category },
        )
    }

    @Test
    fun duplicateAttachmentUrisAreRejectedWithoutBeingSilentlyDropped() {
        val uri = "content://com.example.provider/doc/1"
        val content = SharedContentExtractor.extract(
            payload(attachments = listOf(attachment(uri = uri), attachment(uri = uri))),
        )
        val items = extractedItems(content)

        assertEquals(2, items.size)
        assertEquals(SharedItemStatus.UNSUPPORTED, items[0].status)
        assertEquals(SharedItemStatus.REJECTED, items[1].status)
        assertTrue(items[1].reason!!.contains("Duplicate"))
    }

    @Test
    fun duplicateDetectionIsCaseInsensitive() {
        val content = SharedContentExtractor.extract(
            payload(
                attachments = listOf(
                    attachment(uri = "content://com.example.provider/doc/1"),
                    attachment(uri = "CONTENT://COM.EXAMPLE.PROVIDER/DOC/1"),
                ),
            ),
        )
        val items = extractedItems(content)

        assertEquals(SharedItemStatus.UNSUPPORTED, items[0].status)
        assertEquals(SharedItemStatus.REJECTED, items[1].status)
    }

    @Test
    fun unsupportedMimeTypeIsClassifiedUnsupportedWithoutReadingStream() {
        val content = SharedContentExtractor.extract(
            payload(attachments = listOf(attachment(mime = "application/zip", name = "synthetic.zip"))),
        )
        val item = extractedItems(content).single()

        assertEquals(SharedItemCategory.ATTACHMENT, item.category)
        assertEquals(SharedItemStatus.UNSUPPORTED, item.status)
        assertTrue(item.reason!!.contains("not supported"))
    }

    @Test
    fun missingUriIsRejectedWithAnExplicitReason() {
        val content = SharedContentExtractor.extract(
            payload(attachments = listOf(attachment(uri = null))),
        )
        val item = extractedItems(content).single()

        assertEquals(SharedItemStatus.REJECTED, item.status)
        assertTrue(item.reason!!.contains("missing a URI"))
    }

    @Test
    fun invalidUriSchemesAreRejected() {
        val unsafeUris = listOf(
            "file:///sdcard/sensitive.txt",
            "http://example.test/file",
            "https://example.test/file",
            "custom-app://attachment/1",
            "/relative/path",
        )
        val content = SharedContentExtractor.extract(
            payload(attachments = unsafeUris.map { attachment(uri = it, mime = "image/png") }),
        )
        val items = extractedItems(content)

        assertEquals(unsafeUris.size, items.size)
        assertTrue(items.all { it.status == SharedItemStatus.REJECTED })
        assertTrue(items.all { it.reason!!.contains("scheme is not allowed") })
    }

    @Test
    fun missingMetadataOrRevokedPermissionIsRejectedNotTreatedAsReadable() {
        val content = SharedContentExtractor.extract(
            payload(
                attachments = listOf(
                    attachment(uri = "content://com.example.provider/doc/1", readable = false),
                    attachment(uri = "content://com.example.provider/doc/2", mime = null, name = null, readable = false),
                ),
            ),
        )
        val items = extractedItems(content)

        assertEquals(2, items.size)
        assertTrue(items.all { it.status == SharedItemStatus.REJECTED })
        assertTrue(items.all { it.reason!!.contains("permission may have been revoked") })
    }

    @Test
    fun attachmentOnlyShareHasNoAnalyzableText() {
        val content = SharedContentExtractor.extract(
            payload(texts = emptyList(), attachments = listOf(attachment())),
        )

        assertEquals("", content.normalizedText)
        assertTrue(SharedContentValidator.validate(content) is SharedContentValidationResult.Invalid)
    }

    @Test
    fun redactedToStringDoesNotExposeUriOrSensitiveFilename() {
        val payload = payload(
            attachments = listOf(attachment(name = "synthetic-secret-filename.png")),
        )
        val content = SharedContentExtractor.extract(payload)
        val rendered = content.toString() + content.items.joinToString { it.toString() } + payload.toString()

        assertFalse(rendered.contains("content://"))
        assertFalse(rendered.contains("synthetic-secret-filename.png"))
        assertFalse(rendered.contains("<redacted>value"))
    }

    @Test
    fun fingerprintIsStableAndChangesWithAttachmentSet() {
        val base = payload(attachments = listOf(attachment(uri = "content://com.example.provider/doc/1")))
        val same = SharedContentExtractor.extract(base).contentFingerprint
        val repeated = SharedContentExtractor.extract(payload(attachments = listOf(attachment(uri = "content://com.example.provider/doc/1")))).contentFingerprint
        val changed = SharedContentExtractor.extract(
            payload(
                attachments = listOf(
                    attachment(uri = "content://com.example.provider/doc/1"),
                    attachment(uri = "content://com.example.provider/doc/2"),
                ),
            ),
        ).contentFingerprint

        assertEquals(same, repeated)
        assertNotEquals(same, changed)
        assertFalse(same.contains("content://"))
    }
}
