package com.agisnet.data.share

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM unit tests for the pure-Kotlin portion of intent extraction.
 *
 * Android's Intent/ClipData/Uri classes cannot be constructed in local JVM unit
 * tests without adding a new dependency, which is forbidden in this phase.
 * ShareIntentHandler.payload() forwards exactly these primitives
 * (baseTexts / clipEntries / streamUris) into ShareIntentNormalizer, so the
 * ordering and classification behavior is verified here without device APIs.
 */
class ShareIntentNormalizerTest {
    private class FakeResolver(
        private val mime: String? = null,
        private val name: String? = null,
        private val readable: Boolean = true,
        private val throwOnInspect: Boolean = false,
    ) : ShareAttachmentMetadataResolver {
        var callCount = 0

        override fun inspect(uri: String): ShareAttachmentMetadata {
            callCount++
            if (throwOnInspect) {
                // Simulates a revoked/expired content permission grant.
                throw SecurityException("simulated revoked permission")
            }
            return ShareAttachmentMetadata(mime, name, readable)
        }
    }

    private fun build(
        baseTexts: List<String> = emptyList(),
        clipEntries: List<ShareIntentClipEntry> = emptyList(),
        streamUris: List<String> = emptyList(),
        resolver: ShareAttachmentMetadataResolver = FakeResolver(),
    ): SharedIntentPayload = ShareIntentNormalizer.buildPayload(
        action = "android.intent.action.SEND_MULTIPLE",
        type = "text/plain",
        packageName = "com.example.app",
        subject = null,
        baseTexts = baseTexts,
        clipEntries = clipEntries,
        streamUris = streamUris,
        metadataResolver = resolver,
    )

    @Test
    fun clipDataTextAndUriAreExtractedWithoutLosingOrder() {
        val payload = build(
            baseTexts = listOf("base text"),
            clipEntries = listOf(
                ShareIntentClipEntry(text = "clip text", uri = null),
                ShareIntentClipEntry(
                    text = null,
                    uri = "content://com.example.provider/doc/1",
                    mimeTypes = listOf("image/png"),
                ),
            ),
        )

        assertEquals(
            listOf(
                SharedIntentItemKind.TEXT,
                SharedIntentItemKind.TEXT,
                SharedIntentItemKind.ATTACHMENT,
            ),
            payload.items.map { it.kind },
        )
        assertEquals(listOf("base text", "clip text"), payload.textParts)
        assertEquals(1, payload.attachments.size)
        assertEquals("content://com.example.provider/doc/1", payload.attachments[0].uri)
    }

    @Test
    fun extraStreamPresenceCreatesAttachmentItems() {
        val payload = build(streamUris = listOf("content://com.example.provider/doc/9"))

        assertEquals(1, payload.attachments.size)
        assertEquals("content://com.example.provider/doc/9", payload.attachments[0].uri)
        assertTrue(payload.items.any { it.kind == SharedIntentItemKind.ATTACHMENT })
        assertTrue(payload.textParts.isEmpty())
    }

    @Test
    fun multipleAttachmentsPreserveOriginalOrder() {
        val uris = listOf(
            "content://com.example.provider/doc/1",
            "content://com.example.provider/doc/2",
            "content://com.example.provider/doc/3",
        )
        val payload = build(streamUris = uris)

        assertEquals(3, payload.attachments.size)
        assertEquals(uris, payload.attachments.map { it.uri })
    }

    @Test
    fun mixedTextAndAttachmentsPreserveOrdering() {
        val payload = build(
            baseTexts = listOf("first text"),
            clipEntries = listOf(
                ShareIntentClipEntry(
                    text = "second text",
                    uri = "content://com.example.provider/doc/1",
                    mimeTypes = listOf("text/plain"),
                ),
            ),
            streamUris = listOf("content://com.example.provider/doc/2"),
        )

        assertEquals(
            listOf(
                SharedIntentItemKind.TEXT,
                SharedIntentItemKind.TEXT,
                SharedIntentItemKind.ATTACHMENT,
                SharedIntentItemKind.ATTACHMENT,
            ),
            payload.items.map { it.kind },
        )
        assertEquals(listOf("first text", "second text"), payload.textParts)
        assertEquals(
            listOf("content://com.example.provider/doc/1", "content://com.example.provider/doc/2"),
            payload.attachments.map { it.uri },
        )
    }

    @Test
    fun duplicateStreamUrisAreKeptSoTheyCanBeExplicitlyRejected() {
        val uri = "content://com.example.provider/doc/1"
        val payload = build(streamUris = listOf(uri, uri))

        // Not silently dropped here; the extractor marks the second REJECTED.
        assertEquals(listOf(uri, uri), payload.attachments.map { it.uri })
    }

    @Test
    fun metadataFailureIsReportedWithoutExposingValues() {
        val resolver = FakeResolver(throwOnInspect = true)
        val payload = build(
            streamUris = listOf("content://com.example.provider/doc/1"),
            resolver = resolver,
        )

        assertEquals(1, resolver.callCount)
        val attachment = payload.attachments.single()
        assertNull(attachment.declaredMimeType)
        assertNull(attachment.displayNameHint)
        assertFalse(attachment.metadataReadable)
    }

    @Test
    fun unsafeStreamUriSchemeIsStillPassedThroughForClassification() {
        val payload = build(streamUris = listOf("file:///sdcard/sensitive.txt"))

        // The normalizer does not trust/drop it silently; classification rejects it.
        assertEquals("file:///sdcard/sensitive.txt", payload.attachments.single().uri)
    }

    @Test
    fun metadataIsInspectedOncePerAttachment() {
        val resolver = FakeResolver(mime = "application/pdf", name = "synthetic.pdf")
        build(
            streamUris = listOf(
                "content://com.example.provider/doc/1",
                "content://com.example.provider/doc/2",
            ),
            resolver = resolver,
        )

        assertEquals(2, resolver.callCount)
    }

    @Test
    fun toStringOfNormalizedPayloadIsRedacted() {
        val payload = build(
            baseTexts = listOf("sensitive synthetic text"),
            streamUris = listOf("content://com.example.provider/doc/1"),
            resolver = FakeResolver(mime = "image/png", name = "synthetic-secret.png"),
        )

        val rendered = payload.toString() + payload.items.joinToString { it.toString() }
        assertFalse(rendered.contains("content://"))
        assertFalse(rendered.contains("synthetic-secret.png"))
        assertFalse(rendered.contains("sensitive synthetic text"))
        assertTrue(rendered.contains("textParts=1"))
    }
}
