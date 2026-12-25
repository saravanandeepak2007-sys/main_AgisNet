package com.agisnet.data.share

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SharedContentExtractorTest {
    @Test
    fun extractsSingleSharedTextAndUrl() {
        val content = SharedContentExtractor.extract(
            SharedIntentPayload(
                action = "android.intent.action.SEND",
                type = "text/plain",
                packageName = "com.whatsapp",
                subject = null,
                textParts = listOf("Check this https://example.com/login"),
            ),
        )

        assertEquals(SharedSourceCategory.MESSAGE, content.sourceCategory)
        assertEquals(listOf("https://example.com/login"), content.urls)
        assertTrue(content.normalizedText.contains("Check this"))
    }

    @Test
    fun extractsEmailSubjectAndBody() {
        val content = SharedContentExtractor.extract(
            SharedIntentPayload(
                action = "android.intent.action.SEND",
                type = "message/rfc822",
                packageName = "com.google.android.gm",
                subject = "Invoice alert",
                textParts = listOf("Please review https://example.com/invoice"),
            ),
        )

        assertEquals(SharedSourceCategory.EMAIL, content.sourceCategory)
        assertTrue(content.normalizedText.contains("Subject: Invoice alert"))
        assertTrue(content.normalizedText.contains("Please review"))
    }

    @Test
    fun combinesMultipleSharedItemsAndDedupesUrls() {
        val content = SharedContentExtractor.extract(
            SharedIntentPayload(
                action = "android.intent.action.SEND_MULTIPLE",
                type = "text/plain",
                packageName = "com.android.chrome",
                subject = null,
                textParts = listOf(
                    "https://example.com/a",
                    "Visit https://example.com/a and https://example.com/b",
                ),
            ),
        )

        assertEquals(listOf("https://example.com/a", "https://example.com/b"), content.urls)
        assertTrue(content.normalizedText.contains("https://example.com/a"))
    }

    @Test
    fun urlOnlyShareIsClassifiedAsUrl() {
        val content = SharedContentExtractor.extract(
            SharedIntentPayload(
                action = "android.intent.action.SEND",
                type = "text/plain",
                packageName = "com.android.chrome",
                subject = null,
                textParts = listOf("https://example.com/path?q=1"),
            ),
        )
        assertEquals(SharedSourceCategory.URL, content.sourceCategory)
    }
}
