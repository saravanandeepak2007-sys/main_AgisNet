package com.agisnet.data.share

import org.junit.Assert.assertTrue
import org.junit.Test

class SharedContentValidatorTest {
    @Test
    fun rejectsEmptyContent() {
        val content = SharedContent("", "", null, emptyList(), SharedSourceCategory.TEXT, null, "fp")
        val result = SharedContentValidator.validate(content)
        assertTrue(result is SharedContentValidationResult.Invalid)
    }

    @Test
    fun rejectsOversizedContent() {
        val big = "a".repeat(SharedContentValidator.MAX_CHARS + 1)
        val content = SharedContent(big, big, null, emptyList(), SharedSourceCategory.TEXT, null, "fp")
        val result = SharedContentValidator.validate(content)
        assertTrue(result is SharedContentValidationResult.Invalid)
    }

    @Test
    fun acceptsNormalContent() {
        val content = SharedContent(
            rawText = "hello",
            normalizedText = "hello https://example.com",
            subject = null,
            urls = listOf("https://example.com"),
            sourceCategory = SharedSourceCategory.MESSAGE,
            sourceApp = "com.whatsapp",
            contentFingerprint = "fp",
        )
        val result = SharedContentValidator.validate(content)
        assertTrue(result is SharedContentValidationResult.Valid)
    }

    @Test
    fun rejectsMalformedUrl() {
        val content = SharedContent(
            rawText = "bad",
            normalizedText = "bad",
            subject = null,
            urls = listOf("http://"),
            sourceCategory = SharedSourceCategory.TEXT,
            sourceApp = null,
            contentFingerprint = "fp",
        )
        val result = SharedContentValidator.validate(content)
        assertTrue(result is SharedContentValidationResult.Invalid)
    }
}
