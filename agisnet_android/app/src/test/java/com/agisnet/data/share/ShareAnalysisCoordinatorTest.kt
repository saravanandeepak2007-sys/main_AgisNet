package com.agisnet.data.share

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ShareAnalysisCoordinatorTest {
    @Test
    fun extractorValidatorCoordinatorFlowProducesSafePreviewData() {
        val payload = SharedIntentPayload(
            action = "android.intent.action.SEND",
            type = "text/plain",
            packageName = "com.google.android.gm",
            subject = "Alert",
            textParts = listOf("Visit https://example.com now"),
        )

        val extracted = SharedContentExtractor.extract(payload)
        val validated = SharedContentValidator.validate(extracted)

        require(validated is SharedContentValidationResult.Valid)
        assertEquals(SharedSourceCategory.EMAIL, validated.content.sourceCategory)
        assertEquals("Alert", validated.content.subject)
        assertEquals(listOf("https://example.com"), validated.content.urls)
        assertNull(validated.content.sourceApp?.takeIf { it.isBlank() })
    }
}
