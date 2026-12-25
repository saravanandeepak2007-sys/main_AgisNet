package com.agisnet.data.share

import android.content.Intent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShareIntentHandlerTest {
    @Test
    fun handlesSupportedShareAndProcessTextActions() {
        assertTrue(ShareIntentHandler.isSupportedAction("android.intent.action.SEND"))
        assertTrue(ShareIntentHandler.isSupportedAction("android.intent.action.SEND_MULTIPLE"))
        assertTrue(ShareIntentHandler.isSupportedAction("android.intent.action.PROCESS_TEXT"))
        assertFalse(ShareIntentHandler.isSupportedAction("android.intent.action.VIEW"))
        assertFalse(ShareIntentHandler.isSupportedAction(null))
    }

    @Test
    fun keyUsesActionTypeSubjectAndTextSignature() {
        val payload = SharedIntentPayload(
            action = "android.intent.action.SEND",
            type = "text/plain",
            packageName = "com.whatsapp",
            subject = "Subject",
            textParts = listOf("Hello"),
        )
        val key = ShareIntentHandler.keyForPayload(payload, component = "com.agisnet/.ShareAnalyzeActivity")
        assertEquals("android.intent.action.SEND", key.action)
        assertEquals("text/plain", key.type)
        assertEquals("Subject", key.subject)
        assertTrue(key.textSignature.contains("Hello"))
    }
}
