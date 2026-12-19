package com.agisnet.data.share

import android.content.Intent

data class ShareIntentKey(
    val action: String?,
    val type: String?,
    val component: String?,
    val textSignature: String,
    val subject: String?,
)

object ShareIntentHandler {
    fun canHandle(intent: Intent?): Boolean = isSupportedAction(intent?.action)

    fun isSupportedAction(action: String?): Boolean =
        action == Intent.ACTION_SEND || action == Intent.ACTION_SEND_MULTIPLE

    fun key(intent: Intent): ShareIntentKey = keyForPayload(payload(intent), intent.component?.flattenToString())

    fun keyForPayload(payload: SharedIntentPayload, component: String?): ShareIntentKey {
        val signature = payload.textParts.joinToString("\u001f") { it.trim() }.take(4_000)
        return ShareIntentKey(
            action = payload.action,
            type = payload.type,
            component = component,
            textSignature = signature,
            subject = payload.subject,
        )
    }

    fun payload(intent: Intent): SharedIntentPayload {
        val texts = when (intent.action) {
            Intent.ACTION_SEND_MULTIPLE -> intent.getStringArrayListExtra(Intent.EXTRA_TEXT)
                ?.filterNotNull()
                ?: emptyList()
            else -> listOfNotNull(
                intent.getStringExtra(Intent.EXTRA_TEXT),
                // Fallback only when plain text is missing; never execute/render HTML.
                intent.getStringExtra(Intent.EXTRA_HTML_TEXT),
            )
        }
        return SharedIntentPayload(
            action = intent.action,
            type = intent.type,
            packageName = intent.`package` ?: intent.component?.packageName,
            subject = intent.getStringExtra(Intent.EXTRA_SUBJECT)?.trim()?.takeIf { it.isNotEmpty() },
            textParts = texts,
        )
    }
}
