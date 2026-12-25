package com.agisnet.data.share

import java.security.MessageDigest
import java.util.Locale

object SharedContentFingerprint {
    fun fingerprint(
        sourceLabel: String,
        subject: String?,
        normalizedText: String,
        items: List<SharedContentItem> = emptyList(),
    ): String {
        val itemSignature = items.joinToString("|") { item ->
            listOf(
                item.category.name.lowercase(Locale.ROOT),
                item.status.name.lowercase(Locale.ROOT),
                item.mimeType.orEmpty().lowercase(Locale.ROOT),
                item.uri?.let(::hashToken).orEmpty(),
                item.text?.length?.toString().orEmpty(),
            ).joinToString(",")
        }
        val value = "$sourceLabel|${subject.orEmpty()}|$normalizedText|$itemSignature"
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun hashToken(value: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }.take(16)
    }
}
