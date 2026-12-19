package com.agisnet.data.share

import java.security.MessageDigest

object SharedContentFingerprint {
    fun fingerprint(sourceLabel: String, subject: String?, normalizedText: String): String {
        val value = "$sourceLabel|${subject.orEmpty()}|$normalizedText"
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }
    }
}
