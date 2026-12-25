package com.agisnet.data.security

interface MessageFieldProtector {
    fun encrypt(value: String?): String?
    fun decryptOrLegacy(value: String?): String?
    fun isEncrypted(value: String?): Boolean
}
