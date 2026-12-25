package com.agisnet.data.security

import java.security.GeneralSecurityException
import javax.crypto.SecretKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class KeystoreFieldEncryptorTest {
    private class FailingKeyProvider : KeystoreKeyProvider {
        var encryptionKeyRequests = 0

        override fun getOrCreateEncryptionKey(): SecretKey {
            encryptionKeyRequests++
            return InvalidSecretKey()
        }

        override fun getDecryptionKey(): SecretKey = InvalidSecretKey()
    }

    private class InvalidSecretKey : SecretKey {
        override fun getAlgorithm(): String = "AES"
        override fun getFormat(): String = "RAW"
        override fun getEncoded(): ByteArray = byteArrayOf()
    }

    @Test
    fun cipherFailurePropagatesWithoutRetryingOrReplacingKey() {
        val keyProvider = FailingKeyProvider()
        val encryptor = KeystoreFieldEncryptor(keyProvider)

        assertThrows(GeneralSecurityException::class.java) {
            encryptor.encrypt("synthetic message")
        }

        assertEquals(1, keyProvider.encryptionKeyRequests)
    }

    @Test
    fun markerPrefixedPlaintextDoesNotBypassEncryption() {
        val keyProvider = FailingKeyProvider()
        val encryptor = KeystoreFieldEncryptor(keyProvider)

        assertThrows(GeneralSecurityException::class.java) {
            encryptor.encrypt("encv1:synthetic message")
        }

        assertEquals(1, keyProvider.encryptionKeyRequests)
    }
}
