package com.agisnet.data.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal interface KeystoreKeyProvider {
    @Throws(GeneralSecurityException::class, IOException::class)
    fun getOrCreateEncryptionKey(): SecretKey

    @Throws(GeneralSecurityException::class, IOException::class)
    fun getDecryptionKey(): SecretKey
}

internal class KeystoreFieldEncryptor(
    private val keyProvider: KeystoreKeyProvider = AndroidKeystoreKeyProvider(),
) : MessageFieldProtector {

    @Throws(GeneralSecurityException::class, IOException::class)
    override fun encrypt(value: String?): String? {
        if (value == null) return null
        return encryptWithKey(value, keyProvider.getOrCreateEncryptionKey())
    }

    @Throws(GeneralSecurityException::class, IOException::class)
    private fun encryptWithKey(value: String, key: SecretKey): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val ciphertext = cipher.doFinal(value.toByteArray(StandardCharsets.UTF_8))
        val payload = cipher.iv + ciphertext
        return ENCRYPTED_PREFIX + Base64.encodeToString(payload, Base64.NO_WRAP)
    }

    override fun decryptOrLegacy(value: String?): String? {
        if (value == null) return null
        if (!value.startsWith(ENCRYPTED_PREFIX)) return value
        return try {
            decrypt(value)
        } catch (_: GeneralSecurityException) {
            UNREADABLE_PLACEHOLDER
        } catch (_: IOException) {
            UNREADABLE_PLACEHOLDER
        } catch (_: SecurityException) {
            UNREADABLE_PLACEHOLDER
        } catch (_: IllegalArgumentException) {
            UNREADABLE_PLACEHOLDER
        }
    }

    override fun isEncrypted(value: String?): Boolean = value?.startsWith(ENCRYPTED_PREFIX) == true

    @Throws(GeneralSecurityException::class, IOException::class)
    private fun decrypt(encoded: String): String {
        val raw = encoded.removePrefix(ENCRYPTED_PREFIX)
        val encrypted = try {
            Base64.decode(raw, Base64.NO_WRAP)
        } catch (error: IllegalArgumentException) {
            throw GeneralSecurityException("Stored encrypted value is invalid", error)
        }
        if (encrypted.size <= GCM_IV_LENGTH_BYTES) {
            throw GeneralSecurityException("Stored encrypted value is incomplete")
        }
        val key = keyProvider.getDecryptionKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(GCM_TAG_LENGTH_BITS, encrypted.copyOfRange(0, GCM_IV_LENGTH_BYTES)),
        )
        return cipher.doFinal(encrypted.copyOfRange(GCM_IV_LENGTH_BYTES, encrypted.size)).toString(StandardCharsets.UTF_8)
    }

    companion object {
        const val ENCRYPTED_PREFIX = "encv1:"
        const val UNREADABLE_PLACEHOLDER = "[Protected content unavailable]"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LENGTH_BYTES = 12
        private const val GCM_TAG_LENGTH_BITS = 128
    }
}

private class AndroidKeystoreKeyProvider : KeystoreKeyProvider {
    override fun getOrCreateEncryptionKey(): SecretKey {
        val keyStore = loadKeyStore()
        val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return generator.generateKey()
    }

    override fun getDecryptionKey(): SecretKey =
        loadKeyStore().getKey(KEY_ALIAS, null) as? SecretKey
            ?: throw GeneralSecurityException("Stored encryption key is unavailable")

    @Throws(GeneralSecurityException::class, IOException::class)
    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "com.agisnet.local-message.v1"
    }
}
