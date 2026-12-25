package com.agisnet.data.security

import android.content.Context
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

interface InstallTokenStore {
    fun hasToken(): Boolean

    @Throws(GeneralSecurityException::class, IOException::class)
    fun readToken(): String?

    @Throws(GeneralSecurityException::class, IOException::class)
    fun saveToken(token: String)

    @Throws(GeneralSecurityException::class, IOException::class)
    fun clearToken()
}

class KeystoreTokenStore(context: Context) : InstallTokenStore {
    private val preferences = context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    @Throws(GeneralSecurityException::class, IOException::class)
    override fun readToken(): String? {
        val encoded = preferences.getString(TOKEN_KEY, null) ?: return null
        val encrypted = try {
            Base64.decode(encoded, Base64.NO_WRAP)
        } catch (error: IllegalArgumentException) {
            throw GeneralSecurityException("Stored token data is invalid", error)
        }
        if (encrypted.size <= GCM_IV_LENGTH_BYTES) {
            throw GeneralSecurityException("Stored token data is incomplete")
        }

        val iv = encrypted.copyOfRange(0, GCM_IV_LENGTH_BYTES)
        val ciphertext = encrypted.copyOfRange(GCM_IV_LENGTH_BYTES, encrypted.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        val key = loadKeyStore().getKey(KEY_ALIAS, null) as? SecretKey
            ?: throw GeneralSecurityException("Stored token encryption key is unavailable")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv))
        val token = cipher.doFinal(ciphertext).toString(StandardCharsets.UTF_8)
        if (token.isBlank()) {
            throw GeneralSecurityException("Stored token is empty")
        }
        return token
    }

    @Throws(GeneralSecurityException::class, IOException::class)
    override fun saveToken(token: String) {
        require(token.isNotBlank()) { "Token must not be blank" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val ciphertext = cipher.doFinal(token.toByteArray(StandardCharsets.UTF_8))
        val storedValue = cipher.iv + ciphertext
        val persisted = preferences.edit()
            .putString(TOKEN_KEY, Base64.encodeToString(storedValue, Base64.NO_WRAP))
            .commit()
        if (!persisted) {
            throw IOException("Could not save the encrypted authentication token")
        }
    }

    @Throws(GeneralSecurityException::class, IOException::class)
    override fun clearToken() {
        if (!preferences.edit().remove(TOKEN_KEY).commit()) {
            throw IOException("Could not remove the authentication token")
        }
        val keyStore = loadKeyStore()
        if (keyStore.containsAlias(KEY_ALIAS)) {
            keyStore.deleteEntry(KEY_ALIAS)
        }
    }

    override fun hasToken(): Boolean = preferences.contains(TOKEN_KEY)

    @Throws(GeneralSecurityException::class, IOException::class)
    private fun getOrCreateKey(): SecretKey {
        val keyStore = loadKeyStore()
        val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) {
            return existing
        }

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

    @Throws(GeneralSecurityException::class, IOException::class)
    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "com.agisnet.install-token.v1"
        const val PREFERENCES_NAME = "agisnet_secure_auth"
        const val TOKEN_KEY = "encrypted_install_token"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val GCM_IV_LENGTH_BYTES = 12
        const val GCM_TAG_LENGTH_BITS = 128
    }
}
