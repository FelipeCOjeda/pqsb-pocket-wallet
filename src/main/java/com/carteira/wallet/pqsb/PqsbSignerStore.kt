package com.carteira.wallet.pqsb

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

/**
 * Configuração do PQSB Signer HTTP, cifrada no Android Keystore.
 *
 * O token dá a quem o conhece o direito de pedir um gasto ao servidor, então
 * ele não fica em SharedPreferences em texto puro.
 */
data class PqsbSignerConfig(
    val url: String,
    val token: String,
) {
    fun normalizedUrl(): String = url.trim().removeSuffix("/")
}

object PqsbSignerStore {
    private const val PREFS = "carteira_pqsb_signer"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "carteira_pqsb_signer_key"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12
    private const val KEY_CONFIG = "config"

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun secretKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        return Base64.encodeToString(
            cipher.iv + cipher.doFinal(plain.toByteArray(Charsets.UTF_8)),
            Base64.NO_WRAP,
        )
    }

    private fun decrypt(encoded: String): String? = runCatching {
        val data = Base64.decode(encoded, Base64.NO_WRAP)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            secretKey(),
            GCMParameterSpec(128, data, 0, IV_BYTES),
        )
        String(cipher.doFinal(data, IV_BYTES, data.size - IV_BYTES), Charsets.UTF_8)
    }.getOrNull()

    fun load(context: Context): PqsbSignerConfig? {
        val encoded = prefs(context).getString(KEY_CONFIG, null) ?: return null
        val plain = decrypt(encoded) ?: return null
        return runCatching {
            val json = JSONObject(plain)
            val url = json.getString("url").trim()
            val token = json.getString("token")
            if (url.isBlank() || token.isBlank()) null else PqsbSignerConfig(url, token)
        }.getOrNull()
    }

    fun save(context: Context, config: PqsbSignerConfig) {
        require(config.url.isNotBlank()) { "URL do signer vazia." }
        require(config.token.isNotBlank()) { "Token do signer vazio." }
        val json = JSONObject()
            .put("url", config.url.trim())
            .put("token", config.token)
        prefs(context).edit()
            .putString(KEY_CONFIG, encrypt(json.toString()))
            .commit()
    }

    fun clear(context: Context) {
        prefs(context).edit().remove(KEY_CONFIG).commit()
    }
}
