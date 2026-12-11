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
import org.json.JSONArray
import org.json.JSONObject

/**
 * Armazenamento cifrado do cofre PQSB. O vault e one-time e nao deriva da
 * seed BIP39, por isso merece armazenamento proprio e backup explicito.
 */
object PqsbStore {
    private const val PREFS = "carteira_pqsb"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "carteira_pqsb_key"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12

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

    private fun keyFor(walletId: String) = "vault_$walletId"
    private fun spentKeyFor(walletId: String) = "spent_$walletId"

    fun save(context: Context, walletId: String, vault: PqsbVault) {
        val json = JSONObject()
            .put("scalars", JSONArray(vault.scalars.map { it.toString(16).padStart(64, '0') }))
            .put("key", vault.key.toString(16).padStart(64, '0'))
            .put("limits", JSONArray(vault.limits))
            .put("pins", vault.pins)
        prefs(context).edit()
            .putString(keyFor(walletId), encrypt(json.toString()))
            .remove(spentKeyFor(walletId))
            .commit()
    }

    fun load(context: Context, walletId: String): PqsbVault? {
        val encoded = prefs(context).getString(keyFor(walletId), null) ?: return null
        val plain = decrypt(encoded) ?: return null
        val json = JSONObject(plain)
        val scalars = (0 until json.getJSONArray("scalars").length()).map {
            json.getJSONArray("scalars").getString(it)
        }
        return PqsbVault.fromParts(
            scalarHex = scalars,
            keyHex = json.getString("key"),
            limits = (0 until json.getJSONArray("limits").length()).map {
                json.getJSONArray("limits").getInt(it)
            },
            pins = json.getInt("pins"),
        )
    }

    fun spentTxid(context: Context, walletId: String): String? =
        prefs(context).getString(spentKeyFor(walletId), null)

    fun markSpent(context: Context, walletId: String, txid: String) {
        prefs(context).edit().putString(spentKeyFor(walletId), txid).commit()
    }

    fun clear(context: Context, walletId: String) {
        prefs(context).edit()
            .remove(keyFor(walletId))
            .remove(spentKeyFor(walletId))
            .commit()
    }
}
