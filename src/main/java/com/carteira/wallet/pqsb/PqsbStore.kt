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
 * Armazenamento cifrado dos cofres PQSB.
 *
 * Cada carteira BIP39 pode ter vários cofres derivados. Os segredos de cada
 * cofre ficam cifrados com AES-GCM no Android Keystore.
 */
object PqsbStore {
    data class VaultEntry(
        val index: Int,
        val vault: PqsbVault,
        val spentTxid: String?,
    )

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

    private fun listKeyFor(walletId: String) = "vaults_$walletId"
    private fun legacyKeyFor(walletId: String) = "vault_$walletId"

    private fun migrateLegacy(walletId: String, p: android.content.SharedPreferences) {
        val encoded = p.getString(legacyKeyFor(walletId), null) ?: return
        val plain = decrypt(encoded) ?: return
        val json = JSONObject(plain)
        val entry = JSONObject()
            .put("index", 0)
            .put("scalars", json.getJSONArray("scalars"))
            .put("key", json.getString("key"))
            .put("limits", json.getJSONArray("limits"))
            .put("pins", json.getInt("pins"))
            .put("spent_by", JSONObject.NULL)
        p.edit()
            .putString(listKeyFor(walletId), encrypt(JSONArray().put(entry).toString()))
            .remove(legacyKeyFor(walletId))
            .commit()
    }

    fun list(context: Context, walletId: String): List<VaultEntry> {
        val p = prefs(context)
        migrateLegacy(walletId, p)
        val encoded = p.getString(listKeyFor(walletId), null) ?: return emptyList()
        val plain = decrypt(encoded) ?: return emptyList()
        val array = JSONArray(plain)
        return (0 until array.length()).map { i ->
            val json = array.getJSONObject(i)
            val scalars = (0 until json.getJSONArray("scalars").length()).map {
                json.getJSONArray("scalars").getString(it)
            }
            VaultEntry(
                index = json.getInt("index"),
                vault = PqsbVault.fromParts(
                    scalarHex = scalars,
                    keyHex = json.getString("key"),
                    limits = (0 until json.getJSONArray("limits").length()).map {
                        json.getJSONArray("limits").getInt(it)
                    },
                    pins = json.getInt("pins"),
                ),
                spentTxid = if (json.isNull("spent_by")) null else json.optString("spent_by"),
            )
        }.sortedBy { it.index }
    }

    fun load(context: Context, walletId: String, index: Int): VaultEntry? =
        list(context, walletId).firstOrNull { it.index == index }

    fun save(context: Context, walletId: String, index: Int, vault: PqsbVault) {
        val entries = list(context, walletId).filter { it.index != index }.toMutableList()
        entries += VaultEntry(index, vault, null)
        write(context, walletId, entries)
    }

    fun markSpent(context: Context, walletId: String, index: Int, txid: String) {
        val entries = list(context, walletId).map {
            if (it.index == index) it.copy(spentTxid = txid) else it
        }
        write(context, walletId, entries)
    }

    fun remove(context: Context, walletId: String, index: Int) {
        write(context, walletId, list(context, walletId).filter { it.index != index })
    }

    fun clear(context: Context, walletId: String) {
        prefs(context).edit()
            .remove(listKeyFor(walletId))
            .remove(legacyKeyFor(walletId))
            .commit()
    }

    fun nextIndex(context: Context, walletId: String): Int {
        val indexes = list(context, walletId).map { it.index }
        return (0..Int.MAX_VALUE).firstOrNull { it !in indexes } ?: indexes.size
    }

    private fun write(context: Context, walletId: String, entries: List<VaultEntry>) {
        val array = JSONArray()
        entries.sortedBy { it.index }.forEach { entry ->
            array.put(
                JSONObject()
                    .put("index", entry.index)
                    .put("scalars", JSONArray(entry.vault.scalars.map { it.toString(16).padStart(64, '0') }))
                    .put("key", entry.vault.key.toString(16).padStart(64, '0'))
                    .put("limits", JSONArray(entry.vault.limits))
                    .put("pins", entry.vault.pins)
                    .put("spent_by", entry.spentTxid ?: JSONObject.NULL),
            )
        }
        prefs(context).edit().putString(listKeyFor(walletId), encrypt(array.toString())).commit()
    }
}
