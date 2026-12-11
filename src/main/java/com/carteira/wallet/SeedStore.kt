package com.carteira.wallet

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Seed e passphrase cifradas com AES-256-GCM, chave não exportável no
 * Android Keystore. O que vai para SharedPreferences é só IV + texto cifrado.
 * Valores em texto puro de versões anteriores são migrados na primeira leitura.
 */
object SeedStore {
    private const val PREFS = "carteira_seed"
    private const val KEY_MNEMONIC = "mnemonic"
    private const val KEY_PASSPHRASE = "passphrase"
    private const val ENC_SUFFIX = "_enc"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "carteira_seed_key"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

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
        val out = cipher.iv + cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(out, Base64.NO_WRAP)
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

    data class Entry(val id: String, val name: String)

    private const val K_IDS = "ids"
    private const val K_ACTIVE = "active"

    /** Id da carteira que já existia antes do suporte a várias (mantém os dados de SP dela). */
    const val LEGACY_ID = "w1"

    private fun ids(p: android.content.SharedPreferences): List<String> =
        (p.getString(K_IDS, "") ?: "").split(",").filter { it.isNotBlank() }

    /** Move a seed única de versões antigas (texto puro ou cifrada) para a carteira "w1". */
    private fun migrateLegacy(context: Context) {
        val p = prefs(context)
        val plain = p.getString(KEY_MNEMONIC, null)
        val enc = p.getString(KEY_MNEMONIC + ENC_SUFFIX, null)
        if (plain == null && enc == null) return
        val editor = p.edit()
        if (ids(p).isEmpty()) {
            val mEnc = enc ?: encrypt(plain!!)
            val pEnc = p.getString(KEY_PASSPHRASE + ENC_SUFFIX, null)
                ?: encrypt(p.getString(KEY_PASSPHRASE, "") ?: "")
            editor.putString("m_$LEGACY_ID", mEnc).putString("p_$LEGACY_ID", pEnc)
                .putString("n_$LEGACY_ID", "Carteira 1")
                .putString(K_IDS, LEGACY_ID).putString(K_ACTIVE, LEGACY_ID)
        }
        editor.remove(KEY_MNEMONIC).remove(KEY_PASSPHRASE)
            .remove(KEY_MNEMONIC + ENC_SUFFIX).remove(KEY_PASSPHRASE + ENC_SUFFIX).commit()
    }

    fun list(context: Context): List<Entry> {
        migrateLegacy(context)
        val p = prefs(context)
        return ids(p).map { Entry(it, p.getString("n_$it", null) ?: "Carteira") }
    }

    fun activeId(context: Context): String? {
        migrateLegacy(context)
        val p = prefs(context)
        val all = ids(p)
        return p.getString(K_ACTIVE, null)?.takeIf { it in all } ?: all.firstOrNull()
    }

    fun setActive(context: Context, id: String) {
        migrateLegacy(context)
        require(id in ids(prefs(context))) { "carteira inexistente" }
        prefs(context).edit().putString(K_ACTIVE, id).commit()
    }

    fun mnemonic(context: Context, id: String? = activeId(context)): String? {
        if (id == null) return null
        return prefs(context).getString("m_$id", null)?.let { decrypt(it) }
    }

    fun passphrase(context: Context, id: String? = activeId(context)): String {
        if (id == null) return ""
        return prefs(context).getString("p_$id", null)?.let { decrypt(it) } ?: ""
    }

    fun hasSeed(context: Context): Boolean = list(context).isNotEmpty()

    /**
     * Carteira já salva com estas palavras e esta passphrase (ou null). Lança se as
     * palavras existem com outra passphrase: o LN Address e o armazenamento local são
     * identificados só pelas palavras, então duas carteiras assim se misturariam.
     */
    fun findExisting(context: Context, mnemonic: String, passphrase: String): Entry? {
        for (entry in list(context)) {
            if (mnemonic(context, entry.id) == mnemonic) {
                require(passphrase(context, entry.id) == passphrase) {
                    "Já existe a carteira \"${entry.name}\" com estas palavras e outra passphrase. Isso ainda não é suportado."
                }
                return entry
            }
        }
        return null
    }

    /** Salva uma carteira nova (ou reaproveita a idêntica) e a torna ativa. */
    fun add(context: Context, name: String, mnemonic: String, passphrase: String): Entry {
        findExisting(context, mnemonic, passphrase)?.let { setActive(context, it.id); return it }
        val p = prefs(context)
        val id = "w" + java.lang.Long.toString(System.currentTimeMillis(), 36)
        val clean = name.trim().take(30).ifBlank { "Carteira ${ids(p).size + 1}" }
        p.edit()
            .putString("m_$id", encrypt(mnemonic)).putString("p_$id", encrypt(passphrase))
            .putString("n_$id", clean)
            .putString(K_IDS, (ids(p) + id).joinToString(","))
            .putString(K_ACTIVE, id)
            .commit()
        return Entry(id, clean)
    }

    fun rename(context: Context, id: String, name: String) {
        val clean = name.trim().take(30)
        if (clean.isNotBlank()) prefs(context).edit().putString("n_$id", clean).commit()
    }

    /** Apaga a seed deste aparelho. Se era a ativa, passa para a primeira que restar. */
    fun remove(context: Context, id: String) {
        val p = prefs(context)
        val rest = ids(p).filter { it != id }
        val editor = p.edit().remove("m_$id").remove("p_$id").remove("n_$id").putString(K_IDS, rest.joinToString(","))
        if (p.getString(K_ACTIVE, null) == id) {
            if (rest.isEmpty()) editor.remove(K_ACTIVE) else editor.putString(K_ACTIVE, rest.first())
        }
        editor.commit()
    }

    fun walletId(mnemonic: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(mnemonic.trim().toByteArray(Charsets.UTF_8))
        return "pqsb-pocket-" + digest.take(16).joinToString("") { "%02x".format(it) }
    }
}
