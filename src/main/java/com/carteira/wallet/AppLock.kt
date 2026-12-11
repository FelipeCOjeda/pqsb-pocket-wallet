package com.carteira.wallet

import android.content.Context
import android.os.SystemClock
import androidx.biometric.BiometricManager
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * Bloqueio de acesso ao app: senha (PBKDF2) e, opcionalmente, digital/biometria.
 * É uma trava de interface: impede abrir o app, mas as seeds seguem cifradas pelo
 * Keystore do aparelho e não dependem desta senha.
 */
object AppLock {
    private const val PREFS = "app_lock"
    private const val K_SALT = "salt"
    private const val K_HASH = "hash"
    private const val K_BIO = "biometric"
    private const val K_TIMEOUT = "timeout_ms"
    private const val K_FAILS = "fails"
    private const val K_LOCKED_UNTIL = "locked_until"
    private const val ITERATIONS = 150_000
    const val MIN_LENGTH = 6
    private const val GRACE_MS = 2_000L // recriação da tela (tema/rotação) não conta como saída
    const val DEFAULT_TIMEOUT_MS = 60_000L

    @Volatile var unlocked = false
        private set
    @Volatile private var leftAt = 0L

    sealed class Result {
        object Ok : Result()
        data class Wrong(val failsLeftBeforeDelay: Int) : Result()
        data class Throttled(val seconds: Long) : Result()
    }

    private fun prefs(context: Context) = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun isSet(context: Context) = prefs(context).contains(K_HASH)

    private fun hash(password: String, salt: ByteArray): ByteArray =
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(PBEKeySpec(password.toCharArray(), salt, ITERATIONS, 256)).encoded

    fun setPassword(context: Context, password: String) {
        require(password.length >= MIN_LENGTH) { "A senha precisa ter pelo menos $MIN_LENGTH caracteres." }
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        prefs(context).edit()
            .putString(K_SALT, salt.toHex()).putString(K_HASH, hash(password, salt).toHex())
            .putInt(K_FAILS, 0).putLong(K_LOCKED_UNTIL, 0).commit()
    }

    fun verify(context: Context, password: String): Result {
        val p = prefs(context)
        val now = System.currentTimeMillis()
        val until = p.getLong(K_LOCKED_UNTIL, 0)
        if (until > now) return Result.Throttled((until - now + 999) / 1000)
        val salt = p.getString(K_SALT, null)?.fromHex() ?: return Result.Wrong(0)
        val expected = p.getString(K_HASH, null)?.fromHex() ?: return Result.Wrong(0)
        if (MessageDigest.isEqual(hash(password, salt), expected)) {
            p.edit().putInt(K_FAILS, 0).putLong(K_LOCKED_UNTIL, 0).commit()
            return Result.Ok
        }
        val fails = p.getInt(K_FAILS, 0) + 1
        // A partir da 5ª tentativa errada, espera crescente: 30 s, 60 s, 2 min... até 15 min.
        val delayMs = if (fails >= 5) minOf(30_000L shl (fails - 5).coerceAtMost(5), 15 * 60_000L) else 0L
        p.edit().putInt(K_FAILS, fails).putLong(K_LOCKED_UNTIL, if (delayMs > 0) now + delayMs else 0).commit()
        return if (delayMs > 0) Result.Throttled(delayMs / 1000) else Result.Wrong(5 - fails)
    }

    fun biometricEnabled(context: Context) = prefs(context).getBoolean(K_BIO, false)
    fun setBiometricEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(K_BIO, enabled).apply()
    }

    fun biometricAvailable(context: Context): Boolean =
        BiometricManager.from(context).canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.BIOMETRIC_WEAK,
        ) == BiometricManager.BIOMETRIC_SUCCESS

    /** Tempo fora do app até pedir a senha de novo (0 = ao sair). */
    fun timeoutMs(context: Context) = prefs(context).getLong(K_TIMEOUT, DEFAULT_TIMEOUT_MS)
    fun setTimeoutMs(context: Context, ms: Long) {
        prefs(context).edit().putLong(K_TIMEOUT, ms).apply()
    }

    fun markUnlocked() { unlocked = true; leftAt = 0 }
    fun lockNow() { unlocked = false }
    fun markLeft() { if (unlocked) leftAt = SystemClock.elapsedRealtime() }

    fun shouldLock(context: Context): Boolean {
        if (!unlocked) return true
        if (leftAt == 0L) return false
        val away = SystemClock.elapsedRealtime() - leftAt
        return away > maxOf(timeoutMs(context), GRACE_MS)
    }

    /** "Esqueci a senha": apaga todas as carteiras e a senha deste aparelho. */
    fun wipeEverything(context: Context) {
        for (entry in SeedStore.list(context)) {
            SeedStore.remove(context, entry.id)
        }
        prefs(context).edit().clear().commit()
        unlocked = false
    }

    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
    private fun String.fromHex() = ByteArray(length / 2) { substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
