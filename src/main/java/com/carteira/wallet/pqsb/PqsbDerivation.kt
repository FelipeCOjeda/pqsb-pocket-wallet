package com.carteira.wallet.pqsb

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.Normalizer
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Derivação determinística usada pela versão original do PQSB Pocket.
 *
 * O APK original expõe este contrato em VaultCrypto:
 * - seed = PBKDF2-HMAC-SHA512(mnemonic NFKD, "mnemonic" + passphrase NFKD, 2048, 512)
 * - cofre = HMAC-SHA512(seed, "pqsb-pocket-v1/<network>/80/<index>")
 * - as 79 células são embaralhadas e os scalars são sorteados deterministicamente.
 */
object PqsbDerivation {
    private val LIMITS = listOf(56, 59, 59, 59, 59, 59, 59, 59, 59)
    private const val PINS = 4
    private const val CELLS = 79

    fun seed(mnemonic: String, passphrase: String): ByteArray {
        val normalizedMnemonic = normalize(mnemonic)
        val normalizedPassphrase = normalize(passphrase)
        val salt = ("mnemonic" + normalizedPassphrase).toByteArray(StandardCharsets.UTF_8)
        val spec = PBEKeySpec(normalizedMnemonic.toCharArray(), salt, 2048, 512)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
            .generateSecret(spec)
            .encoded
    }

    fun derive(seed: ByteArray, index: Int, network: String = "mainnet"): PqsbVault {
        require(index >= 0) { "Índice ou rede inválidos." }
        require(network == "mainnet" || network == "testnet") { "Índice ou rede inválidos." }

        val path = "pqsb-pocket-v1/$network/80/$index"
        val root = hmacSha512(seed, path.toByteArray(StandardCharsets.UTF_8))
        val rng = DerivationStream(root)

        val cells = IntArray(CELLS) { it }
        for (i in CELLS - 1 downTo 1) {
            val j = rng.below(BigInteger.valueOf(i.toLong() + 1L)).toInt()
            val tmp = cells[i]
            cells[i] = cells[j]
            cells[j] = tmp
        }

        val l = BigInteger.ONE.shiftLeft(247).subtract(BigInteger.ONE)
        val lo = l.add(BigInteger.ONE)
        val hi = PqsbSecp.N.subtract(BigInteger.ONE)
            .divide(BigInteger.valueOf(2L))
            .subtract(l)
        val width = hi.subtract(lo).add(BigInteger.ONE).divide(BigInteger.valueOf(CELLS.toLong()))
        val spread = width.subtract(l.shiftLeft(1)).subtract(BigInteger.ONE)
        require(spread.bitLength() >= 201) { "Células PQSB insuficientes." }

        val scalars = cells.map { cell ->
            lo.add(width.multiply(BigInteger.valueOf(cell.toLong())))
                .add(rng.below(spread))
        }
        val key = rng.below(PqsbSecp.N.subtract(BigInteger.ONE)).add(BigInteger.ONE)

        return PqsbVault.fromParts(
            scalarHex = scalars.map { it.toString(16).padStart(64, '0') },
            keyHex = key.toString(16).padStart(64, '0'),
            limits = LIMITS,
            pins = PINS,
        )
    }

    private fun normalize(value: String): String =
        Normalizer.normalize(value.trim().lowercase(Locale.ROOT), Normalizer.Form.NFKD)

    private fun hmacSha512(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA512")
        mac.init(SecretKeySpec(key, "HmacSHA512"))
        return mac.doFinal(data)
    }

    private class DerivationStream(private val key: ByteArray) {
        private var counter = 0L

        fun below(n: BigInteger): BigInteger {
            val bytes = (n.bitLength() + 7) / 8
            val excess = bytes * 8 - n.bitLength()
            while (true) {
                val nonce = ByteBuffer.allocate(8).putLong(counter++).array()
                val block = hmacSha512(key, nonce)
                val valueBytes = block.copyOf(bytes)
                valueBytes[0] = (valueBytes[0].toInt() and (0xff ushr excess)).toByte()
                val candidate = BigInteger(1, valueBytes)
                if (candidate < n) return candidate
            }
        }
    }
}
