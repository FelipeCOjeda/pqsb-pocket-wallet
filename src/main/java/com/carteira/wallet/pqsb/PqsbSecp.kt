package com.carteira.wallet.pqsb

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.math.BigInteger
import java.security.Security

/**
 * secp256k1, DER estrito e ECDSA para o PQSB-segwit.
 */
object PqsbSecp {
    private val CURVE = CustomNamedCurves.getByName("secp256k1")
    private val DOMAIN = ECDomainParameters(CURVE.curve, CURVE.g, CURVE.n, CURVE.h)

    val N: BigInteger = CURVE.n
    val HALF_N: BigInteger = N.shiftRight(1)
    val K: BigInteger = N.add(BigInteger.ONE).shiftRight(1)
    val K_INV: BigInteger = BigInteger.TWO

    /** r = x(K*G) mod q, o primeiro componente fixo dos openings PQSB. */
    val R_X: BigInteger = BigInteger(
        "3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63",
        16,
    )

    init {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
    }

    fun compressedPublicKey(privateKey: BigInteger): ByteArray {
        require(privateKey.signum() > 0 && privateKey < N) { "chave privada invalida" }
        return CURVE.g.multiply(privateKey).normalize().getEncoded(true)
    }

    fun compressedPoint(scalar: BigInteger): ByteArray {
        require(scalar.signum() > 0 && scalar < N) { "escalar invalido" }
        return CURVE.g.multiply(scalar).normalize().getEncoded(true)
    }

    fun sign(privateKey: BigInteger, digest: ByteArray): ByteArray {
        require(privateKey.signum() > 0 && privateKey < N) { "chave privada invalida" }
        require(digest.size == 32) { "digest precisa ter 32 bytes" }
        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
        signer.init(true, ECPrivateKeyParameters(privateKey, DOMAIN))
        val (r, sRaw) = signer.generateSignature(digest)
        val s = if (sRaw > HALF_N) N.subtract(sRaw) else sRaw
        return der(r, s)
    }

    fun verify(publicKey: ByteArray, digest: ByteArray, signature: ByteArray): Boolean {
        if (digest.size != 32 || publicKey.size != 33) return false
        val parsed = parseDer(signature) ?: return false
        val (r, s, hashType) = parsed
        if (hashType != 1) return false
        if (r.signum() <= 0 || s.signum() <= 0 || r >= N || s >= N) return false
        val point = runCatching { CURVE.curve.decodePoint(publicKey).normalize() }.getOrNull() ?: return false
        if (point.isInfinity) return false
        val verifier = ECDSASigner()
        verifier.init(false, ECPublicKeyParameters(point, DOMAIN))
        return runCatching { verifier.verifySignature(digest, r, s) }.getOrDefault(false)
    }

    fun der(r: BigInteger, s: BigInteger, hashType: Int = 1): ByteArray {
        val a = derInt(r)
        val b = derInt(s)
        val body = byteArrayOf(0x02, a.size.toByte()) + a +
            byteArrayOf(0x02, b.size.toByte()) + b
        return byteArrayOf(0x30, body.size.toByte()) + body + hashType.toByte()
    }

    fun derInt(value: BigInteger): ByteArray {
        require(value.signum() >= 0)
        var b = value.toByteArray()
        if (b.first().toInt() and 0x80 != 0) b = byteArrayOf(0) + b
        return b
    }

    fun derLength(value: BigInteger): Int = derInt(value).size

    fun parseDer(signature: ByteArray): Triple<BigInteger, BigInteger, Int>? {
        if (signature.size < 9 || signature.size > 73) return null
        if ((signature[0].toInt() and 0xff) != 0x30) return null
        if (signature[1].toInt() and 0xff != signature.size - 3) return null
        if ((signature[2].toInt() and 0xff) != 0x02) return null
        val lr = signature[3].toInt() and 0xff
        if (lr == 0 || 5 + lr >= signature.size) return null
        if ((signature[4].toInt() and 0x80) != 0) return null
        if (lr > 1 && signature[4] == 0.toByte() && (signature[5].toInt() and 0x80) == 0) return null
        if ((signature[4 + lr].toInt() and 0xff) != 0x02) return null
        val ls = signature[5 + lr].toInt() and 0xff
        if (ls == 0 || 6 + lr + ls != signature.size - 1) return null
        if ((signature[6 + lr].toInt() and 0x80) != 0) return null
        if (ls > 1 && signature[6 + lr] == 0.toByte() && (signature[7 + lr].toInt() and 0x80) == 0) return null
        val r = BigInteger(1, signature.copyOfRange(4, 4 + lr))
        val s = BigInteger(1, signature.copyOfRange(6 + lr, 6 + lr + ls))
        return Triple(r, s, signature.last().toInt() and 0xff)
    }

    fun bytesToInt(bytes: ByteArray): BigInteger = BigInteger(1, bytes)
}
