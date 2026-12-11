package com.carteira.wallet.pqsb

import java.security.MessageDigest
import java.security.Security
import org.bouncycastle.jce.provider.BouncyCastleProvider

/**
 * Utilitarios de Bitcoin Script e hash para o cofre PQSB-segwit.
 *
 * Implementacao local, sem copiar o codigo do repositorio PQSB: as constantes
 * de Script sao definidas pelo protocolo Bitcoin e as funcoes de push/numero
 * seguem o consenso do Bitcoin Core.
 */
object PqsbScript {
    const val OP_0: Int = 0x00
    const val OP_PUSHDATA1: Int = 0x4c
    const val OP_PUSHDATA2: Int = 0x4d
    const val OP_1: Int = 0x51
    const val OP_DROP: Int = 0x75
    const val OP_2DROP: Int = 0x6d
    const val OP_OVER: Int = 0x78
    const val OP_PICK: Int = 0x79
    const val OP_ROLL: Int = 0x7a
    const val OP_SIZE: Int = 0x82
    const val OP_EQUALVERIFY: Int = 0x88
    const val OP_ADD: Int = 0x93
    const val OP_HASH160: Int = 0xa9
    const val OP_RIPEMD160: Int = 0xa6
    const val OP_CODESEPARATOR: Int = 0xab
    const val OP_CHECKSIG: Int = 0xac
    const val OP_CHECKSIGVERIFY: Int = 0xad
    const val OP_RETURN: Int = 0x6a

    private const val MAX_PUSH = 520

    init {
        val existing = Security.getProvider("BC")
        if (existing == null || existing !is BouncyCastleProvider) {
            Security.removeProvider("BC")
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun doubleSha256(data: ByteArray): ByteArray = sha256(sha256(data))

    fun ripemd160(data: ByteArray): ByteArray =
        MessageDigest.getInstance("RIPEMD160", "BC").digest(data)

    fun hash160(data: ByteArray): ByteArray = ripemd160(sha256(data))

    /** Menor push possivel de uma sequencia de bytes. */
    fun push(data: ByteArray): ByteArray {
        val n = data.size
        require(n <= MAX_PUSH) { "push maior que $MAX_PUSH bytes" }
        return when {
            n == 0 -> byteArrayOf(OP_0.toByte())
            n <= 75 -> byteArrayOf(n.toByte()) + data
            n <= 255 -> byteArrayOf(OP_PUSHDATA1.toByte(), n.toByte()) + data
            else -> byteArrayOf(OP_PUSHDATA2.toByte()) + byteArrayOf(
                (n and 0xff).toByte(),
                ((n shr 8) and 0xff).toByte(),
            ) + data
        }
    }

    /** Numero CScript em sua forma mais curta, sem sinal negativo. */
    fun encodeNum(value: Int): ByteArray {
        require(value >= 0) { "somente numeros nao negativos" }
        if (value == 0) return byteArrayOf()
        val out = ArrayList<Byte>()
        var v = value
        while (v != 0) {
            out.add((v and 0xff).toByte())
            v = v ushr 8
        }
        if ((out.last().toInt() and 0x80) != 0) out.add(0)
        return out.toByteArray()
    }

    /** Menor push de um numero: OP_0, OP_1..OP_16 ou push dos bytes. */
    fun num(value: Int): ByteArray {
        require(value >= 0) { "somente numeros nao negativos" }
        return when {
            value == 0 -> byteArrayOf(OP_0.toByte())
            value in 1..16 -> byteArrayOf((OP_1 + value - 1).toByte())
            else -> push(encodeNum(value))
        }
    }

    /** Offset logo apos cada OP_CODESEPARATOR. */
    fun separatorsAfter(script: ByteArray): IntArray {
        val out = ArrayList<Int>()
        var at = 0
        var i = 0
        while (i < script.size) {
            val op = script[i].toInt() and 0xff
            var end = i + 1
            when {
                op in 1..0x4b -> end = i + 1 + op
                op == OP_PUSHDATA1 -> {
                    require(i + 1 < script.size) { "OP_PUSHDATA1 sem tamanho" }
                    end = i + 2 + (script[i + 1].toInt() and 0xff)
                }
                op == OP_PUSHDATA2 -> {
                    require(i + 2 < script.size) { "OP_PUSHDATA2 sem tamanho" }
                    val len = (script[i + 1].toInt() and 0xff) or
                        ((script[i + 2].toInt() and 0xff) shl 8)
                    end = i + 3 + len
                }
                op == 0x4e -> {
                    require(i + 4 < script.size) { "OP_PUSHDATA4 sem tamanho" }
                    val len = (script[i + 1].toInt() and 0xff) or
                        ((script[i + 2].toInt() and 0xff) shl 8) or
                        ((script[i + 3].toInt() and 0xff) shl 16) or
                        ((script[i + 4].toInt() and 0xff) shl 24)
                    end = i + 5 + len
                }
            }
            require(end <= script.size) { "push passa do fim do script" }
            at += end - i
            if (op == OP_CODESEPARATOR) out.add(at)
            i = end
        }
        return out.toIntArray()
    }

    /** Operacoes contadas no limite de 201 do consenso. */
    fun countOps(script: ByteArray): Int {
        var ops = 0
        var i = 0
        var lastSmallNum: Int? = null
        while (i < script.size) {
            val op = script[i].toInt() and 0xff
            if (op > 0x60) ops++
            if (op in 0x51..0x60) lastSmallNum = op - 0x50 else lastSmallNum = null
            when {
                op in 1..0x4b -> i += 1 + op
                op == OP_PUSHDATA1 -> i += 2 + (script[i + 1].toInt() and 0xff)
                op == OP_PUSHDATA2 -> {
                    val len = (script[i + 1].toInt() and 0xff) or
                        ((script[i + 2].toInt() and 0xff) shl 8)
                    i += 3 + len
                }
                op == 0x4e -> {
                    val len = (script[i + 1].toInt() and 0xff) or
                        ((script[i + 2].toInt() and 0xff) shl 8) or
                        ((script[i + 3].toInt() and 0xff) shl 16) or
                        ((script[i + 4].toInt() and 0xff) shl 24)
                    i += 5 + len
                }
                else -> i++
            }
        }
        return ops
    }

    fun buildScript(
        commitments: List<ByteArray>,
        publicKey: ByteArray,
        limits: List<Int>,
        pins: Int,
    ): ByteArray {
        val n = commitments.size
        val h = limits.size
        require(pins <= h)
        require(commitments.all { it.size == 20 }) { "commitments precisam ter 20 bytes" }

        val s = ArrayList<Byte>()
        for (j in n downTo 1) s += push(commitments[j - 1]).toList()

        // O witness fica abaixo do pool de commitments. Para calcular os
        // depths dos OP_ROLL/OP_PICK, montamos a lista de itens do witness na
        // ordem reversa de execucao (ultimo item primeiro).
        val below = ArrayList<String>()
        for (i in h - 1 downTo 0) {
            if (i < pins) below.add("tag$i")
            below.add("T$i")
            below.add("A$i")
            below.add("H$i")
            below.add("B$i")
            below.add("idx$i")
        }

        var pool = n
        var top = 0
        fun depth(label: String): Int =
            top + pool + below.size - 1 - below.indexOf(label)

        for (i in 0 until h) {
            if (i < pins) {
                s += num(depth("idx$i")).toList()
                s += OP_PICK.toByte()
            } else {
                s += num(depth("idx$i")).toList()
                s += OP_ROLL.toByte()
                below.removeAt(below.indexOf("idx$i"))
            }
            s += OP_ROLL.toByte()
            pool--
            top = 1
            s += num(depth("H$i")).toList()
            s += byteArrayOf(OP_PICK.toByte(), OP_HASH160.toByte(), OP_EQUALVERIFY.toByte()).toList()
            top = 0
            if (i < pins) {
                s += num(depth("idx$i")).toList()
                s += OP_ROLL.toByte()
                below.removeAt(below.indexOf("idx$i"))
                if (i > 0) {
                    s += num(i).toList()
                    s += OP_ADD.toByte()
                }
                s += OP_ROLL.toByte()
                pool--
                top = 1
                s += num(depth("tag$i")).toList()
                s += byteArrayOf(OP_ROLL.toByte(), OP_RIPEMD160.toByte(), OP_EQUALVERIFY.toByte()).toList()
                below.removeAt(below.indexOf("tag$i"))
                top = 0
            }
        }

        repeat(pool / 2) { s += OP_2DROP.toByte() }
        if (pool % 2 != 0) s += OP_DROP.toByte()

        for (i in 0 until h) {
            s += byteArrayOf(OP_OVER.toByte()).toList()
            s += num(3).toList()
            s += byteArrayOf(OP_PICK.toByte(), OP_CHECKSIGVERIFY.toByte()).toList()
            s += num(3).toList()
            s += byteArrayOf(OP_PICK.toByte(), OP_SIZE.toByte()).toList()
            s += num(limits[i]).toList()
            s += byteArrayOf(OP_EQUALVERIFY.toByte(), OP_OVER.toByte(), OP_CHECKSIGVERIFY.toByte()).toList()
            s += byteArrayOf(OP_CODESEPARATOR.toByte(), OP_CHECKSIGVERIFY.toByte(), OP_CHECKSIGVERIFY.toByte()).toList()
        }

        s += push(publicKey).toList()
        s += OP_CHECKSIG.toByte()
        return s.toByteArray()
    }
}
