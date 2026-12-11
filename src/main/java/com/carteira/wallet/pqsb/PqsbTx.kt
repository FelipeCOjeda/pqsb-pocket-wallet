package com.carteira.wallet.pqsb

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class PqsbInput(
    val prevTxId: ByteArray,
    val prevIndex: Int,
    val sequence: Long = 0xfffffffdL,
)

data class PqsbOutput(
    val valueSats: Long,
    val scriptPubKey: ByteArray,
)

data class PqsbUnsignedTx(
    val version: Int = 2,
    val inputs: List<PqsbInput>,
    val outputs: List<PqsbOutput>,
    val lockTime: Long = 0L,
)

object PqsbTx {
    private const val SIGHASH_ALL = 0x01

    fun serialize(tx: PqsbUnsignedTx, witness: List<List<ByteArray>>? = null): ByteArray {
        val hasWitness = witness != null && witness.any { it.isNotEmpty() }
        val out = ByteArrayOutputStream()
        writeInt32LE(out, tx.version.toLong())
        if (hasWitness) {
            out.write(0)
            out.write(1)
        }
        writeVarInt(out, tx.inputs.size.toLong())
        for (input in tx.inputs) {
            out.write(input.prevTxId)
            writeInt32LE(out, input.prevIndex.toLong())
            writeVarInt(out, 0)
            writeUInt32LE(out, input.sequence)
        }
        writeVarInt(out, tx.outputs.size.toLong())
        for (output in tx.outputs) {
            writeInt64LE(out, output.valueSats)
            writeVarInt(out, output.scriptPubKey.size.toLong())
            out.write(output.scriptPubKey)
        }
        if (hasWitness) {
            for (stack in witness!!) {
                writeVarInt(out, stack.size.toLong())
                for (item in stack) {
                    writeVarInt(out, item.size.toLong())
                    out.write(item)
                }
            }
        }
        writeUInt32LE(out, tx.lockTime)
        return out.toByteArray()
    }

    fun txid(tx: PqsbUnsignedTx): String {
        val stripped = serialize(tx, null)
        return PqsbScript.doubleSha256(stripped).reversedArray().joinToString("") { "%02x".format(it) }
    }

    fun vsize(tx: PqsbUnsignedTx, witness: List<List<ByteArray>>): Int {
        val stripped = serialize(tx, null).size
        val full = serialize(tx, witness).size
        val weight = stripped * 3 + full
        return (weight + 3) / 4
    }

    fun bip143Digest(
        tx: PqsbUnsignedTx,
        inputIndex: Int,
        scriptCode: ByteArray,
        amountSats: Long,
    ): ByteArray {
        val input = tx.inputs[inputIndex]
        val hashPrevouts = PqsbScript.doubleSha256(concat(tx.inputs.map { it.prevTxId + int32LE(it.prevIndex.toLong()) }))
        val hashSequence = PqsbScript.doubleSha256(concat(tx.inputs.map { uint32LE(it.sequence) }))
        val outputs = ByteArrayOutputStream()
        for (output in tx.outputs) {
            writeInt64LE(outputs, output.valueSats)
            writeVarInt(outputs, output.scriptPubKey.size.toLong())
            outputs.write(output.scriptPubKey)
        }
        val hashOutputs = PqsbScript.doubleSha256(outputs.toByteArray())

        val preimage = ByteArrayOutputStream()
        writeInt32LE(preimage, tx.version.toLong())
        preimage.write(hashPrevouts)
        preimage.write(hashSequence)
        preimage.write(input.prevTxId)
        writeInt32LE(preimage, input.prevIndex.toLong())
        writeVarInt(preimage, scriptCode.size.toLong())
        preimage.write(scriptCode)
        writeInt64LE(preimage, amountSats)
        writeUInt32LE(preimage, input.sequence)
        preimage.write(hashOutputs)
        writeUInt32LE(preimage, tx.lockTime)
        writeInt32LE(preimage, SIGHASH_ALL.toLong())
        return PqsbScript.doubleSha256(preimage.toByteArray())
    }

    fun nonceOutput(nonce: ByteArray): PqsbOutput {
        require(nonce.size in 1..75) { "nonce precisa ter entre 1 e 75 bytes" }
        return PqsbOutput(0, byteArrayOf(PqsbScript.OP_RETURN.toByte(), nonce.size.toByte()) + nonce)
    }

    private fun concat(parts: List<ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        parts.forEach { out.write(it) }
        return out.toByteArray()
    }

    private fun int32LE(value: Long): ByteArray =
        ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value.toInt()).array()

    private fun uint32LE(value: Long): ByteArray =
        ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value.toInt()).array()

    private fun writeInt32LE(out: ByteArrayOutputStream, value: Long) = out.write(int32LE(value))

    private fun writeUInt32LE(out: ByteArrayOutputStream, value: Long) = out.write(uint32LE(value))

    private fun writeInt64LE(out: ByteArrayOutputStream, value: Long) {
        out.write(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array())
    }

    private fun writeVarInt(out: ByteArrayOutputStream, value: Long) {
        when {
            value < 0xfd -> out.write(value.toInt())
            value <= 0xffff -> {
                out.write(0xfd)
                out.write((value and 0xff).toInt())
                out.write(((value shr 8) and 0xff).toInt())
            }
            value <= 0xffffffffL -> {
                out.write(0xfe)
                out.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value.toInt()).array())
            }
            else -> {
                out.write(0xff)
                out.write(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array())
            }
        }
    }
}
