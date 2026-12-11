package com.carteira.wallet.pqsb

object PqsbAddress {
    private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    private const val BECH32_CONST = 1
    private const val BECH32M_CONST = 0x2bc830a3
    private val GENERATOR = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)

    fun scriptPubKeyP2wsh(script: ByteArray): ByteArray {
        val program = PqsbScript.sha256(script)
        return byteArrayOf(0x00, 0x20) + program
    }

    fun addressP2wsh(script: ByteArray): String {
        val program = PqsbScript.sha256(script)
        return encodeSegwit("bc", 0, program)
    }

    private fun encodeSegwit(hrp: String, version: Int, program: ByteArray): String {
        require(version in 0..16)
        when (version) {
            0 -> require(program.size == 20 || program.size == 32)
            1 -> require(program.size == 32)
            else -> require(program.size in 2..40)
        }
        val spec = if (version == 0) BECH32_CONST else BECH32M_CONST
        val data = intArrayOf(version) + convertBits(program, 8, 5, true)
        val checksum = createChecksum(hrp, data, spec)
        return hrp + "1" + (data + checksum).joinToString("") { CHARSET[it].toString() }
    }

    private fun createChecksum(hrp: String, data: IntArray, spec: Int): IntArray {
        val values = hrpExpand(hrp) + data + IntArray(6)
        val pm = polymod(values) xor spec
        return IntArray(6) { (pm shr (5 * (5 - it))) and 31 }
    }

    private fun hrpExpand(hrp: String): IntArray {
        val ret = IntArray(hrp.length * 2 + 1)
        for (i in hrp.indices) {
            ret[i] = hrp[i].code shr 5
            ret[i + hrp.length + 1] = hrp[i].code and 31
        }
        ret[hrp.length] = 0
        return ret
    }

    private fun polymod(values: IntArray): Int {
        var chk = 1
        for (v in values) {
            val top = chk ushr 25
            chk = (chk and 0x1ffffff) shl 5 xor v
            for (i in 0..4) if (((top shr i) and 1) != 0) chk = chk xor GENERATOR[i]
        }
        return chk
    }

    private fun convertBits(data: ByteArray, fromBits: Int, toBits: Int, pad: Boolean): IntArray {
        var acc = 0
        var bits = 0
        val out = ArrayList<Int>()
        val maxv = (1 shl toBits) - 1
        for (value in data) {
            acc = (acc shl fromBits) or (value.toInt() and 0xff)
            bits += fromBits
            while (bits >= toBits) {
                bits -= toBits
                out.add((acc shr bits) and maxv)
            }
        }
        if (pad && bits > 0) out.add((acc shl (toBits - bits)) and maxv)
        return out.toIntArray()
    }
}
