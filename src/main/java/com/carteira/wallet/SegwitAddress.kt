package com.carteira.wallet

/** Decodifica endereços bech32/bech32m de mainnet (bc1...) para scriptPubKey. */
object SegwitAddress {
    private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    private const val BECH32_CONST = 1
    private const val BECH32M_CONST = 0x2bc830a3
    private val GEN = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)

    fun toScriptPubKey(address: String): ByteArray {
        val addr = address.trim()
        require(addr == addr.lowercase() || addr == addr.uppercase()) { "endereço com maiúsculas e minúsculas misturadas" }
        val lower = addr.lowercase()
        val sep = lower.lastIndexOf('1')
        require(sep >= 1 && sep + 7 <= lower.length) { "endereço inválido" }
        require(lower.substring(0, sep) == "bc") { "só endereços de mainnet (bc1...) são aceitos" }
        val data = lower.substring(sep + 1).map {
            val i = CHARSET.indexOf(it)
            require(i >= 0) { "caractere inválido no endereço" }
            i
        }
        val checksum = polymod(hrpExpand("bc") + data)
        val version = data[0]
        require(version in 0..16) { "versão de witness inválida" }
        val expected = if (version == 0) BECH32_CONST else BECH32M_CONST
        require(checksum == expected) { "checksum do endereço inválido" }
        val program = convert5to8(data.subList(1, data.size - 6))
        require(program.size in 2..40) { "programa de witness inválido" }
        if (version == 0) require(program.size == 20 || program.size == 32) { "tamanho inválido para witness v0" }
        if (version == 1) require(program.size == 32) { "tamanho inválido para taproot" }
        val opVersion = if (version == 0) 0x00 else 0x50 + version
        return byteArrayOf(opVersion.toByte(), program.size.toByte()) + program
    }

    private fun convert5to8(data: List<Int>): ByteArray {
        var acc = 0
        var bits = 0
        val out = ArrayList<Byte>()
        for (v in data) {
            acc = (acc shl 5) or v
            bits += 5
            while (bits >= 8) {
                bits -= 8
                out.add(((acc shr bits) and 0xff).toByte())
            }
        }
        require(bits < 5 && ((acc shl (8 - bits)) and 0xff) == 0) { "padding inválido" }
        return out.toByteArray()
    }

    private fun hrpExpand(hrp: String): List<Int> =
        hrp.map { it.code shr 5 } + 0 + hrp.map { it.code and 31 }

    private fun polymod(values: List<Int>): Int {
        var chk = 1
        for (v in values) {
            val top = chk ushr 25
            chk = ((chk and 0x1ffffff) shl 5) xor v
            for (i in 0..4) if (((top shr i) and 1) != 0) chk = chk xor GEN[i]
        }
        return chk
    }
}
