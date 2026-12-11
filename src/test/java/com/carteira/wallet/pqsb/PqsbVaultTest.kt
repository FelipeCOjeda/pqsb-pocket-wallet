package com.carteira.wallet.pqsb

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PqsbVaultTest {
    private fun hex(s: String) = ByteArray(s.length / 2) {
        s.substring(it * 2, it * 2 + 2).toInt(16).toByte()
    }

    @Test
    fun generatedSegwitLayoutMatchesPaperShape() {
        val vault = PqsbVault.generate(bits = 80, test = true)
        assertEquals(79, vault.n)
        assertEquals(9, vault.h)
        assertEquals(4, vault.pins)
        assertEquals(1_985, vault.script.size)
        assertEquals(201, PqsbScript.countOps(vault.script))
        assertEquals(10, vault.codes.size)
        assertTrue(vault.address.startsWith("bc1q"))
    }

    @Test
    fun scriptBuilderMatchesReferenceLayout() {
        val commitments = (1..10).map { i -> ByteArray(20) { i.toByte() } }
        val publicKey = byteArrayOf(2) + ByteArray(32) { 3 }
        val script = PqsbScript.buildScript(commitments, publicKey, listOf(59, 59, 59), pins = 1)
        assertEquals(
            "140a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a" +
                "140909090909090909090909090909090909090909" +
                "140808080808080808080808080808080808080808" +
                "140707070707070707070707070707070707070707" +
                "140606060606060606060606060606060606060606" +
                "140505050505050505050505050505050505050505" +
                "140404040404040404040404040404040404040404" +
                "140303030303030303030303030303030303030303" +
                "140202020202020202020202020202020202020202" +
                "140101010101010101010101010101010101010101" +
                "5a797a5c79a988597a7a5d7aa6885c7a7a5d79a9885f7a7a6079a9886d6d6d" +
                "785379ad537982013b8878adabadad" +
                "785379ad537982013b8878adabadad" +
                "785379ad537982013b8878adabadad" +
                "21020303030303030303030303030303030303030303030303030303030303030303ac",
            script.joinToString("") { "%02x".format(it) },
        )
        assertEquals(57, PqsbScript.countOps(script))
        assertEquals(listOf(254, 269, 284), PqsbScript.separatorsAfter(script).toList())
    }

    @Test
    fun findsAndVerifiesTestSpend() {
        val vault = PqsbVault.generate(bits = 80, test = true)
        val prevTxId = ByteArray(32) { it.toByte() }
        val input = PqsbInput(prevTxId = prevTxId, prevIndex = 0)
        val destScript = hex("0014751e76e8199196d454941c45d1b3a323f1433bd6")

        val signed = vault.findSpend(
            input = input,
            amountSats = 100_000L,
            destinationScript = destScript,
            destinationValue = 90_000L,
            startNonce = 0,
            maxNonce = 50_000,
        )
        assertNotNull(signed)

        val found = signed ?: error("spend nao encontrado")
        val nonce = ByteArray(32).also { java.nio.ByteBuffer.wrap(it).putInt(found.nonce) }
        val tx = vault.buildUnsigned(input, destScript, 90_000L, nonce)
        val solution = vault.findSolution(tx, 100_000L)
        assertNotNull(solution)
        assertTrue(vault.verifySolution(tx, 100_000L, solution!!))
        assertEquals(10_000L, found.feeSats)
    }
}
