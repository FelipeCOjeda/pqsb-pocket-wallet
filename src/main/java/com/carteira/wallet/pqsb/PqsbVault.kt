package com.carteira.wallet.pqsb

import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.BitSet
import kotlin.math.min

data class PqsbSolution(
    val entries: List<Int>,
    val signs: List<Int>,
    val indexes: List<Int>,
    val tags: List<Int>,
)

data class PqsbSigned(
    val hex: String,
    val txid: String,
    val vsize: Int,
    val feeSats: Long,
    val nonce: Int,
)

/**
 * Cofre PQSB-segwit: gera um lock P2WSH com pins, monta a transacao, faz a
 * busca de nonce e constroi/valida o witness.
 *
 * Esta e uma reimplementacao independente a partir da construcao descrita no
 * paper; nao copia codigo do repositorio de referencia.
 */
class PqsbVault private constructor(
    val scalars: List<BigInteger>,
    val key: BigInteger,
    val limits: List<Int>,
    val pins: Int,
    val n: Int,
    val h: Int,
    val openings: List<ByteArray>,
    val tags: List<ByteArray>,
    val commitments: List<ByteArray>,
    val publicKey: ByteArray,
    val script: ByteArray,
    val codes: IntArray,
    val address: String,
    val cutoff: Int,
) {
    private val rInv: BigInteger by lazy { PqsbSecp.R_X.modInverse(PqsbSecp.N) }
    private val factorial = IntArray(h + 1).also { a ->
        a[0] = 1
        for (i in 1..h) a[i] = a[i - 1] * i
    }

    val scriptPubKey: ByteArray
        get() = PqsbAddress.scriptPubKeyP2wsh(script)

    /** Exporta o lock no formato aceito pelo builder PQSB (p2wsh-pins). */
    fun exportLockJson(network: String = "main"): String {
        val scalarArray = scalars.joinToString(",") {
            "\"${it.toString(16).padStart(64, '0')}\""
        }
        val limitsArray = limits.joinToString(",")
        val scriptHex = script.joinToString("") { "%02x".format(it) }
        val keyHex = key.toString(16).padStart(64, '0')
        return """{"lock":"p2wsh-pins","network":"$network","limits":[$limitsArray],"pins":$pins,"scalars":[$scalarArray],"key":"$keyHex","script":"$scriptHex","spent_by":null}"""
    }

    fun buildUnsigned(
        input: PqsbInput,
        destinationScript: ByteArray,
        destinationValue: Long,
        nonce: ByteArray,
    ): PqsbUnsignedTx {
        require(destinationValue > 0) { "valor de saida invalido" }
        require(input.prevTxId.size == 32) { "txid anterior invalido" }
        return PqsbUnsignedTx(
            version = 2,
            inputs = listOf(input),
            outputs = listOf(
                PqsbOutput(destinationValue, destinationScript),
                PqsbTx.nonceOutput(nonce),
            ),
            lockTime = 0L,
        )
    }

    fun findSolution(tx: PqsbUnsignedTx, amountSats: Long): PqsbSolution? {
        val candidates = Array(h) { emptyList<Candidate>() }
        val order = (0 until h).sortedBy { limits[it] }
        for (i in order) {
            candidates[i] = matches(
                z0 = digestInt(tx, amountSats, i + 1),
                z1 = digestInt(tx, amountSats, i),
                limit = limits[i],
            )
            if (candidates[i].isEmpty()) return null
        }
        return assign(candidates.map { it.toList() })
    }

    fun findSpend(
        input: PqsbInput,
        amountSats: Long,
        destinationScript: ByteArray,
        destinationValue: Long,
        startNonce: Int = 0,
        maxNonce: Int = 1_000_000,
        progress: (Int) -> Unit = {},
    ): PqsbSigned? {
        for (offset in 0 until maxNonce) {
            val nonceInt = startNonce + offset
            val nonce = nonceBytes(nonceInt)
            val tx = buildUnsigned(input, destinationScript, destinationValue, nonce)
            val solution = findSolution(tx, amountSats)
                ?: continue
            val witness = witness(tx, amountSats, solution)
            val full = PqsbTx.serialize(tx, listOf(witness))
            val vsize = PqsbTx.vsize(tx, listOf(witness))
            val fee = amountSats - destinationValue
            progress(offset)
            return PqsbSigned(
                hex = full.joinToString("") { "%02x".format(it) },
                txid = PqsbTx.txid(tx),
                vsize = vsize,
                feeSats = fee,
                nonce = nonceInt,
            )
        }
        return null
    }

    fun witness(tx: PqsbUnsignedTx, amountSats: Long, solution: PqsbSolution): List<ByteArray> {
        require(verifySolution(tx, amountSats, solution)) { "solucao PQSB invalida" }
        val digests = (0..h).map { digestBytes(tx, amountSats, it) }
        val groups = ArrayList<List<ByteArray>>()
        for (i in 0 until h) {
            val entry = solution.entries[i]
            val sign = solution.signs[i]
            val items = items(
                z0 = digestInt(tx, amountSats, i + 1),
                z1 = digestInt(tx, amountSats, i),
                scalar = scalars[entry],
                sign = sign,
            ) ?: error("items inesperadamente nulos")
            val group = ArrayList<ByteArray>()
            if (i < pins) group.add(tags[solution.tags[i]])
            group.add(items.first)
            group.add(items.second)
            group.add(openings[entry])
            group.add(items.third)
            group.add(PqsbScript.encodeNum(solution.indexes[i]))
            groups.add(group)
        }
        val ordinarySignature = PqsbSecp.sign(key, digests[h])
        return listOf(ordinarySignature) + groups.reversed().flatten() + script
    }

    fun verifySolution(tx: PqsbUnsignedTx, amountSats: Long, solution: PqsbSolution): Boolean {
        if (solution.entries.size != h || solution.signs.size != h) return false
        if (solution.entries.toSet().size != h) return false
        if (picks(solution.entries) == null) return false
        val digests = (0..h).map { digestBytes(tx, amountSats, it) }
        for (i in 0 until h) {
            val entry = solution.entries[i]
            val sign = solution.signs[i]
            val z0 = digests[i + 1]
            val z1 = digests[i]
            val item = items(
                z0 = PqsbSecp.bytesToInt(z0),
                z1 = PqsbSecp.bytesToInt(z1),
                scalar = scalars[entry],
                sign = sign,
            ) ?: return false
            val (t, a, b) = item
            if (!PqsbSecp.verify(a, z1, openings[entry])) return false
            if (!PqsbSecp.verify(b, z1, t)) return false
            if (!PqsbSecp.verify(b, z0, openings[entry])) return false
            if (!PqsbSecp.verify(a, z0, t)) return false
        }
        val ordinary = PqsbSecp.sign(key, digests[h])
        return PqsbSecp.verify(publicKey, digests[h], ordinary)
    }

    private fun digestBytes(tx: PqsbUnsignedTx, amountSats: Long, at: Int): ByteArray {
        val scriptCode = script.copyOfRange(codes[at], script.size)
        return PqsbTx.bip143Digest(tx, 0, scriptCode, amountSats)
    }

    private fun digestInt(tx: PqsbUnsignedTx, amountSats: Long, at: Int): BigInteger =
        PqsbSecp.bytesToInt(digestBytes(tx, amountSats, at))

    private fun nonceBytes(value: Int): ByteArray {
        val out = ByteArray(32)
        ByteBuffer.wrap(out).putInt(value)
        return out
    }

    private data class Candidate(val entry: Int, val sign: Int)

    private fun matches(z0: BigInteger, z1: BigInteger, limit: Int): List<Candidate> {
        val out = ArrayList<Candidate>()
        for ((j, s) in scalars.withIndex()) {
            for (e in intArrayOf(1, -1)) {
                val t = z0.subtract(z1).multiply(PqsbSecp.K_INV)
                    .add(BigInteger.valueOf(e.toLong()).multiply(s))
                    .mod(PqsbSecp.N)
                val u = t.min(PqsbSecp.N.subtract(t))
                if (PqsbSecp.derInt(u).size == limit - 28) out.add(Candidate(j, e))
            }
        }
        return out
    }

    private fun items(z0: BigInteger, z1: BigInteger, scalar: BigInteger, sign: Int): Triple<ByteArray, ByteArray, ByteArray>? {
        val e = BigInteger.valueOf(sign.toLong())
        val t = z0.subtract(z1).multiply(PqsbSecp.K_INV).add(e.multiply(scalar)).mod(PqsbSecp.N)
        val u = t.min(PqsbSecp.N.subtract(t))
        val c = e.multiply(scalar).multiply(PqsbSecp.K).mod(PqsbSecp.N)
        val a = c.subtract(z1).mod(PqsbSecp.N).multiply(rInv).mod(PqsbSecp.N)
        val b = c.negate().subtract(z0).mod(PqsbSecp.N).multiply(rInv).mod(PqsbSecp.N)
        if (a.signum() == 0 || b.signum() == 0) return null
        return Triple(
            PqsbSecp.der(PqsbSecp.R_X, u),
            PqsbSecp.compressedPoint(a),
            PqsbSecp.compressedPoint(b),
        )
    }

    private fun assign(candidates: List<List<Candidate>>): PqsbSolution? {
        val used = BooleanArray(n)
        val chosen = ArrayList<Candidate>()

        fun go(i: Int): Boolean {
            if (i == h) {
                val pick = picks(chosen.map { it.entry }) ?: return false
                val gates = chosen.map { it.entry }.toSet()
                val tagsSet = pick.second.toSet()
                return arrangements(gates, tagsSet) <= cutoff
            }
            for (candidate in candidates[i]) {
                if (used[candidate.entry]) continue
                used[candidate.entry] = true
                chosen.add(candidate)
                if (go(i + 1)) return true
                chosen.removeAt(chosen.size - 1)
                used[candidate.entry] = false
            }
            return false
        }

        if (!go(0)) return null
        val pick = picks(chosen.map { it.entry })!!
        return PqsbSolution(
            entries = chosen.map { it.entry },
            signs = chosen.map { it.sign },
            indexes = pick.first,
            tags = pick.second,
        )
    }

    private fun picks(entries: List<Int>): Pair<List<Int>, List<Int>>? {
        val pool = (0 until n).toMutableList()
        val indexes = ArrayList<Int>()
        val tags = ArrayList<Int>()
        for (i in entries.indices) {
            val entry = entries[i]
            val d = pool.indexOf(entry)
            if (d < 0) return null
            pool.removeAt(d)
            indexes.add(d)
            if (i < pins) {
                val pinIndex = d + i
                if (pinIndex >= pool.size) return null
                val tagged = pool[pinIndex]
                if (tagged in entries.drop(i + 1)) return null
                pool.removeAt(pinIndex)
                tags.add(tagged)
            }
        }
        return indexes to tags
    }

    private fun arrangements(gates: Set<Int>, tags: Set<Int>): Int {
        val gatesBits = BitSet(n)
        val tagsBits = BitSet(n)
        gates.forEach { gatesBits.set(it) }
        tags.forEach { tagsBits.set(it) }
        val memo = HashMap<Pair<BitSet, BitSet>, Int>()

        fun go(used: BitSet, shown: BitSet): Int {
            val i = used.cardinality()
            if (i == pins) return factorial[h - pins]
            val key = (used.clone() as BitSet) to (shown.clone() as BitSet)
            memo[key]?.let { return it }
            var total = 0
            for (gate in gates) {
                if (used.get(gate)) continue
                var at = gate + 1
                var skip = i
                while (at < n) {
                    if (!used.get(at) && !shown.get(at)) {
                        if (skip == 0) break
                        skip--
                        at++
                    } else {
                        at++
                    }
                }
                if (at < n && tagsBits.get(at)) {
                    val nextUsed = used.clone() as BitSet
                    val nextShown = shown.clone() as BitSet
                    nextUsed.set(gate)
                    nextShown.set(at)
                    total += go(nextUsed, nextShown)
                }
            }
            memo[key] = total
            return total
        }

        return go(BitSet(n), BitSet(n))
    }

    companion object {
        private val LEVELS = mapOf(
            64 to Triple(listOf(58) + List(8) { 59 }, 79, 4),
            72 to Triple(listOf(57) + List(8) { 59 }, 79, 4),
            80 to Triple(listOf(56) + List(8) { 59 }, 79, 4),
            87 to Triple(listOf(55) + List(7) { 59 }, 88, 6),
            88 to Triple(listOf(55) + List(8) { 59 }, 79, 4),
            95 to Triple(listOf(55, 58) + List(6) { 59 }, 88, 6),
        )

        fun generate(bits: Int = 80, test: Boolean = false): PqsbVault {
            val (limits, n, pins) = LEVELS.getValue(bits)
            return create(
                scalars = generateScalars(n, if (test) List(limits.size) { 59 } else limits),
                key = randomBelow(PqsbSecp.N.subtract(BigInteger.ONE)) + BigInteger.ONE,
                limits = if (test) List(limits.size) { 59 } else limits,
                pins = pins,
            )
        }

        fun fromParts(
            scalarHex: List<String>,
            keyHex: String,
            limits: List<Int>,
            pins: Int,
        ): PqsbVault = create(
            scalars = scalarHex.map { BigInteger(it, 16) },
            key = BigInteger(keyHex, 16),
            limits = limits,
            pins = pins,
        )

        private fun create(
            scalars: List<BigInteger>,
            key: BigInteger,
            limits: List<Int>,
            pins: Int,
        ): PqsbVault {
            val n = scalars.size
            val h = limits.size
            require(n > h && pins <= h)
            val openings = scalars.map { PqsbSecp.der(PqsbSecp.R_X, it) }
            val commitments = openings.map { PqsbScript.hash160(it) }
            require(commitments.toSet().size == n) { "commitments duplicados" }
            val publicKey = PqsbSecp.compressedPublicKey(key)
            val script = PqsbScript.buildScript(commitments, publicKey, limits, pins)
            val seps = PqsbScript.separatorsAfter(script)
            require(seps.size == h) { "quantidade inesperada de OP_CODESEPARATOR: ${seps.size}" }
            val codes = intArrayOf(0) + seps
            require(codes.size == h + 1)
            require(PqsbScript.countOps(script) <= 201) { "script excede 201 operacoes" }
            val cutoff = factorial(h - pins)
            return PqsbVault(
                scalars = scalars,
                key = key,
                limits = limits,
                pins = pins,
                n = n,
                h = h,
                openings = openings,
                tags = openings.map { PqsbScript.sha256(it) },
                commitments = commitments,
                publicKey = publicKey,
                script = script,
                codes = codes,
                address = PqsbAddress.addressP2wsh(script),
                cutoff = cutoff,
            )
        }

        private fun generateScalars(n: Int, limits: List<Int>): List<BigInteger> {
            val maxD = limits.maxOrNull() ?: error("sem limites")
            val l = bounds(maxD).second
            val lo = l + BigInteger.ONE
            val hi = PqsbSecp.N.subtract(BigInteger.ONE).shiftRight(1).subtract(l)
            val width = hi.subtract(lo).add(BigInteger.ONE).divide(BigInteger.valueOf(n.toLong()))
            val spread = width.subtract(l.shiftLeft(1)).subtract(BigInteger.ONE)
            require(spread.signum() > 0) { "janelas de scalars muito apertadas" }
            val cells = (0 until n).shuffled(SecureRandom())
            return cells.map { c ->
                lo.add(BigInteger.valueOf(c.toLong()).multiply(width)).add(randomBelow(spread))
            }
        }

        private fun bounds(d: Int): Pair<BigInteger, BigInteger> {
            val b = d - 28
            require(b >= 2) { "D muito curto" }
            val a = BigInteger.ONE.shiftLeft(8 * b - 9)
            val l = BigInteger.ONE.shiftLeft(8 * b - 1).subtract(BigInteger.ONE)
            return a to l
        }

        private fun randomBelow(limit: BigInteger): BigInteger {
            val random = SecureRandom()
            while (true) {
                val candidate = BigInteger(limit.bitLength(), random)
                if (candidate < limit) return candidate
            }
        }

        private fun factorial(value: Int): Int {
            var out = 1
            for (i in 2..value) out *= i
            return out
        }
    }
}
