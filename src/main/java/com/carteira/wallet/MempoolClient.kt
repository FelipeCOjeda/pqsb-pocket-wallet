package com.carteira.wallet

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/** Taxas, status de gasto e broadcast via mempool.space, com blockstream.info de reserva. */
object MempoolClient {

    data class UtxoInfo(val txid: String, val vout: Int, val valueSats: Long)

    private val http = OkHttpClient.Builder()
        .dns(FixedDns)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    private val hosts = listOf("https://mempool.space", "https://blockstream.info")

    private fun get(path: String): String {
        var last: Exception? = null
        for (host in hosts) {
            try {
                http.newCall(Request.Builder().url(host + path).build()).execute().use { r ->
                    if (r.isSuccessful) return r.body?.string().orEmpty()
                    last = IllegalStateException("$host respondeu HTTP ${r.code}")
                }
            } catch (e: Exception) {
                last = e
            }
        }
        throw IllegalStateException("Falha ao consultar a rede Bitcoin: ${last?.message}")
    }

    /** Taxa econômica (~1 hora) em sat/vB. */
    fun feeRate(): Double {
        runCatching {
            val j = JSONObject(http.newCall(Request.Builder().url("https://mempool.space/api/v1/fees/recommended").build())
                .execute().use { it.body?.string().orEmpty() })
            return maxOf(j.getDouble("hourFee"), j.optDouble("minimumFee", 1.0), 1.0)
        }
        val j = JSONObject(get("/api/fee-estimates"))
        return maxOf(j.optDouble("6", 2.0), 1.0)
    }

    /** (gasto?, txid que gastou). Falha de rede lança exceção: nunca presumir "não gasto". */
    fun outspend(txid: String, vout: Int): Pair<Boolean, String?> {
        val j = JSONObject(get("/api/tx/$txid/outspend/$vout"))
        return j.getBoolean("spent") to (if (j.has("txid")) j.getString("txid") else null)
    }

    fun broadcast(hex: String): String {
        var last: String? = null
        for (host in hosts) {
            try {
                http.newCall(Request.Builder().url("$host/api/tx").post(hex.toRequestBody("text/plain".toMediaType())).build())
                    .execute().use { r ->
                        val body = r.body?.string().orEmpty().trim()
                        if (r.isSuccessful) return body
                        last = "$host: $body"
                    }
            } catch (e: Exception) {
                last = "$host: ${e.message}"
            }
        }
        throw IllegalStateException("Broadcast recusado — $last")
    }

    /** UTXOs de um endereço (Esplora). */
    fun addressUtxos(address: String): List<UtxoInfo> {
        val array = JSONArray(get("/api/address/$address/utxo"))
        return (0 until array.length()).map { i ->
            val obj = array.getJSONObject(i)
            UtxoInfo(
                txid = obj.getString("txid"),
                vout = obj.getInt("vout"),
                valueSats = obj.getLong("value"),
            )
        }
    }

    /** Hex da transação anterior, para non_witness_utxo/verificação. */
    fun txHex(txid: String): String = get("/api/tx/$txid/hex").trim()

    /** (valor em sats, scriptPubKey) de uma saída específica. */
    fun txOutput(txid: String, vout: Int): Pair<Long, ByteArray> {
        val json = JSONObject(get("/api/tx/$txid"))
        val outputs = json.getJSONArray("vout")
        for (i in 0 until outputs.length()) {
            val out = outputs.getJSONObject(i)
            if (out.getInt("n") == vout) {
                return out.getLong("value") to hexToBytes(out.getString("scriptpubkey"))
            }
        }
        throw IllegalStateException("Saída $txid:$vout não encontrada")
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "hex ímpar" }
        return ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
}
