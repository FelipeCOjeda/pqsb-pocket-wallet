package com.carteira.wallet.pqsb

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Cliente HTTP do PQSB Signer self-hosted.
 *
 * API usada:
 * - GET  /health
 * - POST /vaults
 * - POST /vaults/:vault_id/spend
 */
object PqsbSignerClient {
    private val jsonType = "application/json; charset=utf-8".toMediaType()

    private val http = OkHttpClient.Builder()
        .connectTimeout(20, TimeUnit.SECONDS)
        .readTimeout(3, TimeUnit.MINUTES)
        .callTimeout(5, TimeUnit.MINUTES)
        .build()

    private fun validate(config: PqsbSignerConfig): String {
        val url = config.normalizedUrl()
        require(url.startsWith("https://")) {
            "O PQSB Signer precisa usar HTTPS. Configure um domínio/Túnel protegido por TLS."
        }
        val parsed = url.toHttpUrlOrNull()
            ?: throw IllegalArgumentException("URL do PQSB Signer inválida.")
        require(parsed.encodedPath.isNullOrEmpty() || parsed.encodedPath == "/") {
            "A URL deve apontar para a raiz do PQSB Signer, sem caminho adicional."
        }
        return url
    }

    private fun execute(config: PqsbSignerConfig, request: Request): String {
        http.newCall(request).execute().use { response ->
            val body = response.body?.string().orEmpty()
            if (!response.isSuccessful) {
                val message = runCatching {
                    JSONObject(body).optString("error", "HTTP ${response.code}")
                }.getOrElse { body.ifBlank { "HTTP ${response.code}" } }
                throw IllegalStateException(message)
            }
            return body
        }
    }

    fun health(config: PqsbSignerConfig): Boolean {
        val url = validate(config)
        execute(
            config,
            Request.Builder()
                .url("$url/health")
                .get()
                .build(),
        )
        return true
    }

    fun uploadVault(
        config: PqsbSignerConfig,
        vaultId: String,
        lockJson: String,
    ) {
        val url = validate(config)
        val body = JSONObject()
            .put("vault_id", vaultId)
            .put("lock", JSONObject(lockJson))
            .toString()
        execute(
            config,
            Request.Builder()
                .url("$url/vaults")
                .header("Authorization", "Bearer ${config.token}")
                .post(body.toRequestBody(jsonType))
                .build(),
        )
    }

    fun spend(
        config: PqsbSignerConfig,
        vaultId: String,
        outpoint: String,
        amountSats: Long,
        destination: String,
        feeSats: Long,
    ): String {
        val url = validate(config)
        val body = JSONObject()
            .put("outpoint", outpoint)
            .put("amount_sats", amountSats)
            .put("destination", destination)
            .put("fee_sats", feeSats)
            .toString()
        val response = execute(
            config,
            Request.Builder()
                .url("$url/vaults/$vaultId/spend")
                .header("Authorization", "Bearer ${config.token}")
                .post(body.toRequestBody(jsonType))
                .build(),
        )
        return JSONObject(response).getString("txid")
    }
}
