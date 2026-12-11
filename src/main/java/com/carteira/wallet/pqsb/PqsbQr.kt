package com.carteira.wallet.pqsb

import android.graphics.Bitmap
import android.graphics.Color
import android.util.Base64
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter

object PqsbQr {
    private const val CHUNK_SIZE = 200
    private const val PREFIX = "PQSB1"

    data class Frame(
        val index: Int,
        val total: Int,
        val text: String,
    )

    fun frames(payload: String): List<Frame> {
        val bytes = payload.toByteArray(Charsets.UTF_8)
        val chunks = bytes.toList().chunked(CHUNK_SIZE)
        return chunks.mapIndexed { index, chunk ->
            val encoded = Base64.encodeToString(chunk.toByteArray(), Base64.NO_WRAP)
            Frame(
                index = index,
                total = chunks.size,
                text = "$PREFIX|${chunks.size}|$index|$encoded",
            )
        }
    }

    fun bitmap(text: String, size: Int = 1024): Bitmap {
        val hints = mapOf(
            EncodeHintType.MARGIN to 1,
        )
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size, hints)
        val pixels = IntArray(size * size)
        for (y in 0 until size) {
            val offset = y * size
            for (x in 0 until size) {
                pixels[offset + x] = if (matrix.get(x, y)) Color.BLACK else Color.WHITE
            }
        }
        return Bitmap.createBitmap(pixels, size, size, Bitmap.Config.RGB_565)
    }
}
