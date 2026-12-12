package com.mypublicwifi.rust

import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter

object QrCodeGenerator {

    /**
     * Generates a scannable Android/iOS Wi-Fi QR Bitmap (`WIFI:T:WPA;S:...;P:...;H:false;;`).
     */
    fun generateWifiQrBitmap(ssid: String, passphrase: String, sizePx: Int = 512): Bitmap? {
        if (ssid.isBlank()) return null
        val escapedSsid = escapeWifiField(ssid)
        val escapedPass = escapeWifiField(passphrase)
        val payload = if (escapedPass.isNotEmpty()) {
            "WIFI:T:WPA;S:$escapedSsid;P:$escapedPass;H:false;;"
        } else {
            "WIFI:T:nopass;S:$escapedSsid;H:false;;"
        }

        return try {
            val hints = mapOf(
                EncodeHintType.CHARACTER_SET to "UTF-8",
                EncodeHintType.MARGIN to 1
            )
            val matrix = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
            val w = matrix.width
            val h = matrix.height
            val pixels = IntArray(w * h)
            for (y in 0 until h) {
                val offset = y * w
                for (x in 0 until w) {
                    pixels[offset + x] = if (matrix.get(x, y)) Color.BLACK else Color.WHITE
                }
            }
            Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).apply {
                setPixels(pixels, 0, w, 0, 0, w, h)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun escapeWifiField(value: String): String {
        val sb = StringBuilder(value.length)
        for (ch in value) {
            if (ch == '\\' || ch == ';' || ch == ',' || ch == ':' || ch == '"') {
                sb.append('\\')
            }
            sb.append(ch)
        }
        return sb.toString()
    }
}
