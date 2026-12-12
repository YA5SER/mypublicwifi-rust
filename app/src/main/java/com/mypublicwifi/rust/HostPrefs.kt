package com.mypublicwifi.rust

import android.content.Context

object HostPrefs {
    private const val PREF_NAME = "mpw_prefs"
    private const val KEY_CUSTOM_SSID = "custom_ssid"
    private const val KEY_CUSTOM_PASS = "custom_pass"
    private const val KEY_USE_WIFI_DIRECT = "use_wifi_direct"
    private const val KEY_CLIENT_HOST_IP = "client_host_ip"

    private val DIRECT_REGEX = Regex("^DIRECT-[A-Za-z0-9]{2}.+")

    fun getCustomSsid(context: Context): String {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return sp.getString(KEY_CUSTOM_SSID, "MyPublicWiFi").orEmpty().ifBlank { "MyPublicWiFi" }
    }

    fun getCustomPassword(context: Context): String {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return sp.getString(KEY_CUSTOM_PASS, "12345678").orEmpty().ifBlank { "12345678" }
    }

    fun getUseWifiDirect(context: Context): Boolean {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return sp.getBoolean(KEY_USE_WIFI_DIRECT, true)
    }

    fun getClientHostIp(context: Context): String {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return sp.getString(KEY_CLIENT_HOST_IP, "").orEmpty()
    }

    fun saveHostSettings(context: Context, ssid: String, password: String, useWifiDirect: Boolean) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_CUSTOM_SSID, ssid.trim())
            .putString(KEY_CUSTOM_PASS, password)
            .putBoolean(KEY_USE_WIFI_DIRECT, useWifiDirect)
            .apply()
    }

    fun saveClientHostIp(context: Context, hostIp: String) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_CLIENT_HOST_IP, hostIp.trim())
            .apply()
    }

    /**
     * Normalizes user-entered SSID to comply with Android 10+ WifiP2pConfig.Builder rules:
     * must match `^DIRECT-[A-Za-z0-9]{2}.*` and fit within 32 ASCII bytes.
     */
    fun normalizeDirectSsid(input: String): String {
        val ascii = input.trim().filter { it.code in 32..126 && it != ';' && it != '"' }
        val prefixed = when {
            ascii.isEmpty() -> "DIRECT-MW-MyPublicWiFi"
            DIRECT_REGEX.matches(ascii) -> ascii
            else -> {
                val stripped = ascii.removePrefix("DIRECT-").trimStart('-').ifEmpty { "MyPublicWiFi" }
                "DIRECT-MW-$stripped"
            }
        }
        return if (prefixed.length > 32) prefixed.substring(0, 32) else prefixed
    }

    fun isValidPassword(pass: String): Boolean {
        return pass.length in 8..63 && pass.all { it.code in 32..126 }
    }

    fun sanitizePassword(pass: String): String {
        val ascii = pass.filter { it.code in 32..126 }
        return if (ascii.length >= 8) ascii.take(63) else "12345678"
    }
}
