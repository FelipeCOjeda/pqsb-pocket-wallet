package com.carteira.wallet

import android.content.Context
import androidx.appcompat.app.AppCompatDelegate

/** Preferências do app: tema, proteção de tela e bloqueio de prints. */
object AppSettings {
    private const val PREFS = "app_settings"

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun screenshotsAllowed(context: Context) =
        prefs(context).getBoolean("allow_screenshots", false)

    fun setScreenshotsAllowed(context: Context, allowed: Boolean) {
        prefs(context).edit().putBoolean("allow_screenshots", allowed).apply()
    }

    fun isLight(context: Context) =
        prefs(context).getString("theme", "dark") == "light"

    fun setLight(context: Context, light: Boolean) {
        prefs(context).edit().putString("theme", if (light) "light" else "dark").commit()
        applyTheme(context)
    }

    fun applyTheme(context: Context) {
        AppCompatDelegate.setDefaultNightMode(
            if (isLight(context)) AppCompatDelegate.MODE_NIGHT_NO else AppCompatDelegate.MODE_NIGHT_YES,
        )
    }
}
