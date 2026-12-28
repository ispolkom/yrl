package org.yrl.android

import android.app.Activity
import android.content.Context
import android.content.res.Configuration
import android.os.Bundle
import android.os.LocaleList
import java.util.Locale

/** Process-local presentation settings only. Existing encrypted identity and
 * profiles are not opened or modified by this settings path. */
internal object AndroidPresentationSession {
    private const val NAME = "yrl_ui_preferences_v1"
    private var current: PresentationPreferenceState? = null

    @Synchronized fun state(context: Context): PresentationPreferenceState {
        current?.let { return it }
        var failed = false
        val legacyDark = try { context.getSharedPreferences("MainActivity", Context.MODE_PRIVATE).getBoolean("dark", true) }
            catch (_: ClassCastException) { failed = true; true }
        val loaded = try {
            val prefs = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)
            PresentationPreferences(prefs.getString("language", "system") ?: "system", prefs.getString("theme", "default") ?: "default")
        } catch (_: RuntimeException) { failed = true; PresentationPreferences() }
        return PresentationPreferenceState(loaded, legacyDark, failed).also { current = it }
    }

    fun localizedContext(base: Context): Context {
        val tag = state(base).startup.localeTag() ?: return base
        val locale = Locale.forLanguageTag(tag)
        val config = Configuration(base.resources.configuration)
        config.setLocales(LocaleList(locale)); config.setLayoutDirection(locale)
        return base.createConfigurationContext(config)
    }

    @Synchronized fun save(context: Context, value: PresentationPreferences): Boolean {
        val snapshot = state(context)
        val confirmed = try {
            context.getSharedPreferences(NAME, Context.MODE_PRIVATE).edit()
                .putString("language", value.language).putString("theme", value.theme).commit()
        } catch (_: RuntimeException) { false }
        return snapshot.recordSave(value, confirmed)
    }
}

/** Shared locale and native dialog theme for the existing activity tree. No
 * OS settings, new exported activity, or restart/connection operation. */
abstract class PresentationActivity : Activity() {
    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AndroidPresentationSession.localizedContext(newBase))
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        setTheme(if(AndroidPresentationSession.state(this).dark) android.R.style.Theme_Material_NoActionBar else android.R.style.Theme_Material_Light_NoActionBar)
        super.onCreate(savedInstanceState)
    }
}
