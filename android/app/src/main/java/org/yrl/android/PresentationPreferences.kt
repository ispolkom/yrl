package org.yrl.android

/** Same two non-secret choices as desktop; no profile or identity data. */
internal data class PresentationPreferences(val language: String = "system", val theme: String = "default") {
    init { require(language in setOf("system", "ru", "en") && theme in setOf("default", "dark", "light")) }
    fun localeTag(): String? = when(language) { "ru" -> "ru-RU"; "en" -> "en-US"; else -> null }
    fun dark(legacyDark: Boolean): Boolean = when(theme) { "dark" -> true; "light" -> false; else -> legacyDark }
}

/** A save changes only pending settings; existing and newly opened windows in
 * the same process continue using the same startup locale/theme. */
internal class PresentationPreferenceState(val startup: PresentationPreferences, legacyDark: Boolean, loadFailed: Boolean = false) {
    val dark = startup.dark(legacyDark)
    var pending = startup
        private set
    var loadFailed = loadFailed
        private set
    fun recordSave(value: PresentationPreferences, confirmed: Boolean): Boolean {
        if (confirmed) { pending = value; loadFailed = false }
        return confirmed
    }
}
