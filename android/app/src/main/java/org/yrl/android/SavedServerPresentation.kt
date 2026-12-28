package org.yrl.android

import java.text.Normalizer
import java.util.Locale

/** View ordering only. Returned indices always refer to the unchanged profile array. */
object SavedServerPresentation {
    fun indices(favorites: List<Boolean>, favoritesOnly: Boolean): List<Int> {
        val starred = favorites.indices.filter { favorites[it] }
        return if (favoritesOnly) starred else starred + favorites.indices.filterNot { favorites[it] }
    }
    private fun searchKey(value: String): String = Normalizer.normalize(value, Normalizer.Form.NFC).lowercase(Locale.ROOT)

    /** Local label filter only: no endpoint, credential, or trust metadata. */
    fun indices(favorites: List<Boolean>, favoritesOnly: Boolean, names: List<String>, query: String): List<Int> {
        require(names.size == favorites.size)
        val key = searchKey(query.trim())
        val ordered = indices(favorites, favoritesOnly)
        return if (key.isEmpty()) ordered else ordered.filter { searchKey(names[it]).contains(key) }
    }
}
