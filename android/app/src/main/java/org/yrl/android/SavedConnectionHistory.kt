package org.yrl.android

/** Local presentation history only; never credentials, endpoints, pins or handles. */
data class SavedConnectionEvent(val profileId: String, val timestampMillis: Long)

object SavedConnectionHistory {
    const val LIMIT = 32
    fun validId(id: String) = id.length == 32 && id.all { it in "0123456789abcdef" }
    fun valid(event: SavedConnectionEvent) = validId(event.profileId) && event.timestampMillis > 0
    fun append(history: List<SavedConnectionEvent>, event: SavedConnectionEvent): List<SavedConnectionEvent> {
        require(valid(event))
        return (history.filter(::valid).takeLast(LIMIT - 1) + event)
    }
    fun resolve(profileIds: List<String>, id: String): Int? {
        if (!validId(id)) return null
        return profileIds.indices.filter { profileIds[it] == id }.singleOrNull()
    }
    fun retainedId(profileIds: List<String>, index: Int, sameRoute: Boolean): String? {
        if (!sameRoute || index !in profileIds.indices) return null
        val id = profileIds[index]
        return id.takeIf { resolve(profileIds, it) == index }
    }
}
