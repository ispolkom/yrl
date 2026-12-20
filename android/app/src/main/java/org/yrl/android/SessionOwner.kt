package org.yrl.android

internal data class ServerIdentity(val index: Int, val name: String, val host: String, val tcp: Int) {
    fun endpoint(): String = if (':' in host && !host.startsWith("[")) "[$host]:$tcp" else "$host:$tcp"
}

// Owned by the Activity's main thread. A browsing selection is not a session owner.
internal class SessionOwner {
    internal class Attempt internal constructor(val server: ServerIdentity)
    private var pending: Attempt? = null
    var active: ServerIdentity? = null
        private set
    val connecting: Boolean get() = pending != null
    val busy: Boolean get() = connecting || active != null

    fun begin(server: ServerIdentity): Attempt? {
        if (busy) return null
        return Attempt(server).also { pending = it }
    }

    // False means that the caller must dispose of any positive native handle.
    fun complete(attempt: Attempt, connected: Boolean): Boolean {
        if (pending !== attempt) return false
        pending = null
        active = if (connected) attempt.server else null
        return true
    }

    fun clear() { pending = null; active = null }
}
