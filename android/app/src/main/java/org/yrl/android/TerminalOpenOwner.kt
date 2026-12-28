package org.yrl.android

// UI-thread ownership. Keep a cancelled request in flight until its result
// is retired; a second open must not race an older native open on the same session.
internal class TerminalOpenOwner {
    internal class Attempt internal constructor(val session: Long, val rows: Int, val cols: Int)
    private var pending: Attempt? = null
    var cancelling = false
        private set

    fun begin(session: Long, rows: Int, cols: Int): Attempt? {
        if (session <= 0L || pending != null) return null
        return Attempt(session, rows, cols).also { pending = it }
    }

    fun cancel() { if (pending != null) cancelling = true }

    // False means any positive native terminal received by the caller is stale.
    fun finish(attempt: Attempt, currentSession: Long): Boolean {
        if (pending !== attempt) return false
        val current = !cancelling && attempt.session == currentSession
        pending = null
        cancelling = false
        return current
    }
}

internal data class TerminalGeometry(val rows: Int, val cols: Int)

// Geometry displayed after the pending request completes.
internal fun viewportAfterOpen(requested: TerminalGeometry, latest: TerminalGeometry): TerminalGeometry =
    if (requested == latest) requested else latest
