package org.yrl.android

// Measure the actual view, not the lagging renderer or an in-flight queue result.
internal class ViewportObservation {
    private var previous: TerminalGeometry? = null

    fun changed(measured: TerminalGeometry): Boolean {
        if (previous == measured) return false
        previous = measured
        return true
    }
}

// UI-thread bookkeeping only. The latest local request supersedes earlier
// results; no server acknowledgement, network call or automatic retries.
internal class TerminalResizeOwner {
    internal class Attempt(val terminal: Long, val geometry: TerminalGeometry)
    private var pending: Attempt? = null

    fun begin(terminal: Long, geometry: TerminalGeometry): Attempt? {
        if (terminal <= 0L) return null
        return Attempt(terminal, geometry).also { pending = it }
    }

    fun finish(attempt: Attempt, currentTerminal: Long, result: Int): TerminalFeedback {
        if (pending !== attempt) return TerminalFeedback.STALE
        pending = null
        return terminalFeedback(currentTerminal, attempt.terminal, result)
    }

    fun clear() { pending = null }
}
