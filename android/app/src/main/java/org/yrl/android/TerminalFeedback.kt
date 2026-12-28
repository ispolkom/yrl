package org.yrl.android

// UI-only outcome policy. Zero means local queue accepted the request, not server acknowledgement.
internal enum class TerminalFeedback { QUEUED_LOCALLY, UNCONFIRMED, STALE }
internal fun terminalFeedback(current: Long, attempted: Long, result: Int): TerminalFeedback = when {
    current <= 0L || current != attempted -> TerminalFeedback.STALE
    result == 0 -> TerminalFeedback.QUEUED_LOCALLY
    else -> TerminalFeedback.UNCONFIRMED
}
