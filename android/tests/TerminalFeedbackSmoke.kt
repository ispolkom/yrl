package org.yrl.android

fun main() {
    fun verify(label: String, actual: TerminalFeedback, expected: TerminalFeedback) {
        check(actual == expected) { label }; println("PASS $label")
    }
    verify("same terminal queued locally, not server acknowledgement", terminalFeedback(7, 7, 0), TerminalFeedback.QUEUED_LOCALLY)
    verify("same terminal negative result not confirmed", terminalFeedback(7, 7, -1), TerminalFeedback.UNCONFIRMED)
    verify("nonzero result not confirmed", terminalFeedback(7, 7, 1), TerminalFeedback.UNCONFIRMED)
    verify("closed terminal result stale", terminalFeedback(0, 7, 0), TerminalFeedback.STALE)
    verify("replacement terminal result stale", terminalFeedback(8, 7, 0), TerminalFeedback.STALE)
    verify("replacement terminal error stale", terminalFeedback(8, 7, -1), TerminalFeedback.STALE)
}
