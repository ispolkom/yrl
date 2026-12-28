package org.yrl.android

fun main() {
    val initial = TerminalGeometry(24, 80)
    check(viewportAfterOpen(initial, initial) == initial)
    println("PASS unchanged layout")
    for ((label, latest) in listOf(
        "keyboard shown" to TerminalGeometry(12, 80),
        "keyboard hidden" to TerminalGeometry(36, 80),
        "window resized" to TerminalGeometry(30, 95),
        "orientation changed" to TerminalGeometry(18, 132)
    )) {
        check(viewportAfterOpen(initial, latest) == latest) { "open completion overwrote $label" }
        println("PASS latest viewport retained: $label")
    }
    val gate = TerminalOpenOwner()
    fun verify(label: String, condition: Boolean) { check(condition) { label }; println("PASS $label") }
    verify("no terminal without a session", gate.begin(0L, 24, 80) == null)
    val a = checkNotNull(gate.begin(41L, 24, 80))
    verify("request freezes session and geometry", a.session == 41L && a.rows == 24 && a.cols == 80)
    verify("reopening the panel does not dispatch twice", gate.begin(41L, 20, 100) == null)
    gate.cancel()
    verify("close blocks replacement until pending result arrives", gate.cancelling && gate.begin(41L, 24, 80) == null)
    verify("late result after close is stale", !gate.finish(a, 41L) && !gate.cancelling)
    val b = checkNotNull(gate.begin(42L, 24, 80))
    verify("old duplicate completion leaves new request pending", !gate.finish(a, 42L) && gate.begin(42L, 24, 80) == null)
    verify("session switch rejects old result even without cancel", !gate.finish(b, 43L))
    val c = checkNotNull(gate.begin(43L, 30, 100))
    verify("unchanged owner accepts one result", gate.finish(c, 43L) && !gate.finish(c, 43L))
    val d = checkNotNull(gate.begin(43L, 30, 100))
    gate.cancel()
    verify("activity teardown rejects a pending result", !gate.finish(d, 0L))
}
