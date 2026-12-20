package org.yrl.android

fun main() {
    val a = ServerIdentity(0, "A", "lab-a.example", 2222)
    val b = ServerIdentity(1, "B", "2001:db8::2", 2223)
    val model = SessionOwner()
    fun verify(label: String, condition: Boolean) { check(condition) { label }; println("PASS $label") }
    val first = checkNotNull(model.begin(a))
    verify("single pending login", model.connecting && model.busy && model.begin(b) == null)
    verify("failed attempt clears owner", model.complete(first, false) && !model.busy && model.active == null)
    val next = checkNotNull(model.begin(a))
    verify("old completion cannot replace new attempt", !model.complete(first, true) && model.connecting)
    verify("active identity comes from successful attempt", model.complete(next, true) && model.active == a)
    verify("active owner prevents second login", model.begin(b) == null && model.active == a)
    model.clear()
    val pending = checkNotNull(model.begin(b))
    model.clear()
    verify("late result after teardown is not accepted", !model.complete(pending, true) && model.active == null)
    verify("IPv6 endpoint uses brackets", b.endpoint() == "[2001:db8::2]:2223")
    verify("usual endpoint remains readable", a.endpoint() == "lab-a.example:2222")
}
