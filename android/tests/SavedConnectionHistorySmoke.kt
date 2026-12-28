package org.yrl.android

fun main() {
    var count = 0
    fun c(ok: Boolean, label: String) { check(ok) { label }; count++ }
    val a = "a".repeat(32)
    val b = "b".repeat(32)
    val first = SavedConnectionEvent(a, 100)
    c(SavedConnectionHistory.valid(first), "valid event")
    c(!SavedConnectionHistory.valid(SavedConnectionEvent(a, 0)), "invalid time")
    c(!SavedConnectionHistory.valid(SavedConnectionEvent("host.example", 100)), "address refused")
    c(!SavedConnectionHistory.validId("A".repeat(32)), "strict identifier")
    c(SavedConnectionHistory.append(emptyList(), first) == listOf(first), "first event")
    val ordered = (1L..40L).map { SavedConnectionEvent(a,it) }
    val latest = SavedConnectionHistory.append(ordered,SavedConnectionEvent(b,41))
    c(latest.size == 32 && latest.first().timestampMillis == 10L && latest.last().profileId == b, "bounded append")
    c(ordered.size == 40, "original unchanged")
    c(SavedConnectionHistory.append(listOf(SavedConnectionEvent("",1),first),SavedConnectionEvent(b,101)).size == 2, "invalid old metadata excluded")
    c(runCatching { SavedConnectionHistory.append(emptyList(),SavedConnectionEvent(a,-1)) }.isFailure, "invalid event not appended")
    c(SavedConnectionHistory.resolve(listOf(b,a),a)==1, "resolve actual index after removal")
    c(SavedConnectionHistory.resolve(listOf(a,a),a)==null, "duplicate id ambiguous")
    c(SavedConnectionHistory.resolve(listOf(b),a)==null, "deleted or changed profile")
    c(SavedConnectionHistory.retainedId(listOf(a,b),0,true)==a, "name-only edit retains id")
    c(SavedConnectionHistory.retainedId(listOf(a,b),0,false)==null, "route edit detaches old history")
    c(SavedConnectionHistory.retainedId(listOf(""),0,true)==null, "legacy id not assumed")
    c(SavedConnectionHistory.retainedId(listOf(a,a),0,true)==null && SavedConnectionHistory.retainedId(listOf(a),-1,true)==null, "duplicate and new profiles")
    println("ANDROID_SAVED_CONNECTION_HISTORY_PASS=$count")
}
