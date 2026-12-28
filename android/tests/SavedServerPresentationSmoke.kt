package org.yrl.android

fun main() {
    var count = 0
    fun c(ok: Boolean, label: String) { check(ok) { label }; count++ }
    val mixed = listOf(false, true, false, true, true, false)
    c(SavedServerPresentation.indices(emptyList(), false).isEmpty(), "empty all")
    c(SavedServerPresentation.indices(emptyList(), true).isEmpty(), "empty favorites")
    c(SavedServerPresentation.indices(mixed, false) == listOf(1,3,4,0,2,5), "stable favorite order")
    c(SavedServerPresentation.indices(mixed, true) == listOf(1,3,4), "filtered original indices")
    c(SavedServerPresentation.indices(listOf(false,false), false) == listOf(0,1), "legacy profiles")
    c(SavedServerPresentation.indices(listOf(false,false), true).isEmpty(), "no favorites")
    c(SavedServerPresentation.indices(listOf(true,true), false) == listOf(0,1), "all favorites")
    c(SavedServerPresentation.indices(listOf(false,false,true), false) == listOf(2,0,1), "changed star")
    c(mixed == listOf(false,true,false,true,true,false), "source unchanged")
    val all = SavedServerPresentation.indices(mixed,false)
    c(all.sorted() == mixed.indices.toList() && all.distinct().size == mixed.size, "each original index once")
    val names = listOf("Архив", "Рабочий сервер", "Café", "Резерв", "архив", "Cafe\u0301")
    c(SavedServerPresentation.indices(mixed, false, names, "АРХИВ") == listOf(4,0), "Cyrillic and stable favorite order")
    c(SavedServerPresentation.indices(mixed, true, names, "архив") == listOf(4), "favorites and search intersection")
    c(SavedServerPresentation.indices(mixed, false, names, " café ") == listOf(2,5), "trim and canonical Unicode")
    c(SavedServerPresentation.indices(mixed, false, names, " ") == all, "blank query preserves order")
    c(SavedServerPresentation.indices(mixed, false, names, "not present").isEmpty(), "no matching profile")
    c(SavedServerPresentation.indices(mixed, true, names, "café").isEmpty(), "no matching favorite")
    c(runCatching { SavedServerPresentation.indices(mixed, false, names.dropLast(1), "x") }.isFailure, "inconsistent snapshot is rejected")
    c(names.first() == "Архив" && names.last() == "Cafe\u0301" && mixed == listOf(false,true,false,true,true,false), "name and favorite sources unchanged")
    println("ANDROID_SAVED_SERVER_PRESENTATION_PASS=$count")
}
