package org.yrl.android

fun main() {
    var count = 0
    fun verify(value: Boolean) { check(value); ++count }
    val ordinary = "Отчёт 日本語 ☃.txt"
    verify(remoteFileLabel(ordinary.encodeToByteArray()) == ordinary)
    verify(suggestedDocumentName(ordinary.encodeToByteArray()) == ordinary)
    val raw = byteArrayOf(0xff.toByte(), 0x61)
    verify(remoteFileLabel(raw) == "⟦bytes:ff61⟧")
    verify(remoteFileLabel("⟦bytes:ff61⟧".encodeToByteArray()) != remoteFileLabel(raw))
    verify(remoteFileLabel("a⟦U+202E⟧b.txt".encodeToByteArray()) != remoteFileLabel("a\u202eb.txt".encodeToByteArray()))
    verify(suggestedDocumentName(raw) == "download")
    verify(remoteFileLabel("one\n two".encodeToByteArray()) == "one⟦U+000A⟧ two")
    verify(remoteFileLabel("a\u202eb.txt".encodeToByteArray()) == "a⟦U+202E⟧b.txt")
    verify(remoteFileLabel("a\u2028b.txt".encodeToByteArray()) == "a⟦U+2028⟧b.txt")
    verify(remoteFileLabel("a\u061cb.txt".encodeToByteArray()) == "a⟦U+061C⟧b.txt")
    for (name in listOf(".", "..", "", " X ", "a.", "a/b", "a\\b", "a\nb", "a\u202eb")) {
        verify(suggestedDocumentName(name.encodeToByteArray()) == "download")
    }
    verify(suggestedDocumentName("Ж".repeat(101).encodeToByteArray()) == "download")
    println("ANDROID_REMOTE_NAME_PASS=$count")
}
