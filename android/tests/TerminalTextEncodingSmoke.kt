package org.yrl.android

fun main() {
    fun verify(label: String, a: ByteArray, expected: ByteArray) {
        check(a.contentEquals(expected)) { label }; println("PASS $label")
    }
    fun encode(s: String, ctrl: Boolean = false, alt: Boolean = false) = TerminalTextEncoding.encode(s, ctrl, alt)
    fun valid(s: String) = s.toByteArray(Charsets.UTF_8)
    for ((label, text) in listOf(
        "Cyrillic" to "Яна", "leading emoji" to "😀", "ASCII then emoji" to "A😀",
        "supplementary filename" to "𐐀.txt", "ZWJ sequence" to "👩‍💻", "combining mark" to "e\u0301"
    )) verify("Unicode $label", encode(text), valid(text))
    verify("leading LF", encode("\nA"), valid("\rA"))
    verify("middle LF", encode("A\n😀"), valid("A\r😀"))
    verify("trailing LF", encode("😀\n"), valid("😀\r"))
    verify("CRLF and CR", encode("\r\nA\rB\n"), valid("\rA\rB\r"))
    verify("ASCII modifier retains remaining Unicode", encode("a😀", ctrl = true), byteArrayOf(1) + valid("😀"))
    verify("CTRL leaves non-ASCII intact", encode("😀", ctrl = true), valid("😀"))
    verify("ALT prefix retains Unicode", encode("𐐀", alt = true), byteArrayOf(27) + valid("𐐀"))
    verify("empty input has no prefix", encode("", alt = true), byteArrayOf())
    val max = TerminalTextEncoding.MAX_BYTES
    verify("exact byte limit ASCII", encode("a".repeat(max)), valid("a".repeat(max)))
    verify("exact byte limit non-BMP", encode("😀".repeat(max / 4)), valid("😀".repeat(max / 4)))
    verify("exact byte limit ALT", encode("a".repeat(max - 1), alt = true), byteArrayOf(27) + valid("a".repeat(max - 1)))
    for ((label, call) in listOf<Pair<String, () -> ByteArray>>(
        "limit plus one" to { encode("a".repeat(max + 1)) },
        "ALT exceeds limit" to { encode("a".repeat(max), alt = true) },
        "non-BMP exceeds limit" to { encode("😀".repeat(max / 4 + 1)) },
        "unpaired high surrogate" to { encode("\uD83D") },
        "unpaired low surrogate" to { encode("\uDE00") },
    )) { check(runCatching(call).exceptionOrNull() is IllegalArgumentException) { label }; println("PASS $label") }
    val mods = OneShotTerminalModifiers()
    check(mods.toggleCtrl() && mods.toggleAlt())
    verify("one-shot both modifiers", mods.encode("a"), byteArrayOf(27, 1))
    verify("normal after success", mods.encode("a"), valid("a"))
    mods.toggleAlt()
    check(runCatching { mods.encode("\uD800") }.isFailure)
    verify("normal after malformed input", mods.encode("a"), valid("a"))
    mods.toggleCtrl()
    check(runCatching { mods.encode("a".repeat(max + 1)) }.isFailure)
    verify("normal after oversized input", mods.encode("a"), valid("a"))
    mods.toggleCtrl(); mods.toggleAlt(); mods.clear()
    verify("normal after explicit cancel or close", mods.encode("a"), valid("a"))
    mods.toggleAlt()
    verify("empty input consumes state", mods.encode(""), byteArrayOf())
    verify("normal after empty input", mods.encode("a"), valid("a"))

}
