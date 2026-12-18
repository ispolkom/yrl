package org.yrl.android

import java.nio.charset.StandardCharsets

// The returned label is for people, never used to reconstruct a remote path.
internal fun remoteFileLabel(name: ByteArray): String {
    val parsed = name.toString(StandardCharsets.UTF_8)
    if (!parsed.toByteArray(StandardCharsets.UTF_8).contentEquals(name)) {
        return "⟦bytes:" + name.joinToString("") { "%02x".format(it) } + "⟧"
    }
    val out = StringBuilder(parsed.length)
    var at = 0
    while (at < parsed.length) {
        val point = parsed.codePointAt(at)
        if (hiddenInFileLabel(point) || point == 0x27e6 || point == 0x27e7) {
            out.append("⟦U+").append(Integer.toHexString(point).uppercase().padStart(4, '0')).append('⟧')
        } else {
            out.appendCodePoint(point)
        }
        at += Character.charCount(point)
    }
    return out.toString()
}

private fun hiddenInFileLabel(point: Int): Boolean =
    Character.isISOControl(point) || point in 0x2028..0x202e ||
        point in 0x2066..0x2069 || point in 0x200e..0x200f || point == 0x061c

// Safe as a hint only; the user still chooses the Android document name.
// Do not silently substitute edited bytes as a source file name.
internal fun suggestedDocumentName(name: ByteArray): String {
    if (name.isEmpty() || name.size > 200) return "download"
    val plain = name.toString(StandardCharsets.UTF_8)
    if (!plain.toByteArray(StandardCharsets.UTF_8).contentEquals(name) ||
        plain.isBlank() || plain == "." || plain == ".." ||
        plain != plain.trim() || plain.endsWith('.') ||
        plain.any { it in "\\/:*?\"<>|" || hiddenInFileLabel(it.code) }) return "download"
    return plain
}
