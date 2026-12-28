package org.yrl.android

import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

// Pure input preparation: no JNI, clipboard, session, network or retry.
internal object TerminalTextEncoding {
    const val MAX_BYTES = 32 * 1024

    fun encode(value: String, ctrl: Boolean, alt: Boolean): ByteArray {
        if (value.isEmpty()) return byteArrayOf()
        require(value.length <= MAX_BYTES * 2) { "Input exceeds 32 KiB" }
        val normalized = value.replace("\r\n", "\r").replace('\n', '\r')
        val ascii = normalized[0]
        // CTRL is an ASCII keyboard modifier, never a transformation of a Unicode character.
        val mapped = if (ctrl && ascii.code in 0..127 && ascii.uppercaseChar().code in 64..95)
            (ascii.uppercaseChar().code and 31).toChar() + normalized.substring(1)
        else normalized
        val data = try {
            StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(mapped))
        } catch (_: CharacterCodingException) {
            throw IllegalArgumentException("Invalid Unicode input")
        }
        val prefix = if (alt) 1 else 0
        require(data.remaining() <= MAX_BYTES - prefix) { "Input exceeds 32 KiB" }
        return ByteArray(data.remaining() + prefix).also {
            if (alt) it[0] = 27
            data.get(it, prefix, it.size - prefix)
        }
    }
}

// UI-thread one-shot state. Consume before encoding so refusal cannot carry a
// modifier into an unrelated later input. Cancellation and raw keys clear it.
internal class OneShotTerminalModifiers {
    var ctrl = false
        private set
    var alt = false
        private set

    fun toggleCtrl(): Boolean { ctrl = !ctrl; return ctrl }
    fun toggleAlt(): Boolean { alt = !alt; return alt }
    fun clear() { ctrl = false; alt = false }

    fun encode(value: String): ByteArray {
        val c = ctrl
        val a = alt
        clear()
        return TerminalTextEncoding.encode(value, c, a)
    }
}
