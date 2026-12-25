package org.yrl.android

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

fun main() {
    var count = 0
    fun verify(label: String, condition: Boolean) {
        check(condition) { label }; ++count; println("PASS: $label")
    }
    val raw = byteArrayOf(21, 32, 43, 54)
    val digestBeforeCall = MessageDigest.getInstance("SHA-256").digest(raw)

    // Model an ordinary caller reusing its digest storage during a callback.
    // The source and destination content are unchanged.
    for (stage in listOf("private-open", "readback-open")) {
        val callerBuffer = digestBeforeCall.copyOf()
        val destination = ByteArrayOutputStream()
        var readbackCount = 0
        fun recycleBuffer() { callerBuffer.fill(0) }
        val result = copyVerifiedBytes(raw.size.toLong(), callerBuffer, { true },
            {
                if (stage == "private-open") recycleBuffer()
                raw.inputStream()
            }, { destination }, { 0L }, {
                readbackCount++
                if (stage == "readback-open") recycleBuffer()
                destination.toByteArray().inputStream()
            })
        verify("$stage: caller reused buffer", !callerBuffer.contentEquals(digestBeforeCall))
        verify("$stage: exact destination bytes", destination.toByteArray().contentEquals(raw))
        verify("$stage: independent digest matches original",
            MessageDigest.getInstance("SHA-256").digest(destination.toByteArray()).contentEquals(digestBeforeCall))
        verify("$stage: result bound to entry digest, actual=$result", result == DocumentCopyResult.COPIED)
        verify("$stage: readback called once", readbackCount == 1)
    }
    val occupiedBytes = byteArrayOf(8, 9)
    val occupied = ByteArrayOutputStream().apply { write(occupiedBytes) }
    var unexpectedReadback = 0
    val conflict = copyVerifiedBytes(raw.size.toLong(), digestBeforeCall.copyOf(), { true },
        { raw.inputStream() }, { occupied }, { occupied.size().toLong() }, {
            unexpectedReadback++; occupied.toByteArray().inputStream()
        })
    verify("known nonempty destination refused", conflict == DocumentCopyResult.CONFLICT)
    verify("known nonempty original bytes unchanged", occupied.toByteArray().contentEquals(occupiedBytes))
    verify("known nonempty destination did not read back", unexpectedReadback == 0)
    println("SOL2_DIGEST_SNAPSHOT_PASS=$count")
}
