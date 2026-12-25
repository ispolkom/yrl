package org.yrl.android

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

fun main() {
    var count = 0
    fun verify(label: String, condition: Boolean) {
        check(condition) { label }; ++count; println("PASS: $label")
    }
    val raw = byteArrayOf(21, 32, 43, 54)
    val digest = MessageDigest.getInstance("SHA-256").digest(raw)
    for (mode in listOf("partial-read-failure", "readback-close-failure", "ordinary", "cancelled", "conflict")) {
        var privateOpens = 0
        var providerOpens = 0
        var sizeChecks = 0
        var readbackOpens = 0
        var bulkReads = 0
        var endReads = 0
        var readbackCloses = 0
        var outputCloses = 0
        var suppliedBytes = 0
        val occupied = byteArrayOf(9, 8)
        val sink = object : ByteArrayOutputStream() {
            override fun close() { ++outputCloses; super.close() }
        }
        if (mode == "conflict") sink.write(occupied)
        val result = copyVerifiedBytes(raw.size.toLong(), digest.copyOf(), { mode != "cancelled" },
            { ++privateOpens; raw.inputStream() }, { ++providerOpens; sink },
            { ++sizeChecks; sink.size().toLong() }, {
                ++readbackOpens
                val source = ByteArrayInputStream(sink.toByteArray())
                object : InputStream() {
                    override fun read(): Int {
                        ++endReads
                        return source.read()
                    }
                    override fun read(b: ByteArray, off: Int, len: Int): Int {
                        ++bulkReads
                        if (mode == "partial-read-failure" && bulkReads > 1)
                            throw IOException("synthetic readback failure")
                        val n = source.read(b, off, if (mode == "partial-read-failure") minOf(len, 2) else len)
                        if (n > 0) suppliedBytes += n
                        return n
                    }
                    override fun close() {
                        ++readbackCloses
                        source.close()
                        if (mode == "readback-close-failure") throw IOException("synthetic close failure")
                    }
                }
            })
        val wanted = when (mode) {
            "ordinary" -> DocumentCopyResult.COPIED
            "cancelled" -> DocumentCopyResult.NOT_OPENED
            "conflict" -> DocumentCopyResult.CONFLICT
            else -> DocumentCopyResult.PROVIDER_UNCERTAIN
        }
        verify("$mode: expected status, actual=$result", result == wanted)
        verify("$mode: source bytes unchanged", MessageDigest.getInstance("SHA-256").digest(raw).contentEquals(digest))
        val expectedBytes = when (mode) { "cancelled" -> byteArrayOf(); "conflict" -> occupied; else -> raw }
        verify("$mode: destination bytes preserved", sink.toByteArray().contentEquals(expectedBytes))
        val opened = if (mode == "cancelled") 0 else 1
        verify("$mode: private/provider/size callbacks each at most once",
            privateOpens == opened && providerOpens == opened && sizeChecks == opened && outputCloses == opened)
        val readbackExpected = if (mode == "cancelled" || mode == "conflict") 0 else 1
        verify("$mode: readback open and close exact, no retry",
            readbackOpens == readbackExpected && readbackCloses == readbackExpected)
        when (mode) {
            "partial-read-failure" -> verify("$mode: actual partial read then error",
                bulkReads == 2 && endReads == 0 && suppliedBytes == 2)
            "readback-close-failure", "ordinary" -> verify("$mode: actual exact read and EOF",
                bulkReads == 1 && endReads == 1 && suppliedBytes == raw.size)
            else -> verify("$mode: no readback bytes", bulkReads == 0 && endReads == 0 && suppliedBytes == 0)
        }
    }
    println("SOL2_READBACK_FAILURE_PASS=$count")
}
