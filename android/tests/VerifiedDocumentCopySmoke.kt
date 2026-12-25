package org.yrl.android

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream

fun main() {
    var count = 0
    fun verify(value: Boolean) { check(value); ++count }
    val raw = "test-Отчёт-17".encodeToByteArray()
    val digest = java.security.MessageDigest.getInstance("SHA-256").digest(raw)
    val empty = java.security.MessageDigest.getInstance("SHA-256").digest()
    fun copy(size: Long, allowed: () -> Boolean, source: () -> java.io.InputStream,
             output: () -> OutputStream): DocumentCopyResult {
        var stream: OutputStream? = null
        return copyVerifiedBytes(size, if (size == 0L) empty else digest, allowed, source,
            { output().also { stream = it } }, { 0L },
            { (stream as ByteArrayOutputStream).toByteArray().inputStream() })
    }
    val destination = ByteArrayOutputStream()
    val exact = copy(raw.size.toLong(), { true }, { raw.inputStream() }, { destination })
    verify(exact == DocumentCopyResult.COPIED)
    verify(destination.toByteArray().contentEquals(raw))

    for (invalid in listOf(-1L, PRIVATE_DOWNLOAD_LIMIT + 1)) {
        verify(copy(invalid, { error("must not call") },
            { error("must not open") }, { error("must not open") }) == DocumentCopyResult.NOT_OPENED)
    }
    var providerOpened = 0
    verify(copy(1L, { false }, { error("must not open") },
        { providerOpened++; ByteArrayOutputStream() }) == DocumentCopyResult.NOT_OPENED)
    verify(providerOpened == 0)
    var checks = 0
    verify(copy(1L, { ++checks == 1 }, { byteArrayOf(1).inputStream() },
        { providerOpened++; ByteArrayOutputStream() }) == DocumentCopyResult.NOT_OPENED)
    verify(providerOpened == 0)
    verify(copy(1L, { true }, { throw IOException() },
        { providerOpened++; ByteArrayOutputStream() }) == DocumentCopyResult.NOT_OPENED)
    verify(providerOpened == 0)
    verify(copy(1L, { true }, { byteArrayOf(1).inputStream() },
        { throw IOException() }) == DocumentCopyResult.PROVIDER_UNCERTAIN)

    val partial = ByteArrayOutputStream()
    var active = true
    val cancelledMidCopy = copy(120_000L, { active },
        { ByteArray(120_000) { 21 }.inputStream() }, {
            object : OutputStream() {
                override fun write(b: Int) { error("expected bulk write") }
                override fun write(b: ByteArray, off: Int, len: Int) {
                    partial.write(b, off, len)
                    active = false
                }
            }
        })
    verify(cancelledMidCopy == DocumentCopyResult.PROVIDER_UNCERTAIN)
    verify(partial.size() == 64 * 1024)

    val writeFailure = copy(1L, { true }, { byteArrayOf(1).inputStream() }, {
        object : OutputStream() { override fun write(b: Int) { throw IOException() } }
    })
    verify(writeFailure == DocumentCopyResult.PROVIDER_UNCERTAIN)
    val closeFailure = copy(0L, { true }, { ByteArrayInputStream(byteArrayOf()) }, {
        object : ByteArrayOutputStream() { override fun close() { throw IOException() } }
    })
    verify(closeFailure == DocumentCopyResult.PROVIDER_UNCERTAIN)
    verify(copy(0L, { true }, { byteArrayOf().inputStream() }, { ByteArrayOutputStream() }) ==
        DocumentCopyResult.COPIED)
    verify(copy(2L, { true }, { byteArrayOf(1).inputStream() }, { ByteArrayOutputStream() }) ==
        DocumentCopyResult.PROVIDER_UNCERTAIN)
    val overlong = ByteArrayOutputStream()
    verify(copy(1L, { true }, { byteArrayOf(1,2).inputStream() }, { overlong }) ==
        DocumentCopyResult.PROVIDER_UNCERTAIN)
    verify(overlong.size() == 0)
    val n = raw.size.toLong()
    verify(documentDigest(n, { true }) { raw.inputStream() }!!.contentEquals(digest))
    verify(documentDigest(n, { false }) { error("must not open") } == null)
    verify(documentDigest(n, { true }) { (raw + 1.toByte()).inputStream() } == null)
    val changed = raw.copyOf().apply { this[0] = 0 }
    fun export(source: ByteArray = raw, read: ByteArray = raw, size: Long = 0,
               sink: ByteArrayOutputStream = ByteArrayOutputStream(),
               readback: () -> java.io.InputStream = { read.inputStream() }) =
        copyVerifiedBytes(n, digest, { true }, { source.inputStream() }, { sink }, { size }, readback)
    verify(export(read = changed) == DocumentCopyResult.PROVIDER_UNCERTAIN)
    verify(export(source = changed) == DocumentCopyResult.PROVIDER_UNCERTAIN)
    verify(export(read = raw.copyOf(raw.size - 1)) == DocumentCopyResult.PROVIDER_UNCERTAIN)
    verify(export(read = raw + raw) == DocumentCopyResult.PROVIDER_UNCERTAIN)
    verify(export { throw IOException() } == DocumentCopyResult.PROVIDER_UNCERTAIN)
    val occupied = ByteArrayOutputStream().apply { write(changed) }
    verify(export(size = n, sink = occupied) == DocumentCopyResult.CONFLICT)
    verify(export(size = -1, sink = occupied) == DocumentCopyResult.NOT_OPENED)
    verify(occupied.toByteArray().contentEquals(changed))
    var permitted = true
    verify(copyVerifiedBytes(n, digest, { permitted }, { raw.inputStream() },
        { ByteArrayOutputStream() }, { 0L }, {
            permitted = false
            raw.inputStream()
        }) == DocumentCopyResult.PROVIDER_UNCERTAIN)
    println("ANDROID_VERIFIED_COPY_PASS=$count")
}
