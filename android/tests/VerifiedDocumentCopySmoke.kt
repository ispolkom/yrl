package org.yrl.android

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream

fun main() {
    var count = 0
    fun verify(value: Boolean) { check(value); ++count }
    val raw = "test-Отчёт-17".encodeToByteArray()
    val destination = ByteArrayOutputStream()
    val exact = copyVerifiedBytes(raw.size.toLong(), { true }, { raw.inputStream() }, { destination })
    verify(exact == DocumentCopyResult.COPIED)
    verify(destination.toByteArray().contentEquals(raw))

    for (invalid in listOf(-1L, PRIVATE_DOWNLOAD_LIMIT + 1)) {
        verify(copyVerifiedBytes(invalid, { error("must not call") },
            { error("must not open") }, { error("must not open") }) == DocumentCopyResult.NOT_OPENED)
    }
    var providerOpened = 0
    verify(copyVerifiedBytes(1L, { false }, { error("must not open") },
        { providerOpened++; ByteArrayOutputStream() }) == DocumentCopyResult.NOT_OPENED)
    verify(providerOpened == 0)
    var checks = 0
    verify(copyVerifiedBytes(1L, { ++checks == 1 }, { byteArrayOf(1).inputStream() },
        { providerOpened++; ByteArrayOutputStream() }) == DocumentCopyResult.NOT_OPENED)
    verify(providerOpened == 0)
    verify(copyVerifiedBytes(1L, { true }, { throw IOException() },
        { providerOpened++; ByteArrayOutputStream() }) == DocumentCopyResult.NOT_OPENED)
    verify(providerOpened == 0)
    verify(copyVerifiedBytes(1L, { true }, { byteArrayOf(1).inputStream() },
        { throw IOException() }) == DocumentCopyResult.PROVIDER_UNCERTAIN)

    val partial = ByteArrayOutputStream()
    var active = true
    val cancelledMidCopy = copyVerifiedBytes(120_000L, { active },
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

    val writeFailure = copyVerifiedBytes(1L, { true }, { byteArrayOf(1).inputStream() }, {
        object : OutputStream() { override fun write(b: Int) { throw IOException() } }
    })
    verify(writeFailure == DocumentCopyResult.PROVIDER_UNCERTAIN)
    val closeFailure = copyVerifiedBytes(0L, { true }, { ByteArrayInputStream(byteArrayOf()) }, {
        object : ByteArrayOutputStream() { override fun close() { throw IOException() } }
    })
    verify(closeFailure == DocumentCopyResult.PROVIDER_UNCERTAIN)
    verify(copyVerifiedBytes(0L, { true }, { byteArrayOf().inputStream() }, { ByteArrayOutputStream() }) ==
        DocumentCopyResult.COPIED)
    verify(copyVerifiedBytes(2L, { true }, { byteArrayOf(1).inputStream() }, { ByteArrayOutputStream() }) ==
        DocumentCopyResult.PROVIDER_UNCERTAIN)
    val overlong = ByteArrayOutputStream()
    verify(copyVerifiedBytes(1L, { true }, { byteArrayOf(1,2).inputStream() }, { overlong }) ==
        DocumentCopyResult.PROVIDER_UNCERTAIN)
    verify(overlong.size() == 0)
    println("ANDROID_VERIFIED_COPY_PASS=$count")
}
