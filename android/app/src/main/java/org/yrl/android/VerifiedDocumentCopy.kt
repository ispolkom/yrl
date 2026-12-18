package org.yrl.android

import java.io.InputStream
import java.io.OutputStream

internal const val PRIVATE_DOWNLOAD_LIMIT = 512L * 1024 * 1024
internal enum class DocumentCopyResult { COPIED, NOT_OPENED, PROVIDER_UNCERTAIN }

/** Verifies the count copied from a previously verified private file, never
 * claims provider readback/atomic publication, and never deletes a URI. */
internal fun copyVerifiedBytes(
    expected: Long,
    permitted: () -> Boolean,
    openPrivate: () -> InputStream,
    openProvider: () -> OutputStream,
): DocumentCopyResult {
    if (expected !in 0L..PRIVATE_DOWNLOAD_LIMIT) return DocumentCopyResult.NOT_OPENED
    var startedProvider = false
    return try {
        if (!permitted()) return DocumentCopyResult.NOT_OPENED
        var copied = 0L
        openPrivate().use { input ->
            if (!permitted()) return DocumentCopyResult.NOT_OPENED
            startedProvider = true
            openProvider().use { output ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    if (!permitted()) error("Copy cancelled")
                    val n = input.read(buffer)
                    if (n < 0) break
                    if (n == 0) error("No read progress")
                    copied += n
                    if (copied > expected) error("Private file length changed")
                    if (!permitted()) error("Copy cancelled")
                    output.write(buffer, 0, n)
                }
                if (copied != expected) error("Private file ended early")
            }
        }
        DocumentCopyResult.COPIED
    } catch (_: Exception) {
        if (startedProvider) DocumentCopyResult.PROVIDER_UNCERTAIN else DocumentCopyResult.NOT_OPENED
    }
}
