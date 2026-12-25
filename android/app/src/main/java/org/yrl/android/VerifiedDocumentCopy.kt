package org.yrl.android

import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

internal const val PRIVATE_DOWNLOAD_LIMIT = 512L * 1024 * 1024
internal enum class DocumentCopyResult { COPIED, CONFLICT, NOT_OPENED, PROVIDER_UNCERTAIN }

// Bind the file offered before the picker to the subsequent copy and readback.
internal fun documentDigest(expected: Long, permitted: () -> Boolean, open: () -> InputStream): ByteArray? {
    if (expected !in 0L..PRIVATE_DOWNLOAD_LIMIT) return null
    return try {
        if (!permitted()) return null
        val digest = MessageDigest.getInstance("SHA-256")
        open().use { input ->
            val buffer = ByteArray(64 * 1024)
            var remaining = expected
            while (remaining > 0) {
                if (!permitted()) return null
                val n = input.read(buffer, 0, minOf(remaining, buffer.size.toLong()).toInt())
                if (n <= 0) return null
                digest.update(buffer, 0, n)
                remaining -= n
            }
            if (!permitted() || input.read() != -1) return null
        }
        if (permitted()) digest.digest() else null
    } catch (_: Exception) {
        null
    }
}

/** Only for a newly created document. Open without truncation and inspect
 * the same descriptor before writing. SAF does not guarantee atomic commit. */
internal fun copyVerifiedBytes(
    expected: Long,
    expectedDigest: ByteArray,
    permitted: () -> Boolean,
    openPrivate: () -> InputStream,
    openProvider: () -> OutputStream,
    sizeOf: (OutputStream) -> Long,
    readProvider: () -> InputStream,
): DocumentCopyResult {
    if (expectedDigest.size != 32 || expected !in 0L..PRIVATE_DOWNLOAD_LIMIT) return DocumentCopyResult.NOT_OPENED
    val digestSnapshot = expectedDigest.copyOf()
    var startedProvider = false
    return try {
        if (!permitted()) return DocumentCopyResult.NOT_OPENED
        val hash = MessageDigest.getInstance("SHA-256")
        var copied = 0L
        openPrivate().use { input ->
            if (!permitted()) return DocumentCopyResult.NOT_OPENED
            startedProvider = true
            openProvider().use { output ->
                val size = sizeOf(output)
                if (size > 0) return DocumentCopyResult.CONFLICT
                if (size < 0) return DocumentCopyResult.NOT_OPENED
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    if (!permitted()) error("Copy cancelled")
                    val n = input.read(buffer)
                    if (n < 0) break
                    if (n == 0) error("No read progress")
                    copied += n
                    if (copied > expected) error("Private file length changed")
                    if (!permitted()) error("Copy cancelled")
                    hash.update(buffer, 0, n)
                    output.write(buffer, 0, n)
                }
                if (copied != expected) error("Private file ended early")
            }
        }
        if (hash.digest().contentEquals(digestSnapshot) &&
            documentDigest(expected, permitted, readProvider)?.contentEquals(digestSnapshot) == true)
            DocumentCopyResult.COPIED
        else DocumentCopyResult.PROVIDER_UNCERTAIN
    } catch (_: Exception) {
        if (startedProvider) DocumentCopyResult.PROVIDER_UNCERTAIN else DocumentCopyResult.NOT_OPENED
    }
}
