package org.yrl.android

internal enum class DocumentDirection { DOWNLOAD, UPLOAD }
internal enum class NativeTransferDecision { POLL, EXPORT_DOWNLOAD, UPLOADED, CANCELLED, FAILED, UNAVAILABLE }

internal fun decideNativeTransfer(status: LongArray?, direction: DocumentDirection, cancelled: Boolean): NativeTransferDecision {
    if (status == null || status.size != 5) return NativeTransferDecision.UNAVAILABLE
    return when (status[0]) {
        0L -> NativeTransferDecision.POLL // retain ownership until Native acknowledges cancellation
        -2L -> NativeTransferDecision.CANCELLED
        1L -> if (direction == DocumentDirection.UPLOAD) NativeTransferDecision.UPLOADED
              else if (cancelled) NativeTransferDecision.CANCELLED else NativeTransferDecision.EXPORT_DOWNLOAD
        else -> NativeTransferDecision.FAILED
    }
}

/** Main-thread-only hand-off; one picker, exact session and original remote bytes. */
internal class PendingDocument(val requestCode: Int, val session: Long, val direction: DocumentDirection, remote: ByteArray) {
    val remote: ByteArray = remote.copyOf()
}
internal class DocumentPickerGate {
    private var current: PendingDocument? = null
    fun begin(request: PendingDocument): Boolean {
        if (current != null || request.session <= 0L) return false
        current = request
        return true
    }
    fun take(requestCode: Int, activeSession: Long): PendingDocument? {
        val request = current ?: return null
        if (request.requestCode != requestCode) return null
        current = null
        return request.takeIf { activeSession > 0L && it.session == activeSession }
    }
    fun isPending(): Boolean = current != null
    fun clear() { current = null }
}

// Process-wide allocation prevents an old picker result being reinterpreted
// by another Activity instance. Do not wrap the 16-bit Activity request code.
private val requestCounter = java.util.concurrent.atomic.AtomicInteger(3000)
internal fun nextDocumentRequestCode(): Int? =
    requestCounter.getAndUpdate { if (it <= 65535) it + 1 else it }.takeIf { it <= 65535 }
