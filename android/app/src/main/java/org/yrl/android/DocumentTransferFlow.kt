package org.yrl.android

internal enum class DocumentDirection { DOWNLOAD, UPLOAD }
internal enum class NativeTransferDecision { POLL, EXPORT_DOWNLOAD, UPLOADED, UPLOAD_CONFLICT, CANCELLED, FAILED, UPLOAD_UNCERTAIN, UNAVAILABLE }

// Only the installed native client can obtain an authenticated create-only response.
internal enum class ServerNoReplaceEvidence { NOT_RECEIVED, UNVERIFIED, UNSUPPORTED, STALE, VERIFIED_CURRENT_SESSION, AUTHENTICATED_CREATE_V1 }
internal enum class UploadBlockReason { MISSING_PROOF, UNTRUSTED_PROOF, UNSUPPORTED, STALE_PROOF, INDEPENDENT_ACCEPTANCE_REQUIRED }
internal fun assessServerNoReplace(evidence: ServerNoReplaceEvidence): UploadBlockReason? = when (evidence) {
    ServerNoReplaceEvidence.NOT_RECEIVED -> UploadBlockReason.MISSING_PROOF
    ServerNoReplaceEvidence.UNVERIFIED -> UploadBlockReason.UNTRUSTED_PROOF
    ServerNoReplaceEvidence.UNSUPPORTED -> UploadBlockReason.UNSUPPORTED
    ServerNoReplaceEvidence.STALE -> UploadBlockReason.STALE_PROOF
    ServerNoReplaceEvidence.AUTHENTICATED_CREATE_V1 -> null
    ServerNoReplaceEvidence.VERIFIED_CURRENT_SESSION -> UploadBlockReason.INDEPENDENT_ACCEPTANCE_REQUIRED
}

internal fun decideNativeTransfer(status: LongArray?, direction: DocumentDirection, cancelled: Boolean): NativeTransferDecision {
    if (status == null || status.size != 5) return NativeTransferDecision.UNAVAILABLE
    return when (status[0]) {
        0L -> NativeTransferDecision.POLL // retain ownership until Native acknowledges cancellation
        -2L -> if (direction == DocumentDirection.UPLOAD) NativeTransferDecision.UPLOAD_UNCERTAIN else NativeTransferDecision.CANCELLED
        -1L -> when {
            direction != DocumentDirection.UPLOAD -> NativeTransferDecision.FAILED
            status[4] == 16L -> NativeTransferDecision.UPLOAD_CONFLICT // FS E_EXISTS
            else -> NativeTransferDecision.UPLOAD_UNCERTAIN
        }
        1L -> {
            // State and counters can be observed separately. No export or
            // success claim from an inconsistent terminal snapshot.
            if (status[1] < 0L || status[2] != status[1] || status[3] < 0L || status[4] != 0L)
                NativeTransferDecision.UNAVAILABLE
            else if (direction == DocumentDirection.UPLOAD) NativeTransferDecision.UPLOADED
            else if (cancelled) NativeTransferDecision.CANCELLED else NativeTransferDecision.EXPORT_DOWNLOAD
        }
        else -> NativeTransferDecision.UNAVAILABLE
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
