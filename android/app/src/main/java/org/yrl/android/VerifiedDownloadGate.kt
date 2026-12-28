package org.yrl.android

internal data class VerifiedDownload(
    val transfer: Long,
    val owner: Long,
    val bytes: Long,
    val suggestedName: String,
    val digest: ByteArray,
)

/** Main-thread-only hand-off for an already checked private download.
 * No document URI or path is accepted during the receive phase. */
internal class VerifiedDownloadGate {
    private var ready: VerifiedDownload? = null
    private var request: Int? = null
    private var exporting = false

    fun offer(download: VerifiedDownload, activeSession: Long): Boolean {
        if (ready != null || activeSession <= 0L || download.owner != activeSession ||
            download.digest.size != 32 || download.transfer <= 0L || download.bytes !in 0L..(PRIVATE_DOWNLOAD_LIMIT)) return false
        ready = download.detached()
        return true
    }

    fun beginPicker(transfer: Long, activeSession: Long, requestCode: Int): Boolean {
        val download = ready ?: return false
        if (download.transfer != transfer || download.owner != activeSession || request != null ||
            exporting || requestCode !in 1..65535) return false
        request = requestCode
        return true
    }

    fun matchesPicker(requestCode: Int): Boolean = request == requestCode

    fun cancelPicker(requestCode: Int) {
        if (request == requestCode) request = null
    }

    fun retryExport(transfer: Long, session: Long): Boolean {
        if (!exporting || ready?.transfer != transfer || ready?.owner != session) return false
        exporting = false
        return true
    }

    /** A matching picker result consumes its single permit to open a provider.
     * With no document, the caller discards the private file instead. */
    fun admitExport(requestCode: Int, activeSession: Long, transfer: Long): VerifiedDownload? {
        val download = ready ?: return null
        if (request != requestCode || download.owner != activeSession || download.transfer != transfer ||
            exporting) return null
        request = null
        exporting = true
        return download.detached()
    }

    fun waitingForUser(): VerifiedDownload? = if (exporting) null else ready?.detached()

    fun discard(transfer: Long): VerifiedDownload? {
        val download = ready ?: return null
        if (exporting || download.transfer != transfer) return null
        reset()
        return download.detached()
    }

    fun complete(transfer: Long) {
        if (ready?.transfer == transfer) reset()
    }

    private fun VerifiedDownload.detached(): VerifiedDownload = copy(digest = digest.copyOf())

    private fun reset() {
        ready = null
        request = null
        exporting = false
    }
}
