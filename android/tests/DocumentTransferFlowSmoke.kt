package org.yrl.android

fun main() {
    var count = 0
    fun verify(value: Boolean) { check(value); ++count }
    fun status(code: Long) = longArrayOf(code, 24L, 24L, 1000L, 0)
    val d = DocumentDirection.DOWNLOAD
    val u = DocumentDirection.UPLOAD
    verify(decideNativeTransfer(null,d,false) == NativeTransferDecision.UNAVAILABLE)
    verify(decideNativeTransfer(longArrayOf(1),d,false) == NativeTransferDecision.UNAVAILABLE)
    verify(decideNativeTransfer(status(0),d,true) == NativeTransferDecision.POLL)
    verify(decideNativeTransfer(status(-2),u,false) == NativeTransferDecision.CANCELLED)
    verify(decideNativeTransfer(status(1),d,false) == NativeTransferDecision.EXPORT_DOWNLOAD)
    verify(decideNativeTransfer(status(1),d,true) == NativeTransferDecision.CANCELLED)
    verify(decideNativeTransfer(status(1),u,true) == NativeTransferDecision.UPLOADED)
    verify(decideNativeTransfer(status(-1),d,false) == NativeTransferDecision.FAILED)
    val original = byteArrayOf(47, 42)
    val picker = DocumentPickerGate()
    val first = PendingDocument(3100, 7L, d, original)
    original[1] = 88
    verify(first.remote.contentEquals(byteArrayOf(47,42)))
    verify(picker.begin(first))
    verify(!picker.begin(PendingDocument(3101,7L,u,original)))
    verify(picker.take(3101,7L) == null)
    verify(picker.take(3100,8L) == null)
    verify(picker.take(3100,7L) == null)
    verify(picker.begin(PendingDocument(3101,8L,u,original)))
    verify(picker.take(3100,8L) == null)
    verify(picker.take(3101,8L)?.direction == u)
    verify(picker.take(3101,8L) == null)
    verify(picker.begin(PendingDocument(3102,8L,u,original)))
    picker.clear()
    verify(picker.take(3102,8L) == null)
    verify(!picker.begin(PendingDocument(3103,0L,u,original)))
    verify(nextDocumentRequestCode()!! < nextDocumentRequestCode()!!)
    println("ANDROID_DOCUMENT_TRANSFER_PASS=$count")
}
