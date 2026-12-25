package org.yrl.android

fun main() {
    var count = 0
    fun verify(check: Boolean) { check(check); count++ }
    fun sameValue(actual: VerifiedDownload?, expected: VerifiedDownload): Boolean =
        actual != null && actual.transfer == expected.transfer && actual.owner == expected.owner &&
            actual.bytes == expected.bytes && actual.suggestedName == expected.suggestedName &&
            actual.digest.contentEquals(expected.digest)
    val gate = VerifiedDownloadGate()
    val download = VerifiedDownload(11, 51, 24, "Отчёт.txt", ByteArray(32))
    verify(!gate.offer(download.copy(digest = ByteArray(31)), 51))
    verify(!gate.beginPicker(11,51,4000))
    verify(gate.admitExport(4000,51,11) == null)
    verify(!gate.offer(download,52))
    verify(!gate.offer(download.copy(bytes = 512L * 1024 * 1024 + 1),51))
    verify(!gate.offer(download.copy(bytes = -1),51))
    verify(gate.offer(download,51))
    verify(sameValue(gate.waitingForUser(), download))
    verify(!gate.offer(download.copy(transfer = 12),51))
    verify(!gate.beginPicker(12,51,4000))
    verify(!gate.beginPicker(11,52,4000))
    verify(!gate.beginPicker(11,51,65536))
    verify(gate.beginPicker(11,51,4000))
    verify(!gate.beginPicker(11,51,4001))
    verify(gate.matchesPicker(4000))
    verify(gate.admitExport(4001,51,11) == null)
    verify(gate.admitExport(4000,52,11) == null)
    verify(gate.admitExport(4000,51,12) == null)
    verify(sameValue(gate.admitExport(4000,51,11), download))
    verify(!gate.matchesPicker(4000))
    verify(gate.admitExport(4000,51,11) == null)
    verify(gate.discard(11) == null)
    verify(gate.waitingForUser() == null)
    gate.complete(12)
    verify(!gate.offer(download.copy(transfer = 12),51))
    gate.complete(11)
    val next = download.copy(owner = 52, transfer = 12)
    verify(gate.offer(next,52))
    verify(gate.beginPicker(12,52,4001))
    verify(gate.discard(11) == null)
    verify(sameValue(gate.discard(12), next))
    verify(!gate.matchesPicker(4001))
    verify(gate.admitExport(4001,52,12) == null)
    verify(gate.offer(next.copy(bytes = 0),52))
    println("ANDROID_VERIFIED_DOWNLOAD_GATE_PASS=$count")
}
