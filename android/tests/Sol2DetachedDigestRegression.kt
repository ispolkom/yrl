package org.yrl.android

import java.security.MessageDigest

fun main() {
    var count = 0
    fun verify(label: String, condition: Boolean) {
        check(condition) { label }; ++count; println("PASS: $label")
    }
    val raw = byteArrayOf(21, 32, 43, 54)
    val digest = MessageDigest.getInstance("SHA-256").digest(raw)
    val mutableStorage = digest.copyOf()
    val offer = VerifiedDownload(7, 9, raw.size.toLong(), "synthetic.bin", mutableStorage)
    fun sameFields(item: VerifiedDownload?): Boolean = item != null &&
        item.transfer == 7L && item.owner == 9L && item.bytes == raw.size.toLong() &&
        item.suggestedName == "synthetic.bin"
    val gate = VerifiedDownloadGate()
    verify("initial synthetic offer accepted", gate.offer(offer, 9))
    verify("initial metadata exact scalar fields", sameFields(gate.waitingForUser()))
    verify("initial digest exact", gate.waitingForUser()!!.digest.contentEquals(digest))
    mutableStorage.fill(0)
    verify("ordinary caller digest buffer reused", !mutableStorage.contentEquals(digest))
    val waiting = gate.waitingForUser()
    verify("retained metadata scalar fields unchanged", sameFields(waiting))
    verify("retained digest unchanged after caller reuse", waiting!!.digest.contentEquals(digest))
    waiting.digest.fill(1)
    val fresh = gate.waitingForUser()
    verify("waiting return is independently owned", fresh!!.digest.contentEquals(digest))
    verify("waiting scalar fields still exact", sameFields(fresh))
    verify("local picker state can be selected", gate.beginPicker(7, 9, 42))
    verify("wrong owner rejected", gate.admitExport(42, 8, 7) == null)
    verify("wrong owner does not clear pending state", gate.matchesPicker(42))
    val selected = gate.admitExport(42, 9, 7)
    verify("selected scalar fields exact", sameFields(selected))
    verify("selected digest exact", selected!!.digest.contentEquals(digest))
    selected.digest.fill(2)
    verify("selection one time only", gate.admitExport(42, 9, 7) == null)
    verify("waiting no longer visible after admission", gate.waitingForUser() == null)
    verify("discard cannot interrupt selected item", gate.discard(7) == null)
    gate.complete(8)
    verify("unrelated completion does not clear state", !gate.offer(offer, 9))
    gate.complete(7)
    val next = offer.copy(digest = digest.copyOf())
    verify("completed state accepts next item", gate.offer(next, 9))
    val nextWaiting = gate.waitingForUser()!!
    nextWaiting.digest.fill(3)
    verify("wrong discard leaves item intact", gate.discard(8) == null)
    val discarded = gate.discard(7)
    verify("discarded scalar fields exact", sameFields(discarded))
    verify("discarded digest exact", discarded!!.digest.contentEquals(digest))
    discarded.digest.fill(4)
    verify("discarded result independent of caller", next.digest.contentEquals(digest))
    verify("discard clears ready state", gate.waitingForUser() == null)
    verify("ordinary local synthetic bytes unchanged",
        MessageDigest.getInstance("SHA-256").digest(raw).contentEquals(digest))
    println("SOL2_DETACHED_DIGEST_PASS=$count")
}
