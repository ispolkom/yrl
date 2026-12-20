package org.yrl.android

fun main() {
    val meter = TransferMeter()
    fun sample(t: Long, n: Long, total: Long = 1000, cancelled: Boolean = false) =
        meter.sample(n, total, t, cancelled)
    check(sample(0, 0).etaSeconds == null)
    check(sample(500, 50).bytesPerSecond == null)
    check(sample(1000, 100).let { it.bytesPerSecond == 100L && it.etaSeconds == 9L && it.percent == 10 })
    check(sample(3000, 100).let { it.etaSeconds == null && it.bytesPerSecond == null })
    check(sample(4000, 200).etaSeconds == 8L)
    check(sample(5000, 300, 0).let { it.percent == null && it.etaSeconds == null })
    check(sample(6000, 400, cancelled = true).bytesPerSecond == null)
    check(sample(6000, 400).etaSeconds == null)
    check(sample(7000, 1000).let { it.verifying && it.percent == null && it.etaSeconds == null })
    check(sample(8000, 2000).let { it.etaSeconds == null && it.total == null })
    check(sample(9000, -1).bytes == 0L)
    check(sample(-1, 200).etaSeconds == null)
    val huge = TransferMeter()
    huge.sample(0, Long.MAX_VALUE, 0, false)
    check(huge.sample(Long.MAX_VALUE - 1, Long.MAX_VALUE, 1000, false).percent == 99)
    println("ANDROID_TRANSFER_METER_PASS=13")
}
