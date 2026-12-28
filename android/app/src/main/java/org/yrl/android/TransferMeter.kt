package org.yrl.android

import kotlin.math.ceil

internal data class TransferReading(
    val bytes: Long, val total: Long?, val percent: Int?,
    val bytesPerSecond: Long?, val etaSeconds: Long?, val verifying: Boolean
)

/** Per-operation monotonic reading; never reports commit or estimates verification time. */
internal class TransferMeter {
    private var lastBytes = -1L
    private var lastTime = 0L
    private var lastChange = 0L
    private var sampleTime = 0L
    private var sampleBytes = 0L
    private var rate: Double? = null

    fun sample(bytes: Long, total: Long, millis: Long, cancelled: Boolean): TransferReading {
        val done = bytes.coerceAtLeast(0)
        val known = total.takeIf { it > 0 && done <= it && bytes >= 0 }
        val verifying = known != null && known == done
        val percent = if (known == null || verifying) null else (done.toDouble() * 100 / known).toInt().coerceIn(0, 99)
        if (cancelled || millis < 0 || bytes < 0 || verifying || (total > 0 && done > total)) {
            lastBytes = -1
            rate = null
            return TransferReading(done, known, percent, null, null, verifying)
        }
        if (lastBytes < 0 || millis < lastTime || done < lastBytes) {
            lastChange = millis
            sampleTime = millis
            sampleBytes = done
            rate = null
        } else {
            if (done > lastBytes) {
                if (millis - lastChange >= 2000) {
                    sampleTime = lastTime
                    sampleBytes = lastBytes
                    rate = null
                }
                lastChange = millis
            }
            if (millis - lastChange >= 2000) {
                sampleTime = millis
                sampleBytes = done
                rate = null
            } else if (millis - sampleTime >= 1000) {
                val window = (done - sampleBytes).toDouble() * 1000.0 / (millis - sampleTime)
                rate = rate?.let { 0.6 * it + 0.4 * window } ?: window
                sampleTime = millis
                sampleBytes = done
            }
        }
        lastTime = millis
        lastBytes = done
        val speed = rate?.takeIf { it >= 1 }?.toLong()
        val eta = if (known != null && speed != null) ceil((known - done).toDouble() / speed).toLong() else null
        return TransferReading(done, known, percent, speed, eta, false)
    }
}
