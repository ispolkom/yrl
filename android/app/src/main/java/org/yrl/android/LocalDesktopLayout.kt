package org.yrl.android

import kotlin.math.min

/** Pure geometry/state for an embedded illustration. No device or session input. */
internal enum class PreviewAspect(val label: String, val width: Int, val height: Int) {
    WIDE("16:9", 1280, 720), CLASSIC("4:3", 1024, 768), PORTRAIT("9:16", 720, 1280)
}

internal data class PreviewRect(val x: Double, val y: Double, val width: Double, val height: Double)

internal fun fitPreview(width: Double, height: Double, imageWidth: Double, imageHeight: Double): PreviewRect? {
    if (listOf(width, height, imageWidth, imageHeight).any { !it.isFinite() || it <= 0.0 }) return null
    val scale = min(width / imageWidth, height / imageHeight)
    val w = imageWidth * scale
    val h = imageHeight * scale
    if (!w.isFinite() || !h.isFinite() || w <= 0.0 || h <= 0.0) return null
    return PreviewRect(maxOf(0.0, (width - w) / 2.0), maxOf(0.0, (height - h) / 2.0), w, h)
}

internal class LocalDesktopLayout {
    var running = false
        private set
    var aspect = PreviewAspect.WIDE
        private set

    fun start() { running = true }
    fun stop() { running = false }
    fun select(aspect: PreviewAspect) { this.aspect = aspect }
}
