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

internal data class PreviewPoint(val x: Double, val y: Double)

/** Local viewport geometry shared by desktop surfaces, independent of input permission. */
internal class DesktopViewport(private val maxZoom: Double = 4.0) {
    private var width = 0.0
    private var height = 0.0
    private var fit: PreviewRect? = null
    private var panX = 0.0
    private var panY = 0.0
    var zoom = 1.0
        private set

    init { require(maxZoom.isFinite() && maxZoom >= 1.0) }

    fun configure(width: Double, height: Double, imageWidth: Double, imageHeight: Double) {
        val center = map(this.width / 2, this.height / 2)
        this.width = width
        this.height = height
        fit = fitPreview(width, height, imageWidth, imageHeight)
        if (center == null || fit == null) reset()
        else anchor(center, width / 2, height / 2)
    }

    fun reset() {
        zoom = 1.0
        panX = 0.0
        panY = 0.0
    }

    fun bounds(): PreviewRect? {
        val base = fit ?: return null
        val w = base.width * zoom
        val h = base.height * zoom
        if (!w.isFinite() || !h.isFinite()) return null
        return PreviewRect((width - w) / 2 + panX, (height - h) / 2 + panY, w, h)
    }

    fun map(x: Double, y: Double): PreviewPoint? {
        val bounds = bounds() ?: return null
        if (x !in 0.0..width || y !in 0.0..height) return null
        val at = PreviewPoint((x - bounds.x) / bounds.width, (y - bounds.y) / bounds.height)
        return at.takeIf { it.x in 0.0..1.0 && it.y in 0.0..1.0 }
    }

    fun scale(factor: Double, focusX: Double, focusY: Double): Boolean {
        if (!factor.isFinite() || factor <= 0.0) return false
        val focus = map(focusX, focusY) ?: return false
        val requested = (zoom * factor).coerceIn(1.0, maxZoom)
        val base = fit ?: return false
        if (requested == zoom || !(base.width * requested).isFinite() ||
            !(base.height * requested).isFinite()) return false
        zoom = requested
        anchor(focus, focusX, focusY)
        return true
    }

    fun pan(dx: Double, dy: Double): Boolean {
        if (zoom == 1.0 || !dx.isFinite() || !dy.isFinite() || fit == null) return false
        place(panX + dx, panY + dy)
        return true
    }

    private fun anchor(point: PreviewPoint, x: Double, y: Double) {
        val base = fit ?: return
        val w = base.width * zoom
        val h = base.height * zoom
        if (!w.isFinite() || !h.isFinite()) {
            reset()
            return
        }
        place(x - width / 2 - (point.x - 0.5) * w, y - height / 2 - (point.y - 0.5) * h)
    }

    private fun place(x: Double, y: Double) {
        val base = fit ?: return
        val excessX = maxOf(0.0, (base.width * zoom - width) / 2)
        val excessY = maxOf(0.0, (base.height * zoom - height) / 2)
        panX = x.coerceIn(-excessX, excessX)
        panY = y.coerceIn(-excessY, excessY)
    }
}
