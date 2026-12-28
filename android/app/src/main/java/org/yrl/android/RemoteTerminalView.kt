package org.yrl.android

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Typeface
import android.view.MotionEvent
import android.view.View
import com.termux.terminal.TerminalEmulator
import com.termux.view.TerminalRenderer
import kotlin.math.abs

/** Termux renders the remote emulator directly; no local shell or copied ANSI parser. */
class RemoteTerminalView(context: Context, private val onResize: (Int, Int) -> Unit, private val onTap: () -> Unit) : View(context) {
    private val renderer = TerminalRenderer((14 * resources.displayMetrics.scaledDensity).toInt(), Typeface.MONOSPACE)
    private var emulator: TerminalEmulator? = null
    private val viewport = ViewportObservation()
    private var topRow = 0
    private var touchY = 0f
    private var touchStartY = 0f

    init { setBackgroundColor(Color.BLACK); isFocusable = true }

    fun attach(value: TerminalEmulator) { emulator = value; updateSize(); invalidate() }
    fun changed() { topRow = 0; invalidate() }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        updateSize()
    }
    private fun updateSize() {
        if (emulator == null) return
        if (width == 0 || height == 0) return
        val cols = (width / renderer.fontWidth).toInt().coerceIn(2, 500)
        val rows = (height / renderer.fontLineSpacing).coerceIn(2, 500)
        if (viewport.changed(TerminalGeometry(rows, cols))) {
            // A changed physical viewport is reported even if the old emulator size matches it.
            onResize(rows, cols)
        }
    }
    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        canvas.drawColor(Color.BLACK)
        emulator?.let { renderer.render(it, canvas, topRow, -1, -1, -1, -1) }
    }
    override fun onTouchEvent(event: MotionEvent): Boolean {
        val e = emulator ?: return false
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> { touchY = event.y; touchStartY = event.y; return true }
            MotionEvent.ACTION_MOVE -> {
                val delta = event.y - touchY
                if (abs(delta) >= renderer.fontLineSpacing) {
                    val lines = (delta / renderer.fontLineSpacing).toInt()
                    topRow = (topRow - lines).coerceIn(-e.screen.activeTranscriptRows, 0)
                    touchY = event.y
                    invalidate()
                }
                return true
            }
            MotionEvent.ACTION_UP -> { if (abs(event.y - touchStartY) < renderer.fontLineSpacing) onTap(); return true }
        }
        return true
    }
}
