package org.yrl.android

import android.app.Activity
import android.content.res.ColorStateList
import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Manual offline comparison. No access to files, session, clipboard API or network. */
class LocalDigestComparisonActivity : PresentationActivity() {
    private lateinit var first: EditText
    private lateinit var second: EditText
    private lateinit var status: TextView
    private val palette by lazy { localAppearance() }
    private val color get() = palette.text
    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(palette.canvas)
            setPadding(dp(16), dp(12), dp(16), dp(12))
        }
        val header = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        header.addView(ImageView(this).apply {
            setImageResource(R.drawable.yandi_mark)
            setBackgroundColor(0xff111827.toInt())
            contentDescription = null
        }, LinearLayout.LayoutParams(dp(42), dp(42)))
        header.addView(TextView(this).apply {
            text = getString(R.string.local_digest_title)
            textSize = 19f
            setTextColor(color)
            setPadding(dp(10), 0, 0, 0)
        })
        root.addView(header)
        root.addView(TextView(this).apply {
            text = getString(R.string.local_digest_instruction)
            setTextColor(color)
            setPadding(0, dp(12), 0, dp(8))
        })
        fun entry(label: String): EditText {
            root.addView(TextView(this).apply { text = label; setTextColor(color) })
            return EditText(this).apply {
                contentDescription = label
                hint = getString(R.string.local_digest_hint)
                setHintTextColor(palette.muted)
                backgroundTintList=ColorStateList.valueOf(palette.accent)
                setTextColor(color)
                setSingleLine(true)
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                isSaveEnabled = false
                root.addView(this)
            }
        }
        first = entry(getString(R.string.local_digest_obtained))
        second = entry(getString(R.string.local_digest_reference))
        status = TextView(this).apply {
            text = getString(R.string.local_digest_idle)
            setTextColor(color)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            setPadding(0, dp(8), 0, dp(8))
        }
        val watcher = object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                status.text = getString(R.string.local_digest_idle)
            }
            override fun afterTextChanged(s: Editable?) {}
        }
        first.addTextChangedListener(watcher)
        second.addTextChangedListener(watcher)
        root.addView(Button(this).apply {
            backgroundTintList=ColorStateList.valueOf(palette.accent);setTextColor(palette.canvas)
            text = getString(R.string.local_digest_compare)
            setOnClickListener {
                status.text = when (LocalDigestComparison.compare(first.text.toString(), second.text.toString())) {
                    DigestComparisonResult.MISSING -> getString(R.string.local_digest_missing)
                    DigestComparisonResult.INVALID_FIRST -> getString(R.string.local_digest_invalid_first)
                    DigestComparisonResult.INVALID_SECOND -> getString(R.string.local_digest_invalid_second)
                    DigestComparisonResult.MATCH -> getString(R.string.local_digest_match)
                    DigestComparisonResult.MISMATCH -> getString(R.string.local_digest_mismatch)
                }
            }
        })
        root.addView(Button(this).apply {
            backgroundTintList=ColorStateList.valueOf(palette.panel);setTextColor(color)
            text = getString(R.string.local_digest_clear)
            setOnClickListener { first.text.clear(); second.text.clear(); status.text = getString(R.string.local_digest_idle) }
        })
        root.addView(status)
        root.addView(TextView(this).apply {
            text = getString(R.string.local_digest_boundary)
            setTextColor(color)
        })
        root.addView(Button(this).apply { backgroundTintList=ColorStateList.valueOf(palette.panel);setTextColor(color);text = getString(R.string.local_files_back); setOnClickListener { finish() } })
        setContentView(ScrollView(this).apply { isFillViewport=true;setBackgroundColor(palette.canvas);addView(root) })
    }
}
