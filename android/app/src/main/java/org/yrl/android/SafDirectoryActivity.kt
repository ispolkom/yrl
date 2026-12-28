package org.yrl.android

import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OperationCanceledException
import android.provider.DocumentsContract
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

/** Browser for a user-granted document tree. Only this activity launches the tree picker. */
class SafDirectoryActivity : PresentationActivity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val bookmark by lazy { SafBookmark(this) }
    private var directory: SafDirectory? = null
    private var path = emptyList<String>()
    private var rows = emptyList<SafDirectory.Entry>()
    private var displayed = false
    private var acceptsFiles = false
    private var moveSource: Pair<String, SafDirectory.Entry>? = null
    private var job: CancellationSignal? = null
    private var pickerOpen = false
    private var closed = false
    private var sort = 0
    private val selection = LinkedHashSet<SafDirectory.Entry>()
    private data class Clipboard(val parent: String, val entries: List<SafDirectory.Entry>)
    private var clipboard: Clipboard? = null
    private lateinit var root: LinearLayout
    private lateinit var controls: LinearLayout
    private lateinit var listing: LinearLayout
    private lateinit var history: TextView
    private lateinit var folderInfo: TextView
    private val palette by lazy { localAppearance() }
    private val mode get() = intent.getIntExtra(MODE, MANAGE)
    private fun dp(value: Int) = (value * resources.displayMetrics.density + .5f).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pickerOpen = savedInstanceState?.getBoolean(PICKER_PENDING) == true
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(palette.canvas)
        }
        root.addView(text(getString(R.string.saf_title)).apply { textSize = 21f })
        folderInfo = text("")
        root.addView(folderInfo)
        controls = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(controls)
        listing = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(ScrollView(this).apply { addView(listing) }, LinearLayout.LayoutParams(-1, 0, 1f))
        history = text("").apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        root.addView(ScrollView(this).apply { addView(history) }, LinearLayout.LayoutParams(-1, dp(115)))
        setContentView(root)
        render()
        if (!pickerOpen) restore()
    }

    override fun onResume() {
        super.onResume()
        if (::root.isInitialized && directory?.let { !bookmark.readable(it.tree) } == true && job == null) {
            permissionLost()
            render()
        }
    }

    private fun permissionLost() {
        clearView()
        history.setText(R.string.saf_access_revoked)
    }

    private fun clearView() {
        directory = null
        path = emptyList()
        rows = emptyList()
        displayed = false
        acceptsFiles = false
        moveSource = null
        selection.clear()
        clipboard = null
    }

    private fun restore() {
        val tree = bookmark.tree()
        if (tree == null) {
            clearView()
            history.setText(if (bookmark.recordedTree() == null) R.string.saf_choose else R.string.saf_access_revoked)
            render()
            return
        }
        val browser = SafDirectory(contentResolver, tree)
        val saved = bookmark.path(tree)
        directory = browser
        path = listOf(browser.root)
        load(path, saved)
    }

    private fun load(next: List<String>, restore: List<String>? = null) {
        val browser = directory ?: return
        perform({ signal ->
            val route = if (restore == null) next else browser.restore(restore, signal)
            Triple(route, browser.children(route.last(), signal), browser.canCreate(route.last(), signal))
        }) { value ->
            if (value != null) {
                val (route, children, canCreate) = value
                acceptsFiles = canCreate
                if (path.lastOrNull() != route.lastOrNull()) selection.clear()
                selection.retainAll(children.toSet())
                path = route
                rows = children
                displayed = true
                bookmark.save(browser.tree, route.drop(1))
                history.text = ""
            }
        }
    }

    private fun text(value: String) = TextView(this).apply { text = value; setTextColor(palette.text) }
    private fun label(id: Int) = getString(id)

    private fun button(title: String, enabled: Boolean, action: () -> Unit) =
        Button(this).apply { text = title; isEnabled = enabled; setOnClickListener { action() } }

    private fun bar(vararg buttons: Button) {
        controls.addView(LinearLayout(this).apply {
            buttons.forEach { addView(it, LinearLayout.LayoutParams(0, -2, 1f)) }
        })
    }

    private fun render() {
        val browser = directory
        val available = browser != null && displayed && bookmark.readable(browser.tree)
        val idle = job == null && !pickerOpen
        val writable = available && browser?.let { bookmark.writable(it.tree) } == true
        val canCreate = writable && acceptsFiles
        controls.removeAllViews()
        listing.removeAllViews()
        folderInfo.text = if (available)
            getString(R.string.saf_summary, path.size - 1, rows.size)
        else getString(R.string.saf_no_directory)
        bar(button(label(R.string.saf_choose), idle, ::choose),
            button(label(R.string.saf_refresh), idle && browser != null) { load(path) })
        if (mode == PICK_FOLDER) {
            bar(button(label(R.string.saf_use_folder), idle && canCreate) {
                setResult(RESULT_OK, Intent().setData(browser!!.uri(path.last())))
                finish()
            })
        }
        if (mode == MANAGE && available) {
            bar(button(label(R.string.saf_new_folder), idle && canCreate, ::newFolder),
                button(label(R.string.saf_copy_selection), idle && selection.isNotEmpty(), ::storeSelection))
            bar(button(label(R.string.saf_paste), idle && canCreate && clipboard != null, ::paste),
                button(label(R.string.saf_forget), idle, ::forget))
            moveSource?.let { (from, row) ->
                bar(button(label(R.string.saf_move_here), idle && canCreate) { relocate(from, row, row.name) },
                    button(label(R.string.main_cancel), idle) { moveSource = null; render() })
            }
        }
        if (available && !canCreate && mode != PICK_FILE) {
            controls.addView(text(label(if (writable) R.string.saf_create_unsupported else R.string.saf_read_only)))
        }
        if (available || job != null) {
            bar(button(label(R.string.saf_up), idle && path.size > 1) { load(path.dropLast(1)) },
                button(label(sortLabels[sort]), idle && available) { sort = (sort + 1) % sortLabels.size; render() })
        }
        if (job != null) bar(button(label(R.string.main_cancel), job?.isCanceled == false) { job?.cancel(); render() })
        if (!available) return
        val order = when (sort) {
            1 -> compareByDescending<SafDirectory.Entry> { it.size ?: -1 }.thenBy { it.name }
            2 -> compareByDescending<SafDirectory.Entry> { it.modified ?: -1 }.thenBy { it.name }
            else -> compareBy(String.CASE_INSENSITIVE_ORDER) { e: SafDirectory.Entry -> e.name }.thenBy { it.name }
        }
        val collated = rows.filter { it.directory }.sortedWith(order) + rows.filterNot { it.directory }.sortedWith(order)
        for (row in collated) {
            val name = LocalFilePreview.name(row.name)
            val title = if (row.directory) "▣ $name" else "$name · ${catalogSizeLabel(row.size)}"
            if (row.directory || mode == PICK_FILE) {
                listing.addView(button(title, idle) {
                    if (row.directory && row.id !in path && path.size <= 16) load(path + row.id)
                    if (!row.directory && mode == PICK_FILE) {
                        setResult(RESULT_OK, Intent().setData(browser!!.uri(row.id)))
                        finish()
                    }
                }.apply {
                    if (mode == MANAGE) setOnLongClickListener { if (idle) showDetails(row, writable); true }
                })
            } else if (mode == MANAGE) {
                listing.addView(CheckBox(this).apply {
                    text = title
                    setTextColor(palette.text)
                    isEnabled = idle
                    isChecked = row in selection
                    setOnCheckedChangeListener { _, checked ->
                        if (!checked) selection.remove(row)
                        else if (selection.size < 32) selection.add(row)
                        else history.setText(R.string.saf_selection_limit)
                        render()
                    }
                    setOnLongClickListener { showDetails(row, writable); true }
                })
            } else listing.addView(text(title))
        }
    }

    @Suppress("DEPRECATION")
    private fun choose() {
        if (pickerOpen || job != null) return
        val request = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
            .addFlags(SafBookmark.MODES or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
        directory?.let { request.putExtra(DocumentsContract.EXTRA_INITIAL_URI, it.uri(path.lastOrNull() ?: it.root)) }
        pickerOpen = true
        render()
        try {
            startActivityForResult(request, TREE_PICKER)
        } catch (_: Exception) {
            pickerOpen = false
            history.setText(R.string.main_picker_missing)
            render()
        }
    }

    @Deprecated("Retained for Android API 27")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != TREE_PICKER || closed || !pickerOpen) return
        pickerOpen = false
        if (resultCode != RESULT_OK || data?.data == null) {
            if (directory == null) restore() else render()
            return
        }
        val tree = data.data ?: return
        if (!bookmark.remember(tree, data.flags)) {
            history.setText(R.string.saf_grant_refused)
            render()
            return
        }
        clearView()
        restore()
    }

    private fun newFolder() {
        val browser = directory ?: return
        val parent = path.last()
        val name = EditText(this).apply { setSingleLine(true) }
        AlertDialog.Builder(this).setTitle(R.string.saf_new_folder).setView(name)
            .setNegativeButton(R.string.main_cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                if (!bookmark.writable(browser.tree)) return@setPositiveButton
                val value = name.text.toString()
                mutate(browser, parent) { signal -> browser.create(parent, value, DocumentsContract.Document.MIME_TYPE_DIR, signal) }
            }.show()
    }

    private fun storeSelection() {
        val bytes = selection.sumOf { it.size?.takeIf { n -> n in 0L..PRIVATE_DOWNLOAD_LIMIT } ?: PRIVATE_DOWNLOAD_LIMIT + 1 }
        if (selection.isEmpty() || bytes > PRIVATE_DOWNLOAD_LIMIT) {
            history.setText(R.string.saf_selection_limit)
            return
        }
        clipboard = Clipboard(path.last(), selection.toList())
        history.text = getString(R.string.saf_copied_selection, selection.size)
        render()
    }

    private fun paste() {
        val browser = directory ?: return
        val batch = clipboard ?: return
        val parent = path.last()
        AlertDialog.Builder(this).setMessage(getString(R.string.saf_copy_confirm, batch.entries.size))
            .setNegativeButton(R.string.main_cancel, null)
            .setPositiveButton(R.string.saf_paste) { _, _ ->
                if (!bookmark.writable(browser.tree)) return@setPositiveButton
                val outcomes = mutableListOf<String>()
                perform({ signal ->
                    var stop = false
                    for (entry in batch.entries) {
                        val outcome = if (stop || signal.isCanceled) R.string.saf_not_started else
                            try {
                                if (browser.copy(batch.parent, entry, parent, signal) == DocumentCopyResult.COPIED)
                                    R.string.saf_verified
                                else { stop = true; R.string.saf_unconfirmed }
                            } catch (e: Exception) {
                                if (e is SafDirectory.Unconfirmed) stop = true
                                failure(e, signal)
                            }
                        outcomes.add(LocalFilePreview.name(entry.name) + " · " + getString(outcome))
                    }
                    browser.children(parent)
                }) { refreshed ->
                    if (refreshed != null) rows = refreshed
                    selection.clear()
                    clipboard = null
                    history.text = outcomes.joinToString("\n").ifEmpty { history.text.toString() }
                }
            }.show()
    }

    private fun showDetails(row: SafDirectory.Entry, writable: Boolean) {
        val browser = directory ?: return
        val parent = path.last()
        val modified = row.modified?.let { java.text.DateFormat.getDateTimeInstance().format(java.util.Date(it)) } ?: "—"
        val name = LocalFilePreview.name(row.name)
        val details = listOf(row.mime, catalogSizeLabel(row.size), modified).joinToString("\n")
        val canRelocate = writable && browser.canRelocate(row)
        val canDelete = writable && !row.directory && row.flags and DocumentsContract.Document.FLAG_SUPPORTS_DELETE != 0
        val actions = mutableListOf<Pair<Int, () -> Unit>>()
        if (canRelocate && acceptsFiles) actions.add(R.string.saf_rename to { rename(parent, row) })
        if (canRelocate) actions.add(R.string.saf_move to {
            moveSource = parent to row
            history.setText(R.string.saf_choose_move_folder)
            render()
        })
        if (canDelete) actions.add(R.string.saf_delete to { confirmDelete(browser, parent, row) })
        val dialog = AlertDialog.Builder(this).setTitle(name)
            .setMessage(details + if (canRelocate) "" else "\n" + label(R.string.saf_relocate_unsupported))
            .setPositiveButton(android.R.string.ok, null)
        if (actions.isNotEmpty()) dialog.setNeutralButton(R.string.saf_actions) { _, _ ->
            AlertDialog.Builder(this).setTitle(name)
                .setItems(actions.map { label(it.first) }.toTypedArray()) { _, index -> actions[index].second() }
                .show()
        }
        dialog.show()
    }

    private fun confirmDelete(browser: SafDirectory, parent: String, row: SafDirectory.Entry) {
        AlertDialog.Builder(this).setMessage(getString(R.string.saf_delete_confirm, LocalFilePreview.name(row.name)))
            .setNegativeButton(R.string.main_cancel, null)
            .setPositiveButton(R.string.saf_delete) { _, _ ->
                if (bookmark.writable(browser.tree)) mutate(browser, parent) { browser.deleteFile(parent, row, it) }
            }.show()
    }

    private fun rename(parent: String, row: SafDirectory.Entry) {
        val changed = EditText(this).apply { setSingleLine(true); setText(row.name); selectAll() }
        AlertDialog.Builder(this).setTitle(R.string.saf_rename).setView(changed)
            .setNegativeButton(R.string.main_cancel, null)
            .setPositiveButton(R.string.saf_rename) { _, _ ->
                if (changed.text.toString() != row.name) relocate(parent, row, changed.text.toString())
            }.show()
    }

    private fun relocate(from: String, entry: SafDirectory.Entry, name: String) {
        val browser = directory ?: return
        val target = path.last()
        if (!bookmark.writable(browser.tree)) { history.setText(R.string.saf_read_only); return }
        perform({ signal -> browser.prepareRelocation(from, entry, target, name, signal) }) { receipt ->
            if (receipt == null) return@perform
            moveSource = null
            AlertDialog.Builder(this).setMessage(getString(R.string.saf_relocate_confirm, LocalFilePreview.name(entry.name)))
                .setNegativeButton(R.string.saf_keep_both) { _, _ -> load(path) }
                .setOnCancelListener { load(path) }
                .setPositiveButton(R.string.saf_remove_original) { _, _ ->
                    if (bookmark.writable(browser.tree)) mutate(browser, target) { browser.finishRelocation(receipt, it) }
                }.show()
        }
    }

    private fun mutate(browser: SafDirectory, parent: String, mutate: (CancellationSignal) -> Unit) {
        perform({ signal ->
            mutate(signal)
            try { browser.children(parent) } catch (_: Exception) { throw SafDirectory.Unconfirmed() }
        }) { updated ->
            displayed = updated != null
            if (updated != null) {
                rows = updated
                selection.clear()
                history.setText(R.string.saf_changed)
            }
        }
    }

    private fun forget() {
        bookmark.forget()
        clearView()
        render()
    }

    private fun failure(error: Exception, signal: CancellationSignal) = when {
        error is SafDirectory.Unconfirmed -> R.string.saf_unconfirmed
        error is OperationCanceledException || signal.isCanceled -> R.string.saf_cancelled
        error is SafDirectory.Conflict -> R.string.saf_conflict
        error is SafDirectory.Limit -> R.string.saf_directory_limit
        error is SafDirectory.Unsupported -> R.string.saf_create_unsupported
        error is SecurityException -> R.string.saf_access_denied
        else -> R.string.saf_unavailable
    }

    private fun <T> perform(action: (CancellationSignal) -> T, finished: (T?) -> Unit) {
        if (closed || job != null || pickerOpen) return
        val signal = CancellationSignal()
        job = signal
        history.setText(R.string.saf_working)
        render()
        worker.execute {
            var result: T? = null
            var diagnostic: Int? = null
            try {
                result = action(signal)
            } catch (e: Exception) {
                diagnostic = failure(e, signal)
            }
            runOnUiThread {
                if (closed || job !== signal) return@runOnUiThread
                job = null
                diagnostic?.let(history::setText)
                finished(result)
                if (directory?.let { !bookmark.readable(it.tree) } == true) {
                    if (diagnostic == R.string.saf_unconfirmed) clearView()
                    else permissionLost()
                }
                render()
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean(PICKER_PENDING, pickerOpen)
        super.onSaveInstanceState(outState)
    }

    override fun onDestroy() {
        closed = true
        job?.cancel()
        worker.shutdown()
        super.onDestroy()
    }

    companion object {
        const val MODE = "saf_mode"
        const val MANAGE = 0
        const val PICK_FILE = 1
        const val PICK_FOLDER = 2
        private const val TREE_PICKER = 51
        private const val PICKER_PENDING = "saf_picker_pending"
        private val sortLabels = intArrayOf(R.string.saf_name_order, R.string.saf_size_order, R.string.saf_date_order)
    }
}
