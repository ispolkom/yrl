package org.yrl.android

import java.io.InputStream
import java.security.MessageDigest
import java.util.Locale

/** Transient state only. The opaque handle is never converted to a path or persisted. */
internal data class LocalDocumentRow<T>(val handle: T, val name: String, val size: Long?, val copyName: String? = null)
internal enum class LocalDocumentSort { PICKED, NAME, SIZE_ASC, SIZE_DESC }
internal data class LocalDocumentRetained<T>(
    val rows: List<LocalDocumentRow<T>>, val query: String, val selected: Int?,
    val pickerPending: Boolean, val interrupted: Boolean, val sort: LocalDocumentSort = LocalDocumentSort.PICKED,
    val workspaceFolder: String? = null,
)
internal class LocalDocumentState<T>(retained: LocalDocumentRetained<T>? = null, pendingAfterProcessDeath: Boolean = false,
    private val renderName: (String) -> String = { it }) {
    var rows = retained?.rows?.toList() ?: emptyList()
        private set
    var query = retained?.query ?: ""
        private set
    var selected = retained?.selected
        private set
    var sort = retained?.sort ?: LocalDocumentSort.PICKED
        private set
    var picking = retained?.pickerPending ?: pendingAfterProcessDeath
        private set
    private var nextJob = 0L
    var job: Long? = null
        private set
    val idle: Boolean get() = !picking && job == null
    init { if (selected !in visibleIndices()) selected = null }
    fun displayedName(row: LocalDocumentRow<T>): String = renderName(row.name)
    fun beginPicker(): Boolean { if (!idle) return false; picking = true; return true }
    fun pickerReturned(): Boolean { if (!picking) return false; picking = false; return true }
    fun beginJob(): Long? { if (!idle) return null; return (++nextJob).also { job = it } }
    fun finishJob(token: Long): Boolean { if (job != token) return false; job = null; return true }
    fun replace(result: List<LocalDocumentRow<T>>): Boolean {
        if (!idle || !LocalFilePreview.validCount(result.size)) return false
        rows = result.toList(); query = ""; selected = null; return true
    }
    fun clear() { if (idle) { rows = emptyList(); query = ""; selected = null } }
    fun setSort(value: LocalDocumentSort) { if (idle) sort = value }
    fun visibleIndices(): List<Int> {
        val filtered = rows.indices.filter { LocalFilePreview.filterNames(listOf(displayedName(rows[it])), query).isNotEmpty() }
        fun knownSize(i: Int) = rows[i].size?.takeIf { it >= 0 }
        return when (sort) {
            LocalDocumentSort.PICKED -> filtered
            LocalDocumentSort.NAME -> filtered.sortedWith(compareBy<Int> { LocalFilePreview.nameKey(displayedName(rows[it])) }.thenBy { it })
            LocalDocumentSort.SIZE_ASC -> filtered.sortedWith(compareBy<Int> { knownSize(it) == null }.thenBy { knownSize(it) ?: 0L }.thenBy { it })
            LocalDocumentSort.SIZE_DESC -> filtered.sortedWith(compareBy<Int> { knownSize(it) == null }.thenByDescending { knownSize(it) ?: 0L }.thenBy { it })
        }
    }
    fun search(value: String) { if (idle) { query = value; if (selected !in visibleIndices()) selected = null } }
    fun choose(index: Int): Boolean { if (!idle || index !in visibleIndices()) return false; selected = index; return true }
    fun current(): LocalDocumentRow<T>? = selected?.let { rows.getOrNull(it) }
    fun retain() = LocalDocumentRetained(rows.toList(), query, selected, picking, job != null, sort)
}

/** Shared YANDI Node local-view palette, not a document or session property. */
internal data class LocalPalette(val canvas:Int,val panel:Int,val text:Int,val muted:Int,val accent:Int,val interaction:Int,val selectedText:Int)
internal object LocalDocumentPalette {
    private val dark=LocalPalette(0xff0d1117.toInt(),0xff161b22.toInt(),0xffe6edf3.toInt(),0xffa6b0bd.toInt(),0xff00d4aa.toInt(),0xff203841.toInt(),0xff33e0c0.toInt())
    private val light=LocalPalette(0xfff5f7fa.toInt(),0xffffffff.toInt(),0xff18242e.toInt(),0xff4c5966.toInt(),0xff00796b.toInt(),0xffcdeee7.toInt(),0xff15433b.toInt())
    fun select(useLight:Boolean)=if(useLight)light else dark
}

internal const val LOCAL_DIGEST_LIMIT = 512L * 1024 * 1024
internal data class LocalDocumentDigest(val bytes: Long, val sha256: String)
/** Read a selected stream only after confirmation, with a fixed memory bound.
 * A known length mismatch or cancellation never yields a successful digest. */
internal fun digestLocalDocument(declaredSize: Long?, permitted: () -> Boolean, open: () -> InputStream): LocalDocumentDigest? {
    if (declaredSize != null && declaredSize !in 0L..LOCAL_DIGEST_LIMIT) return null
    return try {
        if (!permitted()) return null
        val md = MessageDigest.getInstance("SHA-256"); var bytes = 0L
        open().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                if (!permitted()) return null
                val limit = minOf(LOCAL_DIGEST_LIMIT, declaredSize ?: LOCAL_DIGEST_LIMIT)
                val n = input.read(buffer, 0, minOf(buffer.size.toLong(), limit - bytes + 1).toInt())
                if (n < 0) break
                if (n == 0) return null
                bytes += n
                if (bytes > limit || !permitted()) return null
                md.update(buffer, 0, n)
            }
        }
        if (!permitted() || declaredSize != null && bytes != declaredSize) return null
        LocalDocumentDigest(bytes, md.digest().joinToString("") { "%02x".format(Locale.ROOT, it.toInt() and 0xff) })
    } catch (_: Exception) { null }
}
