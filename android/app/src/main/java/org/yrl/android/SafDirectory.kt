package org.yrl.android

import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import org.json.JSONArray

internal class SafDirectory(private val resolver: ContentResolver, val tree: Uri) {
    val root = DocumentsContract.getTreeDocumentId(tree)
    fun uri(id: String): Uri = DocumentsContract.buildDocumentUriUsingTree(tree, id)

    data class Entry(
        val id: String, val name: String, val mime: String, val size: Long?,
        val modified: Long?, val flags: Int
    ) {
        val directory get() = mime == Document.MIME_TYPE_DIR
    }

    class Unavailable : Exception()
    class Unsupported : Exception()

    data class Relocation(val sourceParent: String, val source: Entry, val targetParent: String,
                          val name: String, val target: Uri, val size: Long, val digest: ByteArray)

    fun canCreate(parent: String, cancel: CancellationSignal? = null): Boolean =
        resolver.query(uri(parent), arrayOf(Document.COLUMN_FLAGS), null, null, null, cancel)?.use {
            it.moveToFirst() && it.getInt(0) and Document.FLAG_DIR_SUPPORTS_CREATE != 0
        } == true

    fun canRelocate(source: Entry) = !source.directory &&
        source.size?.let { it in 0L..PRIVATE_DOWNLOAD_LIMIT } == true &&
        source.flags and Document.FLAG_SUPPORTS_DELETE != 0 &&
        source.flags and (Document.FLAG_VIRTUAL_DOCUMENT or Document.FLAG_PARTIAL) == 0
    class Limit : Exception()
    class Conflict : Exception()
    class Unconfirmed : Exception()

    fun children(parent: String, cancel: CancellationSignal? = null): List<Entry> {
        val directory = DocumentsContract.buildChildDocumentsUriUsingTree(tree, parent)
        val rows = mutableListOf<Entry>()
        val seen = HashSet<String>()
        resolver.query(directory, columns, null, null, null, cancel)?.use { cursor ->
            if (cursor.extras.getBoolean(DocumentsContract.EXTRA_LOADING)) throw Unavailable()
            val index = columns.map(cursor::getColumnIndexOrThrow)
            while (cursor.moveToNext()) {
                cancel?.throwIfCanceled()
                if (rows.size == 512) throw Limit()
                val id = cursor.getString(index[0])?.takeIf { it.isNotEmpty() && it.length <= 4096 } ?: throw Unavailable()
                if (id == root || id == parent || !seen.add(id)) throw Unavailable()
                val name = cursor.getString(index[1])?.takeIf { it.length <= 1024 } ?: throw Unavailable()
                val mime = cursor.getString(index[2])?.takeIf { it.length <= 255 } ?: throw Unavailable()
                rows.add(Entry(
                    id, name, mime,
                    if (cursor.isNull(index[3])) null else cursor.getLong(index[3]).takeIf { it >= 0 },
                    if (cursor.isNull(index[4])) null else cursor.getLong(index[4]).takeIf { it > 0 },
                    cursor.getInt(index[5])
                ))
            }
        } ?: throw Unavailable()
        return rows
    }

    fun restore(path: List<String>, cancel: CancellationSignal): List<String> {
        val valid = mutableListOf(root)
        for (next in path.take(16)) {
            if (next in valid || children(valid.last(), cancel).none { it.id == next && it.directory }) break
            valid.add(next)
        }
        return valid
    }

    fun create(parent: String, name: String, mime: String, cancel: CancellationSignal): Uri {
        if (safeWorkspaceName(name) != name) throw Unavailable()
        if (!canCreate(parent, cancel)) throw Unsupported()
        val before = children(parent, cancel)
        if (before.any { it.name.equals(name, ignoreCase = true) }) throw Conflict()
        cancel.throwIfCanceled()
        // From here the provider may have created something even if it reports an error.
        try {
            val returned = DocumentsContract.createDocument(resolver, uri(parent), mime, name)
                ?: throw Unconfirmed()
            val id = DocumentsContract.getDocumentId(returned)
            if (returned.authority != tree.authority || id == parent || id == root ||
                before.any { it.id == id })
                throw Unconfirmed()
            val entry = children(parent, cancel).singleOrNull { it.id == id } ?: throw Unconfirmed()
            if (entry.name != name || entry.directory != (mime == Document.MIME_TYPE_DIR)) throw Unconfirmed()
            return uri(id)
        } catch (_: Exception) {
            throw Unconfirmed()
        }
    }

    fun writeNew(
        parent: String, name: String, mime: String, size: Long, digest: ByteArray,
        cancel: CancellationSignal, permitted: () -> Boolean = { !cancel.isCanceled },
        open: () -> java.io.InputStream
    ): DocumentCopyResult {
        if (!permitted() || size !in 0L..PRIVATE_DOWNLOAD_LIMIT || digest.size != 32)
            return DocumentCopyResult.NOT_OPENED
        publishNew(parent, name, mime, size, digest, cancel, permitted, open)
        return DocumentCopyResult.COPIED
    }

    private fun publishNew(parent: String, name: String, mime: String, size: Long, digest: ByteArray,
                           cancel: CancellationSignal, permitted: () -> Boolean,
                           open: () -> java.io.InputStream): Uri {
        val target = create(parent, name, mime, cancel)
        val result = copyVerifiedBytes(size, digest, permitted, open,
            {
                val fd = resolver.openFileDescriptor(target, "rw", cancel) ?: throw Unconfirmed()
                ParcelFileDescriptor.AutoCloseOutputStream(fd)
            },
            { (it as java.io.FileOutputStream).channel.size() },
            { reader(target, cancel) })
        if (result != DocumentCopyResult.COPIED) throw Unconfirmed()
        return target
    }

    // SAF rename/move flags do not promise a no-replace operation. First publish a verified
    // new document, then request separate confirmation before modifying the original.
    fun prepareRelocation(sourceParent: String, source: Entry, targetParent: String, name: String,
                          cancel: CancellationSignal): Relocation {
        val length = source.size ?: throw Unsupported()
        if (!canRelocate(source)) throw Unsupported()
        if (children(sourceParent, cancel).none { it == source }) throw Unavailable()
        val input = { reader(uri(source.id), cancel) }
        val allowed = { !cancel.isCanceled }
        val digest = documentDigest(length, allowed, input) ?: throw Unavailable()
        val target = publishNew(targetParent, name, source.mime, length, digest, cancel, allowed, input)
        return Relocation(sourceParent, source, targetParent, name, target, length, digest)
    }

    fun finishRelocation(receipt: Relocation, cancel: CancellationSignal) {
        val allowed = { !cancel.isCanceled }
        if (children(receipt.targetParent, cancel).none { uri(it.id) == receipt.target && it.name == receipt.name }) throw Unavailable()
        val source = documentDigest(receipt.size, allowed) { reader(uri(receipt.source.id), cancel) }
        val target = documentDigest(receipt.size, allowed) { reader(receipt.target, cancel) }
        if (source == null || target == null || !source.contentEquals(receipt.digest) ||
            !target.contentEquals(receipt.digest)) throw Unavailable()
        deleteFile(receipt.sourceParent, receipt.source, cancel)
    }

    fun reader(source: Uri, cancel: CancellationSignal): java.io.InputStream {
        val fd = resolver.openFileDescriptor(source, "r", cancel) ?: throw Unavailable()
        return ParcelFileDescriptor.AutoCloseInputStream(fd)
    }

    fun copy(sourceParent: String, source: Entry, targetParent: String, cancel: CancellationSignal): DocumentCopyResult {
        val length = source.size ?: throw Unavailable()
        if (source.directory || length !in 0L..PRIVATE_DOWNLOAD_LIMIT ||
            children(sourceParent, cancel).none { it == source }) throw Unavailable()
        val input = { reader(uri(source.id), cancel) }
        val digest = documentDigest(length, { !cancel.isCanceled }, input) ?: throw Unavailable()
        return writeNew(targetParent, source.name, source.mime, length, digest, cancel, open = input)
    }

    fun deleteFile(parent: String, source: Entry, cancel: CancellationSignal) {
        if (source.directory || source.flags and Document.FLAG_SUPPORTS_DELETE == 0 ||
            children(parent, cancel).none { it == source }) throw Unavailable()
        cancel.throwIfCanceled()
        try {
            if (!DocumentsContract.deleteDocument(resolver, uri(source.id))) throw Unconfirmed()
            if (children(parent, cancel).any { it.id == source.id }) throw Unconfirmed()
        } catch (_: Exception) {
            throw Unconfirmed()
        }
    }

    private companion object {
        val columns = arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE,
            Document.COLUMN_SIZE, Document.COLUMN_LAST_MODIFIED, Document.COLUMN_FLAGS)
    }
}

/** Stores only an explicitly selected tree and its navigation path. */
internal class SafBookmark(context: Context) {
    private val resolver = context.contentResolver
    private val preferences = context.getSharedPreferences("saf_directory", Context.MODE_PRIVATE)

    fun recordedTree(): Uri? = preferences.getString("tree", null)?.let(Uri::parse)?.takeIf(::isTree)
    fun tree(): Uri? = recordedTree()?.takeIf(::readable)
    fun readable(tree: Uri) = resolver.persistedUriPermissions.any { it.uri == tree && it.isReadPermission }
    fun writable(tree: Uri) = resolver.persistedUriPermissions.any { it.uri == tree && it.isWritePermission }

    fun includes(document: Uri): Boolean {
        val granted = tree() ?: return false
        return runCatching {
            document == DocumentsContract.buildDocumentUriUsingTree(granted, DocumentsContract.getDocumentId(document))
        }.getOrDefault(false)
    }

    fun remember(tree: Uri, flags: Int): Boolean {
        if (!isTree(tree) || flags and Intent.FLAG_GRANT_READ_URI_PERMISSION == 0) return false
        val old = this.tree()
        val mode = flags and MODES
        return try {
            resolver.takePersistableUriPermission(tree, mode)
            if (!readable(tree)) return false
            if (old == tree) return true
            if (!preferences.edit().putString("tree", tree.toString()).remove("path").commit()) return false
            old?.let(::release)
            true
        } catch (_: Exception) { false }
    }

    fun path(tree: Uri): List<String> {
        if (tree != tree()) return emptyList()
        return runCatching {
            val path = JSONArray(preferences.getString("path", "[]"))
            (0 until minOf(path.length(), 16)).map { path.getString(it) }.filter { it.length <= 4096 }
        }.getOrDefault(emptyList())
    }

    fun save(tree: Uri, path: List<String>) {
        if (tree == tree()) preferences.edit().putString("path", JSONArray(path.take(16)).toString()).apply()
    }

    fun forget() {
        val current = tree()
        if (preferences.edit().clear().commit()) current?.let(::release)
    }

    private fun release(tree: Uri) {
        val grant = resolver.persistedUriPermissions.firstOrNull { it.uri == tree } ?: return
        val flags = (if (grant.isReadPermission) Intent.FLAG_GRANT_READ_URI_PERMISSION else 0) or
            (if (grant.isWritePermission) Intent.FLAG_GRANT_WRITE_URI_PERMISSION else 0)
        if (flags != 0) runCatching { resolver.releasePersistableUriPermission(tree, flags) }
    }

    companion object {
        const val MODES = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        fun isTree(uri: Uri): Boolean = uri.scheme == ContentResolver.SCHEME_CONTENT &&
            uri.authority != null && DocumentsContract.isTreeUri(uri) &&
            uri.pathSegments.size == 2 && uri.pathSegments[0] == "tree"
    }
}
