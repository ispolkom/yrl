package org.yrl.android

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.util.Base64
import java.util.UUID

/** A single private download slot. The native client validates the full server
 * digest again on every resume. This record never stores an export URI. */
internal class DownloadCheckpoint(context: Context) {
    private val directory = File(context.noBackupFilesDir, "download")
    private val preferences = context.getSharedPreferences("download_checkpoint", Context.MODE_PRIVATE)

    data class Saved(val owner: String, val id: String, val remote: ByteArray)

    fun read(owner: String): Saved? = synchronized(lock) {
        stored()?.takeIf { it.owner == owner && it.id !in active && partLength(it) != null }
    }

    fun acquire(owner: String, remote: ByteArray, resume: Saved?): Saved? = synchronized(lock) {
        val existing = stored()
        if (resume != null) {
            require(existing != null && existing.id == resume.id && existing.owner == owner &&
                existing.remote.contentEquals(remote) && partLength(existing) != null && active.add(existing.id))
            return existing
        }
        // A second download must not displace a checkpoint. It can still use the ordinary cache.
        if (existing != null || !validPath(remote)) return null
        check(directory.isDirectory || directory.mkdir())
        val fresh = Saved(owner, UUID.randomUUID().toString(), remote.copyOf())
        val data = JSONObject().put("owner", owner).put("id", fresh.id)
            .put("remote", Base64.getEncoder().encodeToString(remote))
        check(preferences.edit().putString("slot", data.toString()).commit())
        active.add(fresh.id)
        fresh
    }

    fun release(saved: Saved, keep: Boolean) = synchronized(lock) {
        if (!keep || partLength(saved) == null) remove(saved)
        active.remove(saved.id)
    }

    fun discard(saved: Saved): Boolean = synchronized(lock) {
        if (stored()?.id != saved.id || saved.id in active) return false
        remove(saved)
    }

    fun stage(saved: Saved) = File(directory, saved.id + ".data")
    private fun part(saved: Saved) = File(directory, saved.id + ".data.yrl-part")

    fun partLength(saved: Saved): Long? =
        size(part(saved)) ?: size(stage(saved))

    private fun size(file: File): Long? = file.takeIf { Files.isRegularFile(it.toPath(), NOFOLLOW_LINKS) }
        ?.length()?.takeIf { it in 0L..PRIVATE_DOWNLOAD_LIMIT }

    fun prepare(saved: Saved) {
        val finished = stage(saved)
        val partial = part(saved)
        // A crash after native verification can leave the staging file completed.
        // Ask the server for the whole-file digest again before offering export.
        if (finished.exists()) {
            check(size(finished) != null && !partial.exists())
            Files.move(finished.toPath(), partial.toPath())
        }
    }

    fun recover() = synchronized(lock) {
        val checkpoint = stored()
        if (checkpoint != null && checkpoint.id !in active && partLength(checkpoint) == null) remove(checkpoint)
        val keep = stored()?.id
        directory.listFiles()?.forEach { file ->
            val id = file.name.substringBefore('.')
            if (idPattern.matches(id) && file.name in setOf("$id.data", "$id.data.yrl-part") &&
                id != keep && id !in active && Files.isRegularFile(file.toPath(), NOFOLLOW_LINKS)) file.delete()
        }
    }

    private fun remove(saved: Saved): Boolean {
        val stage = stage(saved)
        val part = part(saved)
        val removedStage = stage.delete() || !stage.exists()
        val removedPart = part.delete() || !part.exists()
        return removedStage && removedPart &&
            (stored()?.id != saved.id || preferences.edit().remove("slot").commit())
    }

    private fun stored(): Saved? = runCatching {
        val data = JSONObject(preferences.getString("slot", null)?.takeIf { it.length <= 5800 } ?: return null)
        val id = data.getString("id").takeIf(idPattern::matches) ?: return null
        val owner = data.getString("owner").takeIf { it.matches(Regex("[0-9a-f]{64}")) } ?: return null
        val remote = Base64.getDecoder().decode(data.getString("remote")).takeIf(::validPath) ?: return null
        Saved(owner, id, remote)
    }.getOrNull()

    companion object {
        private val idPattern = Regex("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
        private val lock = Any()
        private val active = mutableSetOf<String>()
        private fun validPath(path: ByteArray) =
            path.size in 2..4096 && path.first() == '/'.code.toByte() && 0.toByte() !in path
    }
}
