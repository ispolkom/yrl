package org.yrl.android

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Base64

internal enum class RemoteTransferOutcome(val message: Int) {
    PENDING(R.string.saf_previous_pending),
    UPLOADED(R.string.saf_previous_uploaded),
    EXPORTED(R.string.saf_previous_exported),
    CANCELLED(R.string.main_transfer_cancelled),
    CONFLICT(R.string.main_upload_conflict),
    FAILED(R.string.main_transfer_failed),
    UNCERTAIN(R.string.saf_previous_uncertain)
}

/** The receipt and directory are display state. A directory is used only after
 * authentication as the same owner. Neither record can authorize a retry. */
internal class RemoteTransferNote(context: Context) {
    private val file = context.getSharedPreferences("remote_transfer_note", Context.MODE_PRIVATE)

    fun write(scope: String, result: RemoteTransferOutcome) {
        file.edit().putString("owner", scope).putString("outcome", result.name).commit()
    }

    fun read(scope: String): RemoteTransferOutcome? {
        if (file.getString("owner", null) != scope) return null
        return runCatching { RemoteTransferOutcome.valueOf(file.getString("outcome", "").orEmpty()) }.getOrNull()
    }

    fun rememberDirectory(scope: String, path: ByteArray) {
        if (!validDirectory(path)) return
        file.edit().putString("directory_owner", scope)
            .putString("directory", Base64.getEncoder().encodeToString(path)).apply()
    }

    fun directory(scope: String): ByteArray? {
        if (file.getString("directory_owner", null) != scope) return null
        val saved = file.getString("directory", null)?.takeIf { it.length <= 5464 } ?: return null
        return runCatching { Base64.getDecoder().decode(saved) }.getOrNull()?.takeIf(::validDirectory)
    }

    companion object {
        private fun validDirectory(path: ByteArray) =
            path.size in 1..4096 && path.first() == '/'.code.toByte() && 0.toByte() !in path

        fun scope(profile: JSONObject, account: String): String {
            val identity = JSONArray(listOf("host", "tcp", "udp", "spa", "gate", "executor").map { profile.get(it) } + account)
            return MessageDigest.getInstance("SHA-256").digest(identity.toString().toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it.toInt() and 255) }
        }
    }
}
