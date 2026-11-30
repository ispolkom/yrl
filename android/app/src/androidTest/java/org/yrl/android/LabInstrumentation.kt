package org.yrl.android

import android.app.Instrumentation
import android.os.Bundle
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/** Runs only in a disposable AVD with an app-private, runtime-created lab-config.json. */
class LabInstrumentation : Instrumentation() {
    private var pauseMs = 0L
    private var transferCut = false
    private var seedProfile = false
    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        pauseMs = arguments?.getString("pause_ms")?.toLongOrNull()?.coerceIn(0, 30_000) ?: 0
        transferCut = arguments?.getString("transfer_cut") == "1"
        seedProfile = arguments?.getString("seed_profile") == "1"
        Thread { runLab() }.start()
    }
    private fun runLab() {
        val context = targetContext
        val result = JSONObject()
        val configFile = File(context.filesDir, "lab-config.json")
        var handle = 0L
        var terminal = 0L
        try {
            val secureStore = SecureStore(context)
            val state = secureStore.load()
            if (state.optString("identity").isEmpty()) {
                val generated = NativeBridge.generateIdentity()
                try {
                    state.put("identity", generated.joinToString("") { "%02x".format(it) })
                    secureStore.save(state)
                    File(context.filesDir, "lab-public.txt").writeText(NativeBridge.publicKey(generated)!!.joinToString("") { "%02x".format(it) })
                    result.put("identity_bootstrapped", true)
                } finally { generated.fill(0) }
                return
            }
            val config = JSONObject(configFile.readText())
            if (seedProfile) {
                val profile = JSONObject().put("name", "Android isolated lab")
                    .put("host", config.getString("host")).put("tcp", config.getInt("port"))
                    .put("udp", 0).put("spa", config.optInt("spa", 0))
                    .put("gate", config.getString("gate")).put("executor", config.getString("executor"))
                state.getJSONArray("profiles").put(profile)
                secureStore.save(state)
                result.put("profile_seeded", true)
                return
            }
            val identity = state.getString("identity")
            val secret = ByteArray(identity.length / 2) { i -> ((identity[i * 2].digitToInt(16) shl 4) or identity[i * 2 + 1].digitToInt(16)).toByte() }
            val password = config.getString("password").toByteArray(StandardCharsets.UTF_8)
            val host = config.getString("host")
            val port = config.getInt("port")
            val spaPort = config.optInt("spa", 0)
            val gate = config.getString("gate")
            val executor = config.getString("executor")
            val account = config.getString("account")
            val store = File(context.filesDir, "lab-highwater").absolutePath
            result.put("input_lengths", "${secret.size}/${password.size}/${gate.length}/${executor.length}/${store.length}")
            result.put("derived_public_length", NativeBridge.publicKey(secret)?.size ?: 0)
            fun connect(g: String, e: String, p: ByteArray, knock: Int = spaPort) = NativeBridge.connect(host, port, 0, knock, g, e, secret, account, p, store)
            fun wrong(s: String) = (if (s[0] == '0') "1" else "0") + s.substring(1)
            if (spaPort > 0) {
                val silent = DatagramSocket().use { socket ->
                    socket.soTimeout = 500
                    val invalid = byteArrayOf(1, 2, 3, 4)
                    socket.send(DatagramPacket(invalid, invalid.size, InetAddress.getByName(host), spaPort))
                    try { socket.receive(DatagramPacket(ByteArray(64), 64)); false } catch (_: java.net.SocketTimeoutException) { true }
                }
                result.put("bad_spa_silent", silent)
                result.put("pre_spa_blocked", connect(gate, executor, password, 0) == -2L)
            }
            val wrongGate = connect(wrong(gate), executor, password)
            result.put("wrong_gate_rejected", wrongGate == -2L)
            if (wrongGate != -2L) result.put("wrong_gate_code", wrongGate)
            val wrongExecutor = connect(gate, wrong(executor), password)
            result.put("wrong_executor_rejected", wrongExecutor == -2L)
            if (wrongExecutor != -2L) result.put("wrong_executor_code", wrongExecutor)
            val bad = "incorrect-test-password".toByteArray(StandardCharsets.UTF_8)
            val wrongPassword = connect(gate, executor, bad)
            result.put("wrong_password_rejected", wrongPassword == -3L)
            if (wrongPassword != -3L) result.put("wrong_password_code", wrongPassword)
            bad.fill(0)
            handle = connect(gate, executor, password)
            result.put("connected", handle > 0)
            if (handle <= 0) result.put("connect_code", handle)
            password.fill(0)
            secret.fill(0)
            if (handle > 0) {
                terminal = NativeBridge.terminalOpen(handle, 24, 80)
                result.put("pty_open", terminal > 0)
                if (terminal > 0) {
                    result.put("pty_write", NativeBridge.terminalWrite(terminal, "echo YRL_ANDROID_LAB_OK\n".toByteArray()) == 0)
                    val output = StringBuilder()
                    val deadline = System.currentTimeMillis() + 12_000
                    while (System.currentTimeMillis() < deadline && !output.contains("YRL_ANDROID_LAB_OK")) {
                        NativeBridge.terminalRead(terminal)?.let { if (it.isNotEmpty()) output.append(String(it, StandardCharsets.UTF_8)) }
                    }
                    result.put("pty_output", output.contains("YRL_ANDROID_LAB_OK"))
                    result.put("pty_resize", NativeBridge.terminalResize(terminal, 30, 100) == 0)
                    if (pauseMs > 0) {
                        File(context.filesDir, "lab-connected").writeText("ready")
                        Thread.sleep(pauseMs)
                        val after = NativeBridge.terminalWrite(terminal, "echo YRL_AFTER_CUT_OK\n".toByteArray()) == 0
                        val resumedOutput = StringBuilder()
                        val resumeDeadline = System.currentTimeMillis() + 12_000
                        while (System.currentTimeMillis() < resumeDeadline && !resumedOutput.contains("YRL_AFTER_CUT_OK")) {
                            NativeBridge.terminalRead(terminal)?.let { if (it.isNotEmpty()) resumedOutput.append(String(it, StandardCharsets.UTF_8)) }
                        }
                        result.put("pty_after_pause", after && resumedOutput.contains("YRL_AFTER_CUT_OK"))
                        val diagnostics = NativeBridge.diagnostics(handle)
                        result.put("resumes_observed", Regex("RESUME: ([1-9][0-9]*)").containsMatchIn(diagnostics))
                    }
                    NativeBridge.terminalClose(terminal); terminal = 0
                }
                val source = File(context.cacheDir, "upload-test.bin")
                val destination = File(context.cacheDir, "download-test.bin")
                val content = ByteArray(128 * 1024) { (it % 251).toByte() }
                source.writeBytes(content)
                val remote = config.getString("remote")
                val put = NativeBridge.putFile(handle, source.absolutePath, remote)
                val get = NativeBridge.getFile(handle, remote, destination.absolutePath)
                result.put("file_codes", "$put/$get")
                result.put("file_upload", put == content.size.toLong())
                result.put("file_download_hash", get == content.size.toLong() && destination.readBytes().contentEquals(content))
                val parent = File(remote).parentFile!!.absolutePath.toByteArray(StandardCharsets.UTF_8)
                val dirName = "android-fs-test"
                val dirPath = File(File(remote).parentFile, dirName).absolutePath.toByteArray(StandardCharsets.UTF_8)
                val renamed = File(File(remote).parentFile, "android-fs-renamed").absolutePath.toByteArray(StandardCharsets.UTF_8)
                val made = NativeBridge.fsMkdir(handle, dirPath) == 0
                val listing = NativeBridge.fsList(handle, parent)
                result.put("fs_mkdir_list", made && listing != null && listing.contains(dirName.toByteArray().joinToString("") { "%02x".format(it) }))
                result.put("fs_real", NativeBridge.fsReal(handle, dirPath)?.contentEquals(dirPath) == true)
                result.put("fs_rename", NativeBridge.fsRename(handle, dirPath, renamed) == 0)
                result.put("fs_remove", NativeBridge.fsRemove(handle, renamed) == 0)
                result.put("fs_over_512_explicit", NativeBridge.fsList(handle, config.getString("oversized").toByteArray(StandardCharsets.UTF_8)) == "!LIMIT")
                val rawName = config.getString("raw_name_hex")
                result.put("fs_non_utf8_list", listing?.contains("\t$rawName\t") == true)
                val rawPath = parent + byteArrayOf(47) + ByteArray(rawName.length / 2) { i -> rawName.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
                val rawDestination = File(context.cacheDir, "raw-download.bin")
                val rawTransfer = NativeBridge.startGetFileRaw(handle, rawPath, rawDestination.absolutePath)
                var rawStatus: LongArray? = null
                val rawDeadline = System.currentTimeMillis() + 10_000
                while (rawTransfer > 0 && System.currentTimeMillis() < rawDeadline) {
                    rawStatus = NativeBridge.transferStatus(rawTransfer)
                    if (rawStatus == null || rawStatus[0] != 0L) break
                    Thread.sleep(50)
                }
                result.put("fs_non_utf8_download", rawStatus?.get(0) == 1L && rawDestination.readBytes().contentEquals("raw-name".toByteArray()))
                if (rawTransfer > 0) NativeBridge.finishTransfer(rawTransfer)
                rawDestination.delete()
                val asyncDestination = File(context.cacheDir, "async-download-test.bin")
                val op = NativeBridge.startGetFile(handle, remote, asyncDestination.absolutePath)
                var progress: LongArray? = null
                val transferDeadline = System.currentTimeMillis() + 20_000
                while (op > 0 && System.currentTimeMillis() < transferDeadline) {
                    progress = NativeBridge.transferStatus(op)
                    if (progress == null || progress[0] != 0L) break
                    Thread.sleep(50)
                }
                result.put("async_transfer_progress", progress != null && progress[0] == 1L && progress[1] == content.size.toLong() && progress[2] == content.size.toLong())
                result.put("async_transfer_state", progress?.joinToString("/") ?: "null")
                result.put("async_transfer_hash", asyncDestination.exists() && asyncDestination.readBytes().contentEquals(content))
                result.put("async_transfer_cleanup", op > 0 && NativeBridge.finishTransfer(op) && NativeBridge.transferStatus(op) == null)
                asyncDestination.delete()
                if (transferCut) {
                    val cutSource = File(context.cacheDir, "cut-upload-test.bin")
                    java.io.RandomAccessFile(cutSource, "rw").use { it.setLength(32L * 1024 * 1024) }
                    val cutRemote = "$remote.cut-test"
                    val cutOp = NativeBridge.startPutFile(handle, cutSource.absolutePath, cutRemote)
                    var sawPartial = false
                    var cutStatus: LongArray? = null
                    val cutDeadline = System.currentTimeMillis() + 60_000
                    while (cutOp > 0 && System.currentTimeMillis() < cutDeadline) {
                        cutStatus = NativeBridge.transferStatus(cutOp)
                        if (cutStatus == null || cutStatus[0] != 0L) break
                        if (!sawPartial && cutStatus[1] > 0 && cutStatus[1] < cutStatus[2]) {
                            sawPartial = true
                            File(context.filesDir, "lab-transfer-active").writeText("ready")
                        }
                        Thread.sleep(25)
                    }
                    result.put("mid_transfer_partial_observed", sawPartial)
                    result.put("mid_transfer_resume", sawPartial && cutStatus?.get(0) == 1L && cutStatus[1] == cutStatus[2])
                    if (cutOp > 0) NativeBridge.finishTransfer(cutOp)
                    cutSource.delete()
                    File(context.filesDir, "lab-transfer-active").delete()
                }
                val cancelSource = File(context.cacheDir, "cancel-upload-test.bin")
                java.io.RandomAccessFile(cancelSource, "rw").use { it.setLength(32L * 1024 * 1024) }
                val cancelOp = NativeBridge.startPutFile(handle, cancelSource.absolutePath, "$remote.cancel")
                val cancelRequested = cancelOp > 0 && NativeBridge.cancelTransfer(cancelOp)
                var cancelStatus: LongArray? = null
                val cancelDeadline = System.currentTimeMillis() + 20_000
                while (cancelOp > 0 && System.currentTimeMillis() < cancelDeadline) {
                    cancelStatus = NativeBridge.transferStatus(cancelOp)
                    if (cancelStatus == null || cancelStatus[0] != 0L) break
                    Thread.sleep(50)
                }
                result.put("async_transfer_cancel", cancelRequested && cancelStatus?.get(0) == -2L)
                if (cancelOp > 0) NativeBridge.finishTransfer(cancelOp)
                cancelSource.delete()
                source.delete(); destination.delete()
                result.put("diagnostics_redacted", NativeBridge.diagnostics(handle).contains("Transport:") && !NativeBridge.diagnostics(handle).contains(account))
                if (spaPort > 0) {
                    Thread.sleep((config.optInt("spa_ttl", 3) + 2L) * 1000L)
                    val secondSecret = ByteArray(identity.length / 2) { i -> ((identity[i * 2].digitToInt(16) shl 4) or identity[i * 2 + 1].digitToInt(16)).toByte() }
                    val secondPassword = config.getString("password").toByteArray(StandardCharsets.UTF_8)
                    try {
                        val blocked = NativeBridge.connect(host, port, 0, 0, gate, executor, secondSecret, account, secondPassword, store)
                        result.put("spa_expired_blocked", blocked == -2L)
                        if (blocked > 0) NativeBridge.disconnect(blocked)
                        val reopened = NativeBridge.connect(host, port, 0, spaPort, gate, executor, secondSecret, account, secondPassword, store)
                        result.put("spa_reconnect", reopened > 0)
                        if (reopened > 0) NativeBridge.disconnect(reopened)
                    } finally { secondSecret.fill(0); secondPassword.fill(0) }
                }
            }
        } catch (e: Exception) {
            result.put("error_class", e.javaClass.simpleName)
        } finally {
            if (terminal > 0) NativeBridge.terminalClose(terminal)
            if (handle > 0) NativeBridge.disconnect(handle)
            configFile.delete()
            File(context.filesDir, "lab-connected").delete()
            File(context.filesDir, "lab-transfer-active").delete()
            File(context.filesDir, "lab-result.json").writeText(result.toString())
            val keys = result.keys()
            var failed = result.has("error_class")
            while (keys.hasNext()) if (result.opt(keys.next()) == false) failed = true
            finish(if (failed) -1 else 0, Bundle())
        }
    }
}
