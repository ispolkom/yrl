package org.yrl.android

import android.app.Instrumentation
import android.os.Bundle
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets

/** Runs only in a disposable AVD with an app-private, runtime-created lab-config.json. */
class LabInstrumentation : Instrumentation() {
    private var pauseMs = 0L
    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        pauseMs = arguments?.getString("pause_ms")?.toLongOrNull()?.coerceIn(0, 30_000) ?: 0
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
            val identity = state.getString("identity")
            val secret = ByteArray(identity.length / 2) { i -> ((identity[i * 2].digitToInt(16) shl 4) or identity[i * 2 + 1].digitToInt(16)).toByte() }
            val password = config.getString("password").toByteArray(StandardCharsets.UTF_8)
            val host = config.getString("host")
            val port = config.getInt("port")
            val gate = config.getString("gate")
            val executor = config.getString("executor")
            val account = config.getString("account")
            val store = File(context.filesDir, "lab-highwater").absolutePath
            result.put("input_lengths", "${secret.size}/${password.size}/${gate.length}/${executor.length}/${store.length}")
            result.put("derived_public_length", NativeBridge.publicKey(secret)?.size ?: 0)
            fun connect(g: String, e: String, p: ByteArray) = NativeBridge.connect(host, port, 0, 0, g, e, secret, account, p, store)
            fun wrong(s: String) = (if (s[0] == '0') "1" else "0") + s.substring(1)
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
            }
        } catch (e: Exception) {
            result.put("error_class", e.javaClass.simpleName)
        } finally {
            if (terminal > 0) NativeBridge.terminalClose(terminal)
            if (handle > 0) NativeBridge.disconnect(handle)
            configFile.delete()
            File(context.filesDir, "lab-connected").delete()
            File(context.filesDir, "lab-result.json").writeText(result.toString())
            val keys = result.keys()
            var failed = result.has("error_class")
            while (keys.hasNext()) if (result.opt(keys.next()) == false) failed = true
            finish(if (failed) -1 else 0, Bundle())
        }
    }
}
