package org.yrl.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.graphics.Color
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.widget.*
import com.termux.terminal.TerminalEmulator
import com.termux.terminal.TerminalOutput
import com.termux.terminal.TerminalSession
import com.termux.terminal.TerminalSessionClient
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Foreground-only client shell. Work and native calls run off the UI thread. */
class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val ui = Handler(Looper.getMainLooper())
    private val alive = AtomicBoolean(true)
    private lateinit var store: SecureStore
    private lateinit var state: JSONObject
    private lateinit var body: LinearLayout
    @Volatile private var handle = 0L
    @Volatile private var terminal = 0L
    private var emulator: TerminalEmulator? = null
    private var selected = -1
    private var pendingRemote = ""
    private var isDark = false
    private var diagnostic = "Ready"
    @Volatile private var transfer = 0L
    private var transferTemp: File? = null
    private val transferCancelled = AtomicBoolean(false)
    private var transferStatusView: TextView? = null
    private var ctrlNext = false
    private var altNext = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = SecureStore(this)
        try { state = store.load() } catch (_: Exception) {
            AlertDialog.Builder(this).setTitle("Local state unavailable")
                .setMessage("Keystore state could not be opened. No key or pin has been replaced. Re-enrollment may be required.")
                .setPositiveButton("Close") { _, _ -> finish() }.show()
            return
        }
        isDark = getPreferences(0).getBoolean("dark", false)
        showServers()
    }
    private fun panel(title: String) {
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setBackgroundColor(if (isDark) 0xff111827.toInt() else 0xfff6f8fb.toInt()) }
        val bar = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; setPadding(16, 14, 16, 14) }
        val heading = TextView(this).apply { text = title; textSize = 22f; setTextColor(if (isDark) Color.WHITE else 0xff162033.toInt()); layoutParams = LinearLayout.LayoutParams(0, -2, 1f) }
        bar.addView(heading)
        val home = Button(this).apply { text = "Servers"; setOnClickListener { showServers() } }
        bar.addView(home); root.addView(bar)
        val scroll = ScrollView(this)
        body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(20, 8, 20, 20) }
        scroll.addView(body); root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }
    private fun label(s: String) { body.addView(TextView(this).apply { text = s; textSize = 15f; setTextColor(if (isDark) Color.LTGRAY else Color.DKGRAY); setPadding(0, 12, 0, 8) }) }
    private fun button(s: String, action: () -> Unit) { body.addView(Button(this).apply { text = s; setOnClickListener { action() } }, LinearLayout.LayoutParams(-1, -2)) }
    private fun field(hint: String, value: String = "", password: Boolean = false): EditText {
        label(hint)
        val e = EditText(this).apply { setSingleLine(true); setText(value); if (password) inputType = 129 }
        body.addView(e); return e
    }
    private fun message(s: String) = Toast.makeText(this, s, Toast.LENGTH_SHORT).show()
    private fun profiles() = state.getJSONArray("profiles")
    private fun profile(i: Int) = profiles().getJSONObject(i)
    private fun save() { store.save(state) }
    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }
    private fun validPin(s: String) = s.length == 64 && s.all { it in "0123456789abcdefABCDEF" }
    private fun port(s: String, optional: Boolean) = s.toIntOrNull()?.takeIf { it in (if (optional) 0 else 1)..65535 }

    private fun showServers() {
        panel("YRL · Servers")
        if (state.optString("identity").isEmpty()) {
            label("This device has no YRL identity. Generate it, then authorize its public key through the existing server enrollment procedure.")
            button("Generate device identity") {
                val secret = NativeBridge.generateIdentity()
                try { state.put("identity", hex(secret)); save(); showServers() } finally { secret.fill(0) }
            }
        } else {
            val secret = hexToBytes(state.getString("identity"))
            val pub = try { NativeBridge.publicKey(secret)?.let { hex(it) } ?: "unavailable" } finally { secret.fill(0) }
            label("Device public key: $pub")
        }
        for (i in 0 until profiles().length()) {
            val p = profile(i)
            button("${p.getString("name")}  ·  ${p.getString("host")}") { selected = i; showProfile(i) }
        }
        button("Add server") { showEdit(-1) }
        if (handle != 0L) button("Active session") { showSession() }
        button("Security settings") { showSecurity() }
        button("Diagnostics") { showDiagnostics() }
    }
    private fun showEdit(index: Int) {
        val p = if (index >= 0) profile(index) else JSONObject()
        panel(if (index >= 0) "Edit server" else "Add server")
        val name = field("Name", p.optString("name"))
        val host = field("IP address or domain", p.optString("host"))
        val tcp = field("TCP work port", p.optInt("tcp", 0).takeIf { it > 0 }?.toString() ?: "")
        val udp = field("UDP work port (0 disables)", p.optInt("udp", 0).toString())
        val spa = field("SPA port (0 disables)", p.optInt("spa", 0).toString())
        val gate = field("Pinned Gatekeeper X25519 public key · 64 hex", p.optString("gate"))
        val executor = field("Pinned Executor X25519 public key · 64 hex", p.optString("executor"))
        label("Copy both keys from an independently verified server record. Changes are never accepted automatically.")
        button("Save profile") {
            val h = host.text.toString().trim()
            val t = port(tcp.text.toString(), false); val u = port(udp.text.toString(), true); val s = port(spa.text.toString(), true)
            val g = gate.text.toString().lowercase(); val e = executor.text.toString().lowercase()
            if (name.text.isBlank() || h.isEmpty() || h.length > 253 || h.any { it.isWhitespace() || it == '/' } || t == null || u == null || s == null || !validPin(g) || !validPin(e)) { message("Check address, ports and both keys"); return@button }
            val updated = JSONObject().put("name", name.text.toString()).put("host", h).put("tcp", t).put("udp", u).put("spa", s).put("gate", g).put("executor", e)
            if (index >= 0) profiles().put(index, updated) else profiles().put(updated)
            save(); showServers()
        }
    }
    private fun showProfile(index: Int) {
        val p = profile(index); panel(p.getString("name"))
        label("${p.getString("host")}:${p.getInt("tcp")}")
        label("Gatekeeper: ${p.getString("gate")}")
        label("Executor: ${p.getString("executor")}")
        button("Connect") { showConnect(index) }
        button("Edit") { showEdit(index) }
        button("Delete profile") {
            AlertDialog.Builder(this).setMessage("Delete this profile and its pins?").setNegativeButton("Cancel", null).setPositiveButton("Delete") { _, _ ->
                if (handle != 0L) disconnect()
                profiles().remove(index); save(); showServers()
            }.show()
        }
    }
    private fun showConnect(index: Int) {
        if (state.optString("identity").isEmpty()) { message("Generate and enroll a device identity first"); return }
        selected = index; panel("Connect · ${profile(index).getString("name")}")
        val account = field("Account")
        val password = field("Password", password = true)
        button("Authenticate") {
            if (account.text.isBlank()) { message("Enter account"); return@button }
            val p = profile(index)
            val user = account.text.toString()
            val chars = CharArray(password.text.length) { password.text[it] }
            val encoded = Charsets.UTF_8.encode(java.nio.CharBuffer.wrap(chars))
            val pass = ByteArray(encoded.remaining())
            encoded.get(pass)
            if (encoded.hasArray()) encoded.array().fill(0)
            chars.fill('\u0000')
            password.text.clear()
            val secret = hexToBytes(state.getString("identity"))
            label("Connecting…")
            worker.execute {
                val result = try { NativeBridge.connect(p.getString("host"), p.getInt("tcp"), p.getInt("udp"), p.getInt("spa"), p.getString("gate"), p.getString("executor"), secret, user, pass, File(filesDir, "profile-highwater").absolutePath) } finally { secret.fill(0); pass.fill(0) }
                ui.post { if (!alive.get()) { if (result != 0L) worker.execute { NativeBridge.disconnect(result) }; return@post }; if (result <= 0L) { diagnostic = when (result) { -2L -> "Connection or server identity check failed"; -3L -> "Authentication refused"; -4L -> "Session capacity reached"; else -> "Invalid connection settings" }; message(diagnostic); showConnect(index) } else { handle = result; diagnostic = "Connected"; showSession() } }
            }
        }
    }
    private fun showSession() {
        panel("Active session")
        if (handle == 0L) { label("No session"); return }
        label(profile(selected).getString("name"))
        button("Terminal") { showTerminal() }
        button("Transfer files") { showFiles() }
        button("Disconnect") { disconnect(); showServers() }
    }
    private fun disconnect() {
        transferCancelled.set(true)
        if (transfer != 0L) NativeBridge.cancelTransfer(transfer)
        val t = terminal; terminal = 0
        val h = handle; handle = 0
        worker.execute { if (t != 0L) NativeBridge.terminalClose(t); if (h != 0L) NativeBridge.disconnect(h) }
    }
    private fun showTerminal() {
        if (handle == 0L) { showSession(); return }
        panel("Terminal")
        val screen = TextView(this).apply { textSize = 13f; typeface = android.graphics.Typeface.MONOSPACE; setTextColor(Color.GREEN); setBackgroundColor(Color.BLACK); setPadding(8, 8, 8, 8); minHeight = 500; gravity = Gravity.TOP }
        body.addView(screen)
        val output = object : TerminalOutput() {
            override fun write(data: ByteArray, offset: Int, count: Int) { sendTerminal(data.copyOfRange(offset, offset + count)) }
            override fun titleChanged(oldTitle: String?, newTitle: String?) {}
            override fun onCopyTextToClipboard(text: String?) {}
            override fun onPasteTextFromClipboard() {}
            override fun onBell() {}
            override fun onColorsChanged() {}
        }
        val terminalClient = object : TerminalSessionClient {
            override fun onTextChanged(changedSession: TerminalSession?) {}
            override fun onTitleChanged(changedSession: TerminalSession?) {}
            override fun onSessionFinished(finishedSession: TerminalSession?) {}
            override fun onCopyTextToClipboard(session: TerminalSession?, text: String?) {}
            override fun onPasteTextFromClipboard(session: TerminalSession?) {}
            override fun onBell(session: TerminalSession?) {}
            override fun onColorsChanged(session: TerminalSession?) {}
            override fun onTerminalCursorStateChange(state: Boolean) {}
            override fun getTerminalCursorStyle(): Int? = null
            override fun logError(tag: String?, message: String?) {}
            override fun logWarn(tag: String?, message: String?) {}
            override fun logInfo(tag: String?, message: String?) {}
            override fun logDebug(tag: String?, message: String?) {}
            override fun logVerbose(tag: String?, message: String?) {}
            override fun logStackTraceWithMessage(tag: String?, message: String?, e: Exception?) {}
            override fun logStackTrace(tag: String?, e: Exception?) {}
        }
        emulator = TerminalEmulator(output, 80, 24, 1000, terminalClient)
        val input = field("Input")
        button("Send / Enter") {
            val typed = input.text.toString()
            input.text.clear()
            val first = typed.firstOrNull()
            val bytes = if (first == null) byteArrayOf(13) else {
                val prefix = if (altNext) byteArrayOf(27) else byteArrayOf()
                val value = if (ctrlNext && first.code in 64..95) byteArrayOf((first.code and 31).toByte())
                    else if (ctrlNext && first.uppercaseChar().code in 64..95) byteArrayOf((first.uppercaseChar().code and 31).toByte())
                    else first.toString().toByteArray(Charsets.UTF_8)
                prefix + value + typed.drop(1).toByteArray(Charsets.UTF_8) + byteArrayOf(13)
            }
            ctrlNext = false; altNext = false
            sendTerminal(bytes)
        }
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for ((title, flag) in listOf("CTRL" to 1, "ALT" to 2)) {
            row.addView(Button(this).apply { text = title; textSize = 10f; setOnClickListener { if (flag == 1) ctrlNext = !ctrlNext else altNext = !altNext; message("$title ${if ((if (flag == 1) ctrlNext else altNext)) "on" else "off"} for next input") } }, LinearLayout.LayoutParams(0, -2, 1f))
        }
        for ((title, code) in listOf("ESC" to "\u001b", "TAB" to "\t", "↑" to "\u001b[A", "↓" to "\u001b[B", "←" to "\u001b[D", "→" to "\u001b[C")) {
            val b = Button(this).apply { text = title; textSize = 10f; setOnClickListener { sendTerminal(code.toByteArray()) } }
            row.addView(b, LinearLayout.LayoutParams(0, -2, 1f))
        }
        body.addView(row)
        val rows = field("PTY rows", "24")
        val cols = field("PTY columns", "80")
        button("Resize PTY") {
            val r = rows.text.toString().toIntOrNull(); val c = cols.text.toString().toIntOrNull(); val t = terminal
            if (r != null && c != null && r in 2..500 && c in 2..500 && t != 0L) {
                emulator?.resize(c, r)
                worker.execute { NativeBridge.terminalResize(t, r, c) }
            }
        }
        button("Close terminal") { closeTerminal(); showSession() }
        if (terminal == 0L) worker.execute {
            val t = NativeBridge.terminalOpen(handle, 24, 80)
            ui.post { if (alive.get()) { terminal = t; if (t == 0L) message("Terminal refused") else pollTerminal(screen, t) } else if (t != 0L) NativeBridge.terminalClose(t) }
        } else pollTerminal(screen, terminal)
    }
    private fun sendTerminal(data: ByteArray) { val t = terminal; if (t != 0L) worker.execute { NativeBridge.terminalWrite(t, data) } }
    private fun pollTerminal(screen: TextView, t: Long) {
        if (!alive.get() || t != terminal) return
        worker.execute {
            val chunk = NativeBridge.terminalRead(t)
            ui.post {
                if (t == terminal && alive.get()) {
                    if (chunk != null && chunk.isEmpty()) { diagnostic = "Terminal ended"; closeTerminal(); message(diagnostic) }
                    else {
                        if (chunk != null) { emulator?.append(chunk, chunk.size); screen.text = emulator?.screen?.transcriptText ?: "" }
                        ui.postDelayed({ pollTerminal(screen, t) }, 50)
                    }
                }
            }
        }
    }
    private fun closeTerminal() { val t = terminal; terminal = 0; emulator = null; if (t != 0L) worker.execute { NativeBridge.terminalClose(t) } }
    private fun showFiles() {
        panel("File transfer")
        if (handle == 0L) { label("Connect first"); return }
        val remote = field("Remote path")
        button("Upload selected document") { pendingRemote = remote.text.toString(); if (pendingRemote.isNotBlank()) startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE), 1) }
        button("Download to selected document") { pendingRemote = remote.text.toString(); if (pendingRemote.isNotBlank()) startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, File(pendingRemote).name), 2) }
        val status = TextView(this).apply { text = if (transfer == 0L) "No transfer" else "Transfer in progress"; textSize = 15f }
        body.addView(status)
        transferStatusView = status
        button("Cancel transfer") {
            transferCancelled.set(true)
            if (transfer != 0L) NativeBridge.cancelTransfer(transfer)
        }
        label("Transfers use private staging for the existing hash and resume protocol; limit 512 MiB.")
    }
    @Deprecated("Activity result callback retained for API 27")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val uri = data?.data ?: return
        if (resultCode != RESULT_OK || handle == 0L) return
        if (requestCode != 1 && requestCode != 2) return
        if (transfer != 0L) { message("Finish the current transfer first"); return }
        val remote = pendingRemote
        val session = handle
        transferCancelled.set(false)
        transferStatusView?.text = "Preparing transfer…"
        worker.execute {
            val temp = File(cacheDir, "transfer-${System.nanoTime()}")
            try {
                if (requestCode == 1) {
                    contentResolver.openInputStream(uri)!!.use { input -> temp.outputStream().use { output ->
                        val buffer = ByteArray(64 * 1024)
                        var total = 0L
                        while (true) {
                            if (transferCancelled.get()) error("Cancelled")
                            val n = input.read(buffer)
                            if (n < 0) break
                            total += n
                            if (total > 512L * 1024 * 1024 || cacheDir.usableSpace < 16L * 1024 * 1024) error("Insufficient private staging space")
                            output.write(buffer, 0, n)
                        }
                    } }
                }
                if (transferCancelled.get() || session != handle) error("Cancelled")
                val id = if (requestCode == 1) NativeBridge.startPutFile(session, temp.absolutePath, remote) else NativeBridge.startGetFile(session, remote, temp.absolutePath)
                if (id == 0L) error("Transfer refused")
                transfer = id
                transferTemp = temp
                if (transferCancelled.get()) NativeBridge.cancelTransfer(id)
                ui.post { pollTransfer(id, temp, uri, requestCode == 2) }
            } catch (_: Exception) {
                temp.delete()
                ui.post { diagnostic = if (transferCancelled.get()) "Transfer cancelled" else "Transfer failed"; transferStatusView?.text = diagnostic; message(diagnostic) }
            }
        }
    }
    private fun pollTransfer(id: Long, temp: File, uri: Uri, download: Boolean) {
        if (id != transfer || !alive.get()) return
        worker.execute {
            val status = NativeBridge.transferStatus(id)
            ui.post {
                if (id != transfer || !alive.get()) return@post
                if (status == null) { finishTransferUi(id, temp, "Transfer unavailable"); return@post }
                val done = status[1]; val total = status[2]
                val rate = (done * 1000L / status[3].coerceAtLeast(1L))
                transferStatusView?.text = "$done / ${if (total > 0) total.toString() else "?"} bytes · $rate B/s"
                if (status[0] == 0L) ui.postDelayed({ pollTransfer(id, temp, uri, download) }, 200)
                else if (status[0] == 1L && download && !transferCancelled.get()) {
                    worker.execute {
                        val ok = try {
                            contentResolver.openOutputStream(uri, "wt")!!.use { output -> temp.inputStream().use { input ->
                                val buffer = ByteArray(64 * 1024)
                                while (true) {
                                    if (transferCancelled.get()) error("Cancelled")
                                    val n = input.read(buffer)
                                    if (n < 0) break
                                    output.write(buffer, 0, n)
                                }
                            } }
                            true
                        } catch (_: Exception) { false }
                        ui.post { finishTransferUi(id, temp, if (ok) "Downloaded $done bytes" else "Document copy failed or cancelled") }
                    }
                } else finishTransferUi(id, temp, when (status[0]) { 1L -> "Uploaded $done bytes"; -2L -> "Transfer cancelled"; else -> if (status[4] > 0) "Transfer failed (server code ${status[4]})" else "Transfer failed" })
            }
        }
    }
    private fun finishTransferUi(id: Long, temp: File, result: String) {
        if (id != transfer) return
        transfer = 0L
        transferTemp = null
        diagnostic = result
        transferStatusView?.text = result
        message(result)
        worker.execute { NativeBridge.finishTransfer(id); deleteStaging(temp) }
    }
    private fun deleteStaging(temp: File) {
        temp.delete()
        File(temp.absolutePath + ".yrl-part").delete()
    }
    private fun showSecurity() { panel("Security"); label("Device wrapping key: ${if (store.hardwareBacked()) "hardware-backed Keystore" else "software or unverified Keystore"}"); label("X25519 key is exportable while the session runs. No hardware X25519 claim."); button(if (isDark) "Light theme" else "Dark theme") { isDark = !isDark; getPreferences(0).edit().putBoolean("dark", isDark).apply(); showSecurity() } }
    private fun showDiagnostics() { panel("Diagnostics"); label(diagnostic); if (handle > 0L) label(NativeBridge.diagnostics(handle)); label("No passwords, keys or peer payloads are logged."); button("Back") { showServers() } }
    private fun hexToBytes(s: String): ByteArray = ByteArray(s.length / 2) { i -> ((s[i * 2].digitToInt(16) shl 4) or s[i * 2 + 1].digitToInt(16)).toByte() }
    override fun onDestroy() {
        alive.set(false)
        disconnect()
        val id = transfer
        val temp = transferTemp
        if (id != 0L && temp != null) worker.execute {
            repeat(150) {
                val state = NativeBridge.transferStatus(id)?.get(0) ?: return@repeat
                if (state != 0L) { NativeBridge.finishTransfer(id); deleteStaging(temp); return@execute }
                Thread.sleep(100)
            }
            deleteStaging(temp)
        }
        worker.shutdown()
        super.onDestroy()
    }
}
