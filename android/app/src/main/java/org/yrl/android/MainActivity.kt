package org.yrl.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.KeyEvent
import android.view.inputmethod.InputMethodManager
import android.widget.*
import com.termux.terminal.TerminalEmulator
import com.termux.terminal.TerminalOutput
import com.termux.terminal.TerminalSession
import com.termux.terminal.TerminalSessionClient
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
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
    private lateinit var panelRoot: LinearLayout
    @Volatile private var handle = 0L
    private val terminalOpens = TerminalOpenOwner()
    private var terminal = 0L
    private var emulator: TerminalEmulator? = null
    private var terminalView: RemoteTerminalView? = null
    private var terminalPolling = false
    private var desiredRows = 24
    private var desiredCols = 80
    private val sessionOwner = SessionOwner()
    private val pickerGate = DocumentPickerGate()
    private val verifiedDownloads = VerifiedDownloadGate()
    private val transferRegistration = Any()
    private var preparingTransfer = false
    private var isDark = true
    private val pageColor get() = if (isDark) 0xff0d1117.toInt() else 0xfff6f8fb.toInt()
    private val brandHeadingColor get() = if (isDark) 0xffe6edf3.toInt() else 0xff162033.toInt()
    private val captionColor get() = if (isDark) 0xffb3bdc7.toInt() else 0xff404c5d.toInt()
    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
    private fun brandMark(size: Int) = ImageView(this).apply {
        layoutParams = LinearLayout.LayoutParams(dp(size), dp(size))
        background = GradientDrawable().apply {
            setColor(0xff0d1117.toInt())
            cornerRadius = dp(8).toFloat()
        }
        val pad = dp(if (size <= 40) 3 else 8)
        setPadding(pad, pad, pad, pad)
        scaleType = ImageView.ScaleType.FIT_CENTER
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        setImageResource(R.drawable.yandi_mark)
    }
    private var diagnostic = "Ready"
    @Volatile private var transfer = 0L
    @Volatile private var transferTemp: File? = null
    private val transferCancelled = AtomicBoolean(false)
    private var transferStatusView: TextView? = null
    private var transferProgressView: ProgressBar? = null
    private var ctrlNext = false
    private var altNext = false
    private var remoteDir: ByteArray? = null
    private var fileViewGeneration = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        // The system owns the starting window. Restore the normal UI theme before inflation.
        setTheme(android.R.style.Theme_Material_Light_NoActionBar)
        super.onCreate(savedInstanceState)
        store = SecureStore(this)
        try { state = store.load() } catch (_: Exception) {
            AlertDialog.Builder(this).setTitle("Local state unavailable")
                .setMessage("Keystore state could not be opened. No key or pin has been replaced. Re-enrollment may be required.")
                .setPositiveButton("Close") { _, _ -> finish() }.show()
            return
        }
        isDark = getPreferences(0).getBoolean("dark", true)
        showServers()
    }
    private fun panel(title: String, scrollBody: Boolean = true) {
        fileViewGeneration++
        terminalView = null
        transferStatusView = null
        transferProgressView = null
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setBackgroundColor(pageColor) }
        panelRoot = root
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(6), dp(12), dp(6))
            setBackgroundColor(if (isDark) 0xff161b22.toInt() else 0xffeef2f6.toInt())
        }
        bar.addView(brandMark(36))
        val heading = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, -2, 1f).apply { marginStart = dp(8) }
            addView(TextView(this@MainActivity).apply {
                setText(R.string.yrl_app_name); textSize = 12f; setTextColor(captionColor)
            })
            addView(TextView(this@MainActivity).apply {
                text = title; textSize = 19f; setTextColor(brandHeadingColor)
                if (android.os.Build.VERSION.SDK_INT >= 28) isAccessibilityHeading = true
            })
        }
        bar.addView(heading)
        val home = Button(this).apply { text = "Servers"; setOnClickListener { showServers() } }
        bar.addView(home); root.addView(bar)
        body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(20, 8, 20, 20) }
        val content = if (scrollBody) ScrollView(this).apply { addView(body) } else body
        root.addView(content, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }
    private fun label(s: String): TextView = TextView(this).apply { text = s; textSize = 15f; setTextColor(captionColor); setPadding(0, 12, 0, 8); body.addView(this) }
    private fun button(s: String, action: () -> Unit) { body.addView(Button(this).apply { text = s; setOnClickListener { action() } }, LinearLayout.LayoutParams(-1, -2)) }
    private fun field(hint: String, value: String = "", password: Boolean = false): EditText {
        label(hint)
        val e = EditText(this).apply { setSingleLine(true); setTextColor(brandHeadingColor); setText(value); if (password) inputType = 129 }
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
        panel("Servers")
        if (sessionOwner.active != null) button("Active session") { showSession() }
        if (sessionOwner.connecting) label("Signing in…")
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
            button("${p.getString("name")}  ·  ${p.getString("host")}") { showProfile(i) }
        }
        if (!sessionOwner.busy) button("Add server") { showEdit(-1) }
        button("Security settings") { showSecurity() }
        button("Diagnostics") { showDiagnostics() }
        button(getString(R.string.yrl_about_title)) { showAbout() }
    }
    private fun showEdit(index: Int) {
        if (sessionOwner.busy) { message("End the current connection first"); return }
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
            if (sessionOwner.busy) { message("End the current connection first"); return@button }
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
        when {
            sessionOwner.active?.index == index -> button("Active session") { showSession() }
            sessionOwner.connecting -> label("Signing in…")
            sessionOwner.active != null -> label("Disconnect the active session before connecting to this server.")
            else -> button("Connect") { showConnect(index) }
        }
        // Keep indices and displayed identity stable until the attempt/session ends.
        if (!sessionOwner.busy) {
            button("Edit") { showEdit(index) }
            button("Delete profile") {
                AlertDialog.Builder(this).setMessage("Delete this profile and its pins?").setNegativeButton("Cancel", null).setPositiveButton("Delete") { _, _ ->
                    if (!sessionOwner.busy) { profiles().remove(index); save(); showServers() }
                }.show()
            }
        }
    }
    private fun showConnect(index: Int) {
        if (sessionOwner.busy) { message("End the current connection first"); return }
        if (state.optString("identity").isEmpty()) { message("Generate and enroll a device identity first"); return }
        panel("Connect · ${profile(index).getString("name")}")
        val account = field("Account")
        val password = field("Password", password = true)
        button("Authenticate") {
            if (account.text.isBlank()) { message("Enter account"); return@button }
            if (sessionOwner.busy) return@button
            val p = JSONObject(profile(index).toString())
            val user = account.text.toString()
            val chars = CharArray(password.text.length) { password.text[it] }
            val encoded = Charsets.UTF_8.encode(java.nio.CharBuffer.wrap(chars))
            val pass = ByteArray(encoded.remaining())
            encoded.get(pass)
            if (encoded.hasArray()) encoded.array().fill(0)
            chars.fill('\u0000')
            password.text.clear()
            val secret = hexToBytes(state.getString("identity"))
            val attempt = sessionOwner.begin(ServerIdentity(index, p.getString("name"), p.getString("host"), p.getInt("tcp")))
            if (attempt == null) { pass.fill(0); secret.fill(0); return@button }
            account.isEnabled = false
            password.isEnabled = false
            label("Connecting…")
            worker.execute {
                val result = try { NativeBridge.connect(p.getString("host"), p.getInt("tcp"), p.getInt("udp"), p.getInt("spa"), p.getString("gate"), p.getString("executor"), secret, user, pass, File(filesDir, "profile-highwater").absolutePath) } catch (_: Exception) { -1L } finally { secret.fill(0); pass.fill(0) }
                ui.post {
                    if (!alive.get() || !sessionOwner.complete(attempt, result > 0L)) {
                        if (result > 0L) Thread({ NativeBridge.disconnect(result) }, "yrl-late-disconnect").start()
                        return@post
                    }
                    if (result <= 0L) {
                        diagnostic = when (result) {
                            -2L -> "Connection or server identity check failed"
                            -3L -> "Authentication refused"
                            -4L -> "Session capacity reached"
                            else -> "Invalid connection settings"
                        }
                        message(diagnostic)
                        showConnect(index)
                    } else {
                        handle = result
                        remoteDir = null
                        diagnostic = "Connected"
                        showSession()
                    }
                }
            }
        }
    }
    private fun showSession() {
        panel("Active session")
        if (handle == 0L) { label("No session"); return }
        val server = sessionOwner.active ?: return
        label(server.name)
        label(server.endpoint())
        button("Terminal") { showTerminal() }
        button("Transfer files") { showFiles() }
        button("Disconnect") { disconnect(); showServers() }
    }
    private fun disconnect() {
        sessionOwner.clear()
        pickerGate.clear()
        remoteDir = null
        cancelFileTransfer()
        val t = clearTerminal()
        val h = handle; handle = 0
        worker.execute { if (t != 0L) NativeBridge.terminalClose(t); if (h != 0L) NativeBridge.disconnect(h) }
    }
    private fun showTerminal() {
        if (handle == 0L) { showSession(); return }
        // The IME shrinks this viewport; outer-page scrolling must not hide terminal output.
        val server = sessionOwner.active ?: return
        panel("Terminal · ${server.name}", scrollBody = false)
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
        if (emulator == null) {
            val output = object : TerminalOutput() {
                override fun write(data: ByteArray, offset: Int, count: Int) { sendTerminal(data.copyOfRange(offset, offset + count)) }
                override fun titleChanged(oldTitle: String?, newTitle: String?) {}
                override fun onCopyTextToClipboard(text: String?) {}
                override fun onPasteTextFromClipboard() {}
                override fun onBell() {}
                override fun onColorsChanged() {}
            }
            emulator = TerminalEmulator(output, desiredCols, desiredRows, 1000, terminalClient)
        }
        lateinit var input: RemoteInputEditText
        val screen = RemoteTerminalView(this, { rows, cols ->
            desiredRows = rows; desiredCols = cols
            val t = terminal
            if (t != 0L) worker.execute { NativeBridge.terminalResize(t, rows, cols) }
        }, {
            input.requestFocus()
            (getSystemService(INPUT_METHOD_SERVICE) as InputMethodManager).showSoftInput(input, InputMethodManager.SHOW_IMPLICIT)
        })
        terminalView = screen
        emulator?.let { screen.attach(it) }
        input = RemoteInputEditText(this, { sendTerminalText(it) }, { sendTerminalKey(it) }).apply {
            setTextColor(brandHeadingColor)
            setHintTextColor(captionColor)
        }
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for ((title, flag) in listOf("CTRL" to 1, "ALT" to 2)) {
            row.addView(Button(this).apply { text = title; textSize = 10f; setOnClickListener { if (flag == 1) ctrlNext = !ctrlNext else altNext = !altNext; message("$title ${if ((if (flag == 1) ctrlNext else altNext)) "on" else "off"} for next input") } }, LinearLayout.LayoutParams((resources.displayMetrics.density * 55).toInt(), -2))
        }
        row.addView(Button(this).apply {
            text = "Enter"
            setOnClickListener { sendTerminal(byteArrayOf(13)) }
        })
        for ((title, code) in listOf("^C" to "\u0003", "^D" to "\u0004", "^Z" to "\u001a", "ESC" to "\u001b", "TAB" to "\t", "↑" to "\u001b[A", "↓" to "\u001b[B", "←" to "\u001b[D", "→" to "\u001b[C")) {
            val b = Button(this).apply { text = title; textSize = 10f; setOnClickListener { sendTerminal(code.toByteArray()) } }
            row.addView(b, LinearLayout.LayoutParams((resources.displayMetrics.density * 55).toInt(), -2))
        }
        for ((title, action) in listOf<Pair<String, () -> Unit>>(
            "PTY size" to { showTerminalSize() },
            "Close terminal" to { closeTerminal(); showSession() },
        )) row.addView(Button(this).apply { text = title; setOnClickListener { action() } })
        panelRoot.addView(HorizontalScrollView(this).apply { isHorizontalScrollBarEnabled = true; addView(row) }, 1, LinearLayout.LayoutParams(-1, -2))
        body.addView(input, LinearLayout.LayoutParams(-1, -2))
        body.addView(screen, LinearLayout.LayoutParams(-1, 0, 1f))
        if (terminal == 0L) requestTerminal()
        else startTerminalPolling(terminal)
    }
    private fun requestTerminal() {
        val attempt = terminalOpens.begin(handle, desiredRows, desiredCols)
        if (attempt == null) {
            if (terminalOpens.cancelling) message("Previous terminal request is closing. Try again shortly.")
            return
        }
        worker.execute {
            val t = try {
                NativeBridge.terminalOpen(attempt.session, attempt.rows, attempt.cols)
            } catch (_: Exception) { 0L }
            ui.post {
                val current = terminalOpens.finish(attempt, handle)
                if (!alive.get() || !current) {
                    if (t > 0L) retireTerminal(t)
                    return@post
                }
                if (t <= 0L) message("Terminal refused")
                else {
                    terminal = t
                    startTerminalPolling(t)
                }
            }
        }
    }
    private fun retireTerminal(id: Long) {
        // JNI close may block; never call it on the Activity thread.
        if (worker.isShutdown) Thread({ NativeBridge.terminalClose(id) }, "yrl-late-terminal-close").start()
        else worker.execute { NativeBridge.terminalClose(id) }
    }
    private fun showTerminalSize() {
        val t = terminal
        if (t == 0L) { message("Terminal is not open"); return }
        val form = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val inset = (resources.displayMetrics.density * 20).toInt()
            setPadding(inset, 0, inset, 0)
        }
        fun numberField(caption: String, value: Int): EditText = EditText(this).apply {
            hint = caption
            contentDescription = caption
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
            setSingleLine(true)
            setText(value.toString())
            form.addView(this)
        }
        val rows = numberField("PTY rows", desiredRows)
        val cols = numberField("PTY columns", desiredCols)
        val dialog = AlertDialog.Builder(this).setTitle("PTY size").setView(form)
            .setNegativeButton("Cancel", null).setPositiveButton("Apply", null).create()
        dialog.setOnShowListener {
            dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener {
                val r = rows.text.toString().toIntOrNull()?.takeIf { it in 2..500 }
                val c = cols.text.toString().toIntOrNull()?.takeIf { it in 2..500 }
                if (r == null) rows.error = "Enter 2–500 rows"
                if (c == null) cols.error = "Enter 2–500 columns"
                if (r == null || c == null) return@setOnClickListener
                if (terminal == t) {
                    desiredRows = r
                    desiredCols = c
                    emulator?.resize(c, r)
                    terminalView?.invalidate()
                    worker.execute { NativeBridge.terminalResize(t, r, c) }
                }
                dialog.dismiss()
            }
        }
        dialog.show()
    }

    private fun sendTerminalText(value: String) {
        if (value.isEmpty()) return
        val first = value.first()
        val prefix = if (altNext) byteArrayOf(27) else byteArrayOf()
        val mapped = if (ctrlNext && first.uppercaseChar().code in 64..95) byteArrayOf((first.uppercaseChar().code and 31).toByte()) else first.toString().toByteArray(StandardCharsets.UTF_8)
        ctrlNext = false; altNext = false
        sendTerminal(prefix + mapped + value.drop(1).replace("\n", "\r").toByteArray(StandardCharsets.UTF_8))
    }
    private fun sendTerminalKey(keyCode: Int) {
        val code = when (keyCode) {
            KeyEvent.KEYCODE_DEL -> byteArrayOf(127.toByte())
            KeyEvent.KEYCODE_ENTER -> byteArrayOf(13)
            KeyEvent.KEYCODE_TAB -> byteArrayOf(9)
            KeyEvent.KEYCODE_ESCAPE -> byteArrayOf(27)
            KeyEvent.KEYCODE_DPAD_UP -> "\u001b[A".toByteArray()
            KeyEvent.KEYCODE_DPAD_DOWN -> "\u001b[B".toByteArray()
            KeyEvent.KEYCODE_DPAD_LEFT -> "\u001b[D".toByteArray()
            KeyEvent.KEYCODE_DPAD_RIGHT -> "\u001b[C".toByteArray()
            else -> return
        }
        sendTerminal(code)
    }
    private fun sendTerminal(data: ByteArray) { val t = terminal; if (t != 0L) worker.execute { NativeBridge.terminalWrite(t, data) } }
    private fun startTerminalPolling(t: Long) { if (!terminalPolling) { terminalPolling = true; pollTerminal(t) } }
    private fun pollTerminal(t: Long) {
        if (!alive.get() || t != terminal) return
        worker.execute {
            val chunk = NativeBridge.terminalRead(t)
            ui.post {
                if (t == terminal && alive.get()) {
                    if (chunk != null && chunk.isEmpty()) { diagnostic = "Terminal ended"; closeTerminal(); message(diagnostic) }
                    else {
                        if (chunk != null) { emulator?.append(chunk, chunk.size); terminalView?.changed() }
                        ui.postDelayed({ pollTerminal(t) }, 50)
                    }
                }
            }
        }
    }
    private fun clearTerminal(): Long {
        terminalOpens.cancel()
        val previous = terminal
        terminal = 0L
        terminalPolling = false
        terminalView = null
        emulator = null
        ctrlNext = false
        altNext = false
        return previous
    }
    private fun closeTerminal() {
        val previous = clearTerminal()
        if (previous != 0L) retireTerminal(previous)
    }
    private fun showFiles() {
        panel("Remote files")
        sessionOwner.active?.let { label("${it.name} · ${it.endpoint()}") }
        if (handle == 0L) { label("Connect first"); return }
        val dir = remoteDir
        if (dir == null) {
            label("Opening home directory…")
            val session = handle
            worker.execute {
                val home = NativeBridge.fsReal(session, ".".toByteArray())
                ui.post { if (alive.get() && session == handle && home != null) { remoteDir = home; showFiles() } else if (alive.get()) message("Cannot open remote home") }
            }
            return
        }
        val path = String(dir, StandardCharsets.UTF_8)
        val pathDisplay = remoteFileLabel(dir)
        label("Directory: $pathDisplay")
        val goTo = field("Go to directory", if (pathDisplay == path) path else "")
        button("Open directory") {
            val requested = goTo.text.toString()
            if (requested.isNotEmpty() && requested.toByteArray(StandardCharsets.UTF_8).size <= 4096) navigateRemote(requested.toByteArray(StandardCharsets.UTF_8))
            else message("Invalid directory path")
        }
        button("Parent") {
            val parent = if (dir.contentEquals(byteArrayOf(47))) dir else dir.dropLastWhile { it != 47.toByte() }.dropLast(1).toByteArray().let { if (it.isEmpty()) byteArrayOf(47) else it }
            navigateRemote(parent)
        }
        button("Refresh") { showFiles() }
        button("New directory") { askName("Directory name") { name -> mutateRemote { NativeBridge.fsMkdir(handle, joinRemote(dir, name.toByteArray(StandardCharsets.UTF_8))) } } }
        val defaultUpload = if (path == "/") "/" else "$path/"
        val remote = field("Remote upload path", defaultUpload)
        button("Upload selected document") {
            val typed = remote.text.toString()
            val remotePath = if (typed == defaultUpload) dir + (if (dir.lastOrNull() == 47.toByte()) byteArrayOf() else byteArrayOf(47)) else typed.toByteArray(StandardCharsets.UTF_8)
            if (remotePath.isNotEmpty()) chooseDocument(DocumentDirection.UPLOAD, remotePath,
                Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE))
        }
        val status = TextView(this).apply {
            text = when {
                verifiedDownloads.waitingForUser() != null -> "Verified download ready to save"
                transfer != 0L || preparingTransfer -> "Transfer in progress"
                else -> "No transfer"
            }
            textSize = 15f
        }
        body.addView(status)
        status.setTextColor(captionColor)
        transferStatusView = status
        val progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            val accent = android.content.res.ColorStateList.valueOf(
                if (isDark) 0xff00d4aa.toInt() else 0xff007965.toInt()
            )
            progressTintList = accent
            indeterminateTintList = accent
            isIndeterminate = true
            visibility = if (transfer != 0L || preparingTransfer) View.VISIBLE else View.GONE
            contentDescription = "File transfer progress"
        }
        body.addView(progress)
        transferProgressView = progress
        button("Cancel or discard transfer") { cancelFileTransfer() }
        verifiedDownloads.waitingForUser()?.let { ready ->
            button("Save verified download…") { chooseVerifiedDestination(ready) }
        }
        label("Transfers use private staging for the existing hash and resume protocol; limit 512 MiB.")
        val generation = fileViewGeneration
        val loading = label("Loading directory…")
        worker.execute {
            val listing = NativeBridge.fsList(handle, dir)
            ui.post {
                if (!alive.get() || generation != fileViewGeneration) return@post
                if (listing == "!LIMIT") { loading.text = "Directory has more than 512 entries. No partial list is shown."; return@post }
                if (listing == null) { loading.text = "Directory unavailable"; return@post }
                loading.text = if (listing.isEmpty()) "Empty directory" else ""
                for (line in listing.lineSequence().filter { it.isNotBlank() }) {
                    val parts = line.split('\t')
                    if (parts.size != 5) continue
                    val name = try { hexToBytes(parts[1]) } catch (_: Exception) { continue }
                    val rawPath = joinRemote(dir, name)
                    val display = remoteFileLabel(name)
                    val kind = parts[0]
                    val size = parts[2].toLongOrNull() ?: 0L
                    val entry = Button(this).apply {
                        text = "${if (kind == "d") "▣" else "▫"} $display  ·  $size B"
                        setOnClickListener { if (kind == "d") navigateRemote(rawPath) else showFileActions(rawPath, name, display, kind) }
                        setOnLongClickListener { showFileActions(rawPath, name, display, kind); true }
                    }
                    body.addView(entry, LinearLayout.LayoutParams(-1, -2))
                }
            }
        }
    }
    private fun joinRemote(dir: ByteArray, name: ByteArray): ByteArray = dir + (if (dir.lastOrNull() == 47.toByte()) byteArrayOf() else byteArrayOf(47)) + name
    private fun navigateRemote(path: ByteArray) {
        val session = handle
        worker.execute {
            val real = NativeBridge.fsReal(session, path)
            ui.post { if (alive.get() && session == handle) { if (real == null) message("Directory unavailable") else { remoteDir = real; showFiles() } } }
        }
    }
    private fun askName(title: String, action: (String) -> Unit) {
        val input = EditText(this)
        AlertDialog.Builder(this).setTitle(title).setView(input).setNegativeButton("Cancel", null).setPositiveButton("Apply") { _, _ ->
            val name = input.text.toString()
            if (name.isEmpty() || name == "." || name == ".." || name.contains('/') || name.contains('\u0000') || name.toByteArray(StandardCharsets.UTF_8).size > 255) message("Invalid name") else action(name)
        }.show()
    }
    private fun mutateRemote(action: () -> Int) {
        worker.execute { val code = action(); ui.post { if (alive.get()) { if (code == 0) showFiles() else message("Remote operation refused ($code)") } } }
    }
    private fun showFileActions(path: ByteArray, name: ByteArray, display: String, kind: String) {
        val shownSession = handle
        val actions = arrayOf(if (kind == "d") "Open" else "Download", "Rename", "Delete")
        AlertDialog.Builder(this).setTitle(display).setItems(actions) { _, which ->
            if (shownSession == 0L || shownSession != handle) return@setItems
            when (which) {
                0 -> {
                    if (kind == "d") { navigateRemote(path); return@setItems }
                    if (kind != "f") { message("Select a regular file to download"); return@setItems }
                    if (path.isEmpty() || path.size > 4096 ||
                        !beginTransfer(shownSession, DocumentDirection.DOWNLOAD, path, null, suggestedDocumentName(name))) {
                        message("Cannot start another download")
                    }
                }
                1 -> askName("New name") { name ->
                    val parent = path.dropLastWhile { it != 47.toByte() }.toByteArray()
                    val destination = parent + name.toByteArray(StandardCharsets.UTF_8)
                    mutateRemote { NativeBridge.fsRename(handle, path, destination) }
                }
                2 -> AlertDialog.Builder(this).setTitle("Delete $display?").setMessage("A directory must be empty. This cannot be undone.")
                    .setNegativeButton("Cancel", null).setPositiveButton("Delete") { _, _ -> mutateRemote { NativeBridge.fsRemove(handle, path) } }.show()
            }
        }.show()
    }
    @Suppress("DEPRECATION")
    private fun chooseDocument(direction: DocumentDirection, path: ByteArray, intent: Intent) {
        if (direction != DocumentDirection.UPLOAD || preparingTransfer || transfer != 0L) {
            message("Finish the current transfer first")
            return
        }
        val request = nextDocumentRequestCode()
        if (request == null || path.isEmpty() || path.size > 4096 ||
            !pickerGate.begin(PendingDocument(request, handle, direction, path))) {
            message("Cannot open another document picker"); return
        }
        try { startActivityForResult(intent, request) }
        catch (_: android.content.ActivityNotFoundException) {
            pickerGate.take(request, handle)
            message("No Android document picker is available")
        }
    }

    @Suppress("DEPRECATION")
    private fun chooseVerifiedDestination(download: VerifiedDownload) {
        val request = nextDocumentRequestCode()
        if (!alive.get() || isFinishing || request == null || transfer != download.transfer ||
            !verifiedDownloads.beginPicker(download.transfer, handle, request)) return
        try {
            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT)
                .setType("application/octet-stream").addCategory(Intent.CATEGORY_OPENABLE)
                .putExtra(Intent.EXTRA_TITLE, download.suggestedName), request)
        } catch (_: android.content.ActivityNotFoundException) {
            discardVerifiedDownload(transfer, "No document picker is available. Download discarded.")
        } catch (_: SecurityException) {
            discardVerifiedDownload(transfer, "Document picker was refused. Download discarded.")
        }
    }

    @Deprecated("Activity result callback retained for API 27")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (!alive.get()) return
        val uri = data?.data?.takeIf { it.scheme == "content" }
        if (verifiedDownloads.matchesPicker(requestCode)) {
            val id = transfer
            if (resultCode != RESULT_OK || uri == null || transferCancelled.get()) {
                discardVerifiedDownload(id, "Download discarded. No file data copied.")
                return
            }
            val temp = transferTemp
            val download = if (temp == null) null else verifiedDownloads.admitExport(requestCode, handle, id)
            if (temp != null && download != null) {
                transferStatusView?.text = "Copying verified bytes to the chosen document…"
                copyVerifiedDocument(download, temp, uri)
            } else {
                discardVerifiedDownload(id, "Download unavailable. No file data copied.")
            }
            return
        }
        val chosen = pickerGate.take(requestCode, handle) ?: return
        if (resultCode != RESULT_OK || uri == null) return
        if (!beginTransfer(chosen.session, chosen.direction, chosen.remote, uri, null)) {
            message("Finish the current transfer first")
        }
    }

    private fun beginTransfer(session: Long, direction: DocumentDirection, path: ByteArray,
                              uploadUri: Uri?, name: String?): Boolean {
        if (!alive.get() || session == 0L || session != handle || preparingTransfer ||
            transfer != 0L || pickerGate.isPending()) return false
        val download = direction == DocumentDirection.DOWNLOAD
        if (download != (uploadUri == null)) return false
        preparingTransfer = true
        transferCancelled.set(false)
        transferStatusView?.text = if (download) "Receiving a private copy…" else "Preparing upload…"
        transferProgressView?.apply { isIndeterminate = true; visibility = View.VISIBLE }
        worker.execute {
            var temp: File? = null
            var id = 0L
            try {
                if (cacheDir.usableSpace < 16L * 1024 * 1024) error("Private staging space")
                val staged = File.createTempFile("transfer-", ".data", cacheDir)
                temp = staged
                var remote = path
                if (uploadUri != null) {
                    if (remote.lastOrNull() == 47.toByte()) {
                        val documentName = contentResolver.query(uploadUri, arrayOf(OpenableColumns.DISPLAY_NAME),
                            null, null, null)?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
                        if (documentName.isNullOrBlank() || documentName == "." || documentName == ".." ||
                            documentName.contains('/') || documentName.contains('\u0000')) error("Invalid document name")
                        remote += documentName.toByteArray(StandardCharsets.UTF_8)
                    }
                    contentResolver.openInputStream(uploadUri)!!.use { input -> staged.outputStream().use { output ->
                        val buffer = ByteArray(64 * 1024)
                        var total = 0L
                        while (true) {
                            if (transferCancelled.get()) error("Cancelled")
                            val n = input.read(buffer)
                            if (n < 0) break
                            total += n
                            if (total > 512L * 1024 * 1024 || cacheDir.usableSpace < 16L * 1024 * 1024) error("Private staging space")
                            output.write(buffer, 0, n)
                        }
                    } }
                }
                if (!alive.get() || transferCancelled.get() || session != handle || remote.size > 4096) error("Refused")
                id = if (download) NativeBridge.startGetFileRaw(session, remote, staged.absolutePath)
                     else NativeBridge.startPutFileRaw(session, staged.absolutePath, remote)
                if (id <= 0L) error("Transfer refused")
                val registered = synchronized(transferRegistration) {
                    if (!alive.get()) false else {
                        transferTemp = staged
                        transfer = id
                        true
                    }
                }
                if (!registered) {
                    retireActiveTransfer(id, staged)
                    return@execute
                }
                if (transferCancelled.get() || session != handle) NativeBridge.cancelTransfer(id)
                ui.post {
                    preparingTransfer = false
                    pollTransfer(id, staged, direction, session, name, TransferMeter())
                }
            } catch (_: Exception) {
                if (id == 0L) temp?.let(::deleteStaging)
                ui.post {
                    preparingTransfer = false
                    if (alive.get() && session == handle) {
                        showTransferResult(if (transferCancelled.get()) "Transfer cancelled" else "Transfer failed")
                    }
                }
            }
        }
        return true
    }

    private fun pollTransfer(id: Long, temp: File, direction: DocumentDirection, session: Long, name: String?, meter: TransferMeter) {
        if (id != transfer || !alive.get()) return
        worker.execute {
            val status = NativeBridge.transferStatus(id)
            // Confirm the private file before offering any provider URI.
            val done = status?.getOrNull(1) ?: 0L
            val checkedFile = direction == DocumentDirection.DOWNLOAD && status?.getOrNull(0) == 1L &&
                temp.isFile && temp.length() == done
            ui.post {
                if (id != transfer || !alive.get()) return@post
                val decision = decideNativeTransfer(status, direction, transferCancelled.get() || session != handle)
                val total = status?.getOrNull(2) ?: 0L
                when (decision) {
                    NativeTransferDecision.POLL -> {
                        val cancelled = transferCancelled.get() || session != handle
                        val reading = meter.sample(done, total, status?.getOrNull(3) ?: -1, cancelled)
                        val directionText = if (direction == DocumentDirection.DOWNLOAD) "Server → Device" else "Device → Server"
                        val phase = when {
                            cancelled -> "Cancellation requested…"
                            reading.verifying -> "Verifying transfer…"
                            else -> transferDetails(reading)
                        }
                        transferStatusView?.text = "$directionText · $phase"
                        transferProgressView?.apply {
                            visibility = View.VISIBLE
                            isIndeterminate = reading.percent == null || cancelled
                            if (!isIndeterminate) progress = reading.percent ?: 0
                        }
                        ui.postDelayed({ pollTransfer(id, temp, direction, session, name, meter) }, 200)
                    }
                    NativeTransferDecision.EXPORT_DOWNLOAD -> {
                        val download = VerifiedDownload(id, session, done, name ?: "download")
                        if (!checkedFile || !verifiedDownloads.offer(download, handle)) {
                            finishTransferUi(id, temp, "Verified private download unavailable")
                        } else {
                            transferProgressView?.visibility = View.GONE
                            transferStatusView?.text = "Verified download ready to save"
                            AlertDialog.Builder(this).setTitle("Save verified download?")
                                .setMessage("$done bytes received. Choose a new document to copy them to.")
                                .setPositiveButton("Save as…") { _, _ -> chooseVerifiedDestination(download) }
                                .setNegativeButton("Discard") { _, _ -> discardVerifiedDownload(id, "Download discarded.") }
                                .setOnCancelListener { discardVerifiedDownload(id, "Download discarded.") }.show()
                        }
                    }
                    NativeTransferDecision.UPLOADED -> finishTransferUi(id, temp, "Uploaded $done bytes")
                    NativeTransferDecision.CANCELLED -> finishTransferUi(id, temp, "Transfer cancelled")
                    NativeTransferDecision.FAILED -> {
                        val code = status?.getOrNull(4) ?: 0L
                        finishTransferUi(id, temp, if (code > 0) "Transfer failed (server code $code)" else "Transfer failed")
                    }
                    NativeTransferDecision.UNAVAILABLE -> {
                        // An unavailable status is not proof the native worker
                        // released its path; don't remove files it might own.
                        finishTransferUi(id, temp, "Transfer unavailable; private staging may remain", false)
                    }
                }
            }
        }
    }

    private fun copyVerifiedDocument(download: VerifiedDownload, temp: File, uri: Uri) {
        worker.execute {
            val result = copyVerifiedBytes(download.bytes,
                permitted = {
                    alive.get() && download.owner == handle && download.transfer == transfer &&
                        !transferCancelled.get()
                },
                openPrivate = {
                    if (!temp.isFile || temp.length() != download.bytes) error("Private file unavailable")
                    temp.inputStream()
                },
                openProvider = { contentResolver.openOutputStream(uri, "wt") ?: error("Document unavailable") },
            )
            val report = when (result) {
                DocumentCopyResult.COPIED -> "Copied ${download.bytes} verified bytes to the chosen document"
                DocumentCopyResult.NOT_OPENED -> "No file data copied. An empty document may remain."
                DocumentCopyResult.PROVIDER_UNCERTAIN -> "Copy not confirmed. An empty or incomplete document may remain."
            }
            ui.post { finishTransferUi(download.transfer, temp, report) }
        }
    }

    private fun transferDetails(reading: TransferReading): String {
        fun short(bytes: Long) = android.text.format.Formatter.formatShortFileSize(this, bytes)
        val progress = reading.total?.let { "%s / %s (%d%%)".format(short(reading.bytes), short(it), reading.percent) }
            ?: short(reading.bytes)
        val rate = reading.bytesPerSecond?.let { " · " + short(it) + "/s" } ?: ""
        val eta = reading.etaSeconds?.let {
            if (it >= 360_000) " · > 100 h left"
            else " · ≈ %d:%02d:%02d left".format(it / 3600, it / 60 % 60, it % 60)
        } ?: ""
        return progress + rate + eta
    }

    private fun cancelFileTransfer() {
        transferCancelled.set(true)
        val id = transfer
        if (id == 0L || discardVerifiedDownload(id, "Download discarded.")) return
        NativeBridge.cancelTransfer(id)
    }

    private fun discardVerifiedDownload(id: Long, message: String): Boolean {
        val temp = transferTemp ?: return false
        if (verifiedDownloads.discard(id) == null) return false
        finishTransferUi(id, temp, message)
        return true
    }

    private fun showTransferResult(result: String) {
        diagnostic = result
        transferProgressView?.visibility = View.GONE
        transferStatusView?.text = result
        message(result)
    }

    private fun finishTransferUi(id: Long, temp: File, result: String, knownDone: Boolean = true) {
        if (id != transfer || !alive.get()) return
        transfer = 0L
        transferTemp = null
        verifiedDownloads.complete(id)
        showTransferResult(result)
        if (knownDone) worker.execute { NativeBridge.finishTransfer(id); deleteStaging(temp) }
    }

    private fun retireActiveTransfer(id: Long, temp: File) {
        NativeBridge.cancelTransfer(id)
        repeat(150) {
            val state = NativeBridge.transferStatus(id)?.getOrNull(0) ?: return
            if (state != 0L) { NativeBridge.finishTransfer(id); deleteStaging(temp); return }
            Thread.sleep(100)
        }
        // Native may still own the path. Do not remove it on an elapsed wait.
    }

    private fun deleteStaging(temp: File) {
        temp.delete()
        File(temp.absolutePath + ".yrl-part").delete()
    }
    private fun showSecurity() { panel("Security"); label("Device wrapping key: ${if (store.hardwareBacked()) "hardware-backed Keystore" else "software or unverified Keystore"}"); label("X25519 key is exportable while the session runs. No hardware X25519 claim."); button(if (isDark) "Light theme" else "Dark theme") { isDark = !isDark; getPreferences(0).edit().putBoolean("dark", isDark).apply(); showSecurity() } }
    private fun showAbout() {
        panel(getString(R.string.yrl_about_title))
        body.addView(brandMark(88).apply {
            (layoutParams as LinearLayout.LayoutParams).gravity = Gravity.CENTER_HORIZONTAL
        })
        label(getString(R.string.yrl_app_name) + " (YRL)")
        label(getString(R.string.yrl_about_description))
    }
    private fun showDiagnostics() { panel("Diagnostics"); label(diagnostic); if (handle > 0L) label(NativeBridge.diagnostics(handle)); label("No passwords, keys or peer payloads are logged."); button("Back") { showServers() } }
    private fun hexToBytes(s: String): ByteArray = ByteArray(s.length / 2) { i -> ((s[i * 2].digitToInt(16) shl 4) or s[i * 2 + 1].digitToInt(16)).toByte() }
    override fun onDestroy() {
        val (id, temp) = synchronized(transferRegistration) {
            alive.set(false)
            transfer to transferTemp
        }
        disconnect()
        if (id != 0L && temp != null) worker.execute { retireActiveTransfer(id, temp) }
        worker.shutdown()
        super.onDestroy()
    }
}
