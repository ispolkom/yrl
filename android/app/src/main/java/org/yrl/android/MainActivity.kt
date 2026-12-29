package org.yrl.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.InputFilter
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.KeyEvent
import android.view.inputmethod.InputMethodManager
import android.widget.*
import com.termux.terminal.TerminalEmulator
import com.termux.terminal.TerminalOutput
import com.termux.terminal.TerminalSession
import com.termux.terminal.TerminalSessionClient
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Foreground-only client shell. Work and native calls run off the UI thread. */
class MainActivity : PresentationActivity() {
    private companion object {
        val transferCacheLock = Any()
        var transferCacheChecked = false
    }

    private val worker = Executors.newSingleThreadExecutor()
    private val ui = Handler(Looper.getMainLooper())
    private val alive = AtomicBoolean(true)
    private lateinit var store: SecureStore
    private lateinit var state: JSONObject
    private lateinit var body: LinearLayout
    private lateinit var panelRoot: LinearLayout
    @Volatile private var handle = 0L
    @Volatile private var uploadSession = 0L
    private val terminalOpens = TerminalOpenOwner()
    private val terminalResizes = TerminalResizeOwner()
    private var terminal = 0L
    private var emulator: TerminalEmulator? = null
    private var terminalView: RemoteTerminalView? = null
    private var terminalStatusView: TextView? = null
    private var terminalPolling = false
    private var desiredRows = 24
    private var desiredCols = 80
    private val sessionOwner = SessionOwner()
    private val pickerGate = DocumentPickerGate()
    private val verifiedDownloads = VerifiedDownloadGate()
    private var treeExportRequest: Int? = null
    private val downloadCheckpoint by lazy { DownloadCheckpoint(this) }
    @Volatile private var transferCheckpoint: DownloadCheckpoint.Saved? = null
    private val transferNote by lazy { RemoteTransferNote(this) }
    private var noteScope: String? = null
    private var transferNoteScope: String? = null
    private var lastTransferResult: String? = null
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
    private var diagnostic = ""
    @Volatile private var transfer = 0L
    @Volatile private var transferTemp: File? = null
    private val transferCancelled = AtomicBoolean(false)
    private var transferStatusView: TextView? = null
    private var transferProgressView: ProgressBar? = null
    private val modifiers = OneShotTerminalModifiers()
    private var remoteDir: ByteArray? = null
    private var fileViewGeneration = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        // The system owns the starting window. PresentationActivity restores
        // the saved process-wide UI theme before inflating any controls.
        isDark = AndroidPresentationSession.state(this).dark
        super.onCreate(savedInstanceState)
        // All JNI transfers run in this app process. Before the first transfer
        // of a new process, no writer can own the old cache files.
        worker.execute { recoverTransferCache(); downloadCheckpoint.recover() }
        diagnostic = getString(R.string.main_ready)
        store = SecureStore(this)
        try { state = store.load() } catch (_: Exception) {
            AlertDialog.Builder(this).setTitle(getString(R.string.main_local_state))
                .setMessage(getString(R.string.main_keystore_unavailable))
                .setPositiveButton(getString(R.string.main_close)) { _, _ -> finish() }.show()
            return
        }
        showServers()
    }
    private fun panel(title: String, scrollBody: Boolean = true) {
        fileViewGeneration++
        modifiers.clear()
        terminalView = null
        terminalStatusView = null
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
        val home = Button(this).apply { text = getString(R.string.main_servers); setOnClickListener { showServers() } }
        bar.addView(home); root.addView(bar)
        body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(20, 8, 20, 20) }
        val content = if (scrollBody) ScrollView(this).apply { addView(body) } else body
        root.addView(content, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }
    private fun label(s: String): TextView = TextView(this).apply { text = s; textSize = 15f; setTextColor(captionColor); setPadding(0, 12, 0, 8); body.addView(this) }
    private fun button(s: String, action: () -> Unit): Button =
        Button(this).apply {
            text = s
            setOnClickListener { action() }
            body.addView(this, LinearLayout.LayoutParams(-1, -2))
        }
    private fun field(hint: String, value: String = "", password: Boolean = false): EditText {
        label(hint)
        val e = EditText(this).apply { setSingleLine(true); setTextColor(brandHeadingColor); setText(value); if (password) inputType = 129 }
        body.addView(e); return e
    }
    private fun message(s: String) = Toast.makeText(this, s, Toast.LENGTH_SHORT).show()
    private var favoritesOnly = false
    private var profileSearch = "" // ephemeral, not stored with connection data
    private fun profiles() = state.getJSONArray("profiles")
    private fun profile(i: Int) = profiles().getJSONObject(i)
    private fun save() { store.save(state) }
    private fun favorite(p: JSONObject) = p.opt("favorite") == true

    // Replace only the local profile list. Failure must not leave the displayed
    // order, selection or saved profile metadata changed in memory.
    private fun updateProfiles(updated: JSONArray): Boolean {
        val original = profiles()
        state.put("profiles", updated)
        return try {
            save()
            true
        } catch (_: Exception) {
            state.put("profiles", original)
            message(getString(R.string.main_profile_save_failed))
            false
        }
    }

    private fun profileListWith(index: Int, replacement: JSONObject?): JSONArray {
        val next = JSONArray()
        for (i in 0 until profiles().length()) {
            if (i != index) next.put(profile(i))
            else if (replacement != null) next.put(replacement)
        }
        if (index < 0 && replacement != null) next.put(replacement)
        return next
    }
    private fun profileIds() = (0 until profiles().length()).map { profile(it).optString("ui_id") }

    private fun history(): List<SavedConnectionEvent> {
        val raw = state.optJSONArray("connection_history") ?: return emptyList()
        return (maxOf(0, raw.length() - SavedConnectionHistory.LIMIT) until raw.length()).mapNotNull { i ->
            val item = raw.optJSONObject(i) ?: return@mapNotNull null
            val time = when (val value = item.opt("time")) {
                is Long -> value
                is Int -> value.toLong()
                else -> return@mapNotNull null
            }
            SavedConnectionEvent(item.optString("profile_id"), time).takeIf(SavedConnectionHistory::valid)
        }
    }

    private fun freshProfileId(): String {
        val used = profileIds().toSet() + history().map { it.profileId }
        return generateSequence { java.util.UUID.randomUUID().toString().replace("-", "") }
            .first { it !in used }
    }

    private fun saveHistory(entries: List<SavedConnectionEvent>, nextProfiles: JSONArray = profiles()): Boolean {
        val originalProfiles = profiles()
        val originalHistory = state.opt("connection_history")
        val encoded = JSONArray()
        entries.forEach { encoded.put(JSONObject().put("profile_id", it.profileId).put("time", it.timestampMillis)) }
        state.put("profiles", nextProfiles)
        state.put("connection_history", encoded)
        return try {
            save()
            true
        } catch (_: Exception) {
            state.put("profiles", originalProfiles)
            if (originalHistory == null) state.remove("connection_history") else state.put("connection_history", originalHistory)
            message(getString(R.string.main_history_save_failed))
            false
        }
    }

    // Only the existing locally accepted success result calls this method.
    // A failure to retain optional metadata must not change the live session.
    private fun recordAcceptedConnection(index: Int) {
        try {
            val current = profile(index)
            val id = SavedConnectionHistory.retainedId(profileIds(), index, true) ?: freshProfileId()
            val timestamp = System.currentTimeMillis()
            val event = SavedConnectionEvent(id, timestamp)
            if (!SavedConnectionHistory.valid(event)) {
                message(getString(R.string.main_history_save_failed))
                return
            }
            val updated = JSONObject(current.toString()).put("ui_id", id)
            saveHistory(SavedConnectionHistory.append(history(), event), profileListWith(index, updated))
        } catch (_: Exception) {
            message(getString(R.string.main_history_save_failed))
        }
    }

    private fun showHistory() {
        panel(getString(R.string.main_history))
        label(getString(R.string.main_history_privacy))
        val entries = history()
        if (entries.isEmpty()) label(getString(R.string.main_history_empty))
        val ids = profileIds()
        val format = java.text.DateFormat.getDateTimeInstance(
            java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT, resources.configuration.locales[0]
        )
        for (event in entries.asReversed()) {
            val name = SavedConnectionHistory.resolve(ids, event.profileId)?.let { profile(it).getString("name") }
                ?: getString(R.string.main_history_unknown)
            label(getString(R.string.main_history_row, name, format.format(java.util.Date(event.timestampMillis))))
        }
        if (entries.isNotEmpty()) button(getString(R.string.main_history_clear)) {
            AlertDialog.Builder(this).setMessage(getString(R.string.main_history_confirm_clear))
                .setNegativeButton(getString(R.string.main_cancel), null)
                .setPositiveButton(getString(R.string.main_history_clear)) { _, _ ->
                    if (saveHistory(emptyList())) showHistory()
                }.show()
        }
    }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }
    private fun validPin(s: String) = s.length == 64 && s.all { it in "0123456789abcdefABCDEF" }
    private fun port(s: String, optional: Boolean) = s.toIntOrNull()?.takeIf { it in (if (optional) 0 else 1)..65535 }

    private fun showServers() {
        panel(getString(R.string.main_servers))
        if (sessionOwner.active != null) button(getString(R.string.main_active_session)) { showSession() }
        if (sessionOwner.connecting) label(getString(R.string.main_signing_in))
        if (!NativeBridge.available) {
            label(getString(R.string.main_native_component_unavailable))
        } else if (state.optString("identity").isEmpty()) {
            label(getString(R.string.main_no_identity))
            button(getString(R.string.main_generate_identity)) {
                val secret = NativeBridge.generateIdentity()
                try { state.put("identity", hex(secret)); save(); showServers() } finally { secret.fill(0) }
            }
        } else {
            val secret = hexToBytes(state.getString("identity"))
            val pub = try { NativeBridge.publicKey(secret)?.let { hex(it) } ?: getString(R.string.main_public_key_unavailable) } finally { secret.fill(0) }
            label(getString(R.string.main_device_key, pub))
        }
        button(getString(if (favoritesOnly) R.string.main_all_servers else R.string.main_favorite_servers)) {
            favoritesOnly = !favoritesOnly
            showServers()
        }
        val search = EditText(this).apply {
            setSingleLine(true)
            setTextColor(brandHeadingColor)
            setHintTextColor(captionColor)
            hint = getString(R.string.main_profile_search)
            filters = arrayOf(InputFilter.LengthFilter(128))
            setText(profileSearch)
        }
        body.addView(search, LinearLayout.LayoutParams(-1, -2))
        val results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        body.addView(results, LinearLayout.LayoutParams(-1, -2))
        fun renderProfileResults() {
            results.removeAllViews()
            val snapshot = (0 until profiles().length()).map(::profile)
            val visible = SavedServerPresentation.indices(snapshot.map(::favorite), favoritesOnly,
                snapshot.map { it.getString("name") }, profileSearch)
            if (visible.isEmpty()) results.addView(TextView(this).apply {
                setTextColor(captionColor)
                setPadding(0, dp(12), 0, dp(8))
                accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
                setText(if (profileSearch.isNotBlank()) R.string.main_profile_search_empty
                    else if (favoritesOnly) R.string.main_no_favorites else R.string.main_no_saved_servers)
            })
            for (i in visible) {
                val p = snapshot[i]
                results.addView(Button(this).apply {
                    text = getString(if (favorite(p)) R.string.main_favorite_profile_row else R.string.main_profile_row,
                        p.getString("name"), p.getString("host"))
                    setOnClickListener { if (i < profiles().length() && profile(i) === p) showProfile(i) }
                }, LinearLayout.LayoutParams(-1, -2))
            }
        }
        renderProfileResults()
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                profileSearch = s?.toString().orEmpty()
                renderProfileResults()
            }
        })
        if (!sessionOwner.busy) button(getString(R.string.main_add_server)) { showEdit(-1) }
        button(getString(R.string.main_history)) { showHistory() }
        button(getString(R.string.local_files_entry)) { startActivity(Intent(this, LocalFilePreviewActivity::class.java)) }
        button(getString(R.string.main_desktop_demo)) { startActivity(Intent(this, LocalDesktopPreviewActivity::class.java)) }
        button(getString(R.string.main_digest)) { startActivity(Intent(this, LocalDigestComparisonActivity::class.java)) }
        button(getString(R.string.main_appearance_settings)) { showAppearanceSettings() }
        button(getString(R.string.main_security_settings)) { showSecurity() }
        button(getString(R.string.main_diagnostics)) { showDiagnostics() }
        button(getString(R.string.yrl_about_title)) { showAbout() }
    }
    private fun showEdit(index: Int) {
        if (sessionOwner.busy) { message(getString(R.string.main_end_current)); return }
        val p = if (index >= 0) profile(index) else JSONObject()
        panel(if (index >= 0) getString(R.string.main_edit_server) else getString(R.string.main_add_server))
        val name = field(getString(R.string.main_name), p.optString("name"))
        val host = field(getString(R.string.main_host), p.optString("host"))
        val tcp = field(getString(R.string.main_tcp), p.optInt("tcp", 0).takeIf { it > 0 }?.toString() ?: "")
        val udp = field(getString(R.string.main_udp), p.optInt("udp", 0).toString())
        val spa = field(getString(R.string.main_spa), p.optInt("spa", 0).toString())
        val gate = field(getString(R.string.main_gate_pin), p.optString("gate"))
        val executor = field(getString(R.string.main_executor_pin), p.optString("executor"))
        label(getString(R.string.main_verified_keys))
        button(getString(R.string.main_save_profile)) {
            if (sessionOwner.busy) { message(getString(R.string.main_end_current)); return@button }
            val h = host.text.toString().trim()
            val t = port(tcp.text.toString(), false); val u = port(udp.text.toString(), true); val s = port(spa.text.toString(), true)
            val g = gate.text.toString().lowercase(); val e = executor.text.toString().lowercase()
            if (name.text.isBlank() || h.isEmpty() || h.length > 253 || h.any { it.isWhitespace() || it == '/' } || t == null || u == null || s == null || !validPin(g) || !validPin(e)) { message(getString(R.string.main_check_settings)); return@button }
            val updated = JSONObject().put("name", name.text.toString()).put("host", h).put("tcp", t).put("udp", u).put("spa", s).put("gate", g).put("executor", e)
            if (index >= 0 && favorite(p)) updated.put("favorite", true)
            val sameRoute = index >= 0 && listOf("host", "tcp", "udp", "spa", "gate", "executor").all { p.opt(it) == updated.opt(it) }
            val id = SavedConnectionHistory.retainedId(profileIds(), index, sameRoute) ?: freshProfileId()
            updated.put("ui_id", id)
            if (updateProfiles(profileListWith(index, updated))) {
                favoritesOnly = false
                showServers()
            }
        }
    }
    private fun showProfile(index: Int) {
        val p = profile(index); panel(p.getString("name"))
        label("${p.getString("host")}:${p.getInt("tcp")}")
        label(getString(R.string.main_gate_display, p.getString("gate")))
        label(getString(R.string.main_executor_display, p.getString("executor")))
        when {
            sessionOwner.active?.index == index -> button(getString(R.string.main_active_session)) { showSession() }
            sessionOwner.connecting -> label(getString(R.string.main_signing_in))
            sessionOwner.active != null -> label(getString(R.string.main_disconnect_first))
            !NativeBridge.available -> label(getString(R.string.main_native_component_unavailable))
            state.optString("identity").isEmpty() -> label(getString(R.string.main_enroll_first))
            else -> button(getString(R.string.main_connect)) { showConnect(index) }
        }
        // Keep indices and displayed identity stable until the attempt/session ends.
        if (!sessionOwner.busy) {
            button(getString(if (favorite(p)) R.string.main_remove_favorite else R.string.main_add_favorite)) {
                if (!sessionOwner.busy) {
                    val updated = JSONObject(profile(index).toString())
                    updated.put("favorite", !favorite(updated))
                    if (updateProfiles(profileListWith(index, updated))) showProfile(index)
                }
            }
            button(getString(R.string.main_edit)) { showEdit(index) }
            button(getString(R.string.main_delete_profile)) {
                AlertDialog.Builder(this).setMessage(getString(R.string.main_confirm_delete)).setNegativeButton(getString(R.string.main_cancel), null).setPositiveButton(getString(R.string.main_delete)) { _, _ ->
                    if (!sessionOwner.busy && updateProfiles(profileListWith(index, null))) showServers()
                }.show()
            }
        }
    }
    private fun showConnect(index: Int) {
        if (!NativeBridge.available) { message(getString(R.string.main_native_component_unavailable)); return }
        if (sessionOwner.busy) { message(getString(R.string.main_end_current)); return }
        if (state.optString("identity").isEmpty()) { message(getString(R.string.main_enroll_first)); return }
        panel(getString(R.string.main_connect_title, profile(index).getString("name")))
        val account = field(getString(R.string.main_account))
        val password = field(getString(R.string.main_password), password = true)
        button(getString(R.string.main_authenticate)) {
            if (account.text.isBlank()) { message(getString(R.string.main_enter_account)); return@button }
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
            label(getString(R.string.main_connecting))
            val scope = RemoteTransferNote.scope(p, user)
            worker.execute {
                val result = try { NativeBridge.connect(p.getString("host"), p.getInt("tcp"), p.getInt("udp"), p.getInt("spa"), p.getString("gate"), p.getString("executor"), secret, user, pass, File(filesDir, "profile-highwater").absolutePath) } catch (_: Exception) { -1L } finally { secret.fill(0); pass.fill(0) }
                val supportsUpload = result > 0L && runCatching { NativeBridge.createSupport(result) }.getOrDefault(false)
                val previous = if (result > 0L) transferNote.read(scope) else null
                val previousDirectory = if (result > 0L) transferNote.directory(scope) else null
                ui.post {
                    if (!alive.get() || !sessionOwner.complete(attempt, result > 0L)) {
                        if (result > 0L) Thread({ NativeBridge.disconnect(result) }, "yrl-late-disconnect").start()
                        return@post
                    }
                    if (result <= 0L) {
                        diagnostic = when (result) {
                            -2L -> getString(R.string.main_connect_check_failed)
                            -3L -> getString(R.string.main_auth_refused)
                            -4L -> getString(R.string.main_session_limit)
                            else -> getString(R.string.main_connection_invalid)
                        }
                        message(diagnostic)
                        showConnect(index)
                    } else {
                        handle = result
                        uploadSession = if (supportsUpload) result else 0L
                        remoteDir = previousDirectory
                        noteScope = scope
                        lastTransferResult = previous?.let { getString(it.message) }
                        diagnostic = getString(R.string.main_connected)
                        recordAcceptedConnection(index)
                        showSession()
                    }
                }
            }
        }
    }
    private fun showSession() {
        panel(getString(R.string.main_active_session))
        if (handle == 0L) { label(getString(R.string.main_no_session)); return }
        val server = sessionOwner.active ?: return
        label(server.name)
        label(server.endpoint())
        showTransportStatus(handle)
        button(getString(R.string.main_terminal)) { showTerminal() }
        button(getString(R.string.desktop_view_title)) { showDesktopStatus() }
        button(getString(R.string.main_transfer_files)) { showFiles() }
        button(getString(R.string.main_disconnect)) { disconnect(); showServers() }
    }
    private fun showDesktopStatus() {
        val session = handle
        val server = sessionOwner.active
        if (session == 0L || server == null) { showSession(); return }
        panel(getString(R.string.desktop_view_title))
        label(server.name)
        showTransportStatus(session)
        label(getString(R.string.desktop_view_unavailable))
        label(getString(R.string.desktop_view_no_metrics))
        button(getString(R.string.desktop_view_close)) { showSession() }
    }

    private fun disconnect() {
        sessionOwner.clear()
        pickerGate.clear()
        remoteDir = null
        noteScope = null
        lastTransferResult = null
        cancelFileTransfer()
        val t = clearTerminal()
        val h = handle; handle = 0; uploadSession = 0
        worker.execute { if (t != 0L) NativeBridge.terminalClose(t); if (h != 0L) NativeBridge.disconnect(h) }
    }
    private fun showTerminal() {
        if (handle == 0L) { showSession(); return }
        // The IME shrinks this viewport; outer-page scrolling must not hide terminal output.
        val server = sessionOwner.active ?: return
        panel(getString(R.string.main_terminal_title, server.name), scrollBody = false)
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
            val t = terminal
            if (rows != desiredRows || cols != desiredCols) {
                if (t != 0L) submitTerminalResize(t, rows, cols)
                else applyTerminalSize(rows, cols)
            }
        }, {
            input.requestFocus()
            (getSystemService(INPUT_METHOD_SERVICE) as InputMethodManager).showSoftInput(input, InputMethodManager.SHOW_IMPLICIT)
        })
        screen.contentDescription = getString(R.string.main_terminal_a11y)
        terminalView = screen
        emulator?.let { screen.attach(it) }
        input = RemoteInputEditText(this, { sendTerminalText(it) }, { sendTerminalKey(it) }, { modifiers.clear() }).apply {
            setTextColor(brandHeadingColor)
            setHintTextColor(captionColor)
            hint = getString(R.string.main_terminal_input_hint)
        }
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for ((title, flag) in listOf("CTRL" to 1, "ALT" to 2)) {
            row.addView(Button(this).apply { text = title; textSize = 10f; setOnClickListener { val enabled = if (flag == 1) modifiers.toggleCtrl() else modifiers.toggleAlt(); message(getString(if (enabled) R.string.main_modifier_on else R.string.main_modifier_off, title)) } }, LinearLayout.LayoutParams((resources.displayMetrics.density * 55).toInt(), -2))
        }
        row.addView(Button(this).apply {
            text = getString(R.string.main_enter)
            setOnClickListener { sendTerminal(byteArrayOf(13)) }
        })
        for ((title, code) in listOf("^C" to "\u0003", "^D" to "\u0004", "^Z" to "\u001a", "ESC" to "\u001b", "TAB" to "\t", "↑" to "\u001b[A", "↓" to "\u001b[B", "←" to "\u001b[D", "→" to "\u001b[C")) {
            val b = Button(this).apply { text = title; textSize = 10f; setOnClickListener { sendTerminal(code.toByteArray()) } }
            row.addView(b, LinearLayout.LayoutParams((resources.displayMetrics.density * 55).toInt(), -2))
        }
        for ((title, action) in listOf<Pair<String, () -> Unit>>(
            getString(R.string.main_pty_size) to { showTerminalSize() },
            getString(R.string.main_close_terminal) to { closeTerminal(); showSession() },
        )) row.addView(Button(this).apply { text = title; setOnClickListener { action() } })
        panelRoot.addView(HorizontalScrollView(this).apply { isHorizontalScrollBarEnabled = true; addView(row) }, 1, LinearLayout.LayoutParams(-1, -2))
        terminalStatusView = TextView(this).apply {
            text = getString(R.string.main_queue_contract)
            setTextColor(captionColor)
        }.also { body.addView(it, LinearLayout.LayoutParams(-1, -2)) }
        body.addView(input, LinearLayout.LayoutParams(-1, -2))
        body.addView(screen, LinearLayout.LayoutParams(-1, 0, 1f))
        if (terminal == 0L) requestTerminal()
        else startTerminalPolling(terminal)
    }
    private fun requestTerminal() {
        val attempt = terminalOpens.begin(handle, desiredRows, desiredCols)
        if (attempt == null) {
            if (terminalOpens.cancelling) message(getString(R.string.main_terminal_closing))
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
                if (t <= 0L) message(getString(R.string.main_terminal_refused))
                else {
                    terminal = t
                    // The opening request is historical; retain the latest local viewport.
                    val viewport = viewportAfterOpen(TerminalGeometry(attempt.rows, attempt.cols), TerminalGeometry(desiredRows, desiredCols))
                    applyTerminalSize(viewport.rows, viewport.cols)
                    if (viewport != TerminalGeometry(attempt.rows, attempt.cols)) {
                        terminalStatusView?.text = getString(R.string.main_viewport_changed)
                    } else {
                        terminalStatusView?.text = getString(R.string.main_terminal_opened)
                    }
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
        if (t == 0L) { message(getString(R.string.main_terminal_closed)); return }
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
        val rows = numberField(getString(R.string.main_pty_rows), desiredRows)
        val cols = numberField(getString(R.string.main_pty_columns), desiredCols)
        val dialog = AlertDialog.Builder(this).setTitle(getString(R.string.main_pty_size)).setView(form)
            .setNegativeButton(getString(R.string.main_cancel), null).setPositiveButton(getString(R.string.main_apply), null).create()
        dialog.setOnShowListener {
            dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener {
                val r = rows.text.toString().toIntOrNull()?.takeIf { it in 2..500 }
                val c = cols.text.toString().toIntOrNull()?.takeIf { it in 2..500 }
                if (r == null) rows.error = getString(R.string.main_rows_error)
                if (c == null) cols.error = getString(R.string.main_cols_error)
                if (r == null || c == null) return@setOnClickListener
                if (terminal == t) {
                    submitTerminalResize(t, r, c)
                }
                dialog.dismiss()
            }
        }
        dialog.show()
    }

    private fun sendTerminalText(value: String) {
        if (value.isEmpty()) { modifiers.clear(); return }
        val data = try {
            modifiers.encode(value)
        } catch (error: IllegalArgumentException) {
            terminalIssue(getString(when (error.message) {
                "Input exceeds 32 KiB" -> R.string.main_input_limit
                "Invalid Unicode input" -> R.string.main_input_unicode
                else -> R.string.main_input_invalid
            }))
            return
        }
        sendTerminal(data)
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
    private fun terminalIssue(text: String) {
        diagnostic = text
        terminalStatusView?.text = text
        message(text)
    }
    private fun applyTerminalSize(rows: Int, cols: Int) {
        desiredRows = rows; desiredCols = cols
        emulator?.let { if (it.mRows != rows || it.mColumns != cols) it.resize(cols, rows) }
        terminalView?.invalidate()
    }
    private fun submitTerminalResize(t: Long, rows: Int, cols: Int) {
        if (terminal != t) return
        val attempt = terminalResizes.begin(t, TerminalGeometry(rows, cols)) ?: return
        // The viewport is local UI state. An earlier queue result cannot set it.
        applyTerminalSize(attempt.geometry.rows, attempt.geometry.cols)
        terminalStatusView?.text = getString(R.string.main_resize_pending)
        worker.execute {
            val result = try { NativeBridge.terminalResize(t, rows, cols) } catch (_: Exception) { -1 }
            ui.post {
                if (!alive.get()) return@post
                when (terminalResizes.finish(attempt, terminal, result)) {
                    TerminalFeedback.QUEUED_LOCALLY -> {
                        terminalStatusView?.text = getString(R.string.main_resize_queued)
                    }
                    TerminalFeedback.UNCONFIRMED -> terminalIssue(getString(R.string.main_resize_unconfirmed))
                    TerminalFeedback.STALE -> Unit
                }
            }
        }
    }
    private fun sendTerminal(data: ByteArray) {
        modifiers.clear()
        val t = terminal
        if (t == 0L) { terminalIssue(getString(R.string.main_input_closed)); return }
        if (data.size > TerminalTextEncoding.MAX_BYTES) { terminalIssue(getString(R.string.main_input_limit)); return }
        if (data.isEmpty()) return
        worker.execute {
            val result = try { NativeBridge.terminalWrite(t, data) } catch (_: Exception) { -1 }
            ui.post {
                if (!alive.get()) return@post
                when (terminalFeedback(terminal, t, result)) {
                    TerminalFeedback.QUEUED_LOCALLY -> Unit
                    TerminalFeedback.UNCONFIRMED -> terminalIssue(getString(R.string.main_input_review))
                    TerminalFeedback.STALE -> {
                        if (result != 0) message(getString(R.string.main_input_unconfirmed))
                        Unit
                    }
                }
            }
        }
    }
    private fun startTerminalPolling(t: Long) { if (!terminalPolling) { terminalPolling = true; pollTerminal(t) } }
    private fun pollTerminal(t: Long) {
        if (!alive.get() || t != terminal) return
        worker.execute {
            val chunk = NativeBridge.terminalRead(t)
            ui.post {
                if (t == terminal && alive.get()) {
                    if (chunk != null && chunk.isEmpty()) { diagnostic = getString(R.string.main_terminal_ended); closeTerminal(); message(diagnostic) }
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
        terminalResizes.clear()
        val previous = terminal
        terminal = 0L
        terminalPolling = false
        terminalView = null
        terminalStatusView = null
        emulator = null
        modifiers.clear()
        return previous
    }
    private fun closeTerminal() {
        val previous = clearTerminal()
        if (previous != 0L) retireTerminal(previous)
    }
    private fun showFiles() {
        panel(getString(R.string.main_remote_files))
        sessionOwner.active?.let { label("${it.name} · ${it.endpoint()}") }
        if (handle == 0L) { label(getString(R.string.main_connect_first)); return }
        var sendButton: Button? = null
        var treeUploadButton: Button? = null
        showTransportStatus(handle) { state ->
            sendButton?.isEnabled = state == 2
            treeUploadButton?.isEnabled = state == 2
        }
        val dir = remoteDir
        if (dir == null) {
            label(getString(R.string.main_opening_home))
            val session = handle
            worker.execute {
                val home = NativeBridge.fsReal(session, ".".toByteArray())
                ui.post { if (alive.get() && session == handle && home != null) { remoteDir = home; showFiles() } else if (alive.get()) message(getString(R.string.main_home_unavailable)) }
            }
            return
        }
        val path = String(dir, StandardCharsets.UTF_8)
        val pathDisplay = remoteFileLabel(dir)
        label(getString(R.string.main_dir_display, pathDisplay))
        val goTo = field(getString(R.string.main_directory_prompt), if (pathDisplay == path) path else "")
        button(getString(R.string.main_open_dir)) {
            val requested = goTo.text.toString()
            if (requested.isNotEmpty() && requested.toByteArray(StandardCharsets.UTF_8).size <= 4096) navigateRemote(requested.toByteArray(StandardCharsets.UTF_8))
            else message(getString(R.string.main_invalid_path))
        }
        button(getString(R.string.main_parent)) {
            val parent = if (dir.contentEquals(byteArrayOf(47))) dir else dir.dropLastWhile { it != 47.toByte() }.dropLast(1).toByteArray().let { if (it.isEmpty()) byteArrayOf(47) else it }
            navigateRemote(parent)
        }
        button(getString(R.string.main_refresh)) { showFiles() }
        button(getString(R.string.main_new_dir)) { askName(getString(R.string.main_directory_name)) { name -> mutateRemote { NativeBridge.fsMkdir(handle, joinRemote(dir, name.toByteArray(StandardCharsets.UTF_8))) } } }
        if (handle == uploadSession) {
            val defaultUpload = if (path == "/") "/" else "$path/"
            val remote = field(getString(R.string.main_remote_upload_path), defaultUpload)
            sendButton = button(getString(R.string.main_upload_document)) {
                val typed = remote.text.toString()
                val remotePath = if (typed == defaultUpload) dir + (if (dir.lastOrNull() == 47.toByte()) byteArrayOf() else byteArrayOf(47)) else typed.toByteArray(StandardCharsets.UTF_8)
                if (remotePath.isNotEmpty()) chooseDocument(DocumentDirection.UPLOAD, remotePath,
                    Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE))
            }.apply { isEnabled = currentServerUploadBlock() == null }
            treeUploadButton = button(getString(R.string.saf_upload)) {
                val typed = remote.text.toString()
                val remotePath = if (typed == defaultUpload) dir + (if (dir.lastOrNull() == 47.toByte()) byteArrayOf() else byteArrayOf(47))
                else typed.toByteArray(StandardCharsets.UTF_8)
                chooseDocument(DocumentDirection.UPLOAD, remotePath, Intent(this, SafDirectoryActivity::class.java)
                    .putExtra(SafDirectoryActivity.MODE, SafDirectoryActivity.PICK_FILE))
            }.apply { isEnabled = currentServerUploadBlock() == null }
        } else {
            body.addView(Button(this).apply {
                text = getString(R.string.main_upload_document)
                isEnabled = false
                contentDescription = getString(R.string.main_upload_no_replace_unverified)
            }, LinearLayout.LayoutParams(-1, -2))
            label(getString(R.string.main_upload_no_replace_unverified))
        }
        val status = TextView(this).apply {
            text = when {
                verifiedDownloads.waitingForUser() != null -> getString(R.string.main_download_ready)
                transfer != 0L || preparingTransfer -> getString(R.string.main_transfer_running)
                else -> lastTransferResult ?: getString(R.string.main_no_transfer)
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
            contentDescription = getString(R.string.main_transfer_progress)
        }
        body.addView(progress)
        transferProgressView = progress
        button(getString(R.string.main_cancel_transfer)) { cancelFileTransfer() }
        verifiedDownloads.waitingForUser()?.let { ready ->
            button(getString(R.string.main_save_verified)) { chooseVerifiedDestination(ready) }
            button(getString(R.string.saf_export)) { chooseVerifiedTree(ready) }
        }
        if (transfer == 0L && !preparingTransfer) {
            noteScope?.let(downloadCheckpoint::read)?.let { pending ->
                val savedName = pending.remote.drop(pending.remote.indexOfLast { it == 47.toByte() } + 1).toByteArray()
                val name = suggestedDocumentName(savedName)
                label(getString(R.string.resume_download_saved, name, catalogSizeLabel(downloadCheckpoint.partLength(pending))))
                button(getString(R.string.resume_download_continue)) {
                    if (NativeBridge.transportState(handle) != 2 ||
                        !beginTransfer(handle, DocumentDirection.DOWNLOAD, pending.remote, null, name, pending)) {
                        message(getString(R.string.resume_download_unavailable))
                    }
                }
                button(getString(R.string.resume_download_discard)) {
                    AlertDialog.Builder(this).setMessage(R.string.resume_download_discard_question)
                        .setNegativeButton(R.string.main_cancel, null)
                        .setPositiveButton(R.string.resume_download_discard) { _, _ ->
                            if (pending.owner != noteScope || transfer != 0L || preparingTransfer) return@setPositiveButton
                            worker.execute {
                                val removed = downloadCheckpoint.discard(pending)
                                if (removed) transferNote.write(pending.owner, RemoteTransferOutcome.CANCELLED)
                                ui.post {
                                    if (!alive.get() || pending.owner != noteScope) return@post
                                    if (removed) {
                                        lastTransferResult = getString(R.string.main_download_discarded)
                                        showFiles()
                                    } else message(getString(R.string.resume_download_unavailable))
                                }
                            }
                        }.show()
                }
            }
        }
        label(getString(R.string.main_transfer_boundary))
        val generation = fileViewGeneration
        val loading = label(getString(R.string.main_loading_dir))
        worker.execute {
            val listing = NativeBridge.fsList(handle, dir)
            ui.post {
                if (!alive.get() || generation != fileViewGeneration) return@post
                if (listing == "!LIMIT") { loading.text = getString(R.string.main_dir_limit); return@post }
                if (listing == null) { loading.text = getString(R.string.main_dir_unavailable); return@post }
                loading.text = if (listing.isEmpty()) getString(R.string.main_empty_directory) else ""
                for (line in listing.lineSequence().filter { it.isNotBlank() }) {
                    val parts = line.split('\t')
                    if (parts.size != 5) continue
                    val name = try { hexToBytes(parts[1]) } catch (_: Exception) { continue }
                    val rawPath = joinRemote(dir, name)
                    val display = remoteFileLabel(name)
                    val kind = parts[0]
                    val sizeText = if (kind == "f") catalogSizeLabel(LocalFilePreview.remoteSize(kind, parts[2])) else "—"
                    val entry = Button(this).apply {
                        text = "${if (kind == "d") "▣" else "▫"} $display  ·  $sizeText"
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
        val scope = noteScope
        worker.execute {
            val real = NativeBridge.fsReal(session, path)
            if (real != null && scope != null && alive.get() && session == handle)
                transferNote.rememberDirectory(scope, real)
            ui.post { if (alive.get() && session == handle) { if (real == null) message(getString(R.string.main_dir_unavailable)) else { remoteDir = real; showFiles() } } }
        }
    }
    private fun askName(title: String, action: (String) -> Unit) {
        val input = EditText(this)
        AlertDialog.Builder(this).setTitle(title).setView(input).setNegativeButton(getString(R.string.main_cancel), null).setPositiveButton(getString(R.string.main_apply)) { _, _ ->
            val name = input.text.toString()
            if (name.isEmpty() || name == "." || name == ".." || name.contains('/') || name.contains('\u0000') || name.toByteArray(StandardCharsets.UTF_8).size > 255) message(getString(R.string.main_invalid_name)) else action(name)
        }.show()
    }
    private fun mutateRemote(action: () -> Int) {
        worker.execute { val code = action(); ui.post { if (alive.get()) { if (code == 0) showFiles() else message(getString(R.string.main_remote_refused, code)) } } }
    }
    private fun showFileActions(path: ByteArray, name: ByteArray, display: String, kind: String) {
        val shownSession = handle
        val actions = arrayOf(if (kind == "d") getString(R.string.main_open_dir) else getString(R.string.main_download_action), getString(R.string.main_rename_action), getString(R.string.main_delete))
        AlertDialog.Builder(this).setTitle(display).setItems(actions) { _, which ->
            if (shownSession == 0L || shownSession != handle) return@setItems
            when (which) {
                0 -> {
                    if (kind == "d") { navigateRemote(path); return@setItems }
                    if (kind != "f") { message(getString(R.string.main_select_file)); return@setItems }
                    if (path.isEmpty() || path.size > 4096 ||
                        !beginTransfer(shownSession, DocumentDirection.DOWNLOAD, path, null, suggestedDocumentName(name))) {
                        message(getString(R.string.main_cannot_download))
                    }
                }
                1 -> askName(getString(R.string.main_new_name)) { name ->
                    val parent = path.dropLastWhile { it != 47.toByte() }.toByteArray()
                    val destination = parent + name.toByteArray(StandardCharsets.UTF_8)
                    mutateRemote { NativeBridge.fsRename(handle, path, destination) }
                }
                2 -> AlertDialog.Builder(this).setTitle(getString(R.string.main_delete_name, display)).setMessage(getString(R.string.main_dir_empty_warning))
                    .setNegativeButton(getString(R.string.main_cancel), null).setPositiveButton(getString(R.string.main_delete)) { _, _ -> mutateRemote { NativeBridge.fsRemove(handle, path) } }.show()
            }
        }.show()
    }
    private fun showTransportStatus(session: Long, onChange: (Int) -> Unit = {}) {
        val view = label(getString(R.string.main_connecting))
        var lastState: Int? = null
        fun poll() {
            if (!alive.get() || session != handle || !view.isAttachedToWindow) return
            val state = runCatching { NativeBridge.transportState(session) }.getOrDefault(-1)
            if (state != lastState) {
                lastState = state
                view.setText(when (state) {
                    2 -> R.string.main_connected
                    1 -> R.string.main_transport_reconnecting
                    0 -> R.string.main_transport_ended
                    else -> R.string.main_native_component_unavailable
                })
                onChange(state)
            }
            if (state > 0) ui.postDelayed({ poll() }, 500)
        }
        ui.post { poll() }
    }

    private fun currentServerUploadBlock(): UploadBlockReason? =
        assessServerNoReplace(when {
            handle == 0L || handle != uploadSession -> ServerNoReplaceEvidence.NOT_RECEIVED
            runCatching { NativeBridge.transportState(handle) }.getOrDefault(0) != 2 -> ServerNoReplaceEvidence.STALE
            else -> ServerNoReplaceEvidence.AUTHENTICATED_CREATE_V1
        })

    @Suppress("DEPRECATION")
    private fun chooseDocument(direction: DocumentDirection, path: ByteArray, intent: Intent) {
        if (direction == DocumentDirection.UPLOAD && currentServerUploadBlock() != null) {
            message(getString(R.string.main_upload_no_replace_unverified))
            return
        }
        if (direction != DocumentDirection.UPLOAD || preparingTransfer || transfer != 0L) {
            message(getString(R.string.main_finish_first))
            return
        }
        val request = nextDocumentRequestCode()
        if (request == null || path.isEmpty() || path.size > 4096 ||
            !pickerGate.begin(PendingDocument(request, handle, direction, path))) {
            message(getString(R.string.main_picker_busy)); return
        }
        try { startActivityForResult(intent, request) }
        catch (_: android.content.ActivityNotFoundException) {
            pickerGate.take(request, handle)
            message(getString(R.string.main_picker_missing))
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
            discardVerifiedDownload(transfer, getString(R.string.main_save_picker_missing))
        } catch (_: SecurityException) {
            discardVerifiedDownload(transfer, getString(R.string.main_save_picker_refused))
        }
    }

    @Suppress("DEPRECATION")
    private fun chooseVerifiedTree(download: VerifiedDownload) {
        val request = nextDocumentRequestCode() ?: return
        if (!alive.get() || isFinishing || transfer != download.transfer ||
            !verifiedDownloads.beginPicker(transfer, handle, request)) return
        treeExportRequest = request
        try {
            startActivityForResult(Intent(this, SafDirectoryActivity::class.java)
                .putExtra(SafDirectoryActivity.MODE, SafDirectoryActivity.PICK_FOLDER), request)
        } catch (_: Exception) {
            treeExportRequest = null
            verifiedDownloads.cancelPicker(request)
            message(getString(R.string.main_picker_missing))
        }
    }

    @Deprecated("Activity result callback retained for API 27")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (!alive.get()) return
        val uri = data?.data?.takeIf { it.scheme == "content" }
        if (requestCode == treeExportRequest) {
            treeExportRequest = null
            if (!verifiedDownloads.matchesPicker(requestCode)) return
            val bookmark = SafBookmark(this)
            val tree = bookmark.tree()
            val temp = transferTemp
            if (resultCode != RESULT_OK || uri == null || tree == null || temp == null ||
                !bookmark.includes(uri) || !bookmark.writable(tree) || transferCancelled.get()) {
                verifiedDownloads.cancelPicker(requestCode)
                return
            }
            val download = verifiedDownloads.admitExport(requestCode, handle, transfer) ?: return
            transferStatusView?.text = getString(R.string.main_copy_verified)
            exportToTree(download, temp, tree, uri)
            return
        }
        if (verifiedDownloads.matchesPicker(requestCode)) {
            val id = transfer
            if (resultCode != RESULT_OK || uri == null || transferCancelled.get()) {
                discardVerifiedDownload(id, getString(R.string.main_discard_no_data))
                return
            }
            val temp = transferTemp
            val download = if (temp == null) null else verifiedDownloads.admitExport(requestCode, handle, id)
            if (temp != null && download != null) {
                transferStatusView?.text = getString(R.string.main_copy_verified)
                copyVerifiedDocument(download, temp, uri)
            } else {
                discardVerifiedDownload(id, getString(R.string.main_download_no_data))
            }
            return
        }
        val chosen = pickerGate.take(requestCode, handle) ?: return
        if (resultCode != RESULT_OK || uri == null) return
        if (chosen.direction == DocumentDirection.UPLOAD && currentServerUploadBlock() != null) {
            message(getString(R.string.main_upload_no_replace_unverified))
            return
        }
        if (!beginTransfer(chosen.session, chosen.direction, chosen.remote, uri, null)) {
            message(getString(R.string.main_finish_first))
        }
    }

    private fun beginTransfer(session: Long, direction: DocumentDirection, path: ByteArray,
                              uploadUri: Uri?, name: String?, resume: DownloadCheckpoint.Saved? = null): Boolean {
        if (direction == DocumentDirection.UPLOAD && currentServerUploadBlock() != null) return false
        if (!alive.get() || session == 0L || session != handle || preparingTransfer ||
            transfer != 0L || pickerGate.isPending()) return false
        val download = direction == DocumentDirection.DOWNLOAD
        if (download != (uploadUri == null)) return false
        preparingTransfer = true
        val scope = noteScope
        transferNoteScope = scope
        lastTransferResult = null
        transferCancelled.set(false)
        transferStatusView?.text = if (download) getString(R.string.main_receiving_private) else getString(R.string.main_preparing_upload)
        transferProgressView?.apply { isIndeterminate = true; visibility = View.VISIBLE }
        worker.execute {
            var temp: File? = null
            var checkpoint: DownloadCheckpoint.Saved? = null
            var id = 0L
            try {
                scope?.let {
                    transferNote.write(it, if (download) RemoteTransferOutcome.PENDING else RemoteTransferOutcome.UNCERTAIN)
                }
                if (cacheDir.usableSpace < 16L * 1024 * 1024) error("Private staging space")
                if (download && scope != null) checkpoint = downloadCheckpoint.acquire(scope, path, resume)
                if (resume != null && checkpoint == null) error("Resume unavailable")
                val staged = checkpoint?.let {
                    downloadCheckpoint.prepare(it)
                    downloadCheckpoint.stage(it)
                } ?: File.createTempFile("transfer-", ".data", cacheDir)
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
                            if (n == 0) error("No document read progress")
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
                        transferCheckpoint = checkpoint
                        transfer = id
                        true
                    }
                }
                if (!registered) {
                    retireActiveTransfer(id, staged, checkpoint)
                    return@execute
                }
                if (transferCancelled.get() || session != handle) NativeBridge.cancelTransfer(id)
                ui.post {
                    preparingTransfer = false
                    pollTransfer(id, staged, direction, session, name, TransferMeter())
                }
            } catch (_: Exception) {
                if (id <= 0L) {
                    if (checkpoint != null) downloadCheckpoint.release(checkpoint, keep = !transferCancelled.get())
                    else temp?.let(::deleteStaging)
                }
                val outcome = if (transferCancelled.get()) RemoteTransferOutcome.CANCELLED else RemoteTransferOutcome.FAILED
                scope?.let { transferNote.write(it, outcome) }
                ui.post {
                    preparingTransfer = false
                    if (alive.get() && session == handle) {
                        showTransferResult(if (transferCancelled.get()) getString(R.string.main_transfer_cancelled) else getString(R.string.main_transfer_failed))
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
            val digest = if (direction == DocumentDirection.DOWNLOAD &&
                decideNativeTransfer(status, direction, false) == NativeTransferDecision.EXPORT_DOWNLOAD) {
                documentDigest(done, { alive.get() && !transferCancelled.get() && session == handle }) {
                    temp.inputStream()
                }
            } else null
            ui.post {
                if (id != transfer || !alive.get()) return@post
                val decision = decideNativeTransfer(status, direction, transferCancelled.get() || session != handle)
                val total = status?.getOrNull(2) ?: 0L
                when (decision) {
                    NativeTransferDecision.POLL -> {
                        val cancelled = transferCancelled.get() || session != handle
                        val reading = meter.sample(done, total, status?.getOrNull(3) ?: -1, cancelled)
                        val directionText = if (direction == DocumentDirection.DOWNLOAD) getString(R.string.main_server_to_device) else getString(R.string.main_device_to_server)
                        val phase = when {
                            cancelled -> getString(R.string.main_cancel_requested)
                            reading.verifying -> getString(R.string.main_verifying_transfer)
                            else -> transferDetails(reading)
                        }
                        val detail = "$directionText · $phase"
                        transferStatusView?.let { status ->
                            if (!status.text.contentEquals(detail)) status.text = detail
                        }
                        transferProgressView?.apply {
                            if (visibility != View.VISIBLE) visibility = View.VISIBLE
                            val percent = reading.percent?.takeUnless { cancelled }
                            val indeterminate = percent == null
                            if (isIndeterminate != indeterminate) isIndeterminate = indeterminate
                            if (percent != null && progress != percent) progress = percent
                        }
                        ui.postDelayed({ pollTransfer(id, temp, direction, session, name, meter) }, 200)
                    }
                    NativeTransferDecision.EXPORT_DOWNLOAD -> {
                        val download = digest?.let { VerifiedDownload(id, session, done, name ?: getString(R.string.main_default_download_name), it) }
                        if (download == null || !verifiedDownloads.offer(download, handle)) {
                            finishTransferUi(id, temp, getString(R.string.main_verified_unavailable))
                        } else {
                            transferProgressView?.visibility = View.GONE
                            transferStatusView?.text = getString(R.string.main_download_ready)
                            AlertDialog.Builder(this).setTitle(getString(R.string.main_save_download))
                                .setMessage(getString(R.string.main_received_bytes, done))
                                .setPositiveButton(getString(R.string.main_save_as)) { _, _ -> chooseVerifiedDestination(download) }
                                .setNeutralButton(R.string.saf_export) { _, _ -> chooseVerifiedTree(download) }
                                .setNegativeButton(getString(R.string.main_discard)) { _, _ -> discardVerifiedDownload(id, getString(R.string.main_download_discarded)) }
                                .setOnCancelListener { discardVerifiedDownload(id, getString(R.string.main_download_discarded)) }.show()
                        }
                    }
                    NativeTransferDecision.UPLOAD_CONFLICT -> finishTransferUi(id, temp, getString(R.string.main_upload_conflict), RemoteTransferOutcome.CONFLICT)
                    NativeTransferDecision.UPLOADED -> finishTransferUi(id, temp, getString(R.string.main_uploaded_bytes, done), RemoteTransferOutcome.UPLOADED)
                    NativeTransferDecision.CANCELLED -> finishTransferUi(id, temp, getString(R.string.main_transfer_cancelled), RemoteTransferOutcome.CANCELLED)
                    NativeTransferDecision.UPLOAD_UNCERTAIN -> finishTransferUi(id, temp, getString(R.string.main_upload_outcome_uncertain))
                    NativeTransferDecision.FAILED -> {
                        val code = status?.getOrNull(4) ?: 0L
                        finishTransferUi(id, temp, if (code > 0) getString(R.string.main_transfer_server_failed, code) else getString(R.string.main_transfer_failed), RemoteTransferOutcome.FAILED)
                    }
                    NativeTransferDecision.UNAVAILABLE -> {
                        // An unavailable status is not proof the native worker
                        // released its path; don't remove files it might own.
                        val messageId = if (direction == DocumentDirection.UPLOAD) R.string.main_upload_status_unavailable else R.string.main_transfer_unavailable
                        finishTransferUi(id, temp, getString(messageId), knownDone = false)
                    }
                }
            }
        }
    }

    private fun copyVerifiedDocument(download: VerifiedDownload, temp: File, uri: Uri) {
        worker.execute {
            val result = copyVerifiedBytes(download.bytes, download.digest,
                permitted = {
                    alive.get() && download.owner == handle && download.transfer == transfer &&
                        !transferCancelled.get()
                },
                openPrivate = {
                    if (!temp.isFile || temp.length() != download.bytes) error("Private file unavailable")
                    temp.inputStream()
                },
                openProvider = {
                    val fd = contentResolver.openFileDescriptor(uri, "rw") ?: error("Document unavailable")
                    android.os.ParcelFileDescriptor.AutoCloseOutputStream(fd)
                },
                sizeOf = { (it as java.io.FileOutputStream).channel.size() },
                readProvider = { contentResolver.openInputStream(uri) ?: error("Readback unavailable") },
            )
            val report = when (result) {
                DocumentCopyResult.COPIED -> getString(R.string.main_verified_copied, download.bytes)
                DocumentCopyResult.CONFLICT -> getString(R.string.main_copy_conflict)
                DocumentCopyResult.NOT_OPENED -> getString(R.string.main_copy_not_opened)
                DocumentCopyResult.PROVIDER_UNCERTAIN -> getString(R.string.main_copy_uncertain)
            }
            ui.post { finishTransferUi(download.transfer, temp, report, exportOutcome(result)) }
        }
    }

    private fun exportToTree(download: VerifiedDownload, temp: File, tree: Uri, folder: Uri) {
        worker.execute {
            val permitted = {
                alive.get() && download.owner == handle && download.transfer == transfer && !transferCancelled.get()
            }
            val name = safeWorkspaceName(download.suggestedName) ?: getString(R.string.main_default_download_name)
            val result = try {
                val directory = SafDirectory(contentResolver, tree)
                val parent = DocumentsContract.getDocumentId(folder)
                directory.writeNew(parent, name, "application/octet-stream", download.bytes, download.digest,
                    android.os.CancellationSignal(), permitted) {
                    if (!temp.isFile || temp.length() != download.bytes) error("Private file unavailable")
                    temp.inputStream()
                }
            } catch (_: SafDirectory.Conflict) {
                DocumentCopyResult.CONFLICT
            } catch (_: SafDirectory.Unconfirmed) {
                DocumentCopyResult.PROVIDER_UNCERTAIN
            } catch (_: Exception) {
                DocumentCopyResult.NOT_OPENED
            }
            ui.post {
                if (!alive.get() || transfer != download.transfer) return@post
                val report = when (result) {
                    DocumentCopyResult.COPIED -> getString(R.string.main_verified_copied, download.bytes)
                    DocumentCopyResult.CONFLICT -> getString(R.string.main_copy_conflict)
                    DocumentCopyResult.NOT_OPENED -> getString(R.string.main_copy_not_opened)
                    DocumentCopyResult.PROVIDER_UNCERTAIN -> getString(R.string.main_copy_uncertain)
                }
                if (result in setOf(DocumentCopyResult.CONFLICT, DocumentCopyResult.NOT_OPENED) &&
                    !transferCancelled.get() && verifiedDownloads.retryExport(download.transfer, handle)) {
                    showFiles()
                    showTransferResult(report)
                } else finishTransferUi(download.transfer, temp, report, exportOutcome(result))
            }
        }
    }

    private fun exportOutcome(result: DocumentCopyResult) = when (result) {
        DocumentCopyResult.COPIED -> RemoteTransferOutcome.EXPORTED
        DocumentCopyResult.CONFLICT, DocumentCopyResult.NOT_OPENED -> RemoteTransferOutcome.FAILED
        DocumentCopyResult.PROVIDER_UNCERTAIN -> RemoteTransferOutcome.UNCERTAIN
    }

    private fun transferDetails(reading: TransferReading): String {
        fun short(bytes: Long) = catalogSizeLabel(bytes, exact = false)
        val progress = reading.total?.let { "%s / %s (%d%%)".format(short(reading.bytes), short(it), reading.percent) }
            ?: short(reading.bytes)
        val rate = reading.bytesPerSecond?.let { getString(R.string.main_transfer_rate, short(it)) } ?: ""
        val eta = reading.etaSeconds?.let {
            if (it >= 360_000) getString(R.string.main_eta_over)
            else getString(R.string.main_transfer_eta, "%d:%02d:%02d".format(it / 3600, it / 60 % 60, it % 60))
        } ?: ""
        return progress + rate + eta
    }

    private fun cancelFileTransfer() {
        transferCancelled.set(true)
        val id = transfer
        if (id == 0L || discardVerifiedDownload(id, getString(R.string.main_download_discarded))) return
        NativeBridge.cancelTransfer(id)
    }

    private fun discardVerifiedDownload(id: Long, message: String): Boolean {
        val temp = transferTemp ?: return false
        if (verifiedDownloads.discard(id) == null) return false
        finishTransferUi(id, temp, message, RemoteTransferOutcome.CANCELLED)
        return true
    }

    private fun showTransferResult(result: String) {
        diagnostic = result
        lastTransferResult = result
        transferProgressView?.visibility = View.GONE
        transferStatusView?.text = result
        message(result)
    }

    private fun finishTransferUi(id: Long, temp: File, result: String,
                                 outcome: RemoteTransferOutcome = RemoteTransferOutcome.UNCERTAIN, knownDone: Boolean = true) {
        if (id != transfer || !alive.get()) return
        val scope = transferNoteScope
        val checkpoint = transferCheckpoint
        transferNoteScope = null
        transferCheckpoint = null
        transfer = 0L
        transferTemp = null
        verifiedDownloads.complete(id)
        if (scope == noteScope) showTransferResult(result)
        worker.execute {
            scope?.let { transferNote.write(it, outcome) }
            if (knownDone) {
                NativeBridge.finishTransfer(id)
                if (checkpoint == null) deleteStaging(temp)
                else {
                    downloadCheckpoint.release(checkpoint, keep = outcome == RemoteTransferOutcome.FAILED)
                    ui.post {
                        if (alive.get() && scope == noteScope && transferStatusView != null && transfer == 0L && !preparingTransfer) showFiles()
                    }
                }
            }
        }
    }

    private fun retireActiveTransfer(id: Long, temp: File, checkpoint: DownloadCheckpoint.Saved?) {
        NativeBridge.cancelTransfer(id)
        repeat(150) {
            val state = NativeBridge.transferStatus(id)?.getOrNull(0) ?: return
            if (state != 0L) {
                NativeBridge.finishTransfer(id)
                if (checkpoint == null) deleteStaging(temp)
                else downloadCheckpoint.release(checkpoint, keep = true)
                return
            }
            Thread.sleep(100)
        }
        // Native may still own the path. Do not remove it on an elapsed wait.
    }

    private fun deleteStaging(temp: File) {
        temp.delete()
        File(temp.absolutePath + ".yrl-part").delete()
    }

    private fun recoverTransferCache() = synchronized(transferCacheLock) {
        if (transferCacheChecked) return@synchronized
        val stagingName = Regex("""transfer-[0-9]{1,20}\.data(?:\.yrl-part)?""")
        cacheDir.listFiles()?.forEach { file ->
            if (stagingName.matches(file.name) &&
                java.nio.file.Files.isRegularFile(file.toPath(), java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                file.delete()
            }
        }
        transferCacheChecked = true
    }
    private fun showAppearanceSettings() {
        panel(getString(R.string.main_appearance_settings))
        val settings = AndroidPresentationSession.state(this)
        fun choice(title: Int, options: List<Pair<String, Int>>, selected: String): Pair<RadioGroup, Map<Int, String>> {
            label(getString(title))
            val group = RadioGroup(this).apply { orientation = LinearLayout.VERTICAL }
            val ids = mutableMapOf<Int, String>()
            for ((value, resource) in options) {
                val view = RadioButton(this).apply { id = View.generateViewId(); text = getString(resource); setTextColor(brandHeadingColor) }
                ids[view.id] = value;group.addView(view);if(value == selected)group.check(view.id)
            }
            body.addView(group);return group to ids
        }
        val (language, languages) = choice(R.string.main_preferences_language,listOf("system" to R.string.main_preferences_system_language,"ru" to R.string.main_preferences_russian,"en" to R.string.main_preferences_english),settings.pending.language)
        val (theme, themes) = choice(R.string.main_preferences_theme,listOf("default" to R.string.main_preferences_default,"dark" to R.string.main_dark_theme,"light" to R.string.main_light_theme),settings.pending.theme)
        label(getString(R.string.main_preferences_restart))
        val status = label(if(settings.loadFailed)getString(R.string.main_preferences_unavailable) else "")
        status.accessibilityLiveRegion=View.ACCESSIBILITY_LIVE_REGION_POLITE
        button(getString(R.string.main_preferences_save)) {
            val selectedLanguage=languages[language.checkedRadioButtonId] ?: return@button
            val selectedTheme=themes[theme.checkedRadioButtonId] ?: return@button
            val confirmed=AndroidPresentationSession.save(this,PresentationPreferences(selectedLanguage,selectedTheme))
            status.text=getString(if(confirmed)R.string.main_preferences_saved else R.string.main_preferences_save_failed)
        }
        button(getString(R.string.main_back)) { showServers() }
    }
    private fun showSecurity() { panel(getString(R.string.main_security)); label(getString(R.string.main_wrapping_key, getString(if (store.hardwareBacked()) R.string.main_keystore_hardware else R.string.main_keystore_software))); label(getString(R.string.main_x25519_boundary)); button(getString(R.string.main_appearance_settings)) { showAppearanceSettings() } }
    private fun showAbout() {
        panel(getString(R.string.yrl_about_title))
        body.addView(brandMark(88).apply {
            (layoutParams as LinearLayout.LayoutParams).gravity = Gravity.CENTER_HORIZONTAL
        })
        label(getString(R.string.yrl_app_name) + " (YRL)")
        label(getString(R.string.yrl_about_description))
    }
    private fun showDiagnostics() { panel(getString(R.string.main_diagnostics)); label(if (NativeBridge.available) diagnostic else getString(R.string.main_native_component_unavailable)); if (NativeBridge.available && handle > 0L) label(NativeBridge.diagnostics(handle)); label(getString(R.string.main_no_logging)); button(getString(R.string.main_back)) { showServers() } }
    private fun hexToBytes(s: String): ByteArray = ByteArray(s.length / 2) { i -> ((s[i * 2].digitToInt(16) shl 4) or s[i * 2 + 1].digitToInt(16)).toByte() }
    override fun onPause() {
        modifiers.clear()
        super.onPause()
    }
    override fun onDestroy() {
        val (id, temp, checkpoint) = synchronized(transferRegistration) {
            alive.set(false)
            Triple(transfer, transferTemp, transferCheckpoint)
        }
        disconnect()
        if (id != 0L && temp != null) worker.execute { retireActiveTransfer(id, temp, checkpoint) }
        worker.shutdown()
        super.onDestroy()
    }
}
