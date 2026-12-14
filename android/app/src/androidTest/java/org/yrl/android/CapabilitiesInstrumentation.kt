package org.yrl.android

import android.app.Instrumentation
import android.os.Bundle
import android.os.Process
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

/** Local JNI and exact loaded-library check; no account or network is used. */
class CapabilitiesInstrumentation : Instrumentation() {
    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        Thread {
            val result = Bundle()
            try {
                val apk = File(targetContext.applicationInfo.sourceDir)
                val module = NativeBridge.loadedModulePath()
                require(module.isNotEmpty()) { "dladdr could not locate JNI module" }
                val apkPrefix = "${apk.canonicalPath}!/"
                val entries = ZipFile(apk).use { zip ->
                    val found = mutableMapOf<String, ByteArray>()
                    val all = zip.entries()
                    while (all.hasMoreElements()) {
                        val entry = all.nextElement()
                        if (entry.name.matches(Regex("lib/[^/]+/libyrl_mobile[.]so"))) {
                            found[entry.name] = zip.getInputStream(entry).use { it.readBytes() }
                        }
                    }
                    found
                }
                val entry = if (module.startsWith(apkPrefix)) {
                    module.removePrefix(apkPrefix).also { require(it in entries) { "Mapped module is not a packaged JNI entry" } }
                } else {
                    val extracted = File(targetContext.applicationInfo.nativeLibraryDir, "libyrl_mobile.so")
                    require(File(module).canonicalFile == extracted.canonicalFile) { "JNI module path differs from installed library" }
                    val actualHash = MessageDigest.getInstance("SHA-256").digest(extracted.readBytes())
                    val matches = entries.filterValues {
                        MessageDigest.getInstance("SHA-256").digest(it).contentEquals(actualHash)
                    }.keys
                    require(matches.size == 1) { "Extracted JNI module differs from APK entries" }
                    matches.single()
                }
                val abi = entry.split('/')[1]
                val library = entries.getValue(entry)
                require(library.size > 20 && library[0] == 0x7f.toByte() && library[1] == 'E'.code.toByte()
                        && library[2] == 'L'.code.toByte() && library[3] == 'F'.code.toByte()) { "Invalid ELF header" }
                val elfClass = library[4].toInt() and 0xff
                val machine = (library[18].toInt() and 0xff) or ((library[19].toInt() and 0xff) shl 8)
                val expectedElf = mapOf("x86_64" to Pair(2, 62), "arm64-v8a" to Pair(2, 183), "armeabi-v7a" to Pair(1, 40))
                require(Pair(elfClass, machine) == expectedElf[abi]) { "ELF architecture differs from packaged ABI" }
                require((elfClass == 2) == Process.is64Bit()) { "JNI ELF class differs from process bitness" }
                val hash = MessageDigest.getInstance("SHA-256").digest(library)
                    .joinToString("") { "%02x".format(it) }
                val core = JSONObject(NativeBridge.buildCapabilities())
                require(core.getString("component_role") == "android-client")
                val targetArch = mapOf("x86_64" to "x86_64", "arm64-v8a" to "aarch64", "armeabi-v7a" to "arm").getValue(abi)
                require(core.getString("target_arch") == targetArch) { "Rust target differs from loaded JNI ABI" }
                result.putString("runtime_abi", abi)
                result.putString("loaded_module_path", module)
                result.putInt("elf_machine", machine)
                result.putBoolean("process_is64bit", Process.is64Bit())
                result.putString("library_sha256", hash)
                result.putString("capabilities", core.toString())
                finish(-1, result)
            } catch (error: Throwable) {
                result.putString("error", error.toString())
                finish(0, result)
            }
        }.start()
    }
}
