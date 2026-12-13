package org.yrl.android

import android.app.Instrumentation
import android.os.Build
import android.os.Bundle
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
                val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: error("No ABI")
                val apk = File(targetContext.applicationInfo.sourceDir)
                val entry = "lib/$abi/libyrl_mobile.so"
                val library = ZipFile(apk).use { zip ->
                    zip.getInputStream(zip.getEntry(entry) ?: error("Missing $entry")).use { it.readBytes() }
                }
                val hash = MessageDigest.getInstance("SHA-256").digest(library)
                    .joinToString("") { "%02x".format(it) }
                val core = JSONObject(NativeBridge.buildCapabilities())
                require(core.getString("component_role") == "android-client")
                val mapping = File("/proc/self/maps").readLines().filter { it.contains(apk.path) }
                require(mapping.isNotEmpty()) { "Installed APK not mapped during JNI call" }
                result.putString("runtime_abi", abi)
                result.putString("mapped_library", mapping.first())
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
