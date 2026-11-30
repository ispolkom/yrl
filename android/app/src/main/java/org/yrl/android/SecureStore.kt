package org.yrl.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/** Keystore wrapping protects app-private state. X25519 remains exportable in process memory. */
class SecureStore(private val context: Context) {
    private val alias = "yrl-state-wrap-v1"
    private val file = context.getFileStreamPath("state.bin")
    private val aad = "YRL-ANDROID-STATE-v1".toByteArray(Charsets.UTF_8)
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getKey(alias, null) as? SecretKey
        if (existing != null) return existing
        if (file.exists()) error("Keystore key missing; re-enrollment required")
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).setRandomizedEncryptionRequired(true).build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
    }
    fun hardwareBacked(): Boolean = try {
        (SecretKeyFactory.getInstance(key().algorithm, "AndroidKeyStore").getKeySpec(key(), KeyInfo::class.java) as KeyInfo).isInsideSecureHardware
    } catch (_: Exception) { false }
    fun load(): JSONObject {
        if (!file.exists()) return JSONObject().put("identity", "").put("profiles", JSONArray())
        val raw = file.readBytes()
        require(raw.size in 29..65536 && raw[0] == 1.toByte())
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw.copyOfRange(1, 13)))
        c.updateAAD(aad)
        val clear = c.doFinal(raw, 13, raw.size - 13)
        return try { JSONObject(String(clear, Charsets.UTF_8)) } finally { clear.fill(0) }
    }
    fun save(value: JSONObject) {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        c.updateAAD(aad)
        val clear = value.toString().toByteArray(Charsets.UTF_8)
        val raw = try { byteArrayOf(1) + c.iv + c.doFinal(clear) } finally { clear.fill(0) }
        require(raw.size <= 65536)
        val tmp = context.getFileStreamPath("state.tmp")
        tmp.outputStream().use { it.write(raw); it.fdSync() }
        check(tmp.renameTo(file))
    }
    private fun java.io.OutputStream.fdSync() { if (this is java.io.FileOutputStream) fd.sync() }
}
