package org.yrl.android

object NativeBridge {
    external fun buildCapabilities(): String
    external fun loadedModulePath(): String
    // Missing or incompatible native code must not prevent use of the local shell.
    val available: Boolean = NativeComponentStatus.check(
        { System.loadLibrary("yrl_mobile") }, { buildCapabilities().isNotBlank() }
    )
    external fun generateIdentity(): ByteArray
    external fun publicKey(secret: ByteArray): ByteArray?
    external fun connect(host: String, tcpPort: Int, udpPort: Int, spaPort: Int, gateHex: String, executorHex: String, secret: ByteArray, account: String, password: ByteArray, profileStore: String): Long
    external fun disconnect(handle: Long)
    external fun createSupport(handle: Long): Boolean
    external fun transportState(handle: Long): Int
    external fun diagnostics(handle: Long): String
    external fun terminalOpen(handle: Long, rows: Int, cols: Int): Long
    external fun terminalRead(terminal: Long): ByteArray?
    external fun terminalWrite(terminal: Long, input: ByteArray): Int
    external fun terminalResize(terminal: Long, rows: Int, cols: Int): Int
    external fun terminalClose(terminal: Long)
    external fun putFile(handle: Long, local: String, remote: String): Long
    external fun getFile(handle: Long, remote: String, local: String): Long
    external fun startPutFile(handle: Long, local: String, remote: String): Long
    external fun startGetFile(handle: Long, remote: String, local: String): Long
    external fun startPutFileRaw(handle: Long, local: String, remote: ByteArray): Long
    external fun startGetFileRaw(handle: Long, remote: ByteArray, local: String): Long
    /** [state: running 0, complete 1, error -1, cancelled -2; done; total; elapsed ms; server error code or 0]. */
    external fun transferStatus(id: Long): LongArray?
    external fun cancelTransfer(id: Long): Boolean
    external fun finishTransfer(id: Long): Boolean
    external fun fsList(handle: Long, path: ByteArray): String?
    external fun fsReal(handle: Long, path: ByteArray): ByteArray?
    external fun fsMkdir(handle: Long, path: ByteArray): Int
    external fun fsRemove(handle: Long, path: ByteArray): Int
    external fun fsRename(handle: Long, from: ByteArray, to: ByteArray): Int
}
