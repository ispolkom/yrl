package org.yrl.android

object NativeBridge {
    init { System.loadLibrary("yrl_mobile") }
    external fun generateIdentity(): ByteArray
    external fun publicKey(secret: ByteArray): ByteArray?
    external fun connect(host: String, tcpPort: Int, udpPort: Int, spaPort: Int, gateHex: String, executorHex: String, secret: ByteArray, account: String, password: ByteArray, profileStore: String): Long
    external fun disconnect(handle: Long)
    external fun diagnostics(handle: Long): String
    external fun terminalOpen(handle: Long, rows: Int, cols: Int): Long
    external fun terminalRead(terminal: Long): ByteArray?
    external fun terminalWrite(terminal: Long, input: ByteArray): Int
    external fun terminalResize(terminal: Long, rows: Int, cols: Int): Int
    external fun terminalClose(terminal: Long)
    external fun putFile(handle: Long, local: String, remote: String): Long
    external fun getFile(handle: Long, remote: String, local: String): Long
}
