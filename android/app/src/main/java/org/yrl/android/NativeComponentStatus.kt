package org.yrl.android

/** Local load and read-only compatibility probe; never starts a session or retries. */
internal object NativeComponentStatus {
    fun check(load: () -> Unit, probe: () -> Boolean): Boolean = try {
        load()
        probe()
    } catch (_: LinkageError) {
        false
    } catch (_: SecurityException) {
        false
    }
}
