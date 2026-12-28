package org.yrl.android

fun main() {
    var count = 0
    fun expect(condition: Boolean) { check(condition); count++ }
    var probes = 0
    expect(NativeComponentStatus.check({}, { probes++; true }))
    expect(probes == 1)
    expect(!NativeComponentStatus.check({ throw UnsatisfiedLinkError("synthetic") }, { probes++; true }))
    expect(probes == 1)
    expect(!NativeComponentStatus.check({}, { throw UnsatisfiedLinkError("synthetic ABI") }))
    expect(!NativeComponentStatus.check({ throw SecurityException("synthetic") }, { probes++; true }) && probes == 1)
    expect(!NativeComponentStatus.check({}, { false }))
    expect(runCatching { NativeComponentStatus.check({}, { throw IllegalStateException("unexpected") }) }.exceptionOrNull() is IllegalStateException)
    println("ANDROID_NATIVE_COMPONENT_STATUS_PASS=$count")
}
