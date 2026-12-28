package org.yrl.android

fun main() {
    var count = 0
    fun checkCase(a: String, b: String, expected: DigestComparisonResult) {
        check(LocalDigestComparison.compare(a,b)==expected) { "Case ${count+1} failed" }
        count++
    }
    val good="a".repeat(64)
    checkCase("", "", DigestComparisonResult.MISSING)
    checkCase(good, "", DigestComparisonResult.MISSING)
    checkCase("", good, DigestComparisonResult.MISSING)
    checkCase(good, good, DigestComparisonResult.MATCH)
    checkCase(" \t"+good.uppercase()+"\r\n", good, DigestComparisonResult.MATCH)
    checkCase(good, "b".repeat(64), DigestComparisonResult.MISMATCH)
    checkCase(good.take(63), good, DigestComparisonResult.INVALID_FIRST)
    checkCase(good, good+" file", DigestComparisonResult.INVALID_SECOND)
    checkCase("ａ".repeat(64), good, DigestComparisonResult.INVALID_FIRST)
    checkCase(good, good.take(32)+" "+good.drop(32), DigestComparisonResult.INVALID_SECOND)
    checkCase(good+"\u0000", good, DigestComparisonResult.INVALID_FIRST)
    checkCase(" ", "g".repeat(64), DigestComparisonResult.INVALID_SECOND)
    println("ANDROID_LOCAL_DIGEST_COMPARISON_PASS=$count")
}
