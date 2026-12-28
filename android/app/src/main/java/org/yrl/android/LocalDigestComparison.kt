package org.yrl.android

internal enum class DigestComparisonResult { MISSING, INVALID_FIRST, INVALID_SECOND, MATCH, MISMATCH }

internal object LocalDigestComparison {
    private fun isHex(value: String): Boolean =
        value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    // Pure comparison of explicitly supplied strings. No file or provider reads.
    fun compare(first: String, second: String): DigestComparisonResult {
        val a = first.trim(' ', '\t', '\r', '\n')
        val b = second.trim(' ', '\t', '\r', '\n')
        if (a.isNotEmpty() && !isHex(a)) return DigestComparisonResult.INVALID_FIRST
        if (b.isNotEmpty() && !isHex(b)) return DigestComparisonResult.INVALID_SECOND
        if (a.isEmpty() || b.isEmpty()) return DigestComparisonResult.MISSING
        return if (a.equals(b, ignoreCase = true)) DigestComparisonResult.MATCH else DigestComparisonResult.MISMATCH
    }
}
