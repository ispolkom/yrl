using System;

namespace Yrl.Client;

internal enum DigestComparisonResult { Missing, InvalidFirst, InvalidSecond, Match, Mismatch }

internal static class LocalDigestComparison
{
    private static bool IsHex(string value)
    {
        if (value.Length != 64) return false;
        foreach (char c in value)
            if (!(c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F'))
                return false;
        return true;
    }

    // Only string comparison, never file access or an assertion of provenance.
    internal static DigestComparisonResult Compare(string first, string second)
    {
        first = first.Trim(' ', '\t', '\r', '\n');
        second = second.Trim(' ', '\t', '\r', '\n');
        if (first.Length != 0 && !IsHex(first)) return DigestComparisonResult.InvalidFirst;
        if (second.Length != 0 && !IsHex(second)) return DigestComparisonResult.InvalidSecond;
        if (first.Length == 0 || second.Length == 0) return DigestComparisonResult.Missing;
        return string.Equals(first, second, StringComparison.OrdinalIgnoreCase)
            ? DigestComparisonResult.Match : DigestComparisonResult.Mismatch;
    }
}
