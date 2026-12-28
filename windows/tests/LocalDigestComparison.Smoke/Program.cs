using System;
using Yrl.Client;

int checks = 0;
void Check(string a, string b, DigestComparisonResult expected)
{
    if (LocalDigestComparison.Compare(a,b) != expected)
        throw new InvalidOperationException($"Case {checks+1} failed");
    checks++;
}
var good = new string('a',64);
Check("", "", DigestComparisonResult.Missing);
Check(good, "", DigestComparisonResult.Missing);
Check("", good, DigestComparisonResult.Missing);
Check(good, good, DigestComparisonResult.Match);
Check(" \t"+good.ToUpperInvariant()+"\r\n", good, DigestComparisonResult.Match);
Check(good, new string('b',64), DigestComparisonResult.Mismatch);
Check(good[..63], good, DigestComparisonResult.InvalidFirst);
Check(good, good+" file", DigestComparisonResult.InvalidSecond);
Check(new string('ａ',64), good, DigestComparisonResult.InvalidFirst);
Check(good, good[..32]+" "+good[32..], DigestComparisonResult.InvalidSecond);
Check(good+"\0", good, DigestComparisonResult.InvalidFirst);
Check(" ", new string('g',64), DigestComparisonResult.InvalidSecond);
Console.WriteLine($"LOCAL_DIGEST_COMPARISON_PASS={checks}");
