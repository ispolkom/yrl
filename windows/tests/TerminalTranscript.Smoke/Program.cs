using System;
using System.Text;
using Yrl.Client;

int checks = 0;
void Equal(string want, string got, string test)
{
    if (!string.Equals(want, got, StringComparison.Ordinal))
        throw new InvalidOperationException($"{test}: expected [{want}], observed [{got}]");
    checks++;
}

const string sample = "ASCII / Привет / 日本 / 😀 / e\u0301";
var bytes = Encoding.UTF8.GetBytes(sample);
for (int cut = 0; cut <= bytes.Length; cut++)
{
    var t = new TerminalTranscript(bytes.Length);
    var actual = t.Append(bytes.AsSpan(0, cut)) + t.Append(bytes.AsSpan(cut)) + t.Complete();
    Equal(sample, actual, $"two fragments at {cut}");
}

var bytewise = new TerminalTranscript(1);
var result = new StringBuilder();
foreach (var value in bytes)
    result.Append(bytewise.Append(new byte[] { value }));
result.Append(bytewise.Complete());
Equal(sample, result.ToString(), "bytewise");

var inFlight = new TerminalTranscript(4);
Equal("", inFlight.Append(new byte[] { 0xf0, 0x9f }), "partial scalar held");
Equal("", inFlight.Append(ReadOnlySpan<byte>.Empty), "temporary gap is not EOF");
Equal("😀", inFlight.Append(new byte[] { 0x98, 0x80 }), "scalar completed");
Equal("", inFlight.Complete(), "normal EOF");

var tooShort = new TerminalTranscript(4);
Equal("", tooShort.Append(new byte[] { 0xe2, 0x82 }), "truncated sequence buffered");
Equal("�", tooShort.Complete(), "EOF replacement");
Equal("", tooShort.Complete(), "EOF replacement is not repeated");
Equal("�A", new TerminalTranscript(2).Append(new byte[] { 0xff, 0x41 }), "malformed byte does not swallow ASCII");

var oldHandle = new TerminalTranscript(4);
Equal("", oldHandle.Append(new byte[] { 0xd0 }), "old PTY has pending bytes");
Equal("A", new TerminalTranscript(4).Append(new byte[] { 0x41 }), "new PTY starts clean");
Equal("tail", TerminalTranscript.Trim("x😀tail", 5), "trim may not leave lone low surrogate");
Equal("😀tail", TerminalTranscript.Trim("x😀tail", 6), "trim keeps a complete pair");
Equal("abc", TerminalTranscript.Trim("abc", 3), "exact-cap transcript unchanged");
Console.WriteLine($"PTY_TRANSCRIPT_PASS={checks}");
