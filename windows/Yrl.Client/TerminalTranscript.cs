using System;
using System.Text;

namespace Yrl.Client;

// Per-PTY UTF-8 state for the plain-text display. No remote control sequences
// are interpreted here, and incomplete byte sequences never cross handles.
internal sealed class TerminalTranscript
{
    private readonly Decoder _decoder = Encoding.UTF8.GetDecoder();
    private readonly char[] _buffer;
    private readonly int _maxChunk;

    internal TerminalTranscript(int maxChunk)
    {
        if (maxChunk < 1) throw new ArgumentOutOfRangeException(nameof(maxChunk));
        _maxChunk = maxChunk;
        _buffer = new char[Encoding.UTF8.GetMaxCharCount(maxChunk)];
    }

    internal string Append(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > _maxChunk) throw new ArgumentOutOfRangeException(nameof(bytes));
        int length = _decoder.GetChars(bytes, _buffer, flush: false);
        return new string(_buffer, 0, length);
    }

    internal string Complete()
    {
        int length = _decoder.GetChars(ReadOnlySpan<byte>.Empty, _buffer, flush: true);
        return new string(_buffer, 0, length);
    }

    internal static string Trim(string text, int limit)
    {
        if (limit < 1) throw new ArgumentOutOfRangeException(nameof(limit));
        if (text.Length <= limit) return text;
        int first = text.Length - limit;
        if (char.IsLowSurrogate(text[first])) first++;
        return text[first..];
    }
}
