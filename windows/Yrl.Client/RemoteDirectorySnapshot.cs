using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.IO;
using System.Text;

namespace Yrl.Client;

internal enum RemoteEntryKind : byte { File, Directory, Symlink, Other }

internal sealed record RemoteDirectoryEntry(
    byte[] RawName, RemoteEntryKind Kind, ulong Size, long Modified, ushort Mode)
{
    internal string DisplayName => RemoteDirectorySnapshot.DisplayBytes(RawName);
}

// Local C ABI envelope, not part of the network protocol.
internal sealed record RemoteDirectorySnapshot(byte[] RawPath, RemoteDirectoryEntry[] Entries)
{
    internal const int BufferSize = 256 * 1024;
    private const int MaxPath = 4096;
    private const int MaxName = 1024;
    private const int MaxRows = 512;
    private const int EntryHeader = 21;

    internal static RemoteDirectorySnapshot Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 8 || bytes.Length > BufferSize || !bytes[..4].SequenceEqual("YDL1"u8))
            throw Invalid();
        int pathLength = BinaryPrimitives.ReadUInt16LittleEndian(bytes[4..]);
        int count = BinaryPrimitives.ReadUInt16LittleEndian(bytes[6..]);
        if (pathLength < 1 || pathLength > MaxPath || bytes.Length < 8 + pathLength || count > MaxRows)
            throw Invalid();

        var path = bytes.Slice(8, pathLength);
        if (path[0] != (byte)'/' || path.IndexOf((byte)0) >= 0)
            throw Invalid();

        var rows = new RemoteDirectoryEntry[count];
        int offset = 8 + pathLength;
        for (int i = 0; i < count; i++)
        {
            if (bytes.Length - offset < EntryHeader)
                throw Invalid();
            var header = bytes.Slice(offset, EntryHeader);
            var kind = (RemoteEntryKind)header[0];
            if (kind > RemoteEntryKind.Other)
                throw Invalid();
            ulong size = BinaryPrimitives.ReadUInt64LittleEndian(header[1..]);
            long modified = BinaryPrimitives.ReadInt64LittleEndian(header[9..]);
            ushort mode = BinaryPrimitives.ReadUInt16LittleEndian(header[17..]);
            int length = BinaryPrimitives.ReadUInt16LittleEndian(header[19..]);
            offset += EntryHeader;
            if (length < 1 || length > MaxName || bytes.Length - offset < length)
                throw Invalid();
            var name = bytes.Slice(offset, length);
            if (!IsLeaf(name))
                throw Invalid();
            rows[i] = new RemoteDirectoryEntry(name.ToArray(), kind, size, modified, mode);
            offset += length;
        }
        if (offset != bytes.Length)
            throw Invalid();
        return new RemoteDirectorySnapshot(path.ToArray(), rows);
    }

    private static bool IsLeaf(ReadOnlySpan<byte> name) =>
        !name.IsEmpty && name.Length <= MaxName && name.IndexOf((byte)'/') < 0
        && name.IndexOf((byte)0) < 0 && !name.SequenceEqual("."u8) && !name.SequenceEqual(".."u8);

    private static InvalidDataException Invalid() => new("Invalid local directory snapshot.");

    // Display only. Never reconstruct a path for a native operation from this string.
    internal string DisplayChildPath(RemoteDirectoryEntry row) =>
        $"{DisplayBytes(RawPath)}{(RawPath[^1] == (byte)'/' ? "" : "/")}{row.DisplayName}";

    internal byte[] ChildPath(RemoteDirectoryEntry row)
    {
        // This object comes from the current snapshot, not from its title or an old row.
        if (!Array.Exists(Entries, entry => ReferenceEquals(entry, row)) || !IsLeaf(row.RawName))
            throw Invalid();
        int separator = RawPath[^1] == (byte)'/' ? 0 : 1;
        if (RawPath.Length + separator + row.RawName.Length > MaxPath)
            throw Invalid();
        byte[] path = new byte[RawPath.Length + separator + row.RawName.Length];
        RawPath.CopyTo(path, 0);
        if (separator != 0) path[RawPath.Length] = (byte)'/';
        row.RawName.CopyTo(path, RawPath.Length + separator);
        return path;
    }

    internal byte[] ParentPath()
    {
        int end = RawPath.Length;
        while (end > 1 && RawPath[end - 1] == (byte)'/') end--;
        int slash = RawPath.AsSpan(0, end).LastIndexOf((byte)'/');
        return RawPath.AsSpan(0, Math.Max(1, slash)).ToArray();
    }

    internal static string DisplayBytes(ReadOnlySpan<byte> bytes)
    {
        var rendered = new StringBuilder(bytes.Length);
        while (!bytes.IsEmpty)
        {
            if (Rune.DecodeFromUtf8(bytes, out var rune, out int used) != OperationStatus.Done)
            {
                rendered.Append("\\x");
                rendered.Append(bytes[0].ToString("X2", CultureInfo.InvariantCulture));
                bytes = bytes[1..];
                continue;
            }

            var category = Rune.GetUnicodeCategory(rune);
            if (rune.Value == '\\')
                rendered.Append("\\\\");
            else if (category is UnicodeCategory.Control or UnicodeCategory.Format
                     or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                rendered.Append("\\u{");
                rendered.Append(rune.Value.ToString("X", CultureInfo.InvariantCulture));
                rendered.Append('}');
            }
            else
                rendered.Append(rune.ToString());
            bytes = bytes[used..];
        }
        return rendered.ToString();
    }
}
