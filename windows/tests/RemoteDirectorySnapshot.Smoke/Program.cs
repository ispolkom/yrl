using System;
using System.IO;
using System.Text;
using Yrl.Client;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
void Reject(byte[] data, string description)
{
    try { RemoteDirectorySnapshot.Parse(data); }
    catch (InvalidDataException) { checks++; return; }
    throw new InvalidOperationException(description);
}

// Same canonical path and two invalid UTF-8 bytes as tested by the Rust encoder.
byte[] first = Convert.FromHexString("000700000000000000FEFFFFFFFFFFFFFF8001020061FF");
byte[] second = (byte[])first.Clone();
second[^1] = 0xFE;
byte[] golden = [.. "YDL1"u8, 7, 0, 2, 0, .. "/home/"u8, 0xF0, .. first, .. second];
var view = RemoteDirectorySnapshot.Parse(golden);
Check(view.Entries.Length == 2, "wrong row count");
Check(view.Entries[0].Kind == RemoteEntryKind.File && view.Entries[0].Size == 7 &&
      view.Entries[0].Modified == -2 && view.Entries[0].Mode == 0x180, "row metadata changed");
Check(view.Entries[0].DisplayName == @"a\xFF" && view.Entries[1].DisplayName == @"a\xFE",
      "raw names collapsed in display");
Check(view.ChildPath(view.Entries[0]).AsSpan().SequenceEqual(new byte[] {47, 104, 111, 109, 101, 47, 240, 47, 97, 255}),
      "byte path was not preserved");
Check(view.ParentPath().AsSpan().SequenceEqual("/home"u8), "parent path not canonical");
Check(RemoteDirectorySnapshot.Parse([.. "YDL1"u8, 1, 0, 0, 0, (byte)'/']).ParentPath().AsSpan().SequenceEqual("/"u8),
      "parent at root escaped that root");
Check(RemoteDirectorySnapshot.DisplayBytes("имя\u202e\n\\😀"u8) == @"имя\u{202E}\u{A}\\😀",
      "control or escape delimiter rendered directly");
Check(view.DisplayChildPath(view.Entries[0]) == @"/home/\xF0/a\xFF", "escaped full path changed");
string longName = new string('я', 117) + "_конец.dat";
var longEntry = new RemoteDirectoryEntry(Encoding.UTF8.GetBytes(longName), RemoteEntryKind.File, 0, 0, 0);
var root = new RemoteDirectorySnapshot("/"u8.ToArray(), [longEntry]);
Check(root.DisplayChildPath(longEntry) == "/" + longName, "full name was lost at root");
var nested = new RemoteDirectorySnapshot("/данные/проверка"u8.ToArray(), [longEntry]);
Check(nested.DisplayChildPath(longEntry) == "/данные/проверка/" + longName, "full nested path was truncated");
Check(nested.ChildPath(longEntry).AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(nested.DisplayChildPath(longEntry))),
      "valid UTF-8 bytes changed");
var trailing = new RemoteDirectorySnapshot("/данные/"u8.ToArray(), [longEntry]);
Check(trailing.DisplayChildPath(longEntry) == "/данные/" + longName, "the separator was doubled");
for (int length = 0; length < golden.Length; length++)
    Reject(golden[..length], $"accepted truncated record {length}");
Reject([.. golden, 0], "accepted trailing bytes");
byte[] inconsistent = (byte[])golden.Clone();
inconsistent[15] = 9;
Reject(inconsistent, "accepted an unknown type");
inconsistent = (byte[])golden.Clone();
inconsistent[6] = 1;
inconsistent[7] = 2;
Reject(inconsistent, "accepted 513 rows");
inconsistent = (byte[])golden.Clone();
inconsistent[^2] = (byte)'/';
Reject(inconsistent, "accepted a non-leaf name");
try { view.ChildPath(view.Entries[0] with { }); }
catch (InvalidDataException) { checks++; Console.WriteLine($"DIRECTORY_SNAPSHOT_PASS={checks}"); return; }
throw new InvalidOperationException("accepted a row unrelated to the current snapshot");
