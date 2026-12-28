using System;
using System.Collections.Generic;
using System.IO;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Threading;

namespace Yrl.Client;

// Local files explicitly selected by the user; no session, Native or network.
internal enum LocalSelectionBlock { None, Empty, CountLimit, Ineligible, TotalLimit }
internal enum LocalCopyState { Queued, Copying, Verifying, Saved, Exists, Cancelled, Failed, NoSpace, Uncertain, Skipped, Warning }
// Exact file metadata from selection. Windows additionally requires a native
// volume/file ID and change time. Portable model runs are not Windows evidence.
internal sealed record LocalFileStamp(long Size, DateTime Modified, DateTime Created,
                                      ulong Volume, ulong IdLow, ulong IdHigh, long ChangeTime, bool Native);
internal sealed record LocalCopyItem(string Source, string Destination, long Size, DateTime Modified, LocalFileStamp Stamp);
internal sealed record LocalCopyRow(LocalCopyItem Item, LocalCopyState State, long Done = 0, string Sha256 = "");

// Already selected local metadata, never file contents or a transfer receipt.
internal sealed record LocalCatalogMetadata(string RawPath, bool Directory = false, long? Size = null, DateTime? ModifiedUtc = null, LocalFileStamp? Stamp = null)
{
    private static string Name(string path) => path[(Math.Max(path.LastIndexOf('\\'),path.LastIndexOf('/'))+1)..];
    internal static LocalCatalogMetadata[] Order(IEnumerable<LocalCatalogMetadata> rows, string field, bool descending)
    {
        int Compare(LocalCatalogMetadata a, LocalCatalogMetadata b)
        {
            int cmp=b.Directory.CompareTo(a.Directory); if(cmp!=0)return cmp;
            if(field=="size" && a.Size.HasValue!=b.Size.HasValue)return b.Size.HasValue.CompareTo(a.Size.HasValue);
            if(field=="modified" && a.ModifiedUtc.HasValue!=b.ModifiedUtc.HasValue)return b.ModifiedUtc.HasValue.CompareTo(a.ModifiedUtc.HasValue);
            cmp=field switch { "size"=>Nullable.Compare(a.Size,b.Size), "modified"=>Nullable.Compare(a.ModifiedUtc,b.ModifiedUtc), "name"=>StringComparer.OrdinalIgnoreCase.Compare(Name(a.RawPath),Name(b.RawPath)), _=>throw new ArgumentException("unknown local sort") };
            return cmp==0?StringComparer.Ordinal.Compare(a.RawPath,b.RawPath):(descending?-Math.Sign(cmp):Math.Sign(cmp));
        }
        return rows.OrderBy(r=>r,Comparer<LocalCatalogMetadata>.Create(Compare)).ToArray();
    }
    internal static string SizeLabel(long? size,bool english)
    {
        if(!size.HasValue)return "—"; if(size.Value<1024)return size.Value.ToString(CultureInfo.InvariantCulture)+(english?" B":" Б");
        var units=english?new[]{"KiB","MiB","GiB","TiB","PiB","EiB"}:new[]{"КиБ","МиБ","ГиБ","ТиБ","ПиБ","ЭиБ"};
        double value=size.Value;int index=-1;do{value/=1024;index++;}while(value>=1024 && index<units.Length-1);
        var formatted=value.ToString("0.0",CultureInfo.InvariantCulture);return (english?formatted:formatted.Replace('.',','))+" "+units[index];
    }
    internal string ModifiedLabel => ModifiedUtc?.ToString("yyyy-MM-dd HH:mm",CultureInfo.InvariantCulture)??"—";
}

internal sealed record LocalQueueSummary(int Total,int Saved,int Processed,int Skipped,int Cancelled,int Conflicts,int Failed,int NoSpace,int Warnings,int Uncertain,int Unresolved,long SavedBytes,long TotalBytes,string Status)
{
    internal double SavedFraction => Total==0?0:(double)Saved/Total;
    internal bool RequiresNoRetryNotice => Uncertain>0 || Unresolved>0;
}

internal static class LocalCopyQueue
{
    internal const int Limit = 32;
    internal const long MaxFile = 512L * 1024 * 1024;
    internal const long MaxTotal = 4 * MaxFile;
    // Presentation preflight from captured metadata only; Plan still revalidates the live file identity.
    internal static bool IsEligibleSource(LocalCatalogMetadata row) => !row.Directory && row.Stamp is { } stamp &&
        stamp.Size >= 0 && stamp.Size <= MaxFile && row.Size == stamp.Size && row.ModifiedUtc == stamp.Modified;
    internal static LocalSelectionBlock SelectionBlock(IReadOnlyList<LocalCatalogMetadata> rows)
    {
        if(rows.Count==0)return LocalSelectionBlock.Empty;
        if(rows.Count>Limit)return LocalSelectionBlock.CountLimit;
        if(!rows.All(IsEligibleSource))return LocalSelectionBlock.Ineligible;
        return rows.Sum(row=>row.Size!.Value)<=MaxTotal?LocalSelectionBlock.None:LocalSelectionBlock.TotalLimit;
    }
    internal static bool SelectionFits(IReadOnlyList<LocalCatalogMetadata> rows)=>SelectionBlock(rows)==LocalSelectionBlock.None;
    private const int Chunk = 256 * 1024;
    internal static LocalQueueSummary Summarize(IReadOnlyList<LocalCopyRow> rows,bool finished=false)
    {
        int Count(LocalCopyState state)=>rows.Count(r=>r.State==state);
        int total=rows.Count,saved=Count(LocalCopyState.Saved),skipped=Count(LocalCopyState.Skipped),cancelled=Count(LocalCopyState.Cancelled),conflicts=Count(LocalCopyState.Exists),noSpace=Count(LocalCopyState.NoSpace),failed=Count(LocalCopyState.Failed)+noSpace,warnings=Count(LocalCopyState.Warning),uncertain=Count(LocalCopyState.Uncertain);
        int processed=saved+cancelled+conflicts+failed+warnings+uncertain,unresolved=total-processed-skipped;
        string status=uncertain>0||(finished&&unresolved>0)?"uncertain":unresolved>0?(processed>0||rows.Any(r=>r.State is LocalCopyState.Copying or LocalCopyState.Verifying)?"running":"waiting"):
            total>0&&saved==total?"success":warnings>0?"partial_warning":cancelled>0||skipped>0?(saved>0?"partial_cancelled":"cancelled"):
            failed>0?(saved>0?"partial_error":"error"):conflicts>0?(saved>0?"partial_conflict":"conflict"):"waiting";
        return new(total,saved,processed,skipped,cancelled,conflicts,failed,noSpace,warnings,uncertain,unresolved,rows.Where(r=>r.State==LocalCopyState.Saved).Sum(r=>r.Item.Size),rows.Sum(r=>r.Item.Size),status);
    }
    // Exact Win32 HRESULTs: ERROR_DISK_FULL and ERROR_HANDLE_DISK_FULL.
    // No ambiguous publication error is reclassified as safely unsaved.
    internal static bool IsNoSpaceHResult(int value)=>value==unchecked((int)0x80070070)||value==unchecked((int)0x80070027);

    private static StringComparer PathComparer => OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    // Interpret only raw, explicitly selected absolute names. Windows UNC,
    // device paths, mapped network drives and reparse components are refused.
    private static string LocalPath(string raw, bool? directory)
    {
        if (!Path.IsPathFullyQualified(raw)) throw new IOException("absolute local path required");
        string path = Path.GetFullPath(raw);
        string root = Path.GetPathRoot(path) ?? throw new IOException("missing path root");
        if (OperatingSystem.IsWindows())
        {
            if (root.Length != 3 || root[1] != ':' || !char.IsAsciiLetter(root[0]))
                throw new IOException("only ordinary local drive paths are supported");
            DriveType type = new DriveInfo(root).DriveType;
            if (type != DriveType.Fixed && type != DriveType.Removable && type != DriveType.Ram)
                throw new IOException("local drive required");
        }
        string current = root;
        foreach (string part in path[root.Length..].Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
        {
            if (part.Length == 0) continue;
            if (OperatingSystem.IsWindows() && part.Contains(':')) throw new IOException("alternate stream refused");
            current = Path.Combine(current, part);
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("reparse path refused");
        }
        var attributes = File.GetAttributes(path);
        if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) != 0 ||
            (directory.HasValue && ((attributes & FileAttributes.Directory) != 0) != directory.Value))
            throw new IOException("unexpected local entry type");
        return path;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdInfo { internal ulong Volume, Low, High; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FileBasicInfo { internal long Created, Access, Written, Changed; internal uint Attributes; }

    [DllImport("kernel32.dll", EntryPoint="GetFileInformationByHandleEx", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadId(SafeFileHandle handle, int kind, out FileIdInfo value, uint size);
    [DllImport("kernel32.dll", EntryPoint="GetFileInformationByHandleEx", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadBasic(SafeFileHandle handle, int kind, out FileBasicInfo value, uint size);
    [DllImport("kernel32.dll", EntryPoint="CreateFileW", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern SafeFileHandle OpenEntry(string path, uint access, uint share, IntPtr security,
                                                    uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", EntryPoint="SetFileInformationByHandle", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInfo(SafeFileHandle handle, int kind, byte[] data, uint size);

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock { internal IntPtr Status; internal UIntPtr Information; }
    [DllImport("ntdll.dll")]
    private static extern int NtSetInformationFile(SafeFileHandle handle, out IoStatusBlock status,
                                                    byte[] data, uint size, int kind);
    [DllImport("ntdll.dll")]
    private static extern uint RtlNtStatusToDosError(int status);


    private static LocalFileStamp CaptureStamp(string path, SafeFileHandle? opened = null, bool directory = false)
    {
        if (!OperatingSystem.IsWindows())
        {
            // Portable smoke/model execution only, not the Windows product.
            var info = new FileInfo(path);
            return new(info.Length, info.LastWriteTimeUtc, info.CreationTimeUtc, 0, 0, 0, 0, false);
        }
        if (opened is null)
        {
            using var handle=directory ? OpenLocalEntry(path,0x80,true) :
                File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite|FileShare.Delete);
            return CaptureStamp(path, handle, directory);
        }
        if (!ReadId(opened, 18, out var id, (uint)Marshal.SizeOf<FileIdInfo>()) ||
            !ReadBasic(opened, 0, out var basic, (uint)Marshal.SizeOf<FileBasicInfo>()) ||
            ((FileAttributes)basic.Attributes & (FileAttributes.ReparsePoint|FileAttributes.Device)) != 0 ||
            (((FileAttributes)basic.Attributes & FileAttributes.Directory) != 0) != directory)
            throw new IOException("local entry identity unavailable");
        return new(directory ? 0 : RandomAccess.GetLength(opened), DateTime.FromFileTimeUtc(basic.Written),
                   DateTime.FromFileTimeUtc(basic.Created), id.Volume, id.Low, id.High, basic.Changed, true);
    }

    private static SafeFileHandle OpenLocalEntry(string path, uint access, bool directory)
    {
        const uint openExisting=3, shareReadWrite=3, openReparse=0x00200000, backupSemantics=0x02000000;
        var handle=OpenEntry(path,access,shareReadWrite,IntPtr.Zero,openExisting,
                             openReparse|(directory?backupSemantics:0),IntPtr.Zero);
        if(!handle.IsInvalid)return handle;
        handle.Dispose();
        throw new IOException("local entry is busy or unavailable");
    }

    internal static LocalCopyState EditEntry(LocalCatalogMetadata selection, string? folder, string? name=null)
    {
        if(!OperatingSystem.IsWindows()||selection.Stamp is not { Native:true } stamp)return LocalCopyState.Failed;
        try
        {
            string source=LocalPath(selection.RawPath,selection.Directory);
            const uint deleteAndRead=0x80010000;
            using var input=OpenLocalEntry(source,deleteAndRead,selection.Directory);
            if(CaptureStamp(source,input,selection.Directory)!=stamp)return LocalCopyState.Failed;
            if(folder is null)
            {
                byte[] disposition={1}; // FILE_DISPOSITION_INFO
                return SetInfo(input,4,disposition,1) ? LocalCopyState.Saved : LocalCopyState.Failed;
            }
            string destination=LocalPath(folder,true);
            name??=Path.GetFileName(source);
            if(string.IsNullOrWhiteSpace(name)||name.Length>255||name is "." or ".."||name.EndsWith('.')||
                name.EndsWith(' ')||name.IndexOfAny(Path.GetInvalidFileNameChars())>=0)
                return LocalCopyState.Failed;
            using var target=OpenLocalEntry(destination,0xA0,true);
            var targetStamp=CaptureStamp(destination,target,true);
            if(stamp.Volume!=targetStamp.Volume)return LocalCopyState.Failed;
            // FILE_RENAME_INFORMATION, with ReplaceIfExists zero and a held directory handle.
            byte[] filename=new UnicodeEncoding(false,false,true).GetBytes(name+'\0');
            int lengthOffset=2*IntPtr.Size, nameOffset=lengthOffset+sizeof(uint);
            byte[] rename=new byte[nameOffset+sizeof(uint)+filename.Length];
            if(IntPtr.Size==8)BitConverter.GetBytes(target.DangerousGetHandle().ToInt64()).CopyTo(rename,IntPtr.Size);
            else BitConverter.GetBytes(target.DangerousGetHandle().ToInt32()).CopyTo(rename,IntPtr.Size);
            BitConverter.GetBytes(filename.Length-sizeof(char)).CopyTo(rename,lengthOffset);
            filename.CopyTo(rename,nameOffset);
            const int fileRenameInformation=10;
            int status=NtSetInformationFile(input,out _,rename,(uint)rename.Length,fileRenameInformation);
            uint error=status==0?0:RtlNtStatusToDosError(status);
            GC.KeepAlive(target);
            return status==0?LocalCopyState.Saved : error is 80 or 183 ? LocalCopyState.Exists : LocalCopyState.Failed;
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        { return LocalCopyState.Failed; }
    }

    internal static LocalCatalogMetadata DescribeMetadata(string raw, bool captureSelection = false)
    {
        try
        {
            string path=LocalPath(raw,null);
            bool directory=(File.GetAttributes(path)&FileAttributes.Directory)!=0;
            if(directory)return new(raw,true,null,Directory.GetLastWriteTimeUtc(path),
                captureSelection&&OperatingSystem.IsWindows()?CaptureStamp(path,directory:true):null);
            if (captureSelection)
            {
                var stamp=CaptureStamp(path);return new(raw,false,stamp.Size,stamp.Modified,stamp);
            }
            var info=new FileInfo(path);return new(raw,false,info.Length,info.LastWriteTimeUtc);
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {return new(raw);}
    }

    internal static (string Folder, string[] Entries, bool Truncated) DescribeDestination(string rawFolder)
    {
        string folder = LocalPath(rawFolder, true);
        var paths = Directory.EnumerateFileSystemEntries(folder).Take(257).ToArray();
        return (folder, paths.Take(256).ToArray(), paths.Length > 256);
    }

    // Explicit local source listing: the same bounded immediate directory
    // snapshot, with metadata stamps only; no selection/copy or file contents.
    internal static (string Folder, LocalCatalogMetadata[] Entries, bool Truncated) DescribeSourceFolder(string rawFolder)
    {
        var listing=DescribeDestination(rawFolder);
        return (listing.Folder,listing.Entries.Select(path=>DescribeMetadata(path,true)).ToArray(),listing.Truncated);
    }

    // Local destination navigation only. Revalidate each existing directory
    // using the same local-only/non-reparse boundary as the existing chooser.
    internal static string? DestinationWithinRoot(string root,string raw)
    {
        try
        {
            string verifiedRoot=Path.TrimEndingDirectorySeparator(LocalPath(root,true));
            string folder=Path.TrimEndingDirectorySeparator(LocalPath(raw,true));
            string relative=Path.GetRelativePath(verifiedRoot,folder);
            if(Path.IsPathRooted(relative)||relative==".."||relative.StartsWith(".."+Path.DirectorySeparatorChar,StringComparison.Ordinal)
                ||relative.StartsWith(".."+Path.AltDirectorySeparatorChar,StringComparison.Ordinal))return null;
            return folder;
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {return null;}
    }
    internal static string? DestinationChild(string root,string current,string selected)
    {
        string? parent=DestinationWithinRoot(root,current),child=DestinationWithinRoot(root,selected);
        if(parent is null||child is null||PathComparer.Equals(parent,child))return null;
        return PathComparer.Equals(Path.GetDirectoryName(child),parent)?child:null;
    }
    internal static string? DestinationParent(string root,string current)
    {
        string? boundary=DestinationWithinRoot(root,root),folder=DestinationWithinRoot(root,current);
        if(boundary is null||folder is null||PathComparer.Equals(boundary,folder))return null;
        string? parent=Path.GetDirectoryName(folder);
        return parent is null?null:DestinationWithinRoot(root,parent);
    }

    internal static LocalCopyItem[] Plan(IReadOnlyList<string> rawSources, string rawFolder)
    {
        if (rawSources.Count is < 1 or > Limit) throw new IOException("selection limit");
        return Plan(rawSources.Select(raw=>DescribeMetadata(raw,true)).ToArray(), rawFolder);
    }

    // The local GUI passes its original selected snapshot, never re-plans an
    // updated path silently. A direct caller can make a new explicit selection.
    internal static LocalCopyItem[] Plan(IReadOnlyList<LocalCatalogMetadata> selected, string rawFolder)
    {
        if (selected.Count is < 1 or > Limit) throw new IOException("selection limit");
        string folder = LocalPath(rawFolder, true);
        var result = new List<LocalCopyItem>(); var names = new HashSet<string>(PathComparer);
        long total = 0;
        foreach (var row in selected)
        {
            string source = LocalPath(row.RawPath, false);
            var stamp=row.Stamp;
            if (row.Directory || stamp is null || stamp.Size != row.Size || stamp.Modified != row.ModifiedUtc ||
                CaptureStamp(source) != stamp) throw new IOException("selection changed or unavailable");
            string destination = Path.Combine(folder, Path.GetFileName(source));
            if (!names.Add(destination) || stamp.Size < 0 || stamp.Size > MaxFile)
                throw new IOException("duplicate destination or file size limit");
            total += stamp.Size;
            if (total > MaxTotal) throw new IOException("queue size limit");
            result.Add(new(source, destination, stamp.Size, stamp.Modified, stamp));
        }
        return result.ToArray();
    }

    internal static LocalCopyRow[] Run(IReadOnlyList<LocalCopyItem> items, CancellationToken cancel,
                                         Action<LocalCopyRow[]> notify, IReadOnlyList<CancellationToken>? itemTokens=null)
    {
        var rows = items.Select(item => new LocalCopyRow(item, LocalCopyState.Queued)).ToArray();
        if (rows.Length is < 1 or > Limit || rows.Any(r => r.Item.Size < 0 || r.Item.Size > MaxFile || r.Item.Size!=r.Item.Stamp.Size || r.Item.Modified!=r.Item.Stamp.Modified) ||
            rows.Sum(r => r.Item.Size) > MaxTotal) throw new IOException("invalid local queue");
        bool stop = false;
        for (int i = 0; i < rows.Length; i++)
        {
            int index = i;
            void Set(LocalCopyRow row) { rows[index] = row; notify((LocalCopyRow[])rows.Clone()); }
            if (stop || cancel.IsCancellationRequested) { Set(new(rows[i].Item, LocalCopyState.Skipped)); continue; }
            var itemToken=itemTokens?[i]??CancellationToken.None;
            using var linked=itemToken.CanBeCanceled?CancellationTokenSource.CreateLinkedTokenSource(cancel,itemToken):null;
            var result = Copy(rows[i].Item, linked?.Token??cancel, Set);
            Set(result);
            stop = result.State is LocalCopyState.Uncertain or LocalCopyState.Warning ||
                (result.State==LocalCopyState.Cancelled && (cancel.IsCancellationRequested || !itemToken.IsCancellationRequested));
        }
        return rows;
    }

    private static bool Occupied(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static bool SelectionMatches(LocalCopyItem item)
    {
        return CaptureStamp(LocalPath(item.Source, false)) == item.Stamp;
    }

    private static LocalCopyRow Copy(LocalCopyItem item, CancellationToken cancel, Action<LocalCopyRow> progress)
    {
        LocalCopyState state = LocalCopyState.Failed;
        string hash = ""; string? temporary = null; bool own = false, published = false;
        try
        {
            cancel.ThrowIfCancellationRequested();
            if (!SelectionMatches(item)) throw new IOException("selection changed");
            string parent = LocalPath(Path.GetDirectoryName(item.Destination)!, true);
            if (!PathComparer.Equals(Path.Combine(parent, Path.GetFileName(item.Source)), item.Destination))
                throw new IOException("destination changed");
            if (Occupied(item.Destination)) return new(item, LocalCopyState.Exists);
            // Stage on destination volume, never truncate any existing entry.
            temporary = Path.Combine(parent, ".yrl-local-" + Guid.NewGuid().ToString("N") + ".tmp");
            using (var source = new FileStream(item.Source, FileMode.Open, FileAccess.Read, FileShare.Read, Chunk, FileOptions.SequentialScan))
            {
                if (CaptureStamp(item.Source,source.SafeFileHandle) != item.Stamp || source.Length != item.Size)
                    throw new IOException("selection changed");
                using var stage = new FileStream(temporary, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, Chunk);
                own = true;
                byte[] buffer = new byte[Chunk]; long done = 0;
                using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                progress(new(item, LocalCopyState.Copying));
                while (done < item.Size)
                {
                    cancel.ThrowIfCancellationRequested();
                    int n = source.Read(buffer, 0, (int)Math.Min(buffer.Length, item.Size - done));
                    if (n == 0) throw new IOException("short source");
                    stage.Write(buffer, 0, n); digest.AppendData(buffer, 0, n); done += n;
                    progress(new(item, LocalCopyState.Copying, done));
                }
                if (source.ReadByte() != -1) throw new IOException("source grew");
                stage.Flush(flushToDisk: true); stage.Position = 0; done = 0;
                using var checkedHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                progress(new(item, LocalCopyState.Verifying));
                while (done < item.Size)
                {
                    cancel.ThrowIfCancellationRequested();
                    int n = stage.Read(buffer, 0, (int)Math.Min(buffer.Length, item.Size - done));
                    if (n == 0) throw new IOException("short staged copy");
                    checkedHash.AppendData(buffer, 0, n); done += n;
                    progress(new(item, LocalCopyState.Verifying, done));
                }
                byte[] expected = digest.GetHashAndReset();
                if (stage.ReadByte() != -1 || !CryptographicOperations.FixedTimeEquals(expected, checkedHash.GetHashAndReset()) ||
                    CaptureStamp(item.Source,source.SafeFileHandle)!=item.Stamp || !SelectionMatches(item))
                    throw new IOException("local verification failed");
                hash = Convert.ToHexString(expected).ToLowerInvariant();
            }
            cancel.ThrowIfCancellationRequested();
            LocalPath(parent, true);
            try
            {
                File.Move(temporary, item.Destination, overwrite: false);
                published = true; own = false; state = LocalCopyState.Saved;
            }
            catch (IOException)
            {
                // A definite conflict still has our staged name. Any other
                // publication error is not silently described as a safe retry.
                state = File.Exists(temporary) && Occupied(item.Destination)
                    ? LocalCopyState.Exists : LocalCopyState.Uncertain;
            }
        }
        catch (OperationCanceledException) { state = LocalCopyState.Cancelled; }
        catch (IOException ex) { state = IsNoSpaceHResult(ex.HResult) ? LocalCopyState.NoSpace : LocalCopyState.Failed; }
        catch (UnauthorizedAccessException) { state = LocalCopyState.Failed; }
        catch (Exception) { state = LocalCopyState.Uncertain; }
        finally
        {
            if (own && temporary is not null)
            {
                try { File.Delete(temporary); }
                catch (Exception) { state = published ? LocalCopyState.Warning : LocalCopyState.Uncertain; }
            }
        }
        if (!published && !own && temporary is not null && File.Exists(temporary))
            state = LocalCopyState.Uncertain; // never remove an entry we failed to acquire
        return new(item, state, published ? item.Size : 0, published ? hash : "");
    }
}
