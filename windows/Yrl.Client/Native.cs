using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.IO;

namespace Yrl.Client;

internal static class Native
{
    private static readonly string NativePath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "yrl_windows.dll"));
    private static readonly object LoadLock = new();
    private static IntPtr LoadedHandle;

    // Restrict only this explicit load, not the process-wide search policy.
    private const uint SearchDllLoadDirectory = 0x00000100;
    private const uint SearchSystem32 = 0x00000800;

    internal sealed class BridgeLoadException(int code) : Exception
    {
        internal int Win32Code { get; } = code;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", EntryPoint = "LoadLibraryExW", CharSet = CharSet.Unicode,
        ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr LoadLibraryEx(string path, IntPtr reserved, uint flags);

    internal static IntPtr EnsureBridgeLoaded()
    {
        lock (LoadLock)
        {
            if (LoadedHandle != IntPtr.Zero) return LoadedHandle;
            var handle = LoadLibraryEx(NativePath, IntPtr.Zero, SearchDllLoadDirectory | SearchSystem32);
            if (handle == IntPtr.Zero)
                throw new BridgeLoadException(Marshal.GetLastPInvokeError());
            LoadedHandle = handle;
            return handle;
        }
    }

    static Native()
    {
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, (name, assembly, searchPath) =>
        {
            if (name != "yrl_windows.dll") return IntPtr.Zero;
            return EnsureBridgeLoaded();
        });
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetModuleFileName(IntPtr module, StringBuilder path, uint capacity);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_build_capabilities", CallingConvention = CallingConvention.Cdecl)]
    private static extern int BuildCapabilitiesNative(byte[] output, nuint capacity);

    internal static string BuildCapabilities()
    {
        var buffer = new byte[8192];
        var length = BuildCapabilitiesNative(buffer, (nuint)buffer.Length);
        if (length <= 1 || length > buffer.Length || buffer[length - 1] != 0)
            throw new InvalidOperationException("Invalid native capabilities response");
        var core = new UTF8Encoding(false, true).GetString(buffer, 0, length - 1);
        using var document = System.Text.Json.JsonDocument.Parse(core);
        if (document.RootElement.GetProperty("component_role").GetString() != "windows-client")
            throw new InvalidOperationException("Unexpected native role");
        var path = new StringBuilder(32768);
        var lengthOfPath = GetModuleFileName(LoadedHandle, path, (uint)path.Capacity);
        if (lengthOfPath == 0 || lengthOfPath >= path.Capacity)
            throw new InvalidOperationException("Could not identify loaded native module");
        var loadedPath = Path.GetFullPath(path.ToString());
        if (!string.Equals(loadedPath, NativePath, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Loaded native module differs from packaged DLL");
        // This is a hash of the on-disk file identified by the loaded module handle.
        // It is not a measurement of relocated process memory.
        var hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(loadedPath))).ToLowerInvariant();
        var node = System.Text.Json.Nodes.JsonNode.Parse(core)!.AsObject();
        node["loaded_artifact_sha256"] = hash;
        return node.ToJsonString();
    }
    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_generate_identity", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int GenerateIdentity(byte[] privateKey, byte[] publicKey);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_public_identity", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int PublicIdentity(byte[] privateKey, byte[] publicKey);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_probe", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int Probe([MarshalAs(UnmanagedType.LPUTF8Str)] string host,
        ushort tcp, ushort udp, ushort spa, byte[] gate, byte[] privateKey,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string store);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_connect", CallingConvention = CallingConvention.Cdecl)]
    private static extern long ConnectNative([MarshalAs(UnmanagedType.LPUTF8Str)] string host,
        ushort tcp, ushort udp, ushort spa, byte[] gate, byte[] executor, byte[] privateKey,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string account, byte[] password, nuint passwordLength,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string store);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_disconnect", CallingConvention = CallingConvention.Cdecl)]
    internal static extern void Disconnect(long handle);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_directory_read", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int DirectoryRead(long session, [In] byte[] path, nuint pathLength,
        [Out] byte[] output, nuint capacity);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_download_start", CallingConvention = CallingConvention.Cdecl)]
    internal static extern long DownloadStart(long session, [In] byte[] path, nuint pathLength,
        [In] byte[] target, nuint targetLength);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_upload_start", CallingConvention = CallingConvention.Cdecl)]
    internal static extern long UploadStart(long session, [In] byte[] path, nuint pathLength,
        [In] byte[] local, nuint localLength);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_create_support", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int CreateSupport(long session);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_transport_state", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int TransportState(long session);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_download_poll", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int DownloadPoll(long session, long handle, out ulong done, out ulong total);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_download_cancel", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int DownloadCancel(long session, long handle);

    internal const int TerminalReadCapacity = 65536;

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_terminal_open", CallingConvention = CallingConvention.Cdecl)]
    internal static extern long TerminalOpen(long session, ushort rows, ushort columns);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_terminal_read", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int TerminalRead(long terminal, [Out] byte[] output, nuint capacity);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_terminal_write", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int TerminalWrite(long terminal, byte[] input, nuint length);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_terminal_resize", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int TerminalResize(long terminal, ushort rows, ushort columns);

    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_terminal_close", CallingConvention = CallingConvention.Cdecl)]
    internal static extern void TerminalClose(long terminal);

    internal static unsafe long Connect(string host, ushort tcp, ushort udp, ushort spa,
        byte[] gate, byte[] executor, byte[] privateKey, string account, SecureString secure,
        string store)
    {
        if (secure.Length > 1024) return -1;
        var ptr = Marshal.SecureStringToGlobalAllocUnicode(secure);
        byte[]? password = null;
        try
        {
            var chars = new ReadOnlySpan<char>((char*)ptr, secure.Length);
            password = new byte[Encoding.UTF8.GetByteCount(chars)];
            Encoding.UTF8.GetBytes(chars, password);
            if (password.Length > 1024) return -1;
            return ConnectNative(host, tcp, udp, spa, gate, executor, privateKey,
                account, password, (nuint)password.Length, store);
        }
        finally
        {
            if (password is not null) CryptographicOperations.ZeroMemory(password);
            Marshal.ZeroFreeGlobalAllocUnicode(ptr);
        }
    }
}
