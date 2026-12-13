using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace Yrl.Client;

internal static class Native
{
    [DllImport("yrl_windows.dll", EntryPoint = "yrl_win_build_capabilities", CallingConvention = CallingConvention.Cdecl)]
    private static extern int BuildCapabilitiesNative(byte[] output, nuint capacity);

    internal static string BuildCapabilities()
    {
        var buffer = new byte[8192];
        var length = BuildCapabilitiesNative(buffer, (nuint)buffer.Length);
        if (length <= 1 || length > buffer.Length || buffer[length - 1] != 0)
            throw new InvalidOperationException("Invalid native capabilities response");
        return new UTF8Encoding(false, true).GetString(buffer, 0, length - 1);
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
