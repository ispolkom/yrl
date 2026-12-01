using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Yrl.Client;

internal static class IdentityStore
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public int Length; public IntPtr Data; }
    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref Blob input, IntPtr description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, IntPtr entropy,
        IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr pointer);

    internal static readonly string DirectoryPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "YRL");
    internal static readonly string ProfilePath = Path.Combine(DirectoryPath, "profile_floor.dpapi");
    private static readonly string KeyPath = Path.Combine(DirectoryPath, "identity.dpapi");

    internal static byte[] LoadOrCreate()
    {
        Directory.CreateDirectory(DirectoryPath);
        if (File.Exists(KeyPath)) return Unprotect(File.ReadAllBytes(KeyPath));
        var secret = new byte[32];
        var publicKey = new byte[32];
        if (Native.GenerateIdentity(secret, publicKey) != 0) throw new InvalidOperationException("Не удалось создать ключ устройства");
        try
        {
            var encrypted = Protect(secret);
            try
            {
                using var file = new FileStream(KeyPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                file.Write(encrypted);
                file.Flush(true);
            }
            catch (IOException) when (File.Exists(KeyPath))
            {
                CryptographicOperations.ZeroMemory(secret);
                return Unprotect(File.ReadAllBytes(KeyPath));
            }
            return secret;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(secret);
            throw;
        }
    }

    private static byte[] Protect(byte[] plain) => Transform(plain, true);
    private static byte[] Unprotect(byte[] cipher)
    {
        var plain = Transform(cipher, false);
        if (plain.Length == 32) return plain;
        CryptographicOperations.ZeroMemory(plain);
        throw new InvalidDataException("Повреждён ключ устройства");
    }

    private static unsafe byte[] Transform(byte[] input, bool encrypt)
    {
        if (input.Length == 0 || input.Length > 65536) throw new InvalidDataException("Повреждён файл ключа");
        var ptr = Marshal.AllocHGlobal(input.Length);
        try
        {
            Marshal.Copy(input, 0, ptr, input.Length);
            var blob = new Blob { Length = input.Length, Data = ptr };
            var ok = encrypt
                ? CryptProtectData(ref blob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out var output)
                : CryptUnprotectData(ref blob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, out output);
            if (!ok) throw new InvalidDataException("Не удалось открыть хранилище ключа");
            try
            {
                if (output.Data == IntPtr.Zero || output.Length <= 0 || output.Length > 65536)
                    throw new InvalidDataException("Повреждён файл ключа");
                var result = new byte[output.Length];
                Marshal.Copy(output.Data, result, 0, result.Length);
                return result;
            }
            finally
            {
                if (!encrypt) new Span<byte>((void*)output.Data, output.Length).Clear();
                LocalFree(output.Data);
            }
        }
        finally
        {
            new Span<byte>((void*)ptr, input.Length).Clear();
            Marshal.FreeHGlobal(ptr);
        }
    }
}
