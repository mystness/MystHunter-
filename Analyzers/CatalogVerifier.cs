using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace BedrockCheatScanner.Analyzers;

public static class CatalogVerifier
{
    private static readonly ConcurrentDictionary<string, bool> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static Guid DriverActionVerify = new("F750E6C3-38EE-11D1-85E5-00C04FC295EE");

    public static bool IsCatalogSigned(string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        if (Cache.TryGetValue(path, out bool cached)) return cached;
        bool ok = false;
        try
        {
            if (File.Exists(path))
                ok = CheckHashInCatalog(path, useSha256: true) || CheckHashInCatalog(path, useSha256: false);
        }
        catch { ok = false; }
        if (Cache.Count < 8192) Cache[path] = ok;
        return ok;
    }

    private static bool CheckHashInCatalog(string path, bool useSha256)
    {
        IntPtr hCatAdmin = IntPtr.Zero;
        IntPtr hCatInfo = IntPtr.Zero;
        try
        {
            bool acquired = useSha256
                ? CryptCATAdminAcquireContext2(out hCatAdmin, ref DriverActionVerify, "SHA256", IntPtr.Zero, 0)
                : CryptCATAdminAcquireContext(out hCatAdmin, ref DriverActionVerify, 0);
            if (!acquired || hCatAdmin == IntPtr.Zero) return false;

            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            SafeFileHandle hFile = fs.SafeFileHandle;
            if (hFile.IsInvalid) return false;

            int hashLen = 0;
            if (useSha256)
                CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, null, 0);
            else
                CryptCATAdminCalcHashFromFileHandle(hFile, ref hashLen, null, 0);

            if (hashLen <= 0 || hashLen > 128) return false;
            byte[] hash = new byte[hashLen];

            bool hashed = useSha256
                ? CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, hash, 0)
                : CryptCATAdminCalcHashFromFileHandle(hFile, ref hashLen, hash, 0);
            if (!hashed) return false;

            hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, hashLen, 0, IntPtr.Zero);
            return hCatInfo != IntPtr.Zero;
        }
        catch { return false; }
        finally
        {
            if (hCatInfo != IntPtr.Zero && hCatAdmin != IntPtr.Zero)
                CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
            if (hCatAdmin != IntPtr.Zero)
                CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
    }

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext(out IntPtr phCatAdmin, ref Guid pgSubsystem, uint dwFlags);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, ref Guid pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle(SafeFileHandle hFile, ref int pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, SafeFileHandle hFile, ref int pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, int cbHash, uint dwFlags, IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);
}
