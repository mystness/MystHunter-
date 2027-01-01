using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace BedrockCheatScanner.Analyzers;

public static class DotNetBundleExtractor
{
    private static readonly byte[] BundleSignature =
    [
        0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38,
        0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
        0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18,
        0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae
    ];

    public static List<(string Name, byte[] Bytes)> ExtractUserAssemblies(string filePath, int maxAssemblies = 4)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return ExtractFromStream(fs, Path.GetFileNameWithoutExtension(filePath), maxAssemblies);
        }
        catch { return new List<(string, byte[])>(); }
    }

    public static List<(string Name, byte[] Bytes)> ExtractUserAssembliesFromBytes(byte[] data, string hintName, int maxAssemblies = 3)
    {
        if (data == null || data.Length < 16384) return new List<(string, byte[])>();
        try
        {
            using var ms = new MemoryStream(data, false);
            return ExtractFromStream(ms, Path.GetFileNameWithoutExtension(hintName), maxAssemblies);
        }
        catch { return new List<(string, byte[])>(); }
    }

    private static List<(string Name, byte[] Bytes)> ExtractFromStream(Stream fs, string hintStem, int maxAssemblies)
    {
        var result = new List<(string, byte[])>();
        try
        {
            long len = fs.Length;
            if (len < 16384 || len > 180L * 1024 * 1024) return result;

            int probeLen = (int)Math.Min(len, 2 * 1024 * 1024);
            byte[] head = new byte[probeLen];
            int hr = ReadExact(fs, head, 0, probeLen);
            int sigIdx = head.AsSpan(0, hr).IndexOf(BundleSignature);
            if (sigIdx < 8) return result;

            long headerOffset = BinaryPrimitives.ReadInt64LittleEndian(head.AsSpan(sigIdx - 8, 8));
            if (headerOffset <= 0 || headerOffset >= len - 32) return result;

            fs.Position = headerOffset;
            using var br = new BinaryReader(fs, Encoding.UTF8, leaveOpen: true);
            uint major = br.ReadUInt32();
            uint minor = br.ReadUInt32();
            int fileCount = br.ReadInt32();
            if (major is not (1 or 2 or 6) || fileCount <= 0 || fileCount > 4096) return result;

            string bundleId = br.ReadString();
            if (major >= 2)
            {
                br.ReadInt64();
                br.ReadInt64();
                br.ReadInt64();
                br.ReadInt64();
                br.ReadUInt64();
            }

            var candidates = new List<(string Path, long Offset, long Size, long CompSize)>();
            for (int i = 0; i < fileCount; i++)
            {
                long offset = br.ReadInt64();
                long size = br.ReadInt64();
                long compSize = major >= 6 ? br.ReadInt64() : 0;
                byte type = br.ReadByte();
                string relPath = br.ReadString();

                if (type != 1 || !relPath.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) continue;
                if (size < 2048 || size > 12 * 1024 * 1024) continue;
                if (offset <= 0 || offset + (compSize > 0 ? compSize : size) > len) continue;
                if (IsRuntimeAssembly(relPath)) continue;
                candidates.Add((relPath, offset, size, compSize));
            }

            foreach (var c in candidates.OrderByDescending(x => x.Path.Equals(hintStem + ".dll", StringComparison.OrdinalIgnoreCase)).ThenBy(x => x.Size).Take(maxAssemblies))
            {
                try
                {
                    fs.Position = c.Offset;
                    byte[] asmBytes;
                    if (c.CompSize > 0)
                    {
                        byte[] comp = new byte[c.CompSize];
                        if (ReadExact(fs, comp, 0, comp.Length) != comp.Length) continue;
                        using var cms = new MemoryStream(comp, false);
                        using var zs = new ZLibStream(cms, CompressionMode.Decompress);
                        using var oms = new MemoryStream((int)Math.Min(c.Size, 12 * 1024 * 1024));
                        zs.CopyTo(oms);
                        asmBytes = oms.ToArray();
                    }
                    else
                    {
                        asmBytes = new byte[c.Size];
                        if (ReadExact(fs, asmBytes, 0, asmBytes.Length) != asmBytes.Length) continue;
                    }
                    if (asmBytes.Length >= 256 && asmBytes[0] == 'M' && asmBytes[1] == 'Z')
                        result.Add((c.Path, asmBytes));
                }
                catch { }
            }
        }
        catch { }
        return result;
    }

    private static bool IsRuntimeAssembly(string name)
    {
        string fn = Path.GetFileName(name);
        return fn.StartsWith("System.", StringComparison.OrdinalIgnoreCase)
            || fn.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase)
            || fn.StartsWith("Presentation", StringComparison.OrdinalIgnoreCase)
            || fn.StartsWith("UIAutomation", StringComparison.OrdinalIgnoreCase)
            || fn.StartsWith("WindowsBase", StringComparison.OrdinalIgnoreCase)
            || fn.StartsWith("Newtonsoft.", StringComparison.OrdinalIgnoreCase)
            || fn.StartsWith("Guna.", StringComparison.OrdinalIgnoreCase)
            || fn.StartsWith("Siticone", StringComparison.OrdinalIgnoreCase)
            || fn.StartsWith("Bunifu", StringComparison.OrdinalIgnoreCase)
            || fn.StartsWith("MaterialSkin", StringComparison.OrdinalIgnoreCase)
            || fn.Equals("mscorlib.dll", StringComparison.OrdinalIgnoreCase)
            || fn.Equals("netstandard.dll", StringComparison.OrdinalIgnoreCase)
            || fn.Equals("Accessibility.dll", StringComparison.OrdinalIgnoreCase)
            || fn.Equals("DirectWriteForwarder.dll", StringComparison.OrdinalIgnoreCase)
            || fn.Equals("ReachFramework.dll", StringComparison.OrdinalIgnoreCase);
    }

    private static int ReadExact(Stream s, byte[] buf, int off, int count)
    {
        int total = 0;
        while (total < count)
        {
            int r = s.Read(buf, off + total, count - total);
            if (r <= 0) break;
            total += r;
        }
        return total;
    }
}
