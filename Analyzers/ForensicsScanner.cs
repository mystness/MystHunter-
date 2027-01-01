using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;
using Microsoft.Win32;

namespace BedrockCheatScanner.Analyzers;

public static class ForensicsScanner
{
    public static List<Finding> RunAllForensics(ScanOptions options, ScanStats stats, bool isAdmin)
    {
        var bag = new System.Collections.Concurrent.ConcurrentBag<Finding>();
        var tasks = new[]
        {
            Task.Run(() => { var l = new List<Finding>(); ScanClientFolders(l, stats); ScanPowerShellHistory(l, stats); ScanDefenderExclusions(l); foreach (var f in l) bag.Add(f); }),
            Task.Run(() => { var l = new List<Finding>(); ScanRecycleBin(l, options, stats); foreach (var f in l) bag.Add(f); }),
            Task.Run(() => { var l = new List<Finding>(); ScanStartup(l, options, stats); ScanAlternateDataStreams(l, options, stats); foreach (var f in l) bag.Add(f); })
        };
        try { Task.WaitAll(tasks); } catch { }
        return bag.ToList();
    }

    private static void ScanAlternateDataStreams(List<Finding> findings, ScanOptions options, ScanStats stats)
    {
        string up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string roam = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var roots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Path.Combine(up, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Path.Combine(local, @"Packages\Microsoft.MinecraftUWP_8wekyb3d8bbwe\RoamingState"),
            Path.Combine(local, @"Packages\Microsoft.MinecraftUWP_8wekyb3d8bbwe\LocalState\games\com.mojang"),
            Path.Combine(roam, "Minecraft Bedrock")
        };

        var opts = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = false, AttributesToSkip = FileAttributes.ReparsePoint };
        int checkedCount = 0;

        foreach (string root in roots)
        {
            if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
            var stack = new Stack<(string Dir, int Depth)>();
            stack.Push((root, 2));
            while (stack.Count > 0 && checkedCount < 800)
            {
                var (dir, depth) = stack.Pop();
                try
                {
                    foreach (var fi in new DirectoryInfo(dir).EnumerateFiles("*", opts))
                    {
                        if (++checkedCount > 800) break;
                        CheckFileStreams(fi.FullName, findings, stats);
                    }
                    if (depth > 0)
                    {
                        foreach (var sub in new DirectoryInfo(dir).EnumerateDirectories("*", opts))
                        {
                            if (sub.Name is "minecraftWorlds" or "premium_cache" or "skin_packs" or "node_modules" or ".git") continue;
                            stack.Push((sub.FullName, depth - 1));
                        }
                    }
                }
                catch { }
            }
        }
    }

    private static void CheckFileStreams(string path, List<Finding> findings, ScanStats stats)
    {
        IntPtr h = FindFirstStreamW(path, 0, out WIN32_FIND_STREAM_DATA data, 0);
        if (h == new IntPtr(-1) || h == IntPtr.Zero) return;
        try
        {
            do
            {
                string sn = data.cStreamName;
                if (string.IsNullOrEmpty(sn) || sn == "::$DATA" || sn.StartsWith(":Zone.Identifier:", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (data.StreamSize < 256) continue;
                Interlocked.Increment(ref stats.ForensicItemsChecked);

                string streamPath = path + sn.Replace(":$DATA", "", StringComparison.OrdinalIgnoreCase);
                string cleanName = sn.TrimStart(':').Replace(":$DATA", "", StringComparison.OrdinalIgnoreCase);
                string ext = Path.GetExtension(cleanName).ToLowerInvariant();
                bool isPe = false;
                try
                {
                    using var fs = new FileStream(path + sn, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    byte[] hBuf = new byte[64];
                    if (fs.Read(hBuf, 0, 64) == 64 && hBuf[0] == 'M' && hBuf[1] == 'Z')
                    {
                        int pe = BinaryPrimitives.ReadInt32LittleEndian(hBuf.AsSpan(0x3C, 4));
                        if (pe >= 64 && pe < data.StreamSize - 4) isPe = true;
                    }
                }
                catch { }

                if (isPe || CheatSignatures.ExecutableExtensions.Contains(ext) || CheatSignatures.ZipLikeExtensions.Contains(ext))
                {
                    findings.Add(new Finding
                    {
                        Severity = Severity.Critical,
                        Category = FindingCategory.AlternateDataStream,
                        Score = isPe ? 92 : 76,
                        Title = $"ADS: {Path.GetFileName(path)}{cleanName}",
                        Description = isPe ? "Скрытый PE/DLL внутри NTFS потока (ADS)" : "Скрытый исполняемый файл/архив в NTFS потоке",
                        TargetPath = streamPath,
                        FileSize = data.StreamSize,
                        Evidence = [$"Поток: {sn}", $"Размер: {data.StreamSize / 1024} КБ", isPe ? "Содержит заголовок MZ/PE" : "Подозрительное расширение потока"]
                    });
                }
            }
            while (FindNextStreamW(h, out data));
        }
        finally { FindClose(h); }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_STREAM_DATA
    {
        public long StreamSize;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
        public string cStreamName;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstStreamW(string lpFileName, int InfoLevel, out WIN32_FIND_STREAM_DATA lpFindStreamData, uint dwFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool FindNextStreamW(IntPtr hFindStream, out WIN32_FIND_STREAM_DATA lpFindStreamData);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FindClose(IntPtr hFindFile);

    private static void ScanClientFolders(List<Finding> findings, ScanStats stats)
    {
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string roam = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var roots = new List<(string Label, string Path)>();
        foreach (string pkg in new[] { "Microsoft.MinecraftUWP_8wekyb3d8bbwe", "Microsoft.MinecraftWindowsBeta_8wekyb3d8bbwe" })
        {
            string rs = Path.Combine(local, "Packages", pkg, "RoamingState");
            if (Directory.Exists(rs)) roots.Add(("MCBE RoamingState", rs));
        }
        string gdk = Path.Combine(roam, "Minecraft Bedrock");
        if (Directory.Exists(gdk)) roots.Add(("Minecraft Bedrock", gdk));

        foreach (var (label, root) in roots)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
            try
            {
                foreach (string dir in Directory.EnumerateDirectories(root, "*", SearchOption.TopDirectoryOnly))
                {
                    Interlocked.Increment(ref stats.ForensicItemsChecked);
                    string dn = Path.GetFileName(dir);
                    if (dn is "games" or "Users" or "logs" or "premium_cache" or "screenshots" or "cached_assets" or "cache") continue;
                    var sf = SampleFiles(dir);
                    var sd = SampleDirs(dir);
                    string dl = dn.ToLowerInvariant();
                    bool hasClientLayout = sd.Any(d => d.ToLowerInvariant() is "configs" or "config" or "modules" or "scripts" or "themes")
                        || sf.Any(f =>
                        {
                            string lf = f.ToLowerInvariant();
                            return lf.Contains("config") || lf.Contains("uiscale") || lf.Contains("module")
                                || lf.Contains("hud") || lf.Contains("keybind")
                                || lf.EndsWith(".conf") || lf.EndsWith(".cfg") || lf.EndsWith(".dll")
                                || lf.EndsWith(".enc") || lf.EndsWith("." + dl);
                        });
                    if (hasClientLayout)
                        findings.Add(new Finding
                        {
                            Severity = Severity.High,
                            Category = FindingCategory.ClientArtifact,
                            Score = 78,
                            Title = dn,
                            Description = $"Сторонняя структура клиента ({label})",
                            TargetPath = dir,
                            Timestamp = DirTime(dir),
                            Evidence = sf.Concat(sd.Select(d => d + "/")).Take(8).ToList(),
                            IsMcbeSpecific = true,
                            MatchKind = "MCBE"
                        });
                }
            }
            catch { }
        }
    }

    private static void ScanRecycleBin(List<Finding> findings, ScanOptions options, ScanStats stats)
    {
        foreach (var d in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType is DriveType.Fixed or DriveType.Removable))
        {
            string rb = Path.Combine(d.RootDirectory.FullName, "$Recycle.Bin");
            if (!Directory.Exists(rb)) continue;
            try
            {
                foreach (string sd in Directory.EnumerateDirectories(rb))
                {
                    try
                    {
                        foreach (string iFile in Directory.EnumerateFiles(sd, "$I*", SearchOption.TopDirectoryOnly))
                        {
                            Interlocked.Increment(ref stats.ForensicItemsChecked);
                            var meta = ParseI(iFile);
                            if (meta == null) continue;
                            string rf = Path.Combine(sd, "$R" + Path.GetFileName(iFile)[2..]);
                            if (!File.Exists(rf)) continue;
                            string ext = Path.GetExtension(meta.Value.Path).ToLowerInvariant();
                            if (CheatSignatures.ExecutableExtensions.Contains(ext) || BinaryAnalyzer.HasMzPeHeader(rf))
                            {
                                foreach (var h in BinaryAnalyzer.AnalyzeFile(rf, options, stats))
                                    findings.Add(new Finding
                                    {
                                        Severity = h.Severity >= Severity.High ? Severity.Critical : Severity.High,
                                        Category = FindingCategory.RecycleBin,
                                        Score = Math.Min(h.Score + 15, 100),
                                        Title = Path.GetFileName(meta.Value.Path),
                                        Description = "Удалён в корзину",
                                        TargetPath = $"{meta.Value.Path} [в корзине: {rf}]",
                                        Timestamp = meta.Value.Dt,
                                        Evidence = h.Evidence,
                                        Sha256 = h.Sha256,
                                        FileSize = h.FileSize,
                                        IsMcbeSpecific = h.IsMcbeSpecific,
                                        MatchKind = h.MatchKind
                                    });
                            }
                            else if (CheatSignatures.ZipLikeExtensions.Contains(ext) && options.ScanArchives)
                                findings.AddRange(ArchiveAndPackAnalyzer.AnalyzeArchive(rf, options, stats));
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }
    }

    private static (string Path, DateTimeOffset Dt)? ParseI(string p)
    {
        try
        {
            byte[] d = File.ReadAllBytes(p);
            if (d.Length < 28) return null;
            long v = BinaryPrimitives.ReadInt64LittleEndian(d.AsSpan(0, 8));
            long ft = BinaryPrimitives.ReadInt64LittleEndian(d.AsSpan(16, 8));
            var dt = ft > 0 ? DateTimeOffset.FromFileTime(ft) : DateTimeOffset.MinValue;
            if (v == 2 && d.Length >= 32)
            {
                int cc = BinaryPrimitives.ReadInt32LittleEndian(d.AsSpan(24, 4));
                if (28 + cc * 2 <= d.Length) return (Encoding.Unicode.GetString(d, 28, cc * 2).TrimEnd('\0'), dt);
            }
            if (v == 1 && d.Length >= 544) return (Encoding.Unicode.GetString(d, 24, 520).TrimEnd('\0'), dt);
        }
        catch { }
        return null;
    }

    private static void ScanPowerShellHistory(List<Finding> findings, ScanStats stats)
    {
        string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");
        if (!File.Exists(ps)) return;
        Interlocked.Increment(ref stats.ForensicItemsChecked);
        try
        {
            var hits = new List<string>();
            int max = 0;
            foreach (string l in File.ReadLines(ps))
            {
                string low = l.ToLowerInvariant();
                int ls = 0;
                foreach (var r in CheatSignatures.ScriptSignatures)
                    if (!r.RequiresMinecraftContext && CheatSignatures.MatchesToken(low, r.Token, r.WholeWord))
                        ls += r.Weight;
                if (ls >= 45)
                {
                    max = Math.Max(max, ls);
                    hits.Add(l.Length > 160 ? l[..160] + "..." : l);
                }
            }
            if (hits.Count > 0)
                findings.Add(new Finding
                {
                    Severity = max >= 65 ? Severity.High : Severity.Medium,
                    Category = FindingCategory.WindowsForensics,
                    Score = Math.Min(max, 90),
                    Title = "ConsoleHost_history.txt",
                    Description = "Подозрительные команды PowerShell",
                    TargetPath = ps,
                    Evidence = hits.Distinct().Take(8).ToList()
                });
        }
        catch { }
    }

    private static void ScanStartup(List<Finding> findings, ScanOptions options, ScanStats stats)
    {
        foreach (string rk in new[] { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" })
        {
            foreach (var h in new[] { Registry.CurrentUser, Registry.LocalMachine })
            {
                try
                {
                    using var k = h.OpenSubKey(rk);
                    if (k == null) continue;
                    foreach (string n in k.GetValueNames())
                    {
                        string v = k.GetValue(n)?.ToString() ?? "";
                        string? exe = ExtractStartupTarget(v);
                        if (string.IsNullOrEmpty(exe) || !File.Exists(exe)) continue;
                        if (CheatSignatures.IsSystemTrustedPath(exe) || CheatSignatures.IsOwnScannerPath(exe)) continue;
                        if (!CheatSignatures.IsHighRiskUserLocation(exe)) continue;
                        Interlocked.Increment(ref stats.ForensicItemsChecked);
                        string ext = Path.GetExtension(exe).ToLowerInvariant();
                        List<Finding> inner = CheatSignatures.ExecutableExtensions.Contains(ext) || BinaryAnalyzer.HasMzPeHeader(exe)
                            ? BinaryAnalyzer.AnalyzeFile(exe, options, stats)
                            : CheatSignatures.ScriptAndConfigExtensions.Contains(ext)
                                ? TextScriptAnalyzer.AnalyzeFile(exe, options, stats)
                                : [];
                        foreach (var f in inner)
                            findings.Add(new Finding
                            {
                                Severity = f.Severity >= Severity.High ? Severity.Critical : Severity.High,
                                Category = FindingCategory.NetworkAndSystem,
                                Score = Math.Min(f.Score + 12, 100),
                                Title = Path.GetFileName(exe),
                                Description = "Подозрительный файл в автозагрузке",
                                TargetPath = exe,
                                Evidence = f.Evidence,
                                Sha256 = f.Sha256,
                                FileSize = f.FileSize
                            });
                    }
                }
                catch { }
            }
        }
    }

    private static string? ExtractStartupTarget(string cmd)
    {
        if (string.IsNullOrWhiteSpace(cmd)) return null;
        string s = cmd.Trim();
        if (s.StartsWith('"'))
        {
            int end = s.IndexOf('"', 1);
            return end > 1 ? s[1..end] : s.Trim('"');
        }
        int sp = s.IndexOf(".exe ", StringComparison.OrdinalIgnoreCase);
        if (sp > 0) return s[..(sp + 4)];
        int sp2 = s.IndexOf(' ');
        return sp2 > 0 ? s[..sp2] : s;
    }

    private static void ScanDefenderExclusions(List<Finding> findings)
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths");
            if (k == null) return;
            var hits = k.GetValueNames().Where(CheatSignatures.IsHighRiskUserLocation).ToList();
            if (hits.Count > 0)
                findings.Add(new Finding
                {
                    Severity = Severity.High,
                    Category = FindingCategory.AntiForensics,
                    Score = 62,
                    Title = "Исключения Defender",
                    Description = "Пользовательские папки",
                    TargetPath = @"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths",
                    Evidence = hits.Take(10).ToList()
                });
        }
        catch { }
    }

    private static DateTimeOffset? DirTime(string d) { try { return new DirectoryInfo(d).LastWriteTimeUtc; } catch { return null; } }
    private static List<string> SampleFiles(string d) { try { return Directory.EnumerateFiles(d, "*", SearchOption.TopDirectoryOnly).Select(Path.GetFileName).Where(n => n != null).Take(8).Cast<string>().ToList(); } catch { return []; } }
    private static List<string> SampleDirs(string d) { try { return Directory.EnumerateDirectories(d, "*", SearchOption.TopDirectoryOnly).Select(Path.GetFileName).Where(n => n != null).Take(8).Cast<string>().ToList(); } catch { return []; } }
}
