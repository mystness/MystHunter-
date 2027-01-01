using System.Collections.Concurrent;
using System.Security.Principal;
using BedrockCheatScanner.Analyzers;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.Core;

public static class ScanEngine
{
    private static readonly HashSet<string> HighValueScripts = new(StringComparer.OrdinalIgnoreCase) { ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".ahk", ".au3", ".reg", ".mcfunction", ".ct" };
    private static readonly HashSet<string> MagicSniff = new(StringComparer.OrdinalIgnoreCase)
    {
        "", ".bin", ".tmp", ".dat", ".bak", ".old", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp",
        ".mp3", ".mp4", ".wav", ".ogg", ".ttf", ".otf", ".pdf", ".doc", ".docx", ".ico", ".cfg", ".ini", ".txt", ".json", ".log"
    };
    private static readonly HashSet<string> SkipDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "WinSxS", "node_modules", ".git", ".vs", ".nuget", "Installer", "assembly", "Servicing", "SoftwareDistribution", "SystemApps",
        "Cache", "Code Cache", "GPUCache", "Service Worker", "IndexedDB", "ShaderCache", "GrShaderCache", "Windows.old",
        "System Volume Information", "$WINDOWS.~BT", "$Recycle.Bin", "Reference Assemblies", "Windows Kits", "Panther", "WaaS",
        "$SysReset", "ConfigBackups", "plugin_data", ".gemini", ".kiro", ".vscode", ".lunarclient", "ow-electron", "SteamLibrary",
        "Epic Games", "Riot Games", "Ubisoft", "Origin Games", "Battle.net", "XboxGames", "WindowsApps", "WUDownloadCache",
        "Recovery", "Boot", "EFI", "MSOCache", "PerfLogs", "site-packages", "venv", ".venv", "__pycache__", "vendor", "obj",
        "DerivedDataCache", "Intermediate", "Saved", "Library", "TempState", "LocalCache", "INetCache", "INetCookies",
        "TokenBroker", "AppCache", "SystemAppData", "premium_cache", "minecraftWorlds", "skin_packs", "persona", "Settings"
    };
    private static readonly string[] DeepSkipFragments =
    [
        @"\windows\system32", @"\windows\syswow64", @"\windows\servicing", @"\windows\panther", @"\windows\waas", @"\windows\microsoft.net",
        @"\windows\fonts", @"\windows\globalization", @"\windows\inf", @"\windows\resources", @"\windows\installer", @"\windows\atlasmodules",
        @"\windows\prefetch", @"\windows\winsxs", @"\windows\appcompat", @"\windows\diagnostics", @"\windows\policydefinitions",
        @"\program files\", @"\program files (x86)\", @"\programdata\microsoft\", @"\programdata\ame", @"\programdata\package cache",
        @"\steamlibrary\", @"\steam\steamapps\", @"\epic games\", @"\riot games\", @"\ubisoft\", @"\battle.net\",
        @"\.minecraft\", @"\appdata\local\roblox\", @"\appdata\roaming\blockbench\", @"\appdata\local\temp\_mei",
        @"\.cache\", @"\brave-browser\user data", @"\google\chrome\user data", @"\microsoft\edge\user data",
        @"\microsoftwindows.client.cbs", @"\appdata\local\programs\", @"\appdata\local\discord\", @"\appdata\local\steam\",
        @"\appdata\local\jetbrains\", @"\appdata\local\microsoft\", @"\appdata\local\pip\", @"\appdata\local\npm-cache\",
        @"\microsoft.minecraftuwp_8wekyb3d8bbwe\ac\", @"\microsoft.minecraftwindowsbeta_8wekyb3d8bbwe\ac\"
    ];

    public static bool IsRunningAsAdmin() { try { using var id = WindowsIdentity.GetCurrent(); return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); } catch { return false; } }

    public static ScanReport Run(ScanOptions options, Action<int, int, ScanStats>? onProgress = null, CancellationToken ct = default)
    {
        bool isAdmin = IsRunningAsAdmin(); var stats = new ScanStats(); var bag = new ConcurrentBag<Finding>(); var started = DateTimeOffset.UtcNow;
        Task<ExecutionHistoryLookup>? execTask = options.ScanForensics && !ct.IsCancellationRequested
            ? Task.Run(ExecutionHistoryLookup.Build, ct)
            : null;
        var tList = new List<Task>();
        if (options.ScanMemory && !ct.IsCancellationRequested)
            tList.Add(Task.Run(() => { foreach (var h in StealthAndGhostScanner.RunAll(options, stats, isAdmin)) bag.Add(h); foreach (var h in ProcessMemoryScanner.ScanRunningProcesses(options, stats)) bag.Add(h); }, ct));
        if (options.ScanForensics && !ct.IsCancellationRequested)
        {
            tList.Add(Task.Run(() => { foreach (var h in ForensicsScanner.RunAllForensics(options, stats, isAdmin)) bag.Add(h); }, ct));
            tList.Add(Task.Run(() => { foreach (var h in DeepAdminScanner.RunAll(options, stats, isAdmin)) bag.Add(h); }, ct));
            tList.Add(Task.Run(() =>
            {
                ExecutionHistoryLookup? ex = null;
                try { ex = execTask?.GetAwaiter().GetResult(); } catch { }
                foreach (var h in DeletionTracker.RunAll(stats, isAdmin, ex)) bag.Add(h);
            }, ct));
        }
        if (options.Mode != ScanMode.CustomPath && !ct.IsCancellationRequested)
            tList.Add(Task.Run(() => { foreach (var h in ScanInstalledPacks(options, stats)) bag.Add(h); }, ct));
        else if (options.Mode == ScanMode.CustomPath && !string.IsNullOrWhiteSpace(options.CustomPath) && Directory.Exists(options.CustomPath) && File.Exists(Path.Combine(options.CustomPath, "manifest.json")))
            foreach (var h in ArchiveAndPackAnalyzer.AnalyzeUnpackedPackDirectory(options.CustomPath, options, stats)) bag.Add(h);

        var files = DiscoverFiles(options, stats, ct);
        int total = files.Count, done = 0; long last = Environment.TickCount64;
        if (total > 0) onProgress?.Invoke(0, total, stats);
        try
        {
            int workers = Math.Clamp(Environment.ProcessorCount * 2, 8, 24);
            Parallel.ForEach(Partitioner.Create(files, true), new ParallelOptions { MaxDegreeOfParallelism = workers, CancellationToken = ct }, f => ProcessOne(f, options, stats, bag, total, ref done, ref last, onProgress, ct));
        }
        catch (OperationCanceledException) { }
        try { Task.WaitAll(tList.ToArray(), ct); } catch { }

        ExecutionHistoryLookup? execIdx = null;
        if (execTask != null && !ct.IsCancellationRequested)
        {
            try { execIdx = execTask.GetAwaiter().GetResult(); } catch { }
        }
        var findings = bag.GroupBy(f => $"{f.Category}|{f.Title}|{f.TargetPath}", StringComparer.OrdinalIgnoreCase).Select(g => g.OrderByDescending(x => x.Score).First()).OrderByDescending(f => f.Severity).ThenByDescending(f => f.Score).ThenBy(f => f.TargetPath, StringComparer.OrdinalIgnoreCase).ToList();
        if (execIdx != null && !ct.IsCancellationRequested)
        {
            foreach (var f in findings)
            {
                var ex = execIdx.Lookup(f.TargetPath);
                if (!ex.HasAny) continue;
                f.LastRunUtc = ex.LastRunUtc;
                f.LastRunSource = ex.LastRunSource;
                f.RunCount = ex.RunCount;
                f.ExecutionSources = ex.Sources;
            }
            var ghostFindings = execIdx.DetectGhostAndCleanerArtifacts();
            if (ghostFindings.Count > 0)
            {
                findings.AddRange(ghostFindings);
                findings = findings.GroupBy(f => $"{f.Category}|{f.Title}|{f.TargetPath}", StringComparer.OrdinalIgnoreCase).Select(g => g.OrderByDescending(x => x.Score).First()).OrderByDescending(f => f.Severity).ThenByDescending(f => f.Score).ThenBy(f => f.TargetPath, StringComparer.OrdinalIgnoreCase).ToList();
            }
        }
        var chance = ChanceEvaluator.Evaluate(findings);
        return new ScanReport { IsAdmin = isAdmin, Mode = options.Mode, CustomPath = options.CustomPath, StartedAt = started, FinishedAt = DateTimeOffset.UtcNow, Stats = stats, Findings = findings, OverallRiskScore = chance.Percent, Verdict = $"{chance.Label} ({chance.Percent}%)", Chance = chance };
    }

    private static void ProcessOne(string file, ScanOptions options, ScanStats stats, ConcurrentBag<Finding> bag, int total, ref int done, ref long last, Action<int, int, ScanStats>? onProgress, CancellationToken ct)
    {
        if (ct.IsCancellationRequested) return;
        int cur = Interlocked.Increment(ref done); Interlocked.Increment(ref stats.FilesScanned);
        long now = Environment.TickCount64;
        if (now - Volatile.Read(ref last) >= 120 || cur == total) { Volatile.Write(ref last, now); onProgress?.Invoke(cur, total, stats); }
        try
        {
            int before = bag.Count;
            if (!CheatSignatures.IsOwnScannerPath(file))
            {
                string ext = Path.GetExtension(file);
                if (CheatSignatures.ExecutableExtensions.Contains(ext)) { foreach (var h in BinaryAnalyzer.AnalyzeFile(file, options, stats)) bag.Add(h); }
                else if (options.ScanArchives && CheatSignatures.ZipLikeExtensions.Contains(ext)) { foreach (var h in ArchiveAndPackAnalyzer.AnalyzeArchive(file, options, stats)) bag.Add(h); }
                else if (CheatSignatures.ScriptAndConfigExtensions.Contains(ext))
                {
                    if (options.SniffMagicBytes && MagicSniff.Contains(ext) && BinaryAnalyzer.HasMzPeHeader(file))
                        foreach (var h in BinaryAnalyzer.AnalyzeFile(file, options, stats, true)) bag.Add(h);
                    else
                        foreach (var h in TextScriptAnalyzer.AnalyzeFile(file, options, stats)) bag.Add(h);
                }
                else if (options.SniffMagicBytes && MagicSniff.Contains(ext) && BinaryAnalyzer.HasMzPeHeader(file)) { foreach (var h in BinaryAnalyzer.AnalyzeFile(file, options, stats, true)) bag.Add(h); }
            }
            if (bag.Count > before) Volatile.Write(ref stats.HitsFound, bag.Count);
        }
        catch { Interlocked.Increment(ref stats.ErrorsCount); }
    }

    private static List<Finding> ScanInstalledPacks(ScanOptions options, ScanStats stats)
    {
        var f = new List<Finding>();
        string l = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), r = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var roots = new List<string> { Path.Combine(l, @"Packages\Microsoft.MinecraftUWP_8wekyb3d8bbwe\LocalState\games\com.mojang"), Path.Combine(l, @"Packages\Microsoft.MinecraftWindowsBeta_8wekyb3d8bbwe\LocalState\games\com.mojang") };
        string gdk = Path.Combine(r, @"Minecraft Bedrock\Users"); if (Directory.Exists(gdk)) try { foreach (string u in Directory.EnumerateDirectories(gdk)) roots.Add(Path.Combine(u, @"games\com.mojang")); } catch { }
        string levi = Path.Combine(l, @"LeviLauncher\Instances");
        if (Directory.Exists(levi))
        {
            try
            {
                foreach (string inst in Directory.EnumerateDirectories(levi))
                {
                    roots.Add(Path.Combine(inst, @"games\com.mojang"));
                    string ld = Path.Combine(inst, @"Users");
                    if (Directory.Exists(ld))
                        foreach (string u in Directory.EnumerateDirectories(ld)) roots.Add(Path.Combine(u, @"games\com.mojang"));
                }
            }
            catch { }
        }
        foreach (string cm in roots.Distinct(StringComparer.OrdinalIgnoreCase).Where(Directory.Exists))
        {
            f.AddRange(ArchiveAndPackAnalyzer.CheckOptionsTxt(Path.Combine(cm, "minecraftpe", "options.txt")));
            foreach (string pf in new[] { "resource_packs", "behavior_packs", "development_resource_packs", "development_behavior_packs", "global_resource_packs" })
            { string d = Path.Combine(cm, pf); if (Directory.Exists(d)) try { foreach (string sub in Directory.EnumerateDirectories(d)) f.AddRange(ArchiveAndPackAnalyzer.AnalyzeUnpackedPackDirectory(sub, options, stats)); } catch { } }
        }
        return f;
    }

    private static List<string> DiscoverFiles(ScanOptions options, ScanStats stats, CancellationToken ct)
    {
        if (options.Mode == ScanMode.CustomPath && !string.IsNullOrWhiteSpace(options.CustomPath))
            return File.Exists(options.CustomPath) ? [Path.GetFullPath(options.CustomPath)] : Directory.Exists(options.CustomPath) ? Collect([(Path.GetFullPath(options.CustomPath), 20)], options, stats, ct) : [];
        var roots = new List<(string, int)>();
        string up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), l = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), r = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        roots.Add((Path.Combine(l, @"Packages\Microsoft.MinecraftUWP_8wekyb3d8bbwe"), 10)); roots.Add((Path.Combine(l, @"Packages\Microsoft.MinecraftWindowsBeta_8wekyb3d8bbwe"), 10)); roots.Add((Path.Combine(r, "Minecraft Bedrock"), 10));
        if (options.Mode == ScanMode.Quick)
        {
            roots.Add((Path.Combine(up, "Downloads"), 5)); roots.Add((Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), 5)); roots.Add((Path.GetTempPath(), 3));
            roots.Add((Path.Combine(l, "Temp"), 3)); roots.Add((Path.Combine(r, @"Microsoft\Windows\Start Menu\Programs\Startup"), 3)); roots.Add((Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), 4));
            foreach (var p in new[] { (r, 3), (l, 2) }) if (Directory.Exists(p.Item1)) try { foreach (string d in Directory.EnumerateDirectories(p.Item1)) if (Path.GetFileName(d) is not ("Packages" or "Microsoft" or "Google" or "BraveSoftware" or "Mozilla" or "Yandex" or "Steam" or "EpicGamesLauncher" or "NVIDIA" or "AMD" or "Intel" or "D3DSCache" or "Comms" or "ConnectedDevicesPlatform" or "Publishers" or "Temp" or "Programs")) roots.Add((d, p.Item2)); } catch { }
        }
        else if (options.Mode == ScanMode.Full) { roots.Add((up, 9)); roots.Add((@"C:\Windows\Temp", 4)); roots.Add((Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), 4)); }
        else foreach (var d in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType is DriveType.Fixed or DriveType.Removable)) roots.Add((d.RootDirectory.FullName, 12));
        return Collect(roots, options, stats, ct);
    }

    private static List<string> Collect(List<(string Path, int MaxDepth)> roots, ScanOptions options, ScanStats stats, CancellationToken ct)
    {
        var res = new ConcurrentBag<string>();
        var sd = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        var sf = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        var opts = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = false, AttributesToSkip = FileAttributes.ReparsePoint };
        bool deep = options.Mode == ScanMode.Deep;

        var seeds = new List<(string Dir, int Depth)>();
        foreach (var (p, d) in roots)
        {
            if (!Directory.Exists(p) || !sd.TryAdd(p, 0)) continue;
            try
            {
                foreach (var e in new DirectoryInfo(p).EnumerateFileSystemInfos("*", opts))
                {
                    if (ct.IsCancellationRequested) break;
                    if ((e.Attributes & FileAttributes.Directory) != 0)
                    {
                        if (d <= 0 || SkipDirNames.Contains(e.Name)) continue;
                        string sp = e.FullName;
                        if (deep && IsDeepSkipped(sp)) continue;
                        if (sd.TryAdd(sp, 0)) seeds.Add((sp, d - 1));
                    }
                    else if (ShouldQueue(e.FullName, e.Extension, ((FileInfo)e).Length, options) && sf.TryAdd(e.FullName, 0))
                    {
                        res.Add(e.FullName);
                    }
                }
            }
            catch { Interlocked.Increment(ref stats.AccessDeniedCount); }
        }

        try
        {
            int workers = Math.Clamp(Environment.ProcessorCount, 4, 12);
            Parallel.ForEach(seeds, new ParallelOptions { MaxDegreeOfParallelism = workers, CancellationToken = ct }, seed =>
            {
                var st = new Stack<(string Dir, int Depth)>();
                st.Push(seed);
                while (st.Count > 0 && !ct.IsCancellationRequested)
                {
                    var (dir, depth) = st.Pop();
                    if (depth < 0) continue;
                    try
                    {
                        foreach (var e in new DirectoryInfo(dir).EnumerateFileSystemInfos("*", opts))
                        {
                            if (ct.IsCancellationRequested) break;
                            if ((e.Attributes & FileAttributes.Directory) != 0)
                            {
                                if (depth == 0 || SkipDirNames.Contains(e.Name)) continue;
                                string sp = e.FullName;
                                if (deep && IsDeepSkipped(sp)) continue;
                                if (sd.TryAdd(sp, 0)) st.Push((sp, depth - 1));
                            }
                            else if (ShouldQueue(e.FullName, e.Extension, ((FileInfo)e).Length, options) && sf.TryAdd(e.FullName, 0))
                            {
                                res.Add(e.FullName);
                            }
                        }
                    }
                    catch { Interlocked.Increment(ref stats.AccessDeniedCount); }
                }
            });
        }
        catch (OperationCanceledException) { }
        return res.ToList();
    }

    private static bool IsDeepSkipped(string path)
    {
        foreach (string f in DeepSkipFragments)
            if (path.Contains(f, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static bool ShouldQueue(string path, string ext, long size, ScanOptions options)
    {
        if (size <= 0 || CheatSignatures.IsOwnScannerPath(path)) return false;
        if (CheatSignatures.ExecutableExtensions.Contains(ext)) return size <= options.MaxFileSizeBytes && !path.Contains(@"\appdata\local\temp\_mei", StringComparison.OrdinalIgnoreCase);
        if (options.ScanArchives && CheatSignatures.ZipLikeExtensions.Contains(ext)) { bool mc = ext.Equals(".mcpack", StringComparison.OrdinalIgnoreCase) || ext.Equals(".mcaddon", StringComparison.OrdinalIgnoreCase) || ext.Equals(".mcworld", StringComparison.OrdinalIgnoreCase); if (!mc && options.Mode == ScanMode.Deep && !CheatSignatures.IsHighRiskUserLocation(path) && size > 16L * 1024 * 1024) return false; return size <= options.MaxArchiveSizeBytes; }
        if (HighValueScripts.Contains(ext)) return ext.Equals(".ct", StringComparison.OrdinalIgnoreCase) ? size <= 4L * 1024 * 1024 : size <= 2L * 1024 * 1024 && CheatSignatures.IsHighRiskUserLocation(path);
        if (CheatSignatures.ScriptAndConfigExtensions.Contains(ext))
        {
            if (size <= 512L * 1024 && CheatSignatures.IsHighRiskUserLocation(path) && !ext.Equals(".txt", StringComparison.OrdinalIgnoreCase) && !ext.Equals(".log", StringComparison.OrdinalIgnoreCase) && !ext.Equals(".md", StringComparison.OrdinalIgnoreCase)) return true;
            if (size <= 512L * 1024) { string l = path.ToLowerInvariant(); if (l.Contains("roamingstate") || l.Contains("com.mojang")) return true; }
        }
        if (options.SniffMagicBytes && MagicSniff.Contains(ext)) return size >= 4096 && size <= 25L * 1024 * 1024 && (options.Mode == ScanMode.CustomPath || (CheatSignatures.IsHighRiskUserLocation(path) && !path.Contains(@"\pictures\", StringComparison.OrdinalIgnoreCase) && !path.Contains(@"\videos\", StringComparison.OrdinalIgnoreCase) && !path.Contains(@"\music\", StringComparison.OrdinalIgnoreCase))) && !path.Contains(@"\appdata\local\roblox\", StringComparison.OrdinalIgnoreCase);
        return false;
    }
}
