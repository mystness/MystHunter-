using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;
using Microsoft.Win32;

namespace BedrockCheatScanner.Analyzers;

public sealed class FileExecutionInfo
{
    public DateTimeOffset? LastRunUtc { get; set; }
    public DateTimeOffset? FirstRunUtc { get; set; }
    public string LastRunSource { get; set; } = "";
    public int? RunCount { get; set; }
    public bool IsRunningNow { get; set; }
    public int? ActivePid { get; set; }
    public List<string> Sources { get; } = new();

    public bool HasAny => IsRunningNow || LastRunUtc.HasValue || Sources.Count > 0;
}

public sealed class ExecutionHistoryLookup
{
    private readonly Dictionary<string, DateTimeOffset> _bam = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _pca = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (DateTimeOffset? Last, int Count)> _userAssist = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (DateTimeOffset First, DateTimeOffset Last)> _prefetch = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (DateTimeOffset Time, string Source)> _recentByName = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _appCompat = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _muiCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (int Pid, DateTimeOffset Start)> _running = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _recent = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<(string DevicePrefix, string DriveRoot)> _dosDevices = new();

    public static ExecutionHistoryLookup Build()
    {
        var idx = new ExecutionHistoryLookup();
        idx.LoadDosDevices();
        var tasks = new[]
        {
            Task.Run(idx.LoadRunningProcesses),
            Task.Run(idx.LoadBam),
            Task.Run(idx.LoadPcaLaunchDic),
            Task.Run(idx.LoadUserAssist),
            Task.Run(idx.LoadPrefetch),
            Task.Run(idx.LoadAppCompatAndMui),
            Task.Run(idx.LoadRecent)
        };
        try { Task.WaitAll(tasks); } catch { }
        idx.IndexRecentNames();
        return idx;
    }

    public bool TryGetRecentExecutionByPath(string fullPath, TimeSpan maxAge, out DateTimeOffset lastRun, out string source)
    {
        lastRun = DateTimeOffset.MinValue;
        source = "";
        if (string.IsNullOrWhiteSpace(fullPath)) return false;
        string norm = NormalizePath(ResolveCleanPath(fullPath));
        if (string.IsNullOrEmpty(norm)) return false;
        var cutoff = DateTimeOffset.UtcNow - maxAge;
        var nowMax = DateTimeOffset.UtcNow.AddMinutes(5);
        var bestTime = DateTimeOffset.MinValue;
        string bestSrc = "";

        if (_bam.TryGetValue(norm, out var bamDt) && bamDt >= cutoff && bamDt <= nowMax && bamDt > bestTime) { bestTime = bamDt; bestSrc = "BAM"; }
        if (_pca.TryGetValue(norm, out var pcaDt) && pcaDt >= cutoff && pcaDt <= nowMax && pcaDt > bestTime) { bestTime = pcaDt; bestSrc = "PCA"; }
        if (_userAssist.TryGetValue(norm, out var ua) && ua.Last.HasValue && ua.Last.Value >= cutoff && ua.Last.Value <= nowMax && ua.Last.Value > bestTime) { bestTime = ua.Last.Value; bestSrc = "UserAssist"; }
        string fn = Path.GetFileName(norm).ToUpperInvariant();
        if (!string.IsNullOrEmpty(fn) && _prefetch.TryGetValue(fn, out var pf) && pf.Last >= cutoff && pf.Last <= nowMax && pf.Last > bestTime) { bestTime = pf.Last; bestSrc = "Prefetch"; }

        lastRun = bestTime;
        source = bestSrc;
        return !string.IsNullOrEmpty(bestSrc);
    }

    public bool TryGetRecentExecutionByName(string fileName, TimeSpan maxAge, out DateTimeOffset lastRun, out string source)
    {
        lastRun = DateTimeOffset.MinValue;
        source = "";
        if (string.IsNullOrWhiteSpace(fileName)) return false;
        string key = Path.GetFileName(fileName).ToUpperInvariant();
        if (_recentByName.TryGetValue(key, out var rec) && rec.Time >= DateTimeOffset.UtcNow - maxAge)
        {
            lastRun = rec.Time;
            source = rec.Source;
            return true;
        }
        return false;
    }

    private void IndexRecentNames()
    {
        void Reg(string pathOrName, DateTimeOffset dt, string src)
        {
            if (dt.Year < 2005 || dt > DateTimeOffset.UtcNow.AddMinutes(5)) return;
            string fn = Path.GetFileName(pathOrName).ToUpperInvariant();
            if (string.IsNullOrEmpty(fn)) return;
            if (!_recentByName.TryGetValue(fn, out var prev) || dt > prev.Time)
                _recentByName[fn] = (dt, src);
        }

        foreach (var kv in _bam) Reg(kv.Key, kv.Value, "BAM");
        foreach (var kv in _pca) Reg(kv.Key, kv.Value, "PCA");
        foreach (var kv in _userAssist) if (kv.Value.Last.HasValue) Reg(kv.Key, kv.Value.Last.Value, "UserAssist");
        foreach (var kv in _prefetch) Reg(kv.Key, kv.Value.Last, "Prefetch");
    }

    public FileExecutionInfo Lookup(string targetPath)
    {
        var info = new FileExecutionInfo();
        string clean = ResolveCleanPath(targetPath);
        if (string.IsNullOrEmpty(clean)) return info;
        string norm = NormalizePath(clean);
        string fileName = Path.GetFileName(clean);
        string fileNoExt = Path.GetFileNameWithoutExtension(clean);
        string ext = Path.GetExtension(clean).ToLowerInvariant();

        if (_running.TryGetValue(norm, out var run))
        {
            info.IsRunningNow = true;
            info.ActivePid = run.Pid;
            info.Sources.Add($"Активен сейчас (PID {run.Pid}, старт {run.Start.ToLocalTime():dd.MM.yyyy HH:mm:ss})");
            UpdateLatest(info, run.Start, "сейчас");
        }

        if (_bam.TryGetValue(norm, out var bamDt))
        {
            info.Sources.Add($"BAM: {bamDt.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
            UpdateLatest(info, bamDt, "BAM");
        }

        if (_pca.TryGetValue(norm, out var pcaDt))
        {
            info.Sources.Add($"PCA: {pcaDt.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
            UpdateLatest(info, pcaDt, "PCA");
        }

        if (_userAssist.TryGetValue(norm, out var ua))
        {
            if (ua.Count > 0) info.RunCount = ua.Count;
            if (ua.Last.HasValue)
            {
                info.Sources.Add($"UserAssist: {ua.Count} зап., посл. {ua.Last.Value.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
                UpdateLatest(info, ua.Last.Value, "UserAssist");
            }
            else if (ua.Count > 0)
            {
                info.Sources.Add($"UserAssist: {ua.Count} зап.");
            }
        }

        if (ext is ".exe" or ".com" or ".scr" && !string.IsNullOrEmpty(fileName) && _prefetch.TryGetValue(fileName.ToUpperInvariant(), out var pf))
        {
            if (!info.FirstRunUtc.HasValue || pf.First < info.FirstRunUtc.Value) info.FirstRunUtc = pf.First;
            info.Sources.Add($"Prefetch: посл. {pf.Last.ToLocalTime():dd.MM.yyyy HH:mm:ss} (перв. {pf.First.ToLocalTime():dd.MM.yyyy HH:mm:ss})");
            UpdateLatest(info, pf.Last, "Prefetch");
        }

        if (_appCompat.Contains(norm))
            info.Sources.Add("AppCompat Store: подтверждён запуск через оболочку");

        if (_muiCache.Contains(norm))
            info.Sources.Add("MUICache: файл запускался/отображался в Windows");

        if (!string.IsNullOrEmpty(fileName) && _recent.TryGetValue(fileName, out var recDt))
        {
            info.Sources.Add($"Recent: открывался {recDt.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
            if (!info.LastRunUtc.HasValue) UpdateLatest(info, recDt, "Recent");
        }
        else if (!string.IsNullOrEmpty(fileNoExt) && _recent.TryGetValue(fileNoExt, out var recDt2))
        {
            info.Sources.Add($"Recent: открывался {recDt2.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
            if (!info.LastRunUtc.HasValue) UpdateLatest(info, recDt2, "Recent");
        }

        if (File.Exists(clean))
        {
            try
            {
                var fi = new FileInfo(clean);
                if (fi.LastAccessTimeUtc > DateTime.UtcNow.AddYears(-10))
                {
                    var accessDto = new DateTimeOffset(fi.LastAccessTimeUtc, TimeSpan.Zero);
                    info.Sources.Add($"Доступ к файлу (FS): {accessDto.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
                    if (!info.LastRunUtc.HasValue && ext is not (".exe" or ".dll" or ".sys" or ".asi"))
                        UpdateLatest(info, accessDto, "FS Access");
                }
            }
            catch { }
        }

        return info;
    }

    public List<Finding> DetectGhostAndCleanerArtifacts()
    {
        var findings = new List<Finding>();
        var cutoff60 = DateTimeOffset.UtcNow.AddMinutes(-60);
        var cutoff45 = DateTimeOffset.UtcNow.AddMinutes(-45);

        string[] skipFragments =
        [
            @"\appdata\local\programs\", @"\microsoft\", @"\google\", @"\bravesoftware\", @"\discord\",
            @"\steam\", @"\dotnet\", @"\squirreltemp\", @"\nuget\", @"\windows\", @"\program files",
            "unins0", "setup", "update", "installer", "msiexec", "mysthunter"
        ];

        var recentRuns = new Dictionary<string, (DateTimeOffset Time, List<string> Sources, int Count)>(StringComparer.OrdinalIgnoreCase);

        void AddRun(string normPath, DateTimeOffset dt, string source, int count = 0)
        {
            if (dt < cutoff60 || dt > DateTimeOffset.UtcNow.AddMinutes(5)) return;
            if (!recentRuns.TryGetValue(normPath, out var cur))
            {
                recentRuns[normPath] = (dt, [source], count);
                return;
            }
            cur.Sources.Add(source);
            if (dt > cur.Time) cur.Time = dt;
            if (count > cur.Count) cur.Count = count;
            recentRuns[normPath] = cur;
        }

        foreach (var kv in _bam) AddRun(kv.Key, kv.Value, "BAM");
        foreach (var kv in _pca) AddRun(kv.Key, kv.Value, "PCA");
        foreach (var kv in _userAssist) if (kv.Value.Last.HasValue) AddRun(kv.Key, kv.Value.Last.Value, "UserAssist", kv.Value.Count);

        int missingPcaInBam = 0;
        var missingPcaSamples = new List<string>();

        foreach (var kv in recentRuns.OrderByDescending(x => x.Value.Time))
        {
            string p = kv.Key;
            var (dt, srcs, cnt) = kv.Value;
            if (!p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
            if (CheatSignatures.IsOwnScannerPath(p) || CheatSignatures.IsSystemTrustedPath(p)) continue;
            if (skipFragments.Any(s => p.Contains(s, StringComparison.OrdinalIgnoreCase))) continue;

            if (dt >= cutoff45 && srcs.Contains("PCA") && !srcs.Contains("BAM") && _bam.Count > 0 && CheatSignatures.IsHighRiskUserLocation(p))
            {
                missingPcaInBam++;
                if (missingPcaSamples.Count < 6) missingPcaSamples.Add($"[{dt.ToLocalTime():HH:mm:ss}] {p}");
            }

            if (!CheatSignatures.IsHighRiskUserLocation(p) || File.Exists(p)) continue;

            double mins = (DateTimeOffset.UtcNow - dt).TotalMinutes;
            int score = mins <= 15 ? 78 : 64;
            var ev = new List<string>
            {
                $"Последний запуск: {dt.ToLocalTime():dd.MM.yyyy HH:mm:ss} ({(int)Math.Max(0, mins)} мин. назад)",
                $"Источники: {string.Join(", ", srcs.Distinct())}{(cnt > 0 ? $" (запусков: {cnt})" : "")}",
                "Файл отсутствует на диске (удалён / самоудаление / чистилка)"
            };
            findings.Add(new Finding
            {
                Severity = score >= 75 ? Severity.High : Severity.Medium,
                Category = FindingCategory.WindowsForensics,
                Score = score,
                Title = $"Запущен и удалён: {Path.GetFileName(p)}",
                Description = "EXE запускался недавно по данным Windows, но уже удалён с диска",
                TargetPath = p,
                Timestamp = dt,
                LastRunUtc = dt,
                LastRunSource = srcs.FirstOrDefault() ?? "BAM",
                RunCount = cnt > 0 ? cnt : null,
                ExecutionSources = ev.ToList(),
                Evidence = ev
            });
        }

        if (missingPcaInBam >= 2)
        {
            findings.Add(new Finding
            {
                Severity = Severity.High,
                Category = FindingCategory.AntiForensics,
                Score = 74,
                Title = $"Возможная очистка BAM ({missingPcaInBam})",
                Description = "Недавние запуски из PCA отсутствуют в BAM (признак умной чистилки)",
                TargetPath = @"HKLM\SYSTEM\CurrentControlSet\Services\bam",
                Evidence = missingPcaSamples
            });
        }

        int recentLaunches45 = recentRuns.Count(kv => kv.Value.Time >= cutoff45 && kv.Key.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
        if (recentLaunches45 >= 2 && IsServiceEnabled("SysMain"))
        {
            int recentPf = _prefetch.Count(kv => kv.Value.Last >= cutoff45);
            if (recentPf == 0)
            {
                findings.Add(new Finding
                {
                    Severity = Severity.Critical,
                    Category = FindingCategory.AntiForensics,
                    Score = 84,
                    Title = "Выборочная очистка Prefetch",
                    Description = "Есть недавние запуски в BAM/PCA, но за 45 мин. нет ни одного свежего .pf",
                    TargetPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch"),
                    Evidence = [$"Свежих запусков (BAM/PCA, 45 мин.): {recentLaunches45}", "Свежих .pf файлов: 0", "Служба SysMain включена"]
                });
            }
        }

        return findings;
    }

    private static bool IsServiceEnabled(string serviceName)
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}");
            if (k == null) return false;
            return k.GetValue("Start") is int st && st != 4;
        }
        catch { return false; }
    }

    private static void UpdateLatest(FileExecutionInfo info, DateTimeOffset dt, string source)
    {
        if (dt.Year < 2005 || dt > DateTimeOffset.UtcNow.AddDays(2)) return;
        if (!info.LastRunUtc.HasValue || dt > info.LastRunUtc.Value || source == "сейчас")
        {
            if (info.LastRunSource == "сейчас" && source != "сейчас") return;
            info.LastRunUtc = dt;
            info.LastRunSource = source;
        }
    }

    private void LoadDosDevices()
    {
        var sb = new StringBuilder(512);
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                string drive = d.Name.TrimEnd('\\');
                sb.Clear();
                if (QueryDosDeviceW(drive, sb, sb.Capacity) > 0)
                    _dosDevices.Add((sb.ToString(), drive));
            }
            catch { }
        }
    }

    private string MapDevicePath(string path)
    {
        foreach (var (dev, root) in _dosDevices)
        {
            if (path.StartsWith(dev, StringComparison.OrdinalIgnoreCase))
                return root + path[dev.Length..];
        }
        return path;
    }

    private void LoadRunningProcesses()
    {
        try
        {
            var sb = new StringBuilder(520);
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id <= 4) continue;
                    IntPtr h = OpenProcess(0x1000, false, p.Id);
                    if (h == IntPtr.Zero) continue;
                    try
                    {
                        sb.Clear();
                        int cap = sb.Capacity;
                        if (!QueryFullProcessImageNameW(h, 0, sb, ref cap) || cap <= 0) continue;
                        string ep = sb.ToString();
                        DateTimeOffset st = DateTimeOffset.MinValue;
                        if (GetProcessTimes(h, out long ct, out _, out _, out _) && ct > 0)
                            try { st = DateTimeOffset.FromFileTime(ct).ToUniversalTime(); } catch { }
                        _running[NormalizePath(ep)] = (p.Id, st);
                    }
                    finally { CloseHandle(h); }
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }
        }
        catch { }
    }

    private void LoadBam()
    {
        foreach (string rp in new[] { @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings", @"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings" })
        {
            try
            {
                using var bk = Registry.LocalMachine.OpenSubKey(rp);
                if (bk == null) continue;
                foreach (string sid in bk.GetSubKeyNames())
                {
                    try
                    {
                        using var sk = bk.OpenSubKey(sid);
                        if (sk == null) continue;
                        foreach (string vn in sk.GetValueNames())
                        {
                            if (!vn.Contains('\\') || sk.GetValue(vn) is not byte[] raw || raw.Length < 8) continue;
                            long ft = BinaryPrimitives.ReadInt64LittleEndian(raw.AsSpan(0, 8));
                            if (ft <= 0) continue;
                            DateTimeOffset dt;
                            try { dt = DateTimeOffset.FromFileTime(ft).ToUniversalTime(); } catch { continue; }
                            string mapped = NormalizePath(MapDevicePath(vn));
                            if (!_bam.TryGetValue(mapped, out var prev) || dt > prev) _bam[mapped] = dt;
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }
    }

    private void LoadPcaLaunchDic()
    {
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"appcompat\pca\PcaAppLaunchDic.txt");
        if (!File.Exists(path)) return;
        try
        {
            foreach (string line in File.ReadLines(path))
            {
                int sep = line.LastIndexOf('|');
                if (sep <= 3 || sep + 1 >= line.Length) continue;
                string exe = line[..sep].Trim();
                string tsStr = line[(sep + 1)..].Trim();
                if (!DateTime.TryParseExact(tsStr, ["yyyy-MM-dd HH:mm:ss.fff", "yyyy-MM-dd HH:mm:ss"], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt))
                    continue;
                string norm = NormalizePath(exe);
                var dto = new DateTimeOffset(dt, TimeSpan.Zero);
                if (!_pca.TryGetValue(norm, out var prev) || dto > prev) _pca[norm] = dto;
            }
        }
        catch { }
    }

    private void LoadUserAssist()
    {
        try
        {
            using var root = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
            if (root == null) return;
            foreach (string g in root.GetSubKeyNames())
            {
                try
                {
                    using var ck = root.OpenSubKey($@"{g}\Count");
                    if (ck == null) continue;
                    foreach (string enc in ck.GetValueNames())
                    {
                        if (ck.GetValue(enc) is not byte[] d || d.Length < 12) continue;
                        string dec = ExpandKnownGuids(Rot13(enc));
                        if (!dec.Contains('\\')) continue;
                        int cnt = BinaryPrimitives.ReadInt32LittleEndian(d.AsSpan(4, 4));
                        DateTimeOffset? last = null;
                        if (d.Length >= 68)
                        {
                            long ft = BinaryPrimitives.ReadInt64LittleEndian(d.AsSpan(60, 8));
                            if (ft > 0) try { last = DateTimeOffset.FromFileTime(ft).ToUniversalTime(); } catch { }
                        }
                        string norm = NormalizePath(dec);
                        if (!_userAssist.TryGetValue(norm, out var prev) || (last.HasValue && (!prev.Last.HasValue || last.Value > prev.Last.Value)))
                            _userAssist[norm] = (last, Math.Max(cnt, prev.Count));
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    private void LoadPrefetch()
    {
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        if (!Directory.Exists(dir)) return;
        try
        {
            foreach (string pf in Directory.EnumerateFiles(dir, "*.pf", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var fi = new FileInfo(pf);
                    string stem = Path.GetFileNameWithoutExtension(fi.Name);
                    int dash = stem.LastIndexOf('-');
                    if (dash <= 0) continue;
                    string exeKey = stem[..dash].ToUpperInvariant();
                    var first = new DateTimeOffset(fi.CreationTimeUtc, TimeSpan.Zero);
                    var last = new DateTimeOffset(fi.LastWriteTimeUtc, TimeSpan.Zero);
                    if (!_prefetch.TryGetValue(exeKey, out var prev) || last > prev.Last)
                        _prefetch[exeKey] = (first, last);
                }
                catch { }
            }
        }
        catch { }
    }

    private void LoadAppCompatAndMui()
    {
        try
        {
            using var ac = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store");
            if (ac != null) foreach (string vn in ac.GetValueNames()) if (vn.Contains('\\')) _appCompat.Add(NormalizePath(vn));
        }
        catch { }

        try
        {
            using var mc = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache");
            if (mc != null)
            {
                foreach (string vn in mc.GetValueNames())
                {
                    string clean = vn.Replace(".ApplicationCompany", "", StringComparison.OrdinalIgnoreCase).Replace(".FriendlyAppName", "", StringComparison.OrdinalIgnoreCase);
                    if (clean.Contains('\\')) _muiCache.Add(NormalizePath(clean));
                }
            }
        }
        catch { }
    }

    private void LoadRecent()
    {
        string rec = Environment.GetFolderPath(Environment.SpecialFolder.Recent);
        if (!Directory.Exists(rec)) return;
        try
        {
            foreach (string lnk in Directory.EnumerateFiles(rec, "*.lnk", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var fi = new FileInfo(lnk);
                    string name = Path.GetFileNameWithoutExtension(fi.Name);
                    var dt = new DateTimeOffset(fi.LastWriteTimeUtc, TimeSpan.Zero);
                    if (!_recent.TryGetValue(name, out var prev) || dt > prev) _recent[name] = dt;
                }
                catch { }
            }
        }
        catch { }
    }

    private static string ResolveCleanPath(string targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath)) return "";
        int rb = targetPath.IndexOf("[в корзине: ", StringComparison.OrdinalIgnoreCase);
        if (rb >= 0) return targetPath[..rb].Trim();
        int sp = targetPath.IndexOf(" :: ", StringComparison.Ordinal);
        string p = sp > 0 ? targetPath[..sp].Trim() : targetPath.Trim();
        if (p.Contains("(PID ", StringComparison.OrdinalIgnoreCase)) return "";
        return p;
    }

    private static string NormalizePath(string p) => p.Trim().Trim('"').Replace('/', '\\').ToLowerInvariant();

    private static string Rot13(string s)
    {
        var c = s.ToCharArray();
        for (int i = 0; i < c.Length; i++)
        {
            if (c[i] is >= 'a' and <= 'z') c[i] = (char)((c[i] - 'a' + 13) % 26 + 'a');
            else if (c[i] is >= 'A' and <= 'Z') c[i] = (char)((c[i] - 'A' + 13) % 26 + 'A');
        }
        return new string(c);
    }

    private static string ExpandKnownGuids(string p)
    {
        if (!p.StartsWith('{')) return p;
        string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string pfx86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return p
            .Replace("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", sys, StringComparison.OrdinalIgnoreCase)
            .Replace("{6D809377-6AF0-444B-8957-A3773F02200E}", pf, StringComparison.OrdinalIgnoreCase)
            .Replace("{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}", pfx86, StringComparison.OrdinalIgnoreCase)
            .Replace("{F38BF404-1D43-42F2-9305-67DE0B28FC23}", win, StringComparison.OrdinalIgnoreCase);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr hProcess, out long creationTime, out long exitTime, out long kernelTime, out long userTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
