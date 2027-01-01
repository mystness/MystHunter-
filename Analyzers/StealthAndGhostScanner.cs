using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;
using Microsoft.Win32;

namespace BedrockCheatScanner.Analyzers;

public static class StealthAndGhostScanner
{
    private static readonly HashSet<string> SysProcs = new(StringComparer.OrdinalIgnoreCase)
    { "svchost", "csrss", "wininit", "winlogon", "lsass", "services", "smss", "dwm", "taskhostw", "conhost", "runtimebroker", "searchindexer", "spoolsv", "explorer", "ctfmon", "dllhost", "sihost", "fontdrvhost", "audiodg", "wmiprvse", "smartscreen", "securityhealthservice" };

    public static List<Finding> RunAll(ScanOptions options, ScanStats stats, bool isAdmin)
    {
        var bag = new System.Collections.Concurrent.ConcurrentBag<Finding>();
        var sigCache = new System.Collections.Concurrent.ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var tasks = new[]
        {
            Task.Run(() => { var l = new List<Finding>(); ScanImpersonated(l, stats); ScanAntiForensics(l, stats, isAdmin); foreach (var x in l) bag.Add(x); }),
            Task.Run(() => { var l = new List<Finding>(); ScanOverlays(l, stats, sigCache); foreach (var x in l) bag.Add(x); }),
            Task.Run(() => { var l = new List<Finding>(); ScanRunningUserProcMemory(l, stats, sigCache); foreach (var x in l) bag.Add(x); })
        };
        try { Task.WaitAll(tasks); } catch { }
        return bag.ToList();
    }

    private static bool IsTrustedExe(string ep, System.Collections.Concurrent.ConcurrentDictionary<string, bool> sigCache)
    {
        if (string.IsNullOrEmpty(ep)) return false;
        if (CheatSignatures.IsSystemTrustedPath(ep)) return true;
        string lp = ep.ToLowerInvariant().Replace('/', '\\');
        if (lp.StartsWith(@"c:\program files\", StringComparison.Ordinal)
            || lp.StartsWith(@"c:\program files (x86)\", StringComparison.Ordinal)
            || lp.StartsWith(@"c:\windows\", StringComparison.Ordinal))
            return true;
        if (sigCache.TryGetValue(ep, out bool cached)) return cached;
        bool valid = File.Exists(ep) && (BinaryAnalyzer.VerifyAuthenticode(ep).Valid || CatalogVerifier.IsCatalogSigned(ep));
        sigCache[ep] = valid;
        return valid;
    }

    private static string FastGetProcessPath(int pid)
    {
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return "";
        try
        {
            var sb = new System.Text.StringBuilder(520);
            int cap = sb.Capacity;
            return QueryFullProcessImageNameW(h, 0, sb, ref cap) ? sb.ToString() : "";
        }
        finally { CloseHandle(h); }
    }

    private static void ScanRunningUserProcMemory(List<Finding> findings, ScanStats stats, System.Collections.Concurrent.ConcurrentDictionary<string, bool> sigCache)
    {
        Process[] procs;
        try { procs = Process.GetProcesses(); } catch { return; }
        byte[] buf = new byte[128 * 1024];

        foreach (var p in procs)
        {
            try
            {
                if (p.Id <= 4 || p.Id == Environment.ProcessId) continue;
                string pn = p.ProcessName;
                string ep = FastGetProcessPath(p.Id);
                if (string.IsNullOrEmpty(ep) || CheatSignatures.IsOwnScannerPath(ep)) continue;

                if (!File.Exists(ep))
                {
                    Interlocked.Increment(ref stats.ProcessesChecked);
                    findings.Add(new Finding
                    {
                        Severity = Severity.Critical,
                        Category = FindingCategory.ProcessAndMemory,
                        Score = 90,
                        Title = $"Удалён при работе: {pn}.exe",
                        Description = "Процесс работает в RAM, но его EXE уже удалён с диска",
                        TargetPath = ep,
                        Evidence = [$"PID: {p.Id}", "Файл отсутствует на диске"]
                    });
                    continue;
                }

                if (!CheatSignatures.IsHighRiskUserLocation(ep) || IsTrustedExe(ep, sigCache)) continue;

                var binFindings = BinaryAnalyzer.AnalyzeFile(ep, new ScanOptions { Mode = ScanMode.CustomPath }, stats);
                var top = binFindings.OrderByDescending(x => x.Score).FirstOrDefault();
                if (top != null && (top.IsMcbeSpecific || top.MatchKind is "Кликер/Стример" or "Зашифрован (MCBE)" || (top.MatchKind == "Зашифрован" && top.Score >= 85)))
                {
                    Interlocked.Increment(ref stats.ProcessesChecked);
                    findings.Add(new Finding
                    {
                        Severity = top.Score >= 72 ? Severity.Critical : Severity.High,
                        Category = FindingCategory.ProcessAndMemory,
                        Score = Math.Min(top.Score + 10, 100),
                        Title = $"Активный подозрительный процесс: {pn}.exe",
                        Description = "Запущен процесс с признаками чита/кликера из пользовательской папки",
                        TargetPath = ep,
                        IsMcbeSpecific = top.IsMcbeSpecific,
                        MatchKind = top.MatchKind,
                        Evidence = top.Evidence.Take(10).ToList()
                    });
                    continue;
                }

                IntPtr h = OpenProcess(0x0410, false, p.Id);
                if (h == IntPtr.Zero) continue;
                try
                {
                    var ev = new List<string>();
                    int privPe = 0, privSyscalls = 0, privTrampolines = 0;
                    long addr = 0, readTotal = 0;
                    int it = 0;
                    int mbiSz = Marshal.SizeOf<MBI>();
                    while (addr < 0x7FFFFFFFFFFF && it++ < 1500 && readTotal < 12L * 1024 * 1024)
                    {
                        if (VirtualQueryEx(h, (IntPtr)addr, out MBI mbi, (UIntPtr)mbiSz) == IntPtr.Zero) break;
                        long rs = (long)mbi.RegionSize;
                        if (rs <= 0) break;
                        bool isExec = (mbi.Protect & (0x10 | 0x20 | 0x40 | 0x80)) != 0;
                        if (mbi.State == 0x1000 && mbi.Type == 0x20000 && isExec && rs >= 0x1000 && rs <= 4 * 1024 * 1024)
                        {
                            int tr = (int)Math.Min(rs, buf.Length);
                            if (ReadProcessMemory(h, mbi.BaseAddress, buf, tr, out int r) && r >= 128)
                            {
                                readTotal += r;
                                if (buf[0] == 'M' && buf[1] == 'Z')
                                {
                                    int peOff = BinaryPrimitives.ReadInt32LittleEndian(buf.AsSpan(0x3C, 4));
                                    if (peOff >= 64 && peOff <= r - 4 && buf[peOff] == 'P' && buf[peOff + 1] == 'E' && buf[peOff + 2] == 0 && buf[peOff + 3] == 0)
                                    { privPe++; if (ev.Count < 6) ev.Add($"Расшифрованный PE в RAM @ 0x{mbi.BaseAddress.ToInt64():X}"); }
                                }
                                for (int i = 0; i < r - 16; i++)
                                {
                                    if (buf[i] == 0x4C && buf[i + 1] == 0x8B && buf[i + 2] == 0xD1 && buf[i + 3] == 0xB8)
                                    {
                                        for (int k = i + 8; k < Math.Min(i + 24, r - 1); k++)
                                            if (buf[k] == 0x0F && buf[k + 1] == 0x05) { privSyscalls++; break; }
                                    }
                                    else if (buf[i] == 0x48 && buf[i + 1] == 0xB8 && buf[i + 10] == 0xFF && buf[i + 11] == 0xE0)
                                        privTrampolines++;
                                }
                            }
                        }
                        long nx = mbi.BaseAddress.ToInt64() + rs;
                        if (nx <= addr) break;
                        addr = nx;
                    }

                    if (privPe > 0 || privSyscalls >= 2 || privTrampolines >= 3)
                    {
                        Interlocked.Increment(ref stats.ProcessesChecked);
                        if (privSyscalls >= 2) ev.Add($"Direct syscall стабов: {privSyscalls}");
                        if (privTrampolines >= 3) ev.Add($"Трамплинов JMP: {privTrampolines}");
                        findings.Add(new Finding
                        {
                            Severity = Severity.Critical,
                            Category = FindingCategory.ProcessAndMemory,
                            Score = privPe > 0 ? 92 : 84,
                            Title = $"Крипт/шеллкод в памяти: {pn}.exe",
                            Description = "Обнаружена распакованная логика/PE напрямую в приватной исполняемой RAM",
                            TargetPath = ep,
                            Evidence = ev
                        });
                    }
                }
                finally { CloseHandle(h); }
            }
            catch { }
            finally { try { p.Dispose(); } catch { } }
        }
    }

    private static void ScanImpersonated(List<Finding> findings, ScanStats stats)
    {
        Process[] procs;
        try { procs = Process.GetProcesses(); } catch { return; }
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant().TrimEnd('\\') + "\\";
        foreach (var p in procs)
        {
            try
            {
                if (!SysProcs.Contains(p.ProcessName)) continue;
                Interlocked.Increment(ref stats.ProcessesChecked);
                string path = FastGetProcessPath(p.Id);
                if (string.IsNullOrEmpty(path) || path.ToLowerInvariant().Replace('/', '\\').StartsWith(winDir, StringComparison.Ordinal)) continue;
                findings.Add(new Finding
                {
                    Severity = Severity.Critical,
                    Category = FindingCategory.ProcessAndMemory,
                    Score = 98,
                    Title = $"Подмена системного процесса: {p.ProcessName}.exe",
                    Description = "Запущен вне папки Windows",
                    TargetPath = path,
                    Evidence = [$"PID: {p.Id}", $"Ожидалось в: {winDir}"]
                });
            }
            catch { }
            finally { try { p.Dispose(); } catch { } }
        }
    }

    private static void ScanOverlays(List<Finding> findings, ScanStats stats, System.Collections.Concurrent.ConcurrentDictionary<string, bool> sigCache)
    {
        var seen = new HashSet<int>();
        try
        {
            EnumWindows((hwnd, _) =>
            {
                try
                {
                    if (!IsWindowVisible(hwnd)) return true;
                    bool hasAff = GetWindowDisplayAffinity(hwnd, out uint aff) && (aff == 0x11 || aff == 0x01);
                    int ex = GetWindowLong(hwnd, -20);
                    bool esp = (ex & 0x8) != 0 && (ex & 0x80000) != 0 && (ex & 0x20) != 0;
                    if (!hasAff && !esp) return true;
                    GetWindowThreadProcessId(hwnd, out uint pid);
                    if (pid == 0 || pid == Environment.ProcessId || !seen.Add((int)pid)) return true;
                    string pn = "", ep = FastGetProcessPath((int)pid);
                    try { using var p = Process.GetProcessById((int)pid); pn = p.ProcessName; } catch { return true; }
                    if (!string.IsNullOrEmpty(ep) && (CheatSignatures.IsOwnScannerPath(ep) || IsTrustedExe(ep, sigCache))) return true;

                    Interlocked.Increment(ref stats.ProcessesChecked);
                    var ev = new List<string>();
                    int s = 0;
                    bool mcOpen = ProcessMemoryScanner.IsMinecraftRunning();
                    if (aff == 0x11) { s += mcOpen ? 86 : 74; ev.Add("WDA_EXCLUDEFROMCAPTURE (скрыто от OBS/Discord)"); }
                    else if (aff == 0x01) { s += mcOpen ? 68 : 56; ev.Add("WDA_MONITOR (защита от захвата)"); }
                    if (esp) { s += 26; ev.Add("Прозрачный TOPMOST/LAYERED/TRANSPARENT оверлей"); }
                    if ((ex & 0x80) != 0) ev.Add("WS_EX_TOOLWINDOW");
                    if (!string.IsNullOrEmpty(ep) && CheatSignatures.IsHighRiskUserLocation(ep)) { s += 16; ev.Add("Пользовательская папка"); }
                    if (mcOpen) ev.Add("Активен при запущенном Minecraft.Windows.exe");
                    if (s < 52) return true;
                    findings.Add(new Finding
                    {
                        Severity = s >= 80 ? Severity.Critical : Severity.High,
                        Category = FindingCategory.ProcessAndMemory,
                        Score = Math.Min(s, 100),
                        Title = $"Стример-мод: {pn}",
                        Description = "Скрытый от записи экрана оверлей",
                        TargetPath = string.IsNullOrEmpty(ep) ? $"{pn} (PID {pid})" : ep,
                        Evidence = ev,
                        IsMcbeSpecific = mcOpen,
                        MatchKind = mcOpen ? "MCBE" : "Кликер/Стример"
                    });
                }
                catch { }
                return true;
            }, IntPtr.Zero);
        }
        catch { }
    }

    private static void ScanAntiForensics(List<Finding> findings, ScanStats stats, bool isAdmin)
    {
        try
        {
            using var rt = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection");
            if (rt?.GetValue("DisableRealtimeMonitoring") is int d && d == 1)
                findings.Add(new Finding { Severity = Severity.Medium, Category = FindingCategory.AntiForensics, Score = 52, Title = "Defender выключен", Description = "Защита в реальном времени отключена", TargetPath = @"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", Evidence = ["DisableRealtimeMonitoring = 1"] });
        }
        catch { }
        if (isAdmin) try { string pf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch"); if (Directory.Exists(pf) && !Directory.EnumerateFiles(pf, "*.pf").Any()) findings.Add(new Finding { Severity = Severity.Medium, Category = FindingCategory.AntiForensics, Score = 50, Title = "Prefetch пуст", Description = "Возможна очистка следов", TargetPath = pf, Evidence = ["0 файлов .pf"] }); } catch { }
        try { string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"); if (File.Exists(ps)) { var fi = new FileInfo(ps); if (fi.Length == 0 && (DateTime.UtcNow - fi.LastWriteTimeUtc).TotalMinutes <= 45) findings.Add(new Finding { Severity = Severity.Medium, Category = FindingCategory.AntiForensics, Score = 48, Title = "История PowerShell очищена", Description = "Обнулён за последние 45 мин.", TargetPath = ps, Timestamp = fi.LastWriteTimeUtc, Evidence = ["0 байт"] }); } } catch { }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MBI { public IntPtr BaseAddress, AllocationBase; public uint AllocationProtect; public IntPtr RegionSize; public uint State, Protect, Type; }

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lp);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] private static extern int GetWindowLong(IntPtr h, int idx);
    [DllImport("user32.dll")] private static extern bool GetWindowDisplayAffinity(IntPtr h, out uint aff);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr VirtualQueryEx(IntPtr hProc, IntPtr addr, out MBI mbi, UIntPtr len);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ReadProcessMemory(IntPtr hProc, IntPtr baseAddr, byte[] buf, int size, out int read);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, System.Text.StringBuilder lpExeName, ref int lpdwSize);
}
