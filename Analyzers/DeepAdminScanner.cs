using System.Diagnostics.Eventing.Reader;
using BedrockCheatScanner.Models;
using Microsoft.Win32;

namespace BedrockCheatScanner.Analyzers;

public static class DeepAdminScanner
{
    private static readonly (string Key, string Label)[] VulnerableDrivers =
    [
        ("iqvw64e", "Intel iqvw64e.sys (BYOVD / kdmapper)"),
        ("capcom", "Capcom.sys (BYOVD драйвер)"),
        ("dbutil_2_3", "Dell dbutil_2_3.sys (BYOVD драйвер)"),
        ("rtcore64", "RTCore64.sys (BYOVD драйвер)"),
        ("gdrv", "GIGABYTE gdrv.sys (BYOVD драйвер)"),
        ("msio64", "MsIo64.sys (BYOVD драйвер)"),
        ("eneio64", "EneIo64.sys (BYOVD драйвер)"),
        ("mhyprot2", "mhyprot2.sys (BYOVD драйвер)"),
        ("kdmapper", "KDMapper драйвер")
    ];

    public static List<Finding> RunAll(ScanOptions options, ScanStats stats, bool isAdmin)
    {
        var bag = new System.Collections.Concurrent.ConcurrentBag<Finding>();
        var tasks = new List<Task>
        {
            Task.Run(() => { var l = new List<Finding>(); ScanDisabledSsServices(l, stats); ScanVulnerableDrivers(l, stats); ScanUsbHistory(l, stats); foreach (var f in l) bag.Add(f); }),
            Task.Run(() => { var l = new List<Finding>(); ScanScheduledTasks(l, stats); foreach (var f in l) bag.Add(f); })
        };
        if (isAdmin)
        {
            tasks.Add(Task.Run(() => { var l = new List<Finding>(); ScanEventLogs(l, stats); foreach (var f in l) bag.Add(f); }));
            tasks.Add(Task.Run(() => { var l = new List<Finding>(); ScanWerCrashes(l, stats); foreach (var f in l) bag.Add(f); }));
        }
        try { Task.WaitAll(tasks.ToArray()); } catch { }
        return bag.ToList();
    }

    private static void ScanDisabledSsServices(List<Finding> findings, ScanStats stats)
    {
        var services = new (string Name, string Desc)[]
        {
            ("SysMain", "Prefetch / SysMain"),
            ("DPS", "Diagnostic Policy Service"),
            ("PcaSvc", "Program Compatibility Assistant"),
            ("EventLog", "Журнал событий Windows"),
            ("bam", "Background Activity Moderator")
        };

        foreach (var (name, desc) in services)
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
                if (k == null) continue;
                Interlocked.Increment(ref stats.ForensicItemsChecked);
                if (k.GetValue("Start") is int startVal && startVal == 4)
                {
                    findings.Add(new Finding
                    {
                        Severity = Severity.Medium,
                        Category = FindingCategory.AntiForensics,
                        Score = 54,
                        Title = $"Служба отключена: {name}",
                        Description = $"{desc} переведена в режим Disabled.",
                        TargetPath = $@"HKLM\SYSTEM\CurrentControlSet\Services\{name}",
                        Evidence = ["Start = 4 (Disabled)"]
                    });
                }
            }
            catch { }
        }
    }

    private static void ScanVulnerableDrivers(List<Finding> findings, ScanStats stats)
    {
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (root == null) return;
            foreach (string sub in root.GetSubKeyNames())
            {
                string low = sub.ToLowerInvariant();
                foreach (var (key, label) in VulnerableDrivers)
                {
                    if (!low.Equals(key, StringComparison.Ordinal) && !low.Equals(key + "64", StringComparison.Ordinal)) continue;
                    Interlocked.Increment(ref stats.ForensicItemsChecked);
                    string img = "";
                    try
                    {
                        using var sk = root.OpenSubKey(sub);
                        img = sk?.GetValue("ImagePath")?.ToString() ?? "";
                    }
                    catch { }
                    findings.Add(new Finding
                    {
                        Severity = Severity.Medium,
                        Category = FindingCategory.NetworkAndSystem,
                        Score = 48,
                        Title = $"Драйвер: {sub}",
                        Description = $"{label} — потенциальный kernel-инжект драйвер.",
                        TargetPath = string.IsNullOrEmpty(img) ? $@"Services\{sub}" : img,
                        Evidence = [label],
                        MatchKind = "Косвенный"
                    });
                    break;
                }
            }
        }
        catch { }
    }

    private static void ScanScheduledTasks(List<Finding> findings, ScanStats stats)
    {
        string tasksDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Tasks");
        if (!Directory.Exists(tasksDir)) return;
        try
        {
            foreach (string file in Directory.EnumerateFiles(tasksDir, "*", SearchOption.AllDirectories).Take(400))
            {
                try
                {
                    var fi = new FileInfo(file);
                    if (fi.Length == 0 || fi.Length > 256 * 1024) continue;
                    Interlocked.Increment(ref stats.ForensicItemsChecked);
                    string text = File.ReadAllText(file);
                    string low = text.ToLowerInvariant();
                    if (low.Contains("s-1-15-2-1", StringComparison.Ordinal) && low.Contains("minecraft", StringComparison.Ordinal)
                        || low.Contains("add-mppreference -exclusion", StringComparison.Ordinal)
                        || low.Contains("set-mppreference -disablerealtimemonitoring", StringComparison.Ordinal))
                    {
                        findings.Add(new Finding
                        {
                            Severity = Severity.High,
                            Category = FindingCategory.NetworkAndSystem,
                            Score = 74,
                            Title = $"Задача: {fi.Name}",
                            Description = "Подозрительная запланированная задача Windows.",
                            TargetPath = file,
                            Timestamp = fi.LastWriteTimeUtc,
                            Evidence = ["Содержит UWP ACL / отключение Defender"],
                            IsMcbeSpecific = low.Contains("s-1-15-2-1", StringComparison.Ordinal) && low.Contains("minecraft", StringComparison.Ordinal),
                            MatchKind = low.Contains("minecraft", StringComparison.Ordinal) ? "MCBE" : "Система"
                        });
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    private static void ScanUsbHistory(List<Finding> findings, ScanStats stats)
    {
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USBSTOR");
            if (root == null) return;
            foreach (string dev in root.GetSubKeyNames().Take(12))
            {
                Interlocked.Increment(ref stats.ForensicItemsChecked);
                string clean = dev.Replace('&', ' ');
                findings.Add(new Finding
                {
                    Severity = Severity.Info,
                    Category = FindingCategory.WindowsForensics,
                    Score = 5,
                    Title = $"USB: {clean}",
                    Description = "Подключавшийся USB-накопитель",
                    TargetPath = $@"USBSTOR\{dev}",
                    Evidence = ["История USB-устройств"]
                });
            }
        }
        catch { }
    }

    private static void ScanWerCrashes(List<Finding> findings, ScanStats stats)
    {
        string werDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\WER\ReportArchive");
        if (!Directory.Exists(werDir)) return;
        try
        {
            var cutoff = DateTime.UtcNow.AddHours(-2);
            int checkedCount = 0;
            foreach (string sub in Directory.EnumerateDirectories(werDir).Take(120))
            {
                string rpt = Path.Combine(sub, "Report.wer");
                if (!File.Exists(rpt)) continue;
                var fi = new FileInfo(rpt);
                if (fi.LastWriteTimeUtc < cutoff || fi.Length > 256 * 1024) continue;
                if (++checkedCount > 60) break;
                Interlocked.Increment(ref stats.ForensicItemsChecked);
                string appPath = "", faultMod = "";
                foreach (string line in File.ReadLines(rpt))
                {
                    if (line.StartsWith("AppPath=", StringComparison.OrdinalIgnoreCase)) appPath = line[8..].Trim();
                    else if (line.StartsWith("LoadedModule[0]=", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(appPath)) appPath = line[15..].Trim();
                    else if (line.StartsWith("Sig[3].Value=", StringComparison.OrdinalIgnoreCase)) faultMod = line[13..].Trim();
                }
                if (string.IsNullOrEmpty(appPath)) continue;
                if (BedrockCheatScanner.Database.CheatSignatures.IsHighRiskUserLocation(appPath) && !File.Exists(appPath))
                {
                    findings.Add(new Finding
                    {
                        Severity = Severity.Medium,
                        Category = FindingCategory.WindowsForensics,
                        Score = 52,
                        Title = $"WER: удалённый EXE ({Path.GetFileName(appPath)})",
                        Description = "Программа падала, запускалась из пользовательской папки и была удалена",
                        TargetPath = appPath,
                        Timestamp = fi.LastWriteTimeUtc,
                        LastRunUtc = new DateTimeOffset(fi.LastWriteTimeUtc, TimeSpan.Zero),
                        LastRunSource = "WER",
                        Evidence = [$"Отчёт: {fi.LastWriteTime:dd.MM.yyyy HH:mm:ss}", string.IsNullOrEmpty(faultMod) ? "Файл удалён с диска" : $"Модуль сбоя: {faultMod}"]
                    });
                }
            }
        }
        catch { }
    }

    private static void ScanEventLogs(List<Finding> findings, ScanStats stats)
    {
        QueryLog(findings, stats, "Security", "*[System[(EventID=1102)]]", 3, Severity.High, 76, "Журнал Security очищен", "Event ID 1102 — недавняя ручная очистка журнала безопасности.", FindingCategory.AntiForensics, maxAgeHours: 2);
        QueryLog(findings, stats, "System", "*[System[(EventID=104)]]", 3, Severity.Medium, 56, "Журнал System очищен", "Event ID 104 — недавняя очистка системного журнала.", FindingCategory.AntiForensics, maxAgeHours: 2);
        QueryLog(findings, stats, "Microsoft-Windows-Windows Defender/Operational", "*[System[(EventID=1116 or EventID=1117)]]", 8, Severity.High, 70, "Defender детект", "Недавно обнаруженная угроза Windows Defender.", FindingCategory.WindowsForensics, maxAgeHours: 24);
        QueryLog(findings, stats, "Microsoft-Windows-PowerShell/Operational", "*[System[(EventID=4104)]]", 60, Severity.High, 74, "PowerShell ScriptBlock", "Недавний подозрительный блок PowerShell.", FindingCategory.WindowsForensics, filterSuspiciousPs: true, maxAgeHours: 2);
    }

    private static void QueryLog(List<Finding> findings, ScanStats stats, string logName, string xpath, int maxEvents, Severity sev, int score, string title, string desc, FindingCategory cat, bool filterSuspiciousPs = false, int maxAgeHours = 2)
    {
        try
        {
            var cutoff = DateTime.UtcNow.AddHours(-maxAgeHours);
            var q = new EventLogQuery(logName, PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(q);
            int seen = 0;
            EventRecord? rec;
            while ((rec = reader.ReadEvent()) != null && seen < maxEvents)
            {
                using (rec)
                {
                    seen++;
                    if (!rec.TimeCreated.HasValue || rec.TimeCreated.Value.ToUniversalTime() < cutoff) break;
                    Interlocked.Increment(ref stats.ForensicItemsChecked);
                    string msg = "";
                    try { msg = rec.FormatDescription() ?? ""; } catch { }
                    if (string.IsNullOrEmpty(msg) && rec.Properties.Count > 0)
                        msg = string.Join(" ", rec.Properties.Select(p => p.Value?.ToString() ?? ""));

                    if (filterSuspiciousPs)
                    {
                        string low = msg.ToLowerInvariant();
                        bool suspicious = (low.Contains("s-1-15-2-1", StringComparison.Ordinal) && (low.Contains("icacls", StringComparison.Ordinal) || low.Contains("minecraft", StringComparison.Ordinal)))
                            || low.Contains("virtualallocex", StringComparison.Ordinal)
                            || low.Contains("writeprocessmemory", StringComparison.Ordinal)
                            || low.Contains("add-mppreference -exclusion", StringComparison.Ordinal)
                            || low.Contains("set-mppreference -disablerealtimemonitoring", StringComparison.Ordinal);
                        if (!suspicious) continue;
                    }

                    string shortMsg = msg.Replace('\r', ' ').Replace('\n', ' ').Trim();
                    if (shortMsg.Length > 180) shortMsg = shortMsg[..180] + "...";

                    findings.Add(new Finding
                    {
                        Severity = sev,
                        Category = cat,
                        Score = score,
                        Title = $"{title} (#{rec.Id})",
                        Description = desc,
                        TargetPath = logName,
                        Timestamp = rec.TimeCreated.HasValue ? new DateTimeOffset(rec.TimeCreated.Value.ToUniversalTime(), TimeSpan.Zero) : null,
                        Evidence = string.IsNullOrEmpty(shortMsg) ? [$"Event ID {rec.Id}"] : [shortMsg]
                    });
                    if (!filterSuspiciousPs && logName is "Security" or "System") break;
                }
            }
        }
        catch { }
    }
}
