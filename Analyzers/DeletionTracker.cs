using System.Buffers.Binary;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Text;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;
using Microsoft.Win32.SafeHandles;

namespace BedrockCheatScanner.Analyzers;

public static class DeletionTracker
{
    private const uint UsnReasonOverwrite = 0x00000002;
    private const uint UsnReasonTruncation = 0x00000004;
    private const uint UsnReasonCreate = 0x00000100;
    private const uint UsnReasonDelete = 0x00000200;
    private const uint UsnReasonSecurityChange = 0x00000800;
    private const uint UsnReasonRenameOld = 0x00001000;
    private const uint UsnReasonRenameNew = 0x00002000;
    private const uint UsnReasonStreamChange = 0x00200000;
    private const uint UsnWatchMask = UsnReasonOverwrite | UsnReasonTruncation | UsnReasonCreate | UsnReasonDelete
        | UsnReasonSecurityChange | UsnReasonRenameOld | UsnReasonRenameNew | UsnReasonStreamChange;

    private static readonly HashSet<string> WatchedExts = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".asi", ".mix", ".sys", ".scr", ".com", ".cpl",
        ".mcpack", ".mcaddon", ".mcworld", ".enc", ".ps1", ".bat", ".cmd", ".ahk", ".vbs"
    };

    private static readonly HashSet<string> BinaryExts = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".asi", ".mix", ".sys", ".scr", ".com", ".cpl"
    };

    private static readonly HashSet<string> DisguiseTargetExts = new(StringComparer.OrdinalIgnoreCase)
    {
        "", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".txt", ".log", ".dat", ".bin", ".tmp", ".bak", ".old", ".cfg", ".ini", ".json", ".mp3", ".mp4", ".wav", ".ico", ".pdf"
    };

    private static readonly string[] IgnoredParentFragments =
    [
        @"\appdata\local\programs\", @"\appdata\local\bravesoftware\", @"\appdata\local\google\chrome\",
        @"\appdata\local\microsoft\edge\", @"\appdata\local\microsoft\windows\", @"\appdata\local\discord\",
        @"\appdata\local\steam\", @"\appdata\local\packages\microsoft.", @"\appdata\local\nuget\",
        @"\appdata\local\pip\", @"\appdata\local\npm-cache\", @"\appdata\local\jetbrains\",
        @"\appdata\local\squirreltemp\", @"\appdata\local\crashdumps\", @"\appdata\local\d3dscache\",
        @"\appdata\roaming\discord\", @"\appdata\roaming\code\", @"\appdata\roaming\spotify\",
        @"\appdata\roaming\telegram desktop\", @"\appdata\roaming\microsoft\windows\",
        @"\.nuget\", @"\.cache\", @"\obj\", @"\bin\debug\", @"\bin\release\", @"\windows\installer\",
        @"\windows\softwaredistribution\", @"\windows\winsxs\", @"\windows\system32\catroot",
        @"\windows\servicing\", @"\windows\prefetch\", @"\$recycle.bin\", @"\program files\",
        @"\program files (x86)\", @"\node_modules\", @"\.vscode\", @"\.gemini\", @"\.kiro\", @"\antigravity\"
    ];

    private static readonly string[] TempNoiseTokens =
    [
        "mysthunter", "scoped_dir", "_mei", "aria-debug", "chocolatey", "winget", "dotnet",
        "ps-script-", "squirrel", "setup", "update", "unins", "installer", "msi", "crash",
        "playwright", "puppeteer", "vscode", "github", "electron", "discord", "steam",
        "chromium", "brave", "chrome", "msedge", "nuget", "npm-", "pip-", "pytest"
    ];

    private static readonly (string Token, string Label, int Score)[] WipePatterns =
    [
        ("clear-recyclebin", "Clear-RecycleBin (очистка корзины)", 62),
        ("fsutil usn deletejournal", "fsutil usn deletejournal (удаление USN журнала)", 82),
        ("vssadmin delete shadows", "vssadmin delete shadows (удаление теневых копий)", 74),
        ("sdelete", "SDelete (безвозвратное удаление)", 76),
        ("cipher /w", "cipher /w (затирание свободного места)", 70),
        ("wevtutil cl", "wevtutil cl (очистка журнала событий)", 72),
        ("clear-history", "Clear-History (очистка истории PowerShell)", 56),
        ("consolehost_history.txt", "удаление/редактирование PSReadLine истории", 62)
    ];

    private sealed class FrnHistory
    {
        public string? OldName;
        public string? NewName;
        public ulong OldParentFrn;
        public ulong NewParentFrn;
        public DateTime CreatedAt;
        public DateTime DeletedAt;
        public DateTime RenameAt;
        public DateTime SecurityAt;
        public DateTime TruncOrOverwriteAt;
        public bool WasCreated;
        public bool WasDeleted;
        public bool WasRenamed;
        public bool SecurityChanged;
        public bool TruncatedOrOverwritten;
        public string? DeletedName;
        public ulong DeletedParentFrn;
    }

    public static List<Finding> RunAll(ScanStats stats, bool isAdmin, ExecutionHistoryLookup? execIdx = null)
    {
        var findings = new List<Finding>();
        var recycledBinNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        ScanRecycleBinState(findings, stats, execIdx, recycledBinNames);
        ScanWipeCommands(findings, stats, isAdmin);
        if (isAdmin) ScanUsnDeletions(findings, stats, execIdx, recycledBinNames);
        return findings;
    }

    private static void ScanRecycleBinState(List<Finding> findings, ScanStats stats, ExecutionHistoryLookup? execIdx, HashSet<string> recycledBinNames)
    {
        var cutoff60 = DateTime.UtcNow.AddMinutes(-60);
        foreach (var d in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType is DriveType.Fixed or DriveType.Removable))
        {
            string rb = Path.Combine(d.RootDirectory.FullName, "$Recycle.Bin");
            if (!Directory.Exists(rb)) continue;
            string driveLabel = d.Name.TrimEnd('\\');
            try
            {
                foreach (string sid in Directory.EnumerateDirectories(rb))
                {
                    try
                    {
                        Interlocked.Increment(ref stats.ForensicItemsChecked);
                        var di = new DirectoryInfo(sid);
                        string[] iFiles = Directory.GetFiles(sid, "$I*", SearchOption.TopDirectoryOnly);
                        string[] rEntries = Directory.GetFileSystemEntries(sid, "$R*", SearchOption.TopDirectoryOnly);
                        double mins = (DateTime.UtcNow - di.LastWriteTimeUtc).TotalMinutes;

                        var recentItems = new List<(string OrigPath, long Size, DateTime DeletedUtc, bool WasExecuted, string ExecSrc)>();
                        var freshOrphanI = new List<string>();
                        var rIds = new HashSet<string>(rEntries.Select(p => Path.GetFileName(p)[2..]), StringComparer.OrdinalIgnoreCase);

                        foreach (string iPath in iFiles)
                        {
                            var meta = ParseRecycleInfoFile(iPath);
                            if (meta == null) continue;
                            if (meta.Value.DeletedUtc < cutoff60 || meta.Value.DeletedUtc > DateTime.UtcNow.AddMinutes(5)) continue;
                            string ext = Path.GetExtension(meta.Value.OrigPath);
                            if (!WatchedExts.Contains(ext)) continue;
                            string iId = Path.GetFileName(iPath)[2..];
                            if (!rIds.Contains(iId))
                                freshOrphanI.Add($"{Path.GetFileName(iPath)} -> {meta.Value.OrigPath}");
                            string fn = Path.GetFileName(meta.Value.OrigPath);
                            recycledBinNames.Add(fn);
                            bool wasExec = false;
                            string execSrc = "";
                            if (execIdx != null)
                            {
                                if (execIdx.TryGetRecentExecutionByPath(meta.Value.OrigPath, TimeSpan.FromMinutes(90), out _, out var src1))
                                { wasExec = true; execSrc = src1; }
                                else if (execIdx.TryGetRecentExecutionByName(fn, TimeSpan.FromMinutes(90), out _, out var src2))
                                { wasExec = true; execSrc = src2; }
                            }
                            recentItems.Add((meta.Value.OrigPath, meta.Value.Size, meta.Value.DeletedUtc, wasExec, execSrc));
                        }

                        if (recentItems.Count > 0)
                        {
                            var ordered = recentItems.OrderByDescending(x => x.WasExecuted).ThenByDescending(x => x.DeletedUtc).ToList();
                            int execCount = ordered.Count(x => x.WasExecuted);
                            DateTime latest = ordered.Max(x => x.DeletedUtc);
                            double ageMins = (DateTime.UtcNow - latest).TotalMinutes;
                            int score = execCount > 0 ? Math.Min(86 + execCount * 3, 96) : (ageMins <= 15 ? 64 : 50);
                            var ev = ordered.Take(10).Select(x =>
                                $"[{x.DeletedUtc.ToLocalTime():HH:mm:ss}] {x.OrigPath} ({x.Size / 1024} КБ){(x.WasExecuted ? $" — запускался ({x.ExecSrc})" : "")}"
                            ).ToList();

                            findings.Add(new Finding
                            {
                                Severity = execCount > 0 ? Severity.Critical : (score >= 60 ? Severity.High : Severity.Medium),
                                Category = FindingCategory.AntiForensics,
                                Score = score,
                                Title = execCount > 0 ? $"Запущен и в корзине ({execCount}/{ordered.Count}, {driveLabel})" : $"Недавно в корзине ({ordered.Count}, {driveLabel})",
                                Description = execCount > 0 ? "Исполняемые файлы запускались недавно и были отправлены в корзину" : "В корзину недавно перемещены EXE/DLL/паки/скрипты",
                                TargetPath = ordered[0].OrigPath,
                                Timestamp = latest,
                                IsMcbeSpecific = ordered.Any(x => x.OrigPath.Contains("minecraft", StringComparison.OrdinalIgnoreCase) || x.OrigPath.EndsWith(".mcpack", StringComparison.OrdinalIgnoreCase) || x.OrigPath.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)),
                                MatchKind = execCount > 0 ? "Поведение" : "Следы",
                                Evidence = ev
                            });
                        }

                        if (iFiles.Length == 0 && rEntries.Length == 0 && mins >= 0 && mins <= 25)
                        {
                            int score = mins <= 10 ? 52 : 40;
                            findings.Add(new Finding
                            {
                                Severity = Severity.Medium,
                                Category = FindingCategory.AntiForensics,
                                Score = score,
                                Title = $"Корзина очищена ({driveLabel})",
                                Description = $"Корзина пуста, изменена {FormatElapsed(mins)} назад",
                                TargetPath = sid,
                                Timestamp = di.LastWriteTimeUtc,
                                Evidence = [$"Диск: {d.Name}", $"Время изменения: {di.LastWriteTime:dd.MM.yyyy HH:mm:ss}", $"Прошло: {FormatElapsed(mins)}"]
                            });
                        }

                        var iIds = new HashSet<string>(iFiles.Select(p => Path.GetFileName(p)[2..]), StringComparer.OrdinalIgnoreCase);
                        var freshOrphanR = new List<string>();
                        foreach (string rPath in rEntries)
                        {
                            string rId = Path.GetFileName(rPath)[2..];
                            if (iIds.Contains(rId)) continue;
                            try
                            {
                                DateTime wt = Directory.Exists(rPath) ? Directory.GetLastWriteTimeUtc(rPath) : File.GetLastWriteTimeUtc(rPath);
                                if (wt >= cutoff60 && wt <= DateTime.UtcNow.AddMinutes(5))
                                    freshOrphanR.Add(Path.GetFileName(rPath));
                            }
                            catch { }
                        }

                        if (freshOrphanR.Count > 0 || freshOrphanI.Count > 0)
                        {
                            var ev = new List<string>();
                            if (freshOrphanR.Count > 0) ev.Add($"Свежих $R без $I (60 мин.): {freshOrphanR.Count}");
                            if (freshOrphanI.Count > 0) ev.Add($"Свежих $I без $R (EXE/DLL/скрипты, 60 мин.): {freshOrphanI.Count}");
                            ev.AddRange(freshOrphanR.Take(5));
                            ev.AddRange(freshOrphanI.Take(5));
                            findings.Add(new Finding
                            {
                                Severity = freshOrphanR.Count > 0 ? Severity.High : Severity.Medium,
                                Category = FindingCategory.AntiForensics,
                                Score = freshOrphanR.Count > 0 ? 72 : 56,
                                Title = $"Частичная очистка корзины ({driveLabel})",
                                Description = freshOrphanR.Count > 0 ? "В корзине есть недавние объекты с удалёнными метаданными $I" : "У недавно удалённых EXE/DLL/паков отсутствует тело $R",
                                TargetPath = sid,
                                Timestamp = di.LastWriteTimeUtc,
                                Evidence = ev
                            });
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }
    }

    private static (string OrigPath, long Size, DateTime DeletedUtc)? ParseRecycleInfoFile(string path)
    {
        try
        {
            byte[] buf = File.ReadAllBytes(path);
            if (buf.Length < 28) return null;
            long ver = BinaryPrimitives.ReadInt64LittleEndian(buf.AsSpan(0, 8));
            long size = BinaryPrimitives.ReadInt64LittleEndian(buf.AsSpan(8, 8));
            long ft = BinaryPrimitives.ReadInt64LittleEndian(buf.AsSpan(16, 8));
            DateTime delUtc = DateTime.FromFileTimeUtc(ft);
            string orig;
            if (ver == 2)
            {
                int chars = BinaryPrimitives.ReadInt32LittleEndian(buf.AsSpan(24, 4));
                if (chars <= 0 || chars > 1024 || 28 + chars * 2 > buf.Length) return null;
                orig = Encoding.Unicode.GetString(buf, 28, chars * 2).TrimEnd('\0');
            }
            else if (ver == 1 && buf.Length >= 544)
            {
                orig = Encoding.Unicode.GetString(buf, 24, 520).TrimEnd('\0');
            }
            else return null;
            if (string.IsNullOrWhiteSpace(orig)) return null;
            return (orig, size, delUtc);
        }
        catch { return null; }
    }

    private static void ScanWipeCommands(List<Finding> findings, ScanStats stats, bool isAdmin)
    {
        var hits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var evidence = new List<string>();
        int maxScore = 0;

        string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");
        if (File.Exists(ps))
        {
            try
            {
                var pfi = new FileInfo(ps);
                if ((DateTime.UtcNow - pfi.LastWriteTimeUtc).TotalMinutes <= 60)
                {
                    Interlocked.Increment(ref stats.ForensicItemsChecked);
                    foreach (string line in File.ReadLines(ps))
                        CheckWipeLine(line, hits, evidence, ref maxScore, $"PSReadLine ({pfi.LastWriteTime:HH:mm})");
                }
            }
            catch { }
        }

        if (isAdmin)
        {
            try
            {
                var cutoffPs = DateTime.UtcNow.AddMinutes(-60);
                var q = new EventLogQuery("Microsoft-Windows-PowerShell/Operational", PathType.LogName, "*[System[(EventID=4104)]]") { ReverseDirection = true };
                using var reader = new EventLogReader(q);
                int seen = 0;
                EventRecord? rec;
                while ((rec = reader.ReadEvent()) != null && seen < 120)
                {
                    using (rec)
                    {
                        seen++;
                        if (!rec.TimeCreated.HasValue || rec.TimeCreated.Value.ToUniversalTime() < cutoffPs) break;
                        string msg = "";
                        try { msg = rec.FormatDescription() ?? ""; } catch { }
                        if (string.IsNullOrEmpty(msg)) continue;
                        CheckWipeLine(msg, hits, evidence, ref maxScore, $"EventLog #4104 ({rec.TimeCreated:dd.MM HH:mm})");
                    }
                }
            }
            catch { }
        }

        if (evidence.Count > 0)
        {
            findings.Add(new Finding
            {
                Severity = maxScore >= 72 ? Severity.Critical : maxScore >= 60 ? Severity.High : Severity.Medium,
                Category = FindingCategory.AntiForensics,
                Score = Math.Min(maxScore, 92),
                Title = $"Команды удаления/зачистки ({hits.Count})",
                Description = "Обнаружены недавние команды очистки корзины, журналов или теневых копий",
                TargetPath = ps,
                Evidence = evidence.Take(10).ToList()
            });
        }
    }

    private static void CheckWipeLine(string text, HashSet<string> hits, List<string> evidence, ref int maxScore, string source)
    {
        string low = text.ToLowerInvariant();
        foreach (var (token, label, score) in WipePatterns)
        {
            if (low.Contains(token, StringComparison.Ordinal) && hits.Add(token))
            {
                maxScore = Math.Max(maxScore, score);
                evidence.Add($"{source}: {label}");
            }
        }
        bool recycleDel = low.Contains("$recycle.bin", StringComparison.Ordinal)
            && (low.Contains("rd /s", StringComparison.Ordinal) || low.Contains("rmdir /s", StringComparison.Ordinal)
                || low.Contains("remove-item", StringComparison.Ordinal) || low.Contains("del /", StringComparison.Ordinal));
        if (recycleDel && hits.Add("recycle_cmd"))
        {
            maxScore = Math.Max(maxScore, 66);
            evidence.Add($"{source}: удаление содержимого $Recycle.Bin");
        }
    }

    private static long SeekUsnForTimestamp(SafeFileHandle hVol, ulong journalId, long firstUsn, long nextUsn, DateTime targetUtc)
    {
        if (nextUsn <= firstUsn) return firstUsn;
        long lo = firstUsn, hi = nextUsn, best = firstUsn;
        byte[] req = new byte[40];
        byte[] buf = new byte[32 * 1024];

        for (int step = 0; step < 12 && hi - lo > 512 * 1024; step++)
        {
            long mid = lo + (hi - lo) / 2;
            BinaryPrimitives.WriteInt64LittleEndian(req.AsSpan(0, 8), mid);
            BinaryPrimitives.WriteUInt32LittleEndian(req.AsSpan(8, 4), 0xFFFFFFFF);
            BinaryPrimitives.WriteUInt32LittleEndian(req.AsSpan(12, 4), 0);
            BinaryPrimitives.WriteUInt64LittleEndian(req.AsSpan(16, 8), 0);
            BinaryPrimitives.WriteUInt64LittleEndian(req.AsSpan(24, 8), 0);
            BinaryPrimitives.WriteUInt64LittleEndian(req.AsSpan(32, 8), journalId);

            if (!DeviceIoControl(hVol, 0x000900BB, req, req.Length, buf, buf.Length, out int ret, IntPtr.Zero) || ret <= 68)
                break;

            DateTime? probeTs = ExtractFirstRecordTimestamp(buf, ret);
            if (!probeTs.HasValue)
            {
                long adv = BinaryPrimitives.ReadInt64LittleEndian(buf.AsSpan(0, 8));
                if (adv <= mid) break;
                lo = adv;
                continue;
            }

            if (probeTs.Value < targetUtc)
            {
                best = mid;
                lo = mid;
            }
            else
            {
                hi = mid;
            }
        }
        return best;
    }

    private static DateTime? ExtractFirstRecordTimestamp(byte[] buf, int retBytes)
    {
        int pos = 8;
        while (pos + 60 <= retBytes)
        {
            int recLen = BinaryPrimitives.ReadInt32LittleEndian(buf.AsSpan(pos, 4));
            if (recLen < 60 || pos + recLen > retBytes) return null;
            ushort majVer = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(pos + 4, 2));
            long ft = majVer == 2
                ? BinaryPrimitives.ReadInt64LittleEndian(buf.AsSpan(pos + 32, 8))
                : majVer == 3 && pos + 56 <= retBytes
                    ? BinaryPrimitives.ReadInt64LittleEndian(buf.AsSpan(pos + 48, 8))
                    : 0;
            if (ft > 0)
            {
                try { return DateTime.FromFileTimeUtc(ft); } catch { }
            }
            pos += recLen;
        }
        return null;
    }

    private static void ScanUsnDeletions(List<Finding> findings, ScanStats stats, ExecutionHistoryLookup? execIdx, HashSet<string> recycledBinNames)
    {
        var cutoff60 = DateTime.UtcNow.AddMinutes(-60);
        var cutoff45 = DateTime.UtcNow.AddMinutes(-45);
        var seekTarget = DateTime.UtcNow.AddMinutes(-75);
        string sysDrive = Path.GetPathRoot(Environment.SystemDirectory)?.TrimEnd('\\').ToUpperInvariant() ?? "C:";
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        foreach (var d in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
        {
            if (!string.Equals(d.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase)) continue;
            string letter = d.Name.TrimEnd('\\').ToUpperInvariant();
            string volPath = @"\\.\" + letter;

            using SafeFileHandle hVol = CreateFileW(volPath, 0x80000000, 0x03, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (hVol.IsInvalid) continue;

            byte[] journalData = new byte[56];
            if (!DeviceIoControl(hVol, 0x000900F4, IntPtr.Zero, 0, journalData, journalData.Length, out int qBytes, IntPtr.Zero) || qBytes < 56)
            {
                int err = Marshal.GetLastWin32Error();
                if (err == 1179 && letter == sysDrive)
                {
                    findings.Add(new Finding
                    {
                        Severity = Severity.High,
                        Category = FindingCategory.AntiForensics,
                        Score = 70,
                        Title = $"USN журнал отключён ({letter})",
                        Description = "Журнал изменений NTFS отсутствует или был удалён",
                        TargetPath = volPath,
                        Evidence = ["ERROR_JOURNAL_NOT_ACTIVE (1179)"]
                    });
                }
                continue;
            }

            ulong journalId = BinaryPrimitives.ReadUInt64LittleEndian(journalData.AsSpan(0, 8));
            long firstUsn = BinaryPrimitives.ReadInt64LittleEndian(journalData.AsSpan(8, 8));
            long nextUsn = BinaryPrimitives.ReadInt64LittleEndian(journalData.AsSpan(16, 8));

            long startUsn = SeekUsnForTimestamp(hVol, journalId, firstUsn, nextUsn, seekTarget);
            DateTime? earliestJournalTs = null;
            if (letter == sysDrive)
            {
                byte[] probeReq = new byte[40];
                byte[] probeBuf = new byte[16 * 1024];
                BinaryPrimitives.WriteInt64LittleEndian(probeReq.AsSpan(0, 8), firstUsn);
                BinaryPrimitives.WriteUInt32LittleEndian(probeReq.AsSpan(8, 4), 0xFFFFFFFF);
                BinaryPrimitives.WriteUInt64LittleEndian(probeReq.AsSpan(32, 8), journalId);
                if (DeviceIoControl(hVol, 0x000900BB, probeReq, probeReq.Length, probeBuf, probeBuf.Length, out int pr, IntPtr.Zero) && pr > 68)
                    earliestJournalTs = ExtractFirstRecordTimestamp(probeBuf, pr);
            }

            byte[] readReq = new byte[40];
            BinaryPrimitives.WriteInt64LittleEndian(readReq.AsSpan(0, 8), startUsn);
            BinaryPrimitives.WriteUInt32LittleEndian(readReq.AsSpan(8, 4), UsnWatchMask);
            BinaryPrimitives.WriteUInt32LittleEndian(readReq.AsSpan(12, 4), 0);
            BinaryPrimitives.WriteUInt64LittleEndian(readReq.AsSpan(16, 8), 0);
            BinaryPrimitives.WriteUInt64LittleEndian(readReq.AsSpan(24, 8), 0);
            BinaryPrimitives.WriteUInt64LittleEndian(readReq.AsSpan(32, 8), journalId);

            byte[] outBuf = new byte[512 * 1024];
            var parentCache = new Dictionary<ulong, string>();
            var frnMap = new Dictionary<ulong, FrnHistory>();
            var recycleIds = new Dictionary<string, (DateTime Time, string Ext, string RawName)>(StringComparer.OrdinalIgnoreCase);
            var pfDeletes = new List<(string Name, DateTime Time, bool MatchedExec)>();
            var artifactTampers = new List<(string Name, DateTime Time, string Action)>();
            var sw = Stopwatch.StartNew();
            int loops = 0;

            while (loops++ < 600 && sw.ElapsedMilliseconds < 2200)
            {
                if (!DeviceIoControl(hVol, 0x000900BB, readReq, readReq.Length, outBuf, outBuf.Length, out int retBytes, IntPtr.Zero) || retBytes <= 8)
                    break;

                long curNextUsn = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(0, 8));
                int pos = 8;
                while (pos + 60 <= retBytes)
                {
                    int recLen = BinaryPrimitives.ReadInt32LittleEndian(outBuf.AsSpan(pos, 4));
                    if (recLen < 60 || pos + recLen > retBytes) break;

                    ushort majVer = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(pos + 4, 2));
                    ulong frn = 0, parentFrn = 0;
                    long ft = 0;
                    uint reason = 0, attrs = 0;
                    ushort fnLen = 0, fnOff = 0;
                    bool parsed = false;

                    if (majVer == 2)
                    {
                        frn = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(pos + 8, 8));
                        parentFrn = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(pos + 16, 8));
                        ft = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(pos + 32, 8));
                        reason = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(pos + 40, 4));
                        attrs = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(pos + 52, 4));
                        fnLen = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(pos + 56, 2));
                        fnOff = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(pos + 58, 2));
                        parsed = true;
                    }
                    else if (majVer == 3 && pos + 76 <= pos + recLen)
                    {
                        frn = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(pos + 8, 8));
                        parentFrn = BinaryPrimitives.ReadUInt64LittleEndian(outBuf.AsSpan(pos + 24, 8));
                        ft = BinaryPrimitives.ReadInt64LittleEndian(outBuf.AsSpan(pos + 48, 8));
                        reason = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(pos + 56, 4));
                        attrs = BinaryPrimitives.ReadUInt32LittleEndian(outBuf.AsSpan(pos + 68, 4));
                        fnLen = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(pos + 72, 2));
                        fnOff = BinaryPrimitives.ReadUInt16LittleEndian(outBuf.AsSpan(pos + 74, 2));
                        parsed = true;
                    }

                    if (parsed && (attrs & 0x10) == 0 && fnLen > 0 && pos + fnOff + fnLen <= pos + recLen)
                    {
                        DateTime ts;
                        try { ts = DateTime.FromFileTimeUtc(ft); } catch { ts = DateTime.MinValue; }
                        if (ts >= cutoff60 && ts <= DateTime.UtcNow.AddMinutes(5))
                        {
                            string name = Encoding.Unicode.GetString(outBuf, pos + fnOff, fnLen);
                            string ln = name.ToLowerInvariant();
                            bool isDel = (reason & UsnReasonDelete) != 0;
                            bool isTrunc = (reason & UsnReasonTruncation) != 0;
                            bool isOverwrite = (reason & UsnReasonOverwrite) != 0;
                            bool isCreate = (reason & UsnReasonCreate) != 0;
                            bool isRenOld = (reason & UsnReasonRenameOld) != 0;
                            bool isRenNew = (reason & UsnReasonRenameNew) != 0;
                            bool isSec = (reason & UsnReasonSecurityChange) != 0;

                            if (IsCriticalArtifactName(ln))
                            {
                                if (isDel || isRenOld)
                                    artifactTampers.Add((name, ts, isDel ? "удалён" : "переименован"));
                                else if (isTrunc && IsArtifactCurrentlyEmpty(ln, winDir))
                                    artifactTampers.Add((name, ts, "усечён/очищен (пустой)"));
                            }
                            else if (isDel && ln.EndsWith(".pf", StringComparison.Ordinal))
                            {
                                string stem = Path.GetFileNameWithoutExtension(name);
                                int dash = stem.LastIndexOf('-');
                                string exeName = dash > 0 ? stem[..dash] : stem;
                                bool matched = execIdx != null && execIdx.TryGetRecentExecutionByName(exeName, TimeSpan.FromMinutes(90), out _, out _);
                                pfDeletes.Add((name, ts, matched));
                            }
                            else if (isDel && IsRecycleEntryName(name))
                            {
                                string id = name.Length >= 8 ? name[2..8] : name;
                                string ext = Path.GetExtension(name);
                                if (!recycleIds.TryGetValue(id, out var prev) || WatchedExts.Contains(ext) || ts > prev.Time)
                                    recycleIds[id] = (ts, WatchedExts.Contains(prev.Ext) ? prev.Ext : ext, name);
                            }
                            else if (frn != 0 && (isDel || isRenOld || isRenNew || isCreate || isSec || isTrunc || isOverwrite))
                            {
                                string ext = Path.GetExtension(name);
                                bool watched = WatchedExts.Contains(ext);
                                bool trackedAlready = frnMap.ContainsKey(frn);
                                if (watched || trackedAlready)
                                {
                                    if (!frnMap.TryGetValue(frn, out var hist))
                                    {
                                        if (frnMap.Count > 25_000) { pos += recLen; continue; }
                                        hist = new FrnHistory();
                                        frnMap[frn] = hist;
                                    }
                                    if (isCreate && watched) hist.WasCreated = true;
                                    if (isCreate && watched && ts > hist.CreatedAt) hist.CreatedAt = ts;
                                    if (isRenOld) { hist.WasRenamed = true; hist.OldName ??= name; hist.OldParentFrn = parentFrn; if (ts > hist.RenameAt) hist.RenameAt = ts; }
                                    if (isRenNew) { hist.WasRenamed = true; hist.NewName = name; hist.NewParentFrn = parentFrn; if (ts > hist.RenameAt) hist.RenameAt = ts; }
                                    if (isSec && (watched || trackedAlready)) { hist.SecurityChanged = true; if (ts > hist.SecurityAt) hist.SecurityAt = ts; }
                                    if ((isTrunc || isOverwrite) && watched) { hist.TruncatedOrOverwritten = true; if (ts > hist.TruncOrOverwriteAt) hist.TruncOrOverwriteAt = ts; }
                                    if (isDel && (watched || trackedAlready))
                                    {
                                        hist.WasDeleted = true;
                                        hist.DeletedAt = ts;
                                        hist.DeletedName = name;
                                        hist.DeletedParentFrn = parentFrn;
                                    }
                                }
                            }
                        }
                    }
                    pos += recLen;
                }

                if (curNextUsn <= BinaryPrimitives.ReadInt64LittleEndian(readReq.AsSpan(0, 8))) break;
                BinaryPrimitives.WriteInt64LittleEndian(readReq.AsSpan(0, 8), curNextUsn);
            }

            Interlocked.Increment(ref stats.ForensicItemsChecked);

            double uptimeMins = Environment.TickCount64 / 60000.0;
            if (letter == sysDrive && uptimeMins >= 120 && earliestJournalTs.HasValue)
            {
                double journalAgeMins = (DateTime.UtcNow - earliestJournalTs.Value).TotalMinutes;
                if (journalAgeMins >= 0 && journalAgeMins <= 45)
                {
                    findings.Add(new Finding
                    {
                        Severity = Severity.High,
                        Category = FindingCategory.AntiForensics,
                        Score = 76,
                        Title = $"USN журнал сброшен ({letter})",
                        Description = "Журнал NTFS содержит записи лишь за последние минуты при долгой работе ПК",
                        TargetPath = volPath,
                        Timestamp = earliestJournalTs.Value,
                        Evidence = [$"Самая ранняя запись: {earliestJournalTs.Value.ToLocalTime():dd.MM.yyyy HH:mm:ss} ({FormatElapsed(journalAgeMins)} назад)", $"Аптайм системы: {FormatElapsed(uptimeMins)}"]
                    });
                }
            }

            if (artifactTampers.Count > 0)
            {
                DateTime latest = artifactTampers.Max(x => x.Time);
                findings.Add(new Finding
                {
                    Severity = Severity.Critical,
                    Category = FindingCategory.AntiForensics,
                    Score = 90,
                    Title = $"Умная чистилка (USN, {letter})",
                    Description = "Удалены, переименованы или полностью очищены журналы запусков/истории Windows",
                    TargetPath = volPath,
                    Timestamp = latest,
                    Evidence = artifactTampers.OrderByDescending(x => x.Time).Take(8).Select(x => $"[{x.Time.ToLocalTime():HH:mm:ss}] {x.Name} ({x.Action})").ToList()
                });
            }

            var pfDistinct = pfDeletes.GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase).Select(g => g.OrderByDescending(x => x.MatchedExec).ThenByDescending(x => x.Time).First()).OrderByDescending(x => x.Time).ToList();
            bool pfMatchedExec = pfDistinct.Any(x => x.MatchedExec);
            bool pfBurst = pfDistinct.Count >= 3 && (pfDistinct[0].Time - pfDistinct[Math.Min(pfDistinct.Count - 1, 2)].Time).TotalMinutes <= 5;
            if (pfMatchedExec || pfBurst)
            {
                DateTime latest = pfDistinct[0].Time;
                findings.Add(new Finding
                {
                    Severity = Severity.Critical,
                    Category = FindingCategory.AntiForensics,
                    Score = pfMatchedExec ? 90 : 82,
                    Title = pfMatchedExec ? $"Выборочная зачистка Prefetch ({pfDistinct.Count}, {letter})" : $"Массовое удаление Prefetch ({pfDistinct.Count}, {letter})",
                    Description = pfMatchedExec ? "Удалён Prefetch файла, который недавно запускался" : "Серия удалений .pf файлов за короткий промежуток",
                    TargetPath = Path.Combine(d.RootDirectory.FullName, @"Windows\Prefetch"),
                    Timestamp = latest,
                    Evidence = pfDistinct.Take(10).Select(x => $"[{x.Time.ToLocalTime():HH:mm:ss}] {x.Name}{(x.MatchedExec ? " — совпадает с запуском" : "")}").ToList()
                });
            }

            var watchedRecycle = recycleIds.Values.Where(x => WatchedExts.Contains(x.Ext)).OrderByDescending(x => x.Time).ToList();
            if (watchedRecycle.Count > 0 || recycleIds.Count >= 4)
            {
                var allSorted = (watchedRecycle.Count > 0 ? watchedRecycle : recycleIds.Values.OrderByDescending(x => x.Time).ToList());
                DateTime latest = allSorted[0].Time;
                double mins = (DateTime.UtcNow - latest).TotalMinutes;
                int score = watchedRecycle.Count > 0 ? (mins <= 15 ? 74 : 58) : (mins <= 15 ? 52 : 40);
                var ev = new List<string>
                {
                    $"Удалено объектов из корзины за 60 мин.: {recycleIds.Count} (EXE/DLL/архивы/скрипты: {watchedRecycle.Count})",
                    $"Последняя очистка: {latest.ToLocalTime():dd.MM.yyyy HH:mm:ss} ({FormatElapsed(mins)} назад)"
                };
                foreach (var sample in allSorted.Take(8))
                    ev.Add($"[{sample.Time.ToLocalTime():HH:mm:ss}] {sample.RawName}");

                findings.Add(new Finding
                {
                    Severity = score >= 70 ? Severity.High : Severity.Medium,
                    Category = FindingCategory.AntiForensics,
                    Score = score,
                    Title = $"USN: очистка корзины ({recycleIds.Count}, {letter})",
                    Description = watchedRecycle.Count > 0 ? "Из корзины удалены исполняемые файлы, DLL или паки" : "Недавняя очистка нескольких объектов в $Recycle.Bin",
                    TargetPath = Path.Combine(d.RootDirectory.FullName, "$Recycle.Bin"),
                    Timestamp = latest,
                    Evidence = ev
                });
            }

            EvaluateFrnEvents(hVol, parentCache, frnMap, letter, cutoff45, execIdx, recycledBinNames, findings);
        }
    }

    private static void EvaluateFrnEvents(
        SafeFileHandle hVol,
        Dictionary<ulong, string> parentCache,
        Dictionary<ulong, FrnHistory> frnMap,
        string letter,
        DateTime cutoff45,
        ExecutionHistoryLookup? execIdx,
        HashSet<string> recycledBinNames,
        List<Finding> findings)
    {
        var disguiseHits = new List<(string OldFull, string NewName, DateTime Time, bool Mcbe)>();
        var uwpAclDeleted = new List<(string Full, DateTime Time)>();
        var execDeleted = new List<(string Full, DateTime Time, string ExecSrc, string Extra)>();
        var wipedDeleted = new List<(string Full, DateTime Time)>();
        var selfDelUser = new List<(string Full, DateTime Time, string Note)>();
        var plainUserDeletes = new List<(string Full, DateTime Time)>();

        foreach (var kv in frnMap)
        {
            var h = kv.Value;

            if (h.WasRenamed && !string.IsNullOrEmpty(h.OldName) && !string.IsNullOrEmpty(h.NewName))
            {
                string oldExt = Path.GetExtension(h.OldName);
                string newExt = Path.GetExtension(h.NewName);
                if (WatchedExts.Contains(oldExt) && DisguiseTargetExts.Contains(newExt) && !oldExt.Equals(newExt, StringComparison.OrdinalIgnoreCase))
                {
                    string parent = ResolveParentPath(hVol, h.OldParentFrn, parentCache);
                    if (!IsIgnoredParent(parent))
                    {
                        string lowNew = h.NewName.ToLowerInvariant();
                        bool isMcbe = oldExt.Equals(".dll", StringComparison.OrdinalIgnoreCase)
                            || oldExt.Equals(".mcpack", StringComparison.OrdinalIgnoreCase)
                            || parent.Contains("minecraft", StringComparison.OrdinalIgnoreCase);
                        if (!IsTempNoise(parent, h.OldName) && !lowNew.EndsWith(".old", StringComparison.Ordinal))
                            disguiseHits.Add((CombineSafe(parent, h.OldName), h.NewName, h.RenameAt, isMcbe));
                    }
                }
            }

            if (!h.WasDeleted || h.DeletedAt < cutoff45) continue;
            string delName = h.OldName ?? h.DeletedName ?? "";
            if (string.IsNullOrEmpty(delName)) continue;
            string delExt = Path.GetExtension(delName);
            if (!WatchedExts.Contains(delExt)) continue;

            string delParent = ResolveParentPath(hVol, h.OldParentFrn != 0 ? h.OldParentFrn : h.DeletedParentFrn, parentCache);
            if (string.IsNullOrEmpty(delParent) || IsIgnoredParent(delParent)) continue;

            string lowParent = delParent.ToLowerInvariant().Replace('/', '\\') + "\\";
            bool inTemp = lowParent.Contains(@"\appdata\local\temp\", StringComparison.Ordinal) || lowParent.Contains(@"\windows\temp\", StringComparison.Ordinal);
            if (IsTempNoise(delParent, delName)) continue;

            string fullPath = CombineSafe(delParent, delName);

            bool wasExec = false;
            string execSrc = "";
            if (execIdx != null)
            {
                if (execIdx.TryGetRecentExecutionByPath(fullPath, TimeSpan.FromMinutes(90), out _, out var s1))
                { wasExec = true; execSrc = s1; }
                else if (BinaryExts.Contains(delExt) && execIdx.TryGetRecentExecutionByName(delName, TimeSpan.FromMinutes(90), out _, out var s2))
                { wasExec = true; execSrc = s2; }
            }

            bool aclThenDel = h.SecurityChanged && delExt.Equals(".dll", StringComparison.OrdinalIgnoreCase) && Math.Abs((h.DeletedAt - h.SecurityAt).TotalMinutes) <= 60;
            bool wipedBeforeDel = h.TruncatedOrOverwritten && BinaryExts.Contains(delExt) && (h.DeletedAt - h.TruncOrOverwriteAt).TotalSeconds is >= 0 and <= 120;
            bool ephemeralDrop = h.WasCreated && BinaryExts.Contains(delExt) && (h.DeletedAt - h.CreatedAt).TotalMinutes is >= 0 and <= 10;

            if (aclThenDel)
            {
                uwpAclDeleted.Add((fullPath, h.DeletedAt));
                continue;
            }
            if (wasExec)
            {
                string extra = h.WasRenamed ? " + переименован" : wipedBeforeDel ? " + затёрт" : ephemeralDrop ? " + самоудаление" : "";
                execDeleted.Add((fullPath, h.DeletedAt, execSrc, extra));
                continue;
            }
            if (wipedBeforeDel && !inTemp)
            {
                wipedDeleted.Add((fullPath, h.DeletedAt));
                continue;
            }
            if (inTemp) continue;

            if (ephemeralDrop)
                selfDelUser.Add((fullPath, h.DeletedAt, $"существовал {Math.Max(1, (int)(h.DeletedAt - h.CreatedAt).TotalSeconds)} сек."));
            else if (!recycledBinNames.Contains(delName))
                plainUserDeletes.Add((fullPath, h.DeletedAt));
        }

        if (uwpAclDeleted.Count > 0)
        {
            var top = uwpAclDeleted.OrderByDescending(x => x.Time).ToList();
            findings.Add(new Finding
            {
                Severity = Severity.Critical,
                Category = FindingCategory.UwpAclInjection,
                Score = 92,
                Title = $"USN: DLL с изменением прав и удалением ({top.Count}, {letter})",
                Description = "Права DLL (ACL) менялись перед удалением — классический след инжекта в MCBE",
                TargetPath = top[0].Full,
                Timestamp = top[0].Time,
                IsMcbeSpecific = true,
                MatchKind = "MCBE",
                Evidence = top.Take(8).Select(x => $"[{x.Time.ToLocalTime():HH:mm:ss}] {x.Full} (SECURITY_CHANGE + DELETE)").ToList()
            });
        }

        if (disguiseHits.Count > 0)
        {
            var top = disguiseHits.OrderByDescending(x => x.Mcbe).ThenByDescending(x => x.Time).ToList();
            findings.Add(new Finding
            {
                Severity = Severity.Critical,
                Category = FindingCategory.DisguisedBinary,
                Score = 88,
                Title = $"USN: маскировка расширения ({top.Count}, {letter})",
                Description = "Исполняемый файл, DLL или пак переименован в нейтральное расширение",
                TargetPath = top[0].OldFull,
                Timestamp = top[0].Time,
                IsMcbeSpecific = top.Any(x => x.Mcbe),
                MatchKind = top.Any(x => x.Mcbe) ? "MCBE" : "Поведение",
                Evidence = top.Take(8).Select(x => $"[{x.Time.ToLocalTime():HH:mm:ss}] {x.OldFull} -> {x.NewName}").ToList()
            });
        }

        if (execDeleted.Count > 0)
        {
            var top = execDeleted.OrderByDescending(x => x.Time).ToList();
            findings.Add(new Finding
            {
                Severity = Severity.Critical,
                Category = FindingCategory.AntiForensics,
                Score = Math.Min(88 + top.Count * 2, 96),
                Title = $"USN: запущен и удалён ({top.Count}, {letter})",
                Description = "Файлы имеют недавний след запуска и удалены из журнала NTFS",
                TargetPath = top[0].Full,
                Timestamp = top[0].Time,
                MatchKind = "Поведение",
                Evidence = top.Take(10).Select(x => $"[{x.Time.ToLocalTime():HH:mm:ss}] {x.Full} ({x.ExecSrc}{x.Extra})").ToList()
            });
        }

        if (wipedDeleted.Count > 0)
        {
            var top = wipedDeleted.OrderByDescending(x => x.Time).ToList();
            findings.Add(new Finding
            {
                Severity = Severity.High,
                Category = FindingCategory.AntiForensics,
                Score = 78,
                Title = $"USN: затирание перед удалением ({top.Count}, {letter})",
                Description = "Бинарный файл перезаписан/усечён непосредственно перед удалением",
                TargetPath = top[0].Full,
                Timestamp = top[0].Time,
                Evidence = top.Take(8).Select(x => $"[{x.Time.ToLocalTime():HH:mm:ss}] {x.Full}").ToList()
            });
        }

        if (selfDelUser.Count > 0)
        {
            var top = selfDelUser.OrderByDescending(x => x.Time).ToList();
            findings.Add(new Finding
            {
                Severity = Severity.High,
                Category = FindingCategory.AntiForensics,
                Score = 72,
                Title = $"USN: быстрое самоудаление ({top.Count}, {letter})",
                Description = "EXE/DLL создан и удалён в пользовательской папке за несколько минут",
                TargetPath = top[0].Full,
                Timestamp = top[0].Time,
                Evidence = top.Take(8).Select(x => $"[{x.Time.ToLocalTime():HH:mm:ss}] {x.Full} ({x.Note})").ToList()
            });
        }

        if (plainUserDeletes.Count > 0)
        {
            var distinct = plainUserDeletes.GroupBy(x => x.Full, StringComparer.OrdinalIgnoreCase).Select(g => g.OrderByDescending(x => x.Time).First()).OrderByDescending(x => x.Time).ToList();
            DateTime latest = distinct[0].Time;
            double mins = (DateTime.UtcNow - latest).TotalMinutes;
            int score = Math.Clamp((mins <= 15 ? 50 : 38) + Math.Min(distinct.Count * 2, 12), 38, 62);
            var ev = new List<string>
            {
                $"Удалено в пользовательских папках за 45 мин.: {distinct.Count} (без подтверждённого запуска)",
                $"Последнее удаление: {latest.ToLocalTime():dd.MM.yyyy HH:mm:ss} ({FormatElapsed(mins)} назад)"
            };
            foreach (var item in distinct.Take(10))
                ev.Add($"[{item.Time.ToLocalTime():HH:mm:ss}] {item.Full}");

            findings.Add(new Finding
            {
                Severity = score >= 60 ? Severity.High : Severity.Medium,
                Category = FindingCategory.WindowsForensics,
                Score = score,
                Title = $"USN: удалено в user-папках ({distinct.Count}, {letter})",
                Description = "Недавнее удаление EXE/DLL/паков/скриптов (Desktop, Downloads, Documents, MCBE)",
                TargetPath = Path.GetDirectoryName(distinct[0].Full) ?? distinct[0].Full,
                Timestamp = latest,
                Evidence = ev
            });
        }
    }

    private static bool IsCriticalArtifactName(string lowerName)
    {
        return lowerName is "pcaapplaunchdic.txt" or "pcageneraldb0.txt" or "consolehost_history.txt" or "security.evtx" or "system.evtx"
            || lowerName.Contains("powershell%4operational.evtx", StringComparison.Ordinal);
    }

    private static bool IsArtifactCurrentlyEmpty(string lowerName, string winDir)
    {
        try
        {
            string? path = lowerName switch
            {
                "pcaapplaunchdic.txt" => Path.Combine(winDir, @"appcompat\pca\PcaAppLaunchDic.txt"),
                "pcageneraldb0.txt" => Path.Combine(winDir, @"appcompat\pca\PcaGeneralDb0.txt"),
                "consolehost_history.txt" => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"),
                "security.evtx" => Path.Combine(winDir, @"System32\winevt\Logs\Security.evtx"),
                "system.evtx" => Path.Combine(winDir, @"System32\winevt\Logs\System.evtx"),
                _ when lowerName.Contains("powershell%4operational.evtx", StringComparison.Ordinal) => Path.Combine(winDir, @"System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx"),
                _ => null
            };
            if (path == null || !File.Exists(path)) return false;
            return new FileInfo(path).Length <= 64;
        }
        catch { return false; }
    }

    private static bool IsRecycleEntryName(string name)
    {
        if (name.Length < 7 || name[0] != '$') return false;
        char c = name[1];
        return c == 'I' || c == 'R';
    }

    private static bool IsIgnoredParent(string parent)
    {
        if (string.IsNullOrWhiteSpace(parent)) return true;
        string trimmed = parent.TrimEnd('\\', '/');
        if (trimmed.Length == 2 && trimmed[1] == ':') return false;
        string low = parent.ToLowerInvariant().Replace('/', '\\') + "\\";
        foreach (string ign in IgnoredParentFragments)
            if (low.Contains(ign, StringComparison.Ordinal)) return true;
        return !CheatSignatures.IsHighRiskUserLocation(low) && !low.Contains("levilauncher", StringComparison.Ordinal) && !low.Contains("minecraft", StringComparison.Ordinal);
    }

    private static bool IsTempNoise(string parent, string fileName)
    {
        string combined = (parent + "\\" + fileName).ToLowerInvariant();
        if (combined.Contains("mysthunter", StringComparison.Ordinal)) return true;
        bool inTemp = combined.Contains(@"\appdata\local\temp\", StringComparison.Ordinal) || combined.Contains(@"\windows\temp\", StringComparison.Ordinal);
        if (!inTemp) return false;
        string fn = fileName.ToLowerInvariant();
        if (fn.StartsWith("ns", StringComparison.Ordinal) && fn.Contains(".tmp", StringComparison.Ordinal)) return true;
        if (fn.StartsWith("is-", StringComparison.Ordinal) && fn.Contains(".tmp", StringComparison.Ordinal)) return true;
        foreach (string tok in TempNoiseTokens)
            if (combined.Contains(tok, StringComparison.Ordinal)) return true;
        return false;
    }

    private static string CombineSafe(string dir, string name) => string.IsNullOrEmpty(dir) ? name : Path.Combine(dir, name);

    private static string ResolveParentPath(SafeFileHandle hVol, ulong frn, Dictionary<ulong, string> cache)
    {
        if (cache.TryGetValue(frn, out string? cached)) return cached;
        string result = "";
        try
        {
            var desc = new FILE_ID_DESCRIPTOR { dwSize = (uint)Marshal.SizeOf<FILE_ID_DESCRIPTOR>(), Type = 0, FileId = (long)frn };
            using SafeFileHandle hDir = OpenFileById(hVol, ref desc, 0, 0x07, IntPtr.Zero, 0x02000000);
            if (!hDir.IsInvalid)
            {
                var sb = new StringBuilder(520);
                uint len = GetFinalPathNameByHandleW(hDir, sb, (uint)sb.Capacity, 0);
                if (len > 0 && len < sb.Capacity)
                {
                    result = sb.ToString();
                    if (result.StartsWith(@"\\?\", StringComparison.Ordinal)) result = result[4..];
                }
            }
        }
        catch { }
        cache[frn] = result;
        return result;
    }

    private static string FormatElapsed(double mins)
    {
        if (mins < 1) return "меньше минуты";
        if (mins < 60) return $"{(int)mins} мин.";
        return $"{mins / 60.0:F1} ч.";
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_ID_DESCRIPTOR
    {
        public uint dwSize;
        public uint Type;
        public long FileId;
        public long Padding;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, byte[]? lpInBuffer, int nInBufferSize, byte[] lpOutBuffer, int nOutBufferSize, out int lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, IntPtr lpInBuffer, int nInBufferSize, byte[] lpOutBuffer, int nOutBufferSize, out int lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle OpenFileById(SafeFileHandle hVolumeHint, ref FILE_ID_DESCRIPTOR lpFileId, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwFlagsAndAttributes);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);
}
