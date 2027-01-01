using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.Analyzers;

public sealed record FileCheckRow(string Status, string Name, string Detail);

public sealed class FileInspectionReport
{
    public string FilePath { get; init; } = "";
    public string FileName { get; init; } = "";
    public long FileSize { get; init; }
    public DateTime CreatedUtc { get; init; }
    public DateTime ModifiedUtc { get; init; }
    public string Sha256 { get; init; } = "";
    public bool IsPe { get; init; }
    public bool IsDotNet { get; init; }
    public string Arch { get; init; } = "Не PE";
    public string SignatureStatus { get; init; } = "Не подписан";
    public bool SignatureValid { get; init; }
    public double GlobalEntropy { get; init; }
    public double MaxSectionEntropy { get; init; }
    public int SectionCount { get; init; }
    public int ImportCount { get; init; }
    public int ExportCount { get; init; }
    public long OverlaySize { get; init; }
    public double OverlayEntropy { get; init; }
    public bool HasUwpAcl { get; init; }
    public bool IsHiddenSystem { get; init; }
    public bool IsDisguised { get; init; }
    public int RiskScore { get; init; }
    public string Verdict { get; init; } = "Чистый";
    public Severity Severity { get; init; } = Severity.Info;
    public string Summary { get; init; } = "";
    public List<string> CleanReasons { get; init; } = new();
    public List<string> Suspicions { get; init; } = new();
    public List<FileCheckRow> Checks { get; init; } = new();
    public List<string> MatchedStrings { get; init; } = new();
    public DateTimeOffset? LastRunUtc { get; init; }
    public DateTimeOffset? FirstRunUtc { get; init; }
    public string LastRunSource { get; init; } = "";
    public int? RunCount { get; init; }
    public List<string> ExecutionSources { get; init; } = new();
    public List<LogicFinding> ReconstructedLogic { get; init; } = new();
    public McbeProfileResult? McbeProfile { get; init; }
    public string WhyCheatText { get; init; } = "";
    public string DecompiledProject { get; init; } = "";
}

public static class SingleFileInspector
{
    private static readonly SecurityIdentifier AllAppPackagesSid = new("S-1-15-2-1");
    private static readonly SecurityIdentifier AllRestrictedSid = new("S-1-15-2-2");

    public static FileInspectionReport Inspect(string path)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists)
            return new FileInspectionReport { FilePath = path, FileName = Path.GetFileName(path), Verdict = "Ошибка", Summary = "Файл не найден." };

        string ext = fi.Extension.ToLowerInvariant();
        bool isPe = BinaryAnalyzer.HasMzPeHeader(path);
        bool isDisguised = isPe && !CheatSignatures.ExecutableExtensions.Contains(ext);
        bool isHiddenSys = false;
        try { isHiddenSys = (fi.Attributes & (FileAttributes.Hidden | FileAttributes.System)) == (FileAttributes.Hidden | FileAttributes.System); } catch { }
        bool hasUwpAcl = CheckUwpAcl(path);

        string sha = "";
        try
        {
            if (fi.Length <= 200L * 1024 * 1024)
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                sha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            }
        }
        catch { }

        byte[] data = ReadBytesForInspect(path, fi.Length);
        double globalEnt = CalcEntropy(data, 0, data.Length);
        bool isDotNet = false;
        string arch = "Не PE";
        int sectionCount = 0, importCount = 0, exportCount = 0;
        double maxSecEnt = 0, overlayEnt = 0;
        long overlaySize = 0;
        bool hasRwx = false, epOutside = false, hasTls = false;
        var suspSections = new List<string>();
        string pdb = "";
        string? legitFw = null;
        PEHeaders? peHeaders = null;

        if (isPe && data.Length >= 128)
        {
            try
            {
                using var ms = new MemoryStream(data, false);
                using var pe = new PEReader(ms, PEStreamOptions.Default);
                peHeaders = pe.PEHeaders;
                var fh = pe.PEHeaders.CoffHeader;
                arch = fh.Machine switch
                {
                    Machine.Amd64 => "x64 (64-bit)",
                    Machine.I386 => "x86 (32-bit)",
                    Machine.Arm64 => "ARM64",
                    _ => fh.Machine.ToString()
                };
                isDotNet = pe.HasMetadata;
                hasTls = pe.PEHeaders.PEHeader != null && pe.PEHeaders.PEHeader.ThreadLocalStorageTableDirectory.Size > 0;
                if (isDotNet && fh.Machine == Machine.I386 && (pe.PEHeaders.CorHeader?.Flags & CorFlags.Requires32Bit) == 0)
                    arch = "AnyCPU (.NET)";

                var secs = pe.PEHeaders.SectionHeaders;
                sectionCount = secs.Length;
                int epRva = pe.PEHeaders.PEHeader?.AddressOfEntryPoint ?? 0;
                int maxRawEnd = 0;
                bool epInText = false;

                foreach (var sec in secs)
                {
                    int rawEnd = sec.PointerToRawData + sec.SizeOfRawData;
                    if (rawEnd > maxRawEnd && rawEnd <= fi.Length) maxRawEnd = rawEnd;
                    string sn = sec.Name ?? "";
                    string sl = sn.ToLowerInvariant();
                    if (CheatSignatures.SuspiciousSectionNames.Any(x => sl.Contains(x.ToLowerInvariant(), StringComparison.Ordinal)) || string.IsNullOrWhiteSpace(sn.Trim('\0')))
                        suspSections.Add(string.IsNullOrWhiteSpace(sn.Trim('\0')) ? "<пусто>" : sn);

                    bool isExec = (sec.SectionCharacteristics & SectionCharacteristics.MemExecute) != 0;
                    bool isWrite = (sec.SectionCharacteristics & SectionCharacteristics.MemWrite) != 0;
                    bool isRead = (sec.SectionCharacteristics & SectionCharacteristics.MemRead) != 0;
                    if (isExec && isWrite && isRead) hasRwx = true;
                    if (epRva >= sec.VirtualAddress && epRva < sec.VirtualAddress + Math.Max(sec.VirtualSize, sec.SizeOfRawData))
                        if (sl.Contains("text", StringComparison.Ordinal) || sl.Contains("code", StringComparison.Ordinal)) epInText = true;

                    if (sec.PointerToRawData > 0 && sec.SizeOfRawData > 0 && sec.PointerToRawData + sec.SizeOfRawData <= data.Length)
                    {
                        double e = CalcEntropy(data, sec.PointerToRawData, sec.SizeOfRawData);
                        if (e > maxSecEnt) maxSecEnt = e;
                    }
                }
                if (epRva != 0 && !epInText && !isDotNet) epOutside = true;

                if (maxRawEnd > 0 && fi.Length > maxRawEnd)
                {
                    overlaySize = fi.Length - maxRawEnd;
                    if (maxRawEnd < data.Length)
                        overlayEnt = CalcEntropy(data, maxRawEnd, Math.Min(data.Length - maxRawEnd, 512 * 1024));
                }

                if (pe.PEHeaders.PEHeader != null)
                {
                    var impDir = pe.PEHeaders.PEHeader.ImportTableDirectory;
                    if (impDir.RelativeVirtualAddress != 0 && impDir.Size > 0)
                        importCount = Math.Max(1, impDir.Size / 20 - 1);
                    if (pe.PEHeaders.PEHeader.ExportTableDirectory.RelativeVirtualAddress != 0)
                        exportCount = 1;
                }

                try
                {
                    foreach (var d in pe.ReadDebugDirectory())
                    {
                        if (d.Type == DebugDirectoryEntryType.CodeView)
                        {
                            var cv = pe.ReadCodeViewDebugDirectoryData(d);
                            if (!string.IsNullOrEmpty(cv.Path)) { pdb = cv.Path; break; }
                        }
                    }
                }
                catch { }
            }
            catch { }
        }

        var (hasCert, sigValid, sigStatus, sigCode) = BinaryAnalyzer.VerifyAuthenticode(path);
        if (!sigValid && !hasCert && CatalogVerifier.IsCatalogSigned(path))
        {
            sigValid = true;
            sigStatus = "Windows Catalog (Microsoft)";
            sigCode = 0;
        }
        bool sigTampered = hasCert && !sigValid && (sigCode == 0x80096010 || sigCode == 0x800B0004 || sigCode == 0x8009200D || sigCode == 0x800B0100);
        string? homoglyph = BinaryAnalyzer.CheckUnicodeHomoglyph(fi.Name);
        bool isDll = ext is ".dll" or ".asi" or ".mix" or ".ocx" or ".drv" or ".pyd" or ".node";

        var stats = new ScanStats();
        var opt = new ScanOptions { Mode = ScanMode.CustomPath, ScanArchives = true, ScanXRayTextures = true, SniffMagicBytes = true };
        List<Finding> findings;
        if (isPe)
            findings = BinaryAnalyzer.AnalyzeFile(path, opt, stats, isDisguised);
        else if (CheatSignatures.ZipLikeExtensions.Contains(ext))
            findings = ArchiveAndPackAnalyzer.AnalyzeArchive(path, opt, stats);
        else
            findings = TextScriptAnalyzer.AnalyzeFile(path, opt, stats);

        var suspicions = new List<string>();
        int maxScore = 0;
        foreach (var f in findings.OrderByDescending(x => x.Score))
        {
            if (f.Score > maxScore) maxScore = f.Score;
            if (f.Evidence.Count > 0)
                foreach (var e in f.Evidence) suspicions.Add($"{e}");
            else
                suspicions.Add($"{f.Description} ({f.Score}/100)");
        }
        suspicions = suspicions.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var checks = new List<FileCheckRow>();
        var cleanReasons = new List<string>();

        if (sigValid)
        {
            checks.Add(new("OK", "Цифровая подпись", sigStatus));
            cleanReasons.Add($"Действующая цифровая подпись ({sigStatus})");
        }
        else if (sigTampered)
        {
            checks.Add(new("X", "Цифровая подпись", $"Подделана/повреждена: {sigStatus}"));
        }
        else
        {
            checks.Add(new(isPe ? "!" : "OK", "Цифровая подпись", hasCert ? $"Недействительна: {sigStatus}" : sigStatus));
        }

        if (homoglyph != null)
            checks.Add(new("X", "Имя (Unicode)", homoglyph));
        else
        {
            checks.Add(new("OK", "Имя (Unicode)", "Без гомоглифов и смешанных алфавитов"));
            cleanReasons.Add("Имя файла без Unicode-подмены символов");
        }

        if (isDisguised)
            checks.Add(new("X", "Тип и расширение", $"Подмена: файл '{ext}' содержит заголовок MZ/PE"));
        else
        {
            checks.Add(new("OK", "Тип и расширение", isPe ? $"Настоящий PE-файл ({ext})" : $"Формат соответствует ({ext})"));
            if (isPe) cleanReasons.Add("Расширение соответствует реальному заголовку MZ/PE");
        }

        if (hasUwpAcl)
            checks.Add(new("X", "Права UWP ACL", "Найдена метка S-1-15-2-1 (признак инжекта в MCBE)"));
        else
        {
            checks.Add(new("OK", "Права UWP ACL", "Отсутствуют"));
            if (isPe) cleanReasons.Add("Нет метки UWP ACL (S-1-15-2-1)");
        }

        if (isHiddenSys)
            checks.Add(new("!", "Атрибуты файла", "Скрытый + системный (Hidden + System)"));
        else
        {
            checks.Add(new("OK", "Атрибуты файла", "Обычные"));
            cleanReasons.Add("Обычные атрибуты файла (не скрыт как системный)");
        }

        if (isPe)
        {
            if (!sigTampered && !hasUwpAcl && !isDisguised)
                legitFw = BinaryAnalyzer.DetectLegitFramework(data);
            if (legitFw != null)
            {
                checks.Add(new("OK", "Фреймворк/установщик", legitFw));
                cleanReasons.Add($"Распознан стандартный формат: {legitFw}");
            }
            if (hasTls && !sigValid && legitFw == null && Math.Max(globalEnt, maxSecEnt) >= 7.25)
                checks.Add(new("!", "TLS-коллбэки", "Есть TLS-коллбэки в зашифрованном PE"));
            double entCheck = Math.Max(globalEnt, maxSecEnt);
            if (entCheck >= 7.25 && !sigValid)
                checks.Add(new("!", "Энтропия", $"{entCheck:F2}/8.0 — высокая (возможна упаковка/крипт)"));
            else
            {
                checks.Add(new("OK", "Энтропия", $"{entCheck:F2}/8.0 (норма)"));
                cleanReasons.Add($"Нормальная энтропия ({entCheck:F2}/8.0) — файл не выглядит зашифрованным");
            }

            if (suspSections.Count > 0 && !sigValid)
                checks.Add(new("!", "Секции PE", $"Подозрительные: {string.Join(", ", suspSections)}"));
            else
            {
                checks.Add(new("OK", "Секции PE", $"{sectionCount} шт., без сигнатур упаковщиков"));
                cleanReasons.Add($"Стандартные секции PE ({sectionCount} шт.), нет известных упаковщиков");
            }

            if (hasRwx && !sigValid)
                checks.Add(new("!", "Права секций", "Есть секция RWX (чтение+запись+выполнение)"));
            else
            {
                checks.Add(new("OK", "Права секций", "RWX-секций нет"));
                cleanReasons.Add("Нет опасных RWX-секций");
            }

            if (epOutside && !sigValid)
                checks.Add(new("!", "Точка входа", "Вне секции .text"));
            else
            {
                checks.Add(new("OK", "Точка входа", isDotNet ? ".NET EntryPoint" : "Внутри .text"));
                cleanReasons.Add("Точка входа расположена корректно");
            }

            if (overlaySize >= 8192 && overlayEnt >= 7.2 && !sigValid)
                checks.Add(new("!", "Overlay", $"Шифрованный хвост ({overlaySize / 1024} КБ, энтр. {overlayEnt:F2})"));
            else
            {
                checks.Add(new("OK", "Overlay", overlaySize > 0 ? $"{overlaySize / 1024} КБ (энтр. {overlayEnt:F2})" : "Отсутствует"));
                if (overlaySize == 0 || overlayEnt < 7.2) cleanReasons.Add("Нет подозрительного зашифрованного overlay");
            }

            if (!isDll && exportCount > 0 && !sigValid)
                checks.Add(new("!", "Экспорт в EXE", "Есть таблица экспорта (нетипично для обычного EXE)"));

            if (importCount == 0 && !isDotNet && !sigValid)
                checks.Add(new("!", "Таблица импорта", "Пустая или скрытая"));
            else
                checks.Add(new("OK", "Таблица импорта", isDotNet ? ".NET метаданные" : $"{importCount} библиотек (ориент.)"));
        }

        var reconstructedLogic = new List<LogicFinding>();
        McbeProfileResult? mcbeProfile = null;
        string sectionText = "";
        bool hasBundle = false;
        List<(string Name, byte[] Bytes)>? bundleAsms = null;
        if (isPe && data.Length >= 256)
        {
            var sbSec = new StringBuilder(Math.Min(data.Length / 4, 600_000));
            BinaryAnalyzer.ExtractStrings(data, sbSec, 600_000, peHeaders);
            bundleAsms = !isDotNet && !isDll && !sigValid ? DotNetBundleExtractor.ExtractUserAssemblies(path, 3) : new List<(string, byte[])>();
            if (bundleAsms.Count > 0)
            {
                hasBundle = true;
                isDotNet = true;
                foreach (var (asmName, asmBytes) in bundleAsms)
                {
                    BinaryAnalyzer.ExtractStrings(asmBytes, sbSec, 600_000, null);
                    foreach (var lf in IlLogicReconstructor.Analyze(asmBytes, sigValid, true))
                        reconstructedLogic.Add(lf with { Location = $"{asmName} :: {lf.Location}" });
                }
            }
            else
            {
                reconstructedLogic = isDotNet
                    ? IlLogicReconstructor.Analyze(data, sigValid, true)
                    : NativeLogicReconstructor.Analyze(data, sigValid, true, isDll, Math.Max(globalEnt, maxSecEnt));
            }
            sectionText = sbSec.ToString();
            string lowForMcbe = sectionText.ToLowerInvariant();
            mcbeProfile = McbeInspector.Analyze(data, lowForMcbe, path.ToLowerInvariant(), sigValid, hasUwpAcl, isDll);

            int logicMax = 0;
            foreach (var lf in reconstructedLogic)
            {
                if (lf.Score > logicMax) logicMax = lf.Score;
                suspicions.Add($"[{lf.Category} @ {lf.Location}] {lf.Detail}");
            }
            if (reconstructedLogic.Count > 0)
                maxScore = Math.Max(maxScore, Math.Min(logicMax + Math.Min((reconstructedLogic.Count - 1) * 10, 20), 100));

            if (mcbeProfile != null && mcbeProfile.Evidence.Count > 0)
            {
                foreach (var me in mcbeProfile.Evidence) suspicions.Add(me);
                maxScore = Math.Max(maxScore, Math.Min(mcbeProfile.Score + (mcbeProfile.IsMcbeTarget && maxScore >= 25 ? 12 : 0), 100));
            }
            suspicions = suspicions.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }

        bool isOtherGame = !string.IsNullOrEmpty(mcbeProfile?.OtherGameProfile) && !(mcbeProfile?.IsMcbeTarget ?? false) && !hasUwpAcl && !isDisguised;
        bool isEncrypted = isPe && !sigValid && legitFw == null && !hasBundle && (Math.Max(globalEnt, maxSecEnt) >= 7.25 || suspSections.Count > 0 || (overlaySize >= 16384 && overlayEnt >= 7.3));

        if (isOtherGame)
        {
            suspicions.Clear();
            maxScore = 0;
            checks.Add(new("OK", "Профиль игры", $"Другая игра/платформа: {mcbeProfile!.OtherGameProfile} (не Minecraft Bedrock)"));
            cleanReasons.Add($"Файл относится к другой игре ({mcbeProfile.OtherGameProfile}), не к Minecraft Bedrock");
        }
        else if (suspicions.Count == 0)
        {
            if (isEncrypted)
                checks.Add(new("!", "Сигнатуры и API", "Файл зашифрован — статический анализ внутренней логики ограничен"));
            else
            {
                checks.Add(new("OK", "Сигнатуры и API", "Признаков читов Minecraft Bedrock, инжекта и стример-мода не найдено"));
                cleanReasons.Add("Не найдено цепочек инжекта, скрытых API и внутренних признаков читов MCBE");
            }
        }
        else
        {
            checks.Add(new("X", "Сигнатуры и API", $"Обнаружено срабатываний: {suspicions.Count}"));
        }

        int finalScore = isOtherGame ? 0 : (suspicions.Count > 0 ? maxScore : 0);
        if (!isOtherGame && suspicions.Count == 0 && isEncrypted)
            finalScore = Math.Max(finalScore, 42);

        Severity sev = finalScore >= 80 ? Severity.Critical
            : finalScore >= 55 ? Severity.High
            : finalScore >= 30 ? Severity.Medium
            : finalScore > 0 ? Severity.Low
            : Severity.Info;

        bool encryptedVerdict = !isOtherGame && isEncrypted && !(mcbeProfile?.IsMcbeTarget ?? false);
        string verdict = isOtherGame
            ? "НЕ MINECRAFT (ДРУГАЯ ИГРА)"
            : encryptedVerdict
                ? (finalScore >= 80 ? "ЗАШИФРОВАН (КРИТИЧНО)" : finalScore >= 55 ? "ЗАШИФРОВАН (ОПАСНО)" : "ЗАШИФРОВАН")
                : finalScore >= 80 ? "КРИТИЧЕСКИ ОПАСНЫЙ"
                : finalScore >= 55 ? "ОПАСНЫЙ"
                : finalScore >= 30 ? "ПОДОЗРИТЕЛЬНЫЙ"
                : finalScore > 0 ? "НИЗКИЙ РИСК"
                : "ЧИСТЫЙ";

        string summary = isOtherGame
            ? $"Обнаружен профиль другой игры/платформы ({mcbeProfile!.OtherGameProfile}) — к Minecraft Bedrock не относится."
            : encryptedVerdict
                ? "Файл зашифрован/упакован — прочитать его внутреннюю логику напрямую невозможно. Оценка построена по внешним признакам (подпись, UWP ACL, структура PE, импорты, гомоглифы)."
                : finalScore == 0
                    ? (sigValid ? "Признаков читов MCBE не найдено, файл имеет валидную цифровую подпись." : "Признаков читов Minecraft Bedrock, инжекта и обфускации внутри файла не обнаружено.")
                    : finalScore >= 80
                        ? "Обнаружены сильные внутренние признаки чита Minecraft Bedrock, инжектора или зашифрованного модуля."
                        : finalScore >= 55
                            ? "Файл содержит опасные внутренние признаки — велика вероятность чита/кликера для MCBE."
                            : "Есть косвенные аномалии (упаковка или редкие API), нужна ручная оценка.";

        string whyCheatText = !isOtherGame && finalScore > 0
            ? ProjectDecompiler.BuildWhyCheatBlock(reconstructedLogic, mcbeProfile, hasUwpAcl, sigTampered, isDisguised, isEncrypted, homoglyph)
            : "";
        string decompiledProject = isPe && data.Length >= 256
            ? ProjectDecompiler.BuildDecompiledProject(path, data, isDotNet, bundleAsms, reconstructedLogic, mcbeProfile, pdb)
            : "";

        var matchedStrings = ExtractInterestingStrings(data, pdb, sectionText);
        FileExecutionInfo exec = new();
        try { exec = ExecutionHistoryLookup.Build().Lookup(path); } catch { }

        return new FileInspectionReport
        {
            FilePath = path,
            FileName = fi.Name,
            FileSize = fi.Length,
            CreatedUtc = fi.CreationTimeUtc,
            ModifiedUtc = fi.LastWriteTimeUtc,
            Sha256 = sha,
            IsPe = isPe,
            IsDotNet = isDotNet,
            Arch = arch,
            SignatureStatus = hasCert ? (sigValid ? sigStatus : $"Недействительна: {sigStatus}") : sigStatus,
            SignatureValid = sigValid,
            GlobalEntropy = globalEnt,
            MaxSectionEntropy = maxSecEnt,
            SectionCount = sectionCount,
            ImportCount = importCount,
            ExportCount = exportCount,
            OverlaySize = overlaySize,
            OverlayEntropy = overlayEnt,
            HasUwpAcl = hasUwpAcl,
            IsHiddenSystem = isHiddenSys,
            IsDisguised = isDisguised,
            RiskScore = finalScore,
            Verdict = verdict,
            Severity = sev,
            Summary = summary,
            CleanReasons = cleanReasons,
            Suspicions = suspicions,
            Checks = checks,
            MatchedStrings = matchedStrings,
            LastRunUtc = exec.LastRunUtc,
            FirstRunUtc = exec.FirstRunUtc,
            LastRunSource = exec.LastRunSource,
            RunCount = exec.RunCount,
            ExecutionSources = exec.Sources,
            ReconstructedLogic = reconstructedLogic,
            McbeProfile = mcbeProfile,
            WhyCheatText = whyCheatText,
            DecompiledProject = decompiledProject
        };
    }

    private static List<string> ExtractInterestingStrings(byte[] data, string pdb, string sectionText)
    {
        var list = new List<string>();
        if (!string.IsNullOrWhiteSpace(pdb)) list.Add($"PDB: {pdb}");
        string[] kw =
        [
            "minecraft.windows.exe", "com.mojang", "clientinstance", "localplayer", "s-1-15-2-1",
            "virtualallocex", "writeprocessmemory", "createremotethread", "readprocessmemory",
            "setwindowdisplayaffinity", "mouse_event", "sendinput", "getasynckeystate",
            "loadlibrary", "getprocaddress", "virtualprotect", "ntunmapviewofsection",
            "setthreadcontext", "confuserex", "koivm", "icacls", "playerauthinputpacket",
            "raknet", "imgui_impl_dx11", "imgui_impl_dx12", "mh_createhook"
        ];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrEmpty(sectionText))
        {
            foreach (string line in sectionText.Split('\n'))
            {
                if (list.Count >= 25) break;
                string s = line.Trim();
                if (s.Length is < 6 or > 140) continue;
                string l = s.ToLowerInvariant();
                if (kw.Any(k => l.Contains(k, StringComparison.Ordinal)) && seen.Add(s))
                    list.Add(s);
            }
            if (list.Count >= 3) return list;
        }
        int st = -1;
        int limit = Math.Min(data.Length, 4 * 1024 * 1024);
        for (int i = 0; i < limit && list.Count < 25; i++)
        {
            byte b = data[i];
            if (b >= 0x20 && b <= 0x7E) { if (st < 0) st = i; }
            else
            {
                if (st >= 0 && i - st is >= 6 and <= 140)
                {
                    string s = Encoding.ASCII.GetString(data, st, i - st);
                    string l = s.ToLowerInvariant();
                    if (kw.Any(k => l.Contains(k, StringComparison.Ordinal)) && seen.Add(s))
                        list.Add(s);
                }
                st = -1;
            }
        }
        return list;
    }

    private static byte[] ReadBytesForInspect(string path, long len)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            int toRead = (int)Math.Min(len, 32L * 1024 * 1024);
            byte[] buf = new byte[toRead];
            int total = 0;
            while (total < toRead)
            {
                int r = fs.Read(buf, total, toRead - total);
                if (r <= 0) break;
                total += r;
            }
            return total == buf.Length ? buf : buf[..total];
        }
        catch { return []; }
    }

    private static double CalcEntropy(byte[] buf, int offset, int length)
    {
        if (length <= 0 || offset < 0 || offset + length > buf.Length) return 0;
        Span<int> counts = stackalloc int[256];
        int end = offset + length;
        for (int i = offset; i < end; i++) counts[buf[i]]++;
        double ent = 0, dlen = length;
        for (int i = 0; i < 256; i++)
        {
            int c = counts[i];
            if (c == 0) continue;
            double p = c / dlen;
            ent -= p * Math.Log2(p);
        }
        return ent;
    }

    private static bool CheckUwpAcl(string path)
    {
        try
        {
            var fs = new FileSecurity(path, AccessControlSections.Access);
            foreach (FileSystemAccessRule r in fs.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                if (r.AccessControlType != AccessControlType.Allow) continue;
                if (r.IdentityReference.Equals(AllAppPackagesSid) || r.IdentityReference.Equals(AllRestrictedSid))
                    return true;
            }
        }
        catch { }
        return false;
    }
}
