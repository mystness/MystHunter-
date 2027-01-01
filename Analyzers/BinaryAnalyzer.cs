using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.Analyzers;

public static class BinaryAnalyzer
{
    private const int MaxFull = 32 * 1024 * 1024;
    private const int FastHead = 1 * 1024 * 1024;
    private const int FastTail = 256 * 1024;
    private const int DeepHead = 16 * 1024 * 1024;
    private const int DeepTail = 512 * 1024;
    private static readonly ConcurrentDictionary<string, (bool HasCert, bool Valid, string Status, uint Code)> SigCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly SecurityIdentifier AllAppPackagesSid = new("S-1-15-2-1");
    private static readonly SecurityIdentifier AllRestrictedSid = new("S-1-15-2-2");

    public static bool HasCertTableInHeader(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < 256) return false;
            Span<byte> hdr = stackalloc byte[4096];
            int r = fs.Read(hdr);
            if (r < 256 || hdr[0] != 'M' || hdr[1] != 'Z') return false;
            int pe = BinaryPrimitives.ReadInt32LittleEndian(hdr.Slice(0x3C, 4));
            if (pe < 64 || pe + 168 > r) return false;
            if (hdr[pe] != 'P' || hdr[pe + 1] != 'E' || hdr[pe + 2] != 0 || hdr[pe + 3] != 0) return false;
            ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(hdr.Slice(pe + 24, 2));
            int ddOff = magic == 0x20B ? pe + 24 + 112 : magic == 0x10B ? pe + 24 + 96 : -1;
            if (ddOff < 0 || ddOff + 40 > r) return false;
            uint certSize = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(ddOff + 36, 4));
            return certSize > 0;
        }
        catch { return false; }
    }

    public static bool HasMzPeHeader(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < 128) return false;
            Span<byte> dos = stackalloc byte[64];
            if (fs.Read(dos) < 64 || dos[0] != (byte)'M' || dos[1] != (byte)'Z') return false;
            int pe = BinaryPrimitives.ReadInt32LittleEndian(dos.Slice(0x3C, 4));
            if (pe < 64 || pe > fs.Length - 4) return false;
            fs.Position = pe;
            Span<byte> sig = stackalloc byte[4];
            return fs.Read(sig) == 4 && sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 && sig[3] == 0;
        }
        catch { return false; }
    }

    public static List<Finding> AnalyzeFile(string path, ScanOptions options, ScanStats stats, bool knownDisguised = false)
    {
        var findings = new List<Finding>();
        if (CheatSignatures.IsOwnScannerPath(path)) return findings;
        string lf = path.ToLowerInvariant().Replace('/', '\\');
        string fn = Path.GetFileName(lf);
        if (lf.Contains(@"\ref\", StringComparison.Ordinal) || lf.Contains(@"\refint\", StringComparison.Ordinal) || lf.Contains(@"\cmakefiles\", StringComparison.Ordinal)) return findings;
        if (fn.StartsWith("unins0", StringComparison.Ordinal) && fn.EndsWith(".exe", StringComparison.Ordinal) && lf.Contains(@"\program files", StringComparison.Ordinal)) return findings;

        FileInfo fi;
        try { fi = new FileInfo(path); if (!fi.Exists) return findings; }
        catch { Interlocked.Increment(ref stats.AccessDeniedCount); return findings; }

        string ext = fi.Extension.ToLowerInvariant();
        bool isDll = ext is ".dll" or ".asi" or ".mix" or ".ocx" or ".drv" or ".pyd" or ".node";
        bool isProxyDllName = isDll && fn is "dxgi.dll" or "d3d11.dll" or "d3d12.dll" or "version.dll" or "winmm.dll" or "dbghelp.dll" or "xinput1_4.dll" or "xinput9_1_0.dll" or "dsound.dll" or "winhttp.dll" or "dwmapi.dll";
        bool isSys = CheatSignatures.IsSystemTrustedPath(path);
        bool isHighRisk = CheatSignatures.IsHighRiskUserLocation(path);
        if (isDll) Interlocked.Increment(ref stats.DllsAnalyzed); else Interlocked.Increment(ref stats.ExecutablesAnalyzed);

        if (!isSys && !knownDisguised && (lf.StartsWith(@"c:\windows\", StringComparison.Ordinal) && !lf.StartsWith(@"c:\windows\temp\", StringComparison.Ordinal)))
        {
            if (CatalogVerifier.IsCatalogSigned(path) || VerifyAuthenticode(path).Valid)
                return findings;
        }

        if (isProxyDllName && !isSys && (lf.Contains("minecraft", StringComparison.Ordinal) || lf.Contains("levilauncher", StringComparison.Ordinal) || isHighRisk))
        {
            if (!CatalogVerifier.IsCatalogSigned(path) && !VerifyAuthenticode(path).Valid)
            {
                findings.Add(new Finding
                {
                    Severity = Severity.Critical,
                    Category = FindingCategory.DynamicLibrary,
                    Score = 94,
                    Title = $"Proxy/hijack DLL: {fi.Name}",
                    Description = "Неподписанная системная DLL-подмена (автоинжект в MCBE)",
                    TargetPath = path,
                    Timestamp = fi.LastWriteTimeUtc,
                    FileSize = fi.Length,
                    IsMcbeSpecific = true,
                    MatchKind = "MCBE",
                    Evidence = [$"Имя системной библиотеки: {fn}", "Нет подписи Authenticode и Windows Catalog", "Классический метод автозагрузки чита через DLL hijacking"]
                });
            }
        }

        bool isDriveRoot = lf.Length >= 4 && lf[1] == ':' && lf[2] == '\\' && lf.IndexOf('\\', 3) < 0;
        bool hasUwpAcl = !isSys && (isDll || knownDisguised) && (isHighRisk || isDriveRoot || lf.Contains("minecraft", StringComparison.Ordinal) || lf.Contains("levilauncher", StringComparison.Ordinal)) && CheckUwpAcl(path);
        if (fi.Length == 0 || fi.Length > options.MaxFileSizeBytes || (isSys && !knownDisguised && !hasUwpAcl)) return findings;

        if (!knownDisguised && !hasUwpAcl && fi.Length >= 2 * 1024 * 1024 && options.Mode != ScanMode.CustomPath && HasCertTableInHeader(path))
        {
            if (VerifyAuthenticode(path).Valid)
                return findings;
        }

        bool isHiddenSys = false;
        try { if (!isSys && isHighRisk && (fi.Attributes & (FileAttributes.Hidden | FileAttributes.System)) == (FileAttributes.Hidden | FileAttributes.System)) isHiddenSys = true; } catch { }

        byte[]? data;
        try
        {
            data = ReadSample(path, fi.Length, isHighRisk || knownDisguised || hasUwpAcl || isHiddenSys || options.Mode == ScanMode.CustomPath);
            if (data == null || data.Length < 128) return findings;
            Interlocked.Add(ref stats.BytesScanned, data.Length);
        }
        catch { Interlocked.Increment(ref stats.ErrorsCount); return findings; }

        if (isHiddenSys)
            findings.Add(new Finding { Severity = Severity.High, Category = FindingCategory.Executable, Score = 68, Title = fi.Name, Description = "Скрытый + системный PE-файл", TargetPath = path, Evidence = ["Hidden + System"], Timestamp = fi.LastWriteTimeUtc, FileSize = fi.Length });

        return AnalyzeBytes(data, path, fi.Length, fi.LastWriteTimeUtc, options, stats, knownDisguised, hasUwpAcl, findings);
    }

    public static List<Finding> AnalyzeBytes(byte[] data, string displayPath, long fileSize, DateTimeOffset? lastWrite, ScanOptions options, ScanStats stats, bool disguised = false, bool hasUwpAcl = false, List<Finding>? existing = null)
    {
        var findings = existing ?? new List<Finding>();
        string ext = Path.GetExtension(displayPath).ToLowerInvariant();
        string fileName = Path.GetFileName(displayPath);
        string lowPath = displayPath.ToLowerInvariant();
        bool isDll = ext is ".dll" or ".asi" or ".mix" or ".ocx" or ".drv" or ".pyd" or ".node";
        bool isHighRisk = CheatSignatures.IsHighRiskUserLocation(displayPath);

        int score = 0;
        var ev = new List<string>();
        bool isDotNet = false, isSigned = false, hasPacked = false;
        string? legitFw = null;
        double maxEnt = 0;
        var apis = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder(Math.Min(data.Length / 4, 200_000));

        if (disguised) { Interlocked.Increment(ref stats.DisguisedBinariesFound); score += 55; ev.Add($"Подмена расширения '{ext}' (MZ/PE)"); }
        if (hasUwpAcl) { score += 50; ev.Add("UWP ACL (S-1-15-2-1)"); }

        var pe = TryParsePe(data);
        bool hasCert = false, sigValid = false, sigTampered = false;
        string sigStatus = "Не подписан";
        uint sigCode = 0;
        if (pe != null)
        {
            hasCert = pe.HasCert;
            isDotNet = pe.DotNet;
            maxEnt = Math.Max(pe.MaxEnt, pe.GlobalEnt);
            if (hasCert)
            {
                bool shouldVerify = File.Exists(displayPath) && (isHighRisk || hasUwpAcl || disguised || (!isDll && maxEnt >= 7.35));
                if (shouldVerify)
                {
                    var vr = VerifyAuthenticode(displayPath);
                    if (vr.Valid || (!vr.HasCert && CatalogVerifier.IsCatalogSigned(displayPath)))
                    {
                        sigValid = true;
                        sigStatus = vr.Valid ? vr.Status : "Windows Catalog";
                        sigCode = 0;
                        isSigned = true;
                    }
                    else
                    {
                        sigValid = false;
                        sigStatus = vr.Status;
                        sigCode = vr.Code;
                        sigTampered = vr.HasCert && (sigCode == 0x80096010 || sigCode == 0x800B0004 || sigCode == 0x8009200D || sigCode == 0x800B0100);
                        isSigned = false;
                    }
                }
                else
                {
                    isSigned = true;
                }
            }

            if (hasCert && !sigValid)
            {
                score += sigTampered ? 52 : 30;
                ev.Add(sigTampered
                    ? $"Поддельная/повреждённая подпись (клон сертификата): {sigStatus}"
                    : $"Недействительная подпись: {sigStatus}");
            }

            foreach (var s in pe.SuspSections) { hasPacked = true; ev.Add($"Пакер: {s}"); }
            if (hasPacked) score += isSigned ? 5 : 28;
            foreach (var a in pe.Imports) apis.Add(a);
            legitFw = (!sigTampered && !hasUwpAcl && !disguised && (isHighRisk || maxEnt >= 7.2)) ? DetectLegitFramework(data) : null;
            bool dynLoader = !isSigned && maxEnt >= 7.2 && apis.Contains("GetProcAddress")
                && (apis.Contains("LoadLibraryA") || apis.Contains("LoadLibraryW") || apis.Contains("LoadLibraryExW"))
                && (apis.Contains("VirtualProtect") || apis.Contains("VirtualAlloc") || apis.Contains("VirtualAllocEx"));
            if (dynLoader && legitFw == null && isHighRisk) { score += 26; ev.Add("Динамический загрузчик API (GetProcAddress + LoadLibrary + VirtualProtect)"); }
            if (!isSigned && pe.HasTls && maxEnt >= 7.25 && legitFw == null && isHighRisk) { score += 18; ev.Add("TLS-коллбэки в зашифрованном PE"); }
            if (maxEnt >= 7.25 && !isSigned && legitFw == null) { ev.Add($"Энтропия {maxEnt:F2}/8.0 (шифрован)"); score += hasUwpAcl ? 35 : (isHighRisk ? (maxEnt >= 7.75 ? 36 : (maxEnt >= 7.55 ? 28 : 18)) : (maxEnt >= 7.55 ? 12 : 6)); }
            if (!isSigned && pe.HasRwx) { score += isHighRisk || hasUwpAcl ? 28 : 14; ev.Add("RWX секция"); }
            if (!isSigned && pe.EpOutside && isHighRisk && legitFw == null) { score += 22; ev.Add("Точка входа вне .text"); }
            if (!isSigned && legitFw == null && (pe.Imports.Count <= 6 || (pe.ImportDllCount <= 5 && maxEnt >= 7.4)) && maxEnt >= 6.9 && (isHighRisk || hasUwpAcl)) { score += 30; ev.Add($"Минимальный/скрытый IAT ({pe.ImportDllCount} DLL, {pe.Imports.Count} fn) + энтропия"); }
            if (!isSigned && legitFw == null && pe.OverlaySize >= 8192 && pe.OverlayEnt >= 7.2 && (isHighRisk || hasUwpAcl)) { score += pe.OverlaySize >= 65536 ? 22 : 16; ev.Add($"Шифрованный overlay ({pe.OverlaySize / 1024} КБ, энтр. {pe.OverlayEnt:F2})"); }
            if (!isSigned && !isDll && pe.Exports.Count > 0 && maxEnt >= 7.2 && isHighRisk) { score += 22; ev.Add($"Необычный экспорт в зашифрованном EXE ({pe.Exports.Count})"); }
            if (hasCert && !sigValid && maxEnt >= 7.4) { score = Math.Max(score, sigTampered ? 92 : 78); ev.Add("Зашифрованный бинарник с недействительной подписью"); }
            if (hasUwpAcl && (hasPacked || maxEnt >= 7.2 || pe.HasRwx || pe.Imports.Count <= 8)) { score = Math.Max(score, 92); ev.Add("Шифрованная UWP DLL"); }
            if (!isSigned && isHighRisk && maxEnt >= 7.35 && lastWrite.HasValue && (lastWrite.Value.Year < 2010 || lastWrite.Value > DateTimeOffset.UtcNow.AddDays(2)))
            { score += 20; ev.Add($"Подмена даты файла ({lastWrite.Value:yyyy-MM-dd})"); }
            if (!isSigned && !isDotNet && pe.HasUnpackRatio && legitFw == null && isHighRisk)
            { score += 22; ev.Add("Аномальное сжатие секций (VirtualSize >> RawSize)"); }
            if (!isSigned && !isDotNet && pe.FakeTimestamp && maxEnt >= 7.1 && legitFw == null && isHighRisk)
            { score += 12; ev.Add("Подменённая/нулевая дата компиляции PE"); }
            if (!string.IsNullOrWhiteSpace(pe.Pdb))
            {
                sb.AppendLine(pe.Pdb);
                string lp = pe.Pdb.ToLowerInvariant();
                if (lp.Contains("minecraft") || lp.Contains("injector") || lp.Contains("clicker") || lp.Contains("cheat") || lp.Contains("mcbe"))
                { score += 35; ev.Add($"PDB: {pe.Pdb}"); }
            }
            foreach (var ex in pe.Exports)
            {
                sb.AppendLine(ex);
                if (!isSigned)
                {
                    string le = ex.ToLowerInvariant();
                    if (le.Contains("injectdll") || le.Contains("uninject") || le.Contains("ejectdll") || le.Contains("initcheat"))
                    { score += 35; ev.Add($"Экспорт: {ex}"); }
                }
            }
            if (isDotNet) { Interlocked.Increment(ref stats.DotNetDecompiled); AnalyzeDotNet(data, sb, apis, ev, ref score); }
            else if (!isSigned && !isDll && legitFw == null && (isHighRisk || options.Mode == ScanMode.CustomPath) && data.Length >= 32768)
            {
                var emb = FindEmbeddedPe(data);
                if (emb != null)
                {
                    var embSb = new StringBuilder(65536);
                    ExtractStrings(emb, embSb, 120_000, null);
                    string embLow = embSb.ToString().ToLowerInvariant();
                    var embMcbe = McbeInspector.Analyze(emb, embLow, lowPath, false, false, true);
                    if (embMcbe.IsMcbeTarget || CheatSignatures.HasMinecraftContext(embLow, ""))
                    {
                        score = Math.Max(score, 96);
                        ev.Add($"Встроенная MCBE DLL внутри EXE ({emb.Length / 1024} КБ)");
                        ev.AddRange(embMcbe.Evidence.Take(4));
                    }
                }
            }
        }

        List<(string Name, byte[] Bytes)>? bundleAsms = null;
        if (!isDotNet && !isSigned && !isDll && (isHighRisk || options.Mode == ScanMode.CustomPath))
        {
            bundleAsms = File.Exists(displayPath)
                ? DotNetBundleExtractor.ExtractUserAssemblies(displayPath, 3)
                : DotNetBundleExtractor.ExtractUserAssembliesFromBytes(data, fileName, 3);
            if (bundleAsms.Count > 0)
            {
                isDotNet = true;
                Interlocked.Increment(ref stats.DotNetDecompiled);
                foreach (var (asmName, asmBytes) in bundleAsms)
                    AnalyzeDotNet(asmBytes, sb, apis, ev, ref score);
            }
        }

        string? homoglyphReason = CheckUnicodeHomoglyph(fileName);
        if (homoglyphReason != null && !isSigned && isHighRisk)
        {
            score += 22;
            ev.Add(homoglyphReason);
        }

        if (!isSigned && (isHighRisk || hasUwpAcl || disguised || maxEnt >= 7.2 || score > 0 || options.Mode == ScanMode.CustomPath)) ExtractStrings(data, sb, 600_000, pe?.Headers);
        string lowText = sb.ToString().ToLowerInvariant();

        var inj = apis.Where(a => CheatSignatures.InjectionApis.Contains(a)).ToList();
        var mem = apis.Where(a => CheatSignatures.MemoryReadApis.Contains(a)).ToList();
        var mac = apis.Where(a => CheatSignatures.InputMacroApis.Contains(a)).ToList();
        var adb = apis.Where(a => CheatSignatures.AntiDebugApis.Contains(a)).ToList();
        bool hasMc = CheatSignatures.HasMinecraftContext(lowText, lowPath);
        if (hasMc)
        {
            var ch = CheatSignatures.BedrockContextTokens.Where(t => lowText.Contains(t, StringComparison.Ordinal)).Distinct().Take(5).ToList();
            if (ch.Count > 0) ev.Add($"MCBE: {string.Join(", ", ch)}");
        }

        bool hollowing = (apis.Contains("NtUnmapViewOfSection") || apis.Contains("ZwUnmapViewOfSection"))
            && apis.Contains("SetThreadContext") && apis.Contains("ResumeThread")
            && (apis.Contains("WriteProcessMemory") || apis.Contains("NtWriteVirtualMemory"));
        if (hollowing && !isSigned) { score += 55; ev.Add("Process Hollowing API (Unmap + SetThreadContext + ResumeThread)"); }

        bool injChain = apis.Contains("OpenProcess") && (apis.Contains("VirtualAllocEx") || apis.Contains("NtAllocateVirtualMemory")) && (apis.Contains("WriteProcessMemory") || apis.Contains("NtWriteVirtualMemory")) && (apis.Contains("CreateRemoteThread") || apis.Contains("CreateRemoteThreadEx") || apis.Contains("NtCreateThreadEx") || apis.Contains("RtlCreateUserThread") || apis.Contains("QueueUserAPC"));
        if (injChain) { score += hasMc && !isSigned ? 85 : (!isSigned && isHighRisk ? 55 : (!isSigned ? 30 : 10)); if (!isSigned || hasMc) ev.Add($"Инжектор API: {string.Join(", ", inj.Take(5))}"); }
        else if (inj.Count >= 4 && !isSigned && hasMc) { score += 45; ev.Add($"API инжекта: {string.Join(", ", inj.Take(5))}"); }

        if (mem.Count >= 3 && hasMc && !isSigned) { score += 40; ev.Add($"Чтение памяти MCBE: {string.Join(", ", mem.Take(4))}"); }

        if (mac.Count >= 2 && hasMc && !isSigned) { score += 32; ev.Add($"Кликер API: {string.Join(", ", mac.Take(4))}"); }
        else if (!isSigned && !isDll && isHighRisk && mac.Count >= 2 && (hasPacked || maxEnt >= 7.1 || (pe != null && pe.HasRwx)))
        { score += 62; ev.Add($"Шифрованный кликер API: {string.Join(", ", mac.Take(4))}"); }
        else if (!isSigned && !isDll && isHighRisk && (hasPacked || maxEnt >= 7.35) && pe != null && (pe.Imports.Count <= 12 || pe.ImportDllCount <= 5))
        { score += 34; ev.Add("Крипто-заглушка (возможен шифрованный кликер)"); }

        if (adb.Count >= 3 && !isSigned && hasMc) { score += 18; ev.Add($"Анти-отладка: {string.Join(", ", adb.Take(3))}"); }

        bool streamProofApi = apis.Contains("SetWindowDisplayAffinity") && !isSigned;
        if (streamProofApi && (hasMc || isHighRisk || mac.Count >= 1 || mem.Count >= 1))
        { score += hasMc ? 82 : 58; ev.Add("Стример-мод API: SetWindowDisplayAffinity"); }
        else if (apis.Contains("UpdateLayeredWindow") && apis.Contains("DwmExtendFrameIntoClientArea") && !isSigned && hasMc)
        { score += 45; ev.Add("ESP оверлей API"); }

        bool runLogic = pe != null && !isSigned && legitFw == null && (isHighRisk || hasUwpAcl || disguised || hasMc || maxEnt >= 7.2 || pe.HasRwx || hasPacked || (bundleAsms != null && bundleAsms.Count > 0));
        var logicHits = new List<LogicFinding>();
        if (runLogic)
        {
            if (bundleAsms != null && bundleAsms.Count > 0)
            {
                foreach (var (asmName, asmBytes) in bundleAsms)
                {
                    foreach (var lf in IlLogicReconstructor.Analyze(asmBytes, isSigned, isHighRisk))
                        logicHits.Add(lf with { Location = $"{asmName} :: {lf.Location}" });
                }
            }
            else if (isDotNet)
                logicHits = IlLogicReconstructor.Analyze(data, isSigned, isHighRisk);
            else
                logicHits = NativeLogicReconstructor.Analyze(data, isSigned, isHighRisk, isDll, maxEnt);
        }

        int logicMax = 0;
        foreach (var lf in logicHits)
        {
            if (lf.Score > logicMax) logicMax = lf.Score;
            ev.Add($"[{lf.Category} @ {lf.Location}] {lf.Detail}");
        }
        if (logicHits.Count > 0)
            score = Math.Max(score, logicMax) + Math.Min((logicHits.Count - 1) * 10, 20);

        if ((lowText.Contains("s-1-15-2-1", StringComparison.Ordinal) || lowText.Contains("all application packages", StringComparison.Ordinal)) && hasMc && !isSigned)
        { score += 55; ev.Add("S-1-15-2-1 / ALL APPLICATION PACKAGES"); }

        if (isDll && !isSigned && (lowPath.Contains("roamingstate", StringComparison.Ordinal) || lowPath.Contains("com.mojang", StringComparison.Ordinal)))
        { score += 45; ev.Add("Неподписанная DLL в Minecraft"); }

        bool runMcbe = pe != null && (!isSigned || hasUwpAcl || disguised);
        var mcbe = runMcbe
            ? McbeInspector.Analyze(data, lowText, lowPath, isSigned, hasUwpAcl, isDll)
            : new McbeProfileResult();
        if (mcbe.Evidence.Count > 0)
        {
            ev.AddRange(mcbe.Evidence);
            score = Math.Max(score, mcbe.Score) + (mcbe.IsMcbeTarget && score >= 25 ? 12 : 0);
        }

        if (!string.IsNullOrEmpty(mcbe.OtherGameProfile) && !mcbe.IsMcbeTarget && !hasMc && !hasUwpAcl && !disguised)
            return findings;

        bool isLagswitch = apis.Contains("WinDivertOpen") || logicHits.Any(l => l.Category.Contains("Лагсвитч", StringComparison.OrdinalIgnoreCase)) || (lowText.Contains("windivertopen", StringComparison.Ordinal) && lowText.Contains("windivertsend", StringComparison.Ordinal));
        if (isLagswitch && !isSigned) { score = Math.Max(score, 92); ev.Add("WinDivert API (лагсвитч / манипуляция сетевыми пакетами)"); }

        bool isClickerOrStreamer = streamProofApi || logicHits.Any(l => l.Category.Contains("Автокликер") || l.Category.Contains("Стример-мод") || l.Category.Contains("ESP-оверлей") || l.Category.Contains("оверлей", StringComparison.OrdinalIgnoreCase));
        bool hasActualCheatBehavior = mcbe.PacketHits.Count > 0
            || mcbe.EcsHits.Count > 0
            || mcbe.SigPatternCount >= 3
            || mcbe.Evidence.Any(e => e.Contains("RenderDragon", StringComparison.OrdinalIgnoreCase))
            || logicHits.Count > 0
            || injChain
            || hollowing
            || isLagswitch
            || isClickerOrStreamer
            || hasUwpAcl
            || disguised
            || sigTampered
            || (mem.Count >= 3 && hasMc)
            || (isDll && !isSigned && (lowPath.Contains("roamingstate", StringComparison.Ordinal) || lowPath.Contains("com.mojang", StringComparison.Ordinal)));

        bool isEncrypted = pe != null && !isSigned && legitFw == null && (bundleAsms == null || bundleAsms.Count == 0)
            && (maxEnt >= 7.25 || hasPacked || pe.HasUnpackRatio || (pe.OverlaySize >= 16384 && pe.OverlayEnt >= 7.3));
        bool isMcbeLogic = mcbe.IsMcbeTarget || hasMc || hasUwpAcl || disguised;
        bool isHardEvasion = sigTampered || homoglyphReason != null || (isEncrypted && (pe != null && (pe.HasRwx || pe.HasTls || pe.Imports.Count <= 8)));

        if (!hasActualCheatBehavior && !isEncrypted)
            return findings;

        if (!isMcbeLogic && !isClickerOrStreamer && !isLagswitch && !isEncrypted && !sigTampered)
            return findings;

        if (isSigned && score < 60 && !hasUwpAcl && !disguised) score = (int)(score * 0.45);
        if (isEncrypted && !mcbe.IsMcbeTarget && !hasMc && !hasUwpAcl && !sigTampered && !disguised && !isClickerOrStreamer && !isLagswitch)
            score = Math.Clamp(score, 42, isHardEvasion ? 78 : 62);
        else
            score = Math.Clamp(score, 0, 100);

        bool keepEncrypted = isEncrypted && (isHighRisk || hasUwpAcl || sigTampered || isHardEvasion || score >= 45);
        if (!(mcbe.IsMcbeTarget && score >= 30 || (hasMc && score >= 35) || isClickerOrStreamer && score >= 45 || isLagswitch || disguised || hasUwpAcl || sigTampered || keepEncrypted)) return findings;
        if (!isSigned && !sigTampered && !hasUwpAcl && !disguised && File.Exists(displayPath) && CatalogVerifier.IsCatalogSigned(displayPath)) return findings;

        string matchKind = isLagswitch ? "Лагсвитч"
            : mcbe.IsMcbeTarget ? "MCBE"
            : (isEncrypted && hasUwpAcl) ? "Зашифрован (MCBE)"
            : hasUwpAcl ? "MCBE"
            : isEncrypted ? "Зашифрован"
            : isClickerOrStreamer ? "Кликер/Стример"
            : sigTampered ? "Зашифрован"
            : "MCBE";

        if (isEncrypted && !mcbe.IsMcbeTarget)
        {
            string encNote = hasUwpAcl
                ? "Зашифрован, но стоит UWP ACL (S-1-15-2-1) — характерно для инжекта в MCBE"
                : sigTampered
                    ? "Зашифрован (код скрыт) + поддельная/клон подписи"
                    : homoglyphReason != null
                        ? "Зашифрован (код скрыт) + Unicode-маскировка имени"
                        : "Зашифрован (внутренняя логика скрыта — оценка по внешним признакам)";
            ev.Insert(0, encNote);
        }

        Severity sev = score >= 80 ? Severity.Critical : score >= 60 ? Severity.High : score >= 35 ? Severity.Medium : Severity.Low;
        FindingCategory cat = disguised ? FindingCategory.DisguisedBinary : hasUwpAcl ? FindingCategory.UwpAclInjection : isDotNet ? FindingCategory.DotNetDecompilation : isDll ? FindingCategory.DynamicLibrary : FindingCategory.Executable;

        findings.Add(new Finding
        {
            Severity = sev, Category = cat, Score = score, Title = fileName,
            Description = $"{(isDotNet ? ".NET" : (isDll ? "DLL" : "EXE"))} • {matchKind}{(isSigned ? " • Подписан" : " • Без подписи")}{(maxEnt >= 7.2 ? $" • Энтропия {maxEnt:F2}" : "")}",
            TargetPath = displayPath, Evidence = ev.Distinct().Take(16).ToList(), Timestamp = lastWrite,
            Sha256 = options.ComputeHashesForHits && sev >= Severity.Medium && File.Exists(displayPath) ? TrySha256(displayPath) : null,
            FileSize = fileSize,
            IsMcbeSpecific = mcbe.IsMcbeTarget || hasUwpAcl || hasMc,
            MatchKind = matchKind
        });
        return findings;
    }

    private static void AnalyzeDotNet(byte[] data, StringBuilder output, HashSet<string> apis, List<string> ev, ref int score)
    {
        try
        {
            using var ms = new MemoryStream(data, false);
            using var pe = new PEReader(ms);
            if (!pe.HasMetadata) return;
            var md = pe.GetMetadataReader();
            int c = 0;
            foreach (var t in md.TypeDefinitions) { if (++c > 4000) break; var td = md.GetTypeDefinition(t); string ns = md.GetString(td.Namespace); if (!string.IsNullOrEmpty(ns)) output.Append(ns).Append('.'); output.AppendLine(md.GetString(td.Name)); }
            c = 0;
            foreach (var m in md.MethodDefinitions) { if (++c > 6000) break; var mdDef = md.GetMethodDefinition(m); output.AppendLine(md.GetString(mdDef.Name)); var imp = mdDef.GetImport(); if (!imp.Name.IsNil) { string n = md.GetString(imp.Name); apis.Add(n); output.AppendLine(n); } }
            try { var h = MetadataTokens.UserStringHandle(1); int s = 0; while (!h.IsNil && s++ < 8000) { string str = md.GetUserString(h); if (str.Length is >= 3 and <= 500) output.AppendLine(str); h = md.GetNextHandle(h); } } catch { }
            c = 0;
            foreach (var mr in md.MemberReferences) { if (++c > 4000) break; string n = md.GetString(md.GetMemberReference(mr).Name); if (n.Length >= 4) apis.Add(n); }
            string snap = output.ToString();
            if (snap.Contains("ConfuserEx", StringComparison.OrdinalIgnoreCase) || snap.Contains("ConfusedByAttribute", StringComparison.OrdinalIgnoreCase) || snap.Contains("KoiVM", StringComparison.OrdinalIgnoreCase))
            { score += 24; ev.Add(".NET обфускация (ConfuserEx / KoiVM)"); }
        }
        catch { }
    }

    private sealed class PeInfo
    {
        public bool DotNet, HasCert, HasRwx, EpOutside, HasTls, HasUnpackRatio, FakeTimestamp;
        public double GlobalEnt, MaxEnt, OverlayEnt;
        public long OverlaySize;
        public int ImportDllCount;
        public List<string> SuspSections = new(), Imports = new(), Exports = new();
        public string? Pdb;
        public PEHeaders? Headers;
    }

    private static PeInfo? TryParsePe(byte[] data)
    {
        try
        {
            if (data.Length < 128 || data[0] != 'M' || data[1] != 'Z') return null;
            using var ms = new MemoryStream(data, false);
            using var pe = new PEReader(ms);
            if (pe.PEHeaders.PEHeader == null) return null;
            var info = new PeInfo
            {
                DotNet = pe.HasMetadata,
                HasCert = pe.PEHeaders.PEHeader.CertificateTableDirectory.Size > 0,
                HasTls = pe.PEHeaders.PEHeader.ThreadLocalStorageTableDirectory.Size > 0,
                GlobalEnt = Entropy(data.AsSpan(0, Math.Min(data.Length, 2 * 1024 * 1024))),
                Headers = pe.PEHeaders
            };
            int tsRaw = pe.PEHeaders.CoffHeader.TimeDateStamp;
            long tsEpoch = (uint)tsRaw;
            if (tsEpoch == 0 || tsEpoch > DateTimeOffset.UtcNow.AddDays(30).ToUnixTimeSeconds())
                info.FakeTimestamp = true;
            int ep = pe.PEHeaders.PEHeader.AddressOfEntryPoint, maxEnd = 0, idx = 0;
            foreach (var s in pe.PEHeaders.SectionHeaders)
            {
                string sn = s.Name?.Trim('\0', ' ') ?? "";
                if (CheatSignatures.SuspiciousSectionNames.Any(x => sn.Equals(x, StringComparison.OrdinalIgnoreCase)) || sn.Contains("crypt", StringComparison.OrdinalIgnoreCase) || sn.Contains("pack", StringComparison.OrdinalIgnoreCase) || (string.IsNullOrEmpty(sn) && s.SizeOfRawData >= 4096))
                    info.SuspSections.Add(string.IsNullOrEmpty(sn) ? "<unnamed>" : sn);
                if ((s.SectionCharacteristics & SectionCharacteristics.MemExecute) != 0)
                {
                    if ((s.SizeOfRawData < 4096 && s.VirtualSize >= 65536) || (s.SizeOfRawData >= 4096 && s.VirtualSize > (long)s.SizeOfRawData * 12))
                        info.HasUnpackRatio = true;
                }
                if ((s.SectionCharacteristics & SectionCharacteristics.MemExecute) != 0 && (s.SectionCharacteristics & SectionCharacteristics.MemWrite) != 0) info.HasRwx = true;
                if (ep > 0 && ep >= s.VirtualAddress && ep < s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData) && idx > 0 && !sn.Equals(".text", StringComparison.OrdinalIgnoreCase)) info.EpOutside = true;
                if (s.PointerToRawData + s.SizeOfRawData > maxEnd) maxEnd = s.PointerToRawData + s.SizeOfRawData;
                if (s.PointerToRawData > 0 && s.SizeOfRawData >= 256 && s.PointerToRawData + s.SizeOfRawData <= data.Length)
                { double e = Entropy(data.AsSpan(s.PointerToRawData, Math.Min(s.SizeOfRawData, 262144))); if (e > info.MaxEnt) info.MaxEnt = e; }
                idx++;
            }
            if (maxEnd > 0 && maxEnd < data.Length) { int ov = data.Length - maxEnd; info.OverlaySize = ov; if (ov >= 4096) info.OverlayEnt = Entropy(data.AsSpan(maxEnd, Math.Min(ov, 131072))); }
            try { foreach (var d in pe.ReadDebugDirectory()) if (d.Type == DebugDirectoryEntryType.CodeView) { var cv = pe.ReadCodeViewDebugDirectoryData(d); if (!string.IsNullOrWhiteSpace(cv.Path)) { info.Pdb = cv.Path; break; } } } catch { }
            try { var imp = pe.PEHeaders.PEHeader.ImportTableDirectory; if (imp.Size > 0 && imp.RelativeVirtualAddress > 0) info.ImportDllCount = ParseImports(data, pe.PEHeaders, imp.RelativeVirtualAddress, info.Imports); } catch { }
            try { var exp = pe.PEHeaders.PEHeader.ExportTableDirectory; if (exp.Size > 0 && exp.RelativeVirtualAddress > 0) ParseExports(data, pe.PEHeaders, exp.RelativeVirtualAddress, info.Exports); } catch { }
            return info;
        }
        catch { return null; }
    }

    private static int ParseImports(byte[] data, PEHeaders h, int rva, List<string> list)
    {
        bool x64 = h.PEHeader!.Magic == PEMagic.PE32Plus;
        int d = RvaOff(h, rva), c = 0, dlls = 0; if (d < 0) return 0;
        while (d + 20 <= data.Length && c++ < 128)
        {
            uint oft = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(d, 4));
            uint nr = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(d + 12, 4));
            uint ft = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(d + 16, 4));
            if (oft == 0 && nr == 0 && ft == 0) break;
            dlls++;
            int lp = RvaOff(h, (int)(oft != 0 ? oft : ft)), step = x64 ? 8 : 4, fc = 0;
            while (lp >= 0 && lp + step <= data.Length && fc++ < 512)
            {
                ulong th = x64 ? BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(lp, 8)) : BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(lp, 4));
                if (th == 0) break;
                if ((x64 ? (th & 0x8000000000000000UL) : (th & 0x80000000UL)) == 0)
                { int hn = RvaOff(h, (int)(th & 0x7FFFFFFFUL)); if (hn >= 0 && hn + 3 < data.Length) { string? fn = AsciiZ(data, hn + 2, 128); if (!string.IsNullOrEmpty(fn)) list.Add(fn); } }
                lp += step;
            }
            d += 20;
        }
        return dlls;
    }

    private static void ParseExports(byte[] data, PEHeaders h, int rva, List<string> list)
    {
        int o = RvaOff(h, rva); if (o < 0 || o + 40 > data.Length) return;
        uint n = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 24, 4));
        int no = RvaOff(h, (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(o + 32, 4))); if (no < 0) return;
        for (int i = 0; i < Math.Min(n, 256) && no + (i + 1) * 4 <= data.Length; i++)
        { int so = RvaOff(h, (int)BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(no + i * 4, 4))); if (so >= 0) { string? name = AsciiZ(data, so, 128); if (!string.IsNullOrEmpty(name)) list.Add(name); } }
    }

    private static int RvaOff(PEHeaders h, int rva)
    {
        foreach (var s in h.SectionHeaders)
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData) && rva - s.VirtualAddress < s.SizeOfRawData)
                return s.PointerToRawData + (rva - s.VirtualAddress);
        return -1;
    }

    private static string? AsciiZ(byte[] d, int off, int max)
    {
        int e = off, lim = Math.Min(d.Length, off + max);
        while (e < lim && d[e] != 0) { if (d[e] < 0x20 || d[e] > 0x7E) return null; e++; }
        return e > off ? Encoding.ASCII.GetString(d, off, e - off) : null;
    }

    private static double Entropy(ReadOnlySpan<byte> buf)
    {
        if (buf.Length == 0) return 0;
        Span<int> c = stackalloc int[256]; foreach (byte b in buf) c[b]++;
        double e = 0, l = buf.Length;
        for (int i = 0; i < 256; i++) if (c[i] != 0) { double p = c[i] / l; e -= p * Math.Log2(p); }
        return e;
    }

    private static byte[]? FindEmbeddedPe(byte[] data)
    {
        int limit = Math.Min(data.Length - 512, 12 * 1024 * 1024);
        for (int i = 0x2000; i < limit; i++)
        {
            if (data[i] != 'M' || data[i + 1] != 'Z' || data[i + 2] != 0x90 || data[i + 3] != 0x00) continue;
            int peOff = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(i + 0x3C, 4));
            if (peOff < 0x40 || peOff > 0x400 || i + peOff + 24 >= data.Length) continue;
            if (data[i + peOff] == 'P' && data[i + peOff + 1] == 'E' && data[i + peOff + 2] == 0 && data[i + peOff + 3] == 0)
            {
                int sliceLen = Math.Min(data.Length - i, 4 * 1024 * 1024);
                return data.AsSpan(i, sliceLen).ToArray();
            }
        }
        return null;
    }

    public static void ExtractStrings(byte[] data, StringBuilder sb, int maxChars, PEHeaders? headers = null)
    {
        if (headers != null)
        {
            foreach (var s in headers.SectionHeaders)
            {
                if (sb.Length >= maxChars) break;
                if ((s.SectionCharacteristics & SectionCharacteristics.MemExecute) != 0) continue;
                string sn = (s.Name ?? "").Trim('\0', ' ').ToLowerInvariant();
                if (sn is ".reloc" or ".pdata") continue;
                if (s.PointerToRawData <= 0 || s.SizeOfRawData <= 0 || s.PointerToRawData >= data.Length) continue;
                int start = s.PointerToRawData;
                int end = Math.Min(data.Length, start + Math.Min(s.SizeOfRawData, 2 * 1024 * 1024));
                ExtractStringsRange(data, start, end, sb, maxChars);
            }
            if (sb.Length >= 4096) return;
        }
        ExtractStringsRange(data, 0, Math.Min(data.Length, 4 * 1024 * 1024), sb, maxChars);
    }

    private static void ExtractStringsRange(byte[] data, int from, int to, StringBuilder sb, int maxChars)
    {
        int st = -1;
        for (int i = from; i < to && sb.Length < maxChars; i++)
        {
            if (data[i] >= 0x20 && data[i] <= 0x7E) { if (st < 0) st = i; }
            else if (st >= 0) { if (i - st >= 5) { for (int j = st; j < st + Math.Min(i - st, 300); j++) sb.Append((char)data[j]); sb.Append('\n'); } st = -1; }
        }
        int us = -1, ul = 0;
        for (int i = from; i + 1 < to && sb.Length < maxChars; i += 2)
        {
            if (data[i + 1] == 0 && data[i] >= 0x20 && data[i] <= 0x7E) { if (us < 0) { us = i; ul = 1; } else ul++; }
            else if (us >= 0) { if (ul >= 5) { for (int j = 0; j < Math.Min(ul, 200); j++) sb.Append((char)data[us + j * 2]); sb.Append('\n'); } us = -1; ul = 0; }
        }
    }

    private static bool CheckUwpAcl(string path)
    {
        try
        {
            string l = path.ToLowerInvariant().Replace('/', '\\');
            if (l.Contains(@"\program files\", StringComparison.Ordinal) || l.Contains(@"\program files (x86)\", StringComparison.Ordinal) || l.Contains(@"\windows\", StringComparison.Ordinal) || l.Contains(@"\$sysreset\", StringComparison.Ordinal) || l.Contains(@"\appdata\local\programs\", StringComparison.Ordinal)) return false;
            foreach (FileSystemAccessRule r in new FileInfo(path).GetAccessControl(AccessControlSections.Access).GetAccessRules(true, false, typeof(SecurityIdentifier)))
                if (r.AccessControlType == AccessControlType.Allow && (r.IdentityReference.Equals(AllAppPackagesSid) || r.IdentityReference.Equals(AllRestrictedSid))) return true;
        }
        catch { }
        return false;
    }

    private static byte[]? ReadSample(string path, long total, bool deep)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.SequentialScan);
        int limit = deep ? MaxFull : FastHead;
        int toRead = (int)Math.Min(total, limit);
        if (toRead <= 0) return [];
        byte[] buf = new byte[toRead];
        int o = 0;
        while (o < buf.Length)
        {
            int r = fs.Read(buf, o, buf.Length - o);
            if (r == 0) break;
            o += r;
        }
        return o == buf.Length ? buf : buf[..o];
    }

    public static string? DetectLegitFramework(byte[] data)
    {
        if (data.Length < 1024) return null;
        ReadOnlySpan<byte> head = data.AsSpan(0, Math.Min(data.Length, 512 * 1024));
        if (head.IndexOf("Inno Setup Setup Data"u8) >= 0 || head.IndexOf("Inno Setup Messages"u8) >= 0) return "Inno Setup";
        if (head.IndexOf("NullsoftInst"u8) >= 0 || head.IndexOf("NSIS Error"u8) >= 0) return "NSIS Installer";
        if (head.IndexOf("MEI\x0C\x0B\x0A\x0B\x0E"u8) >= 0 || data.AsSpan(Math.Max(0, data.Length - 262144)).IndexOf("MEI\x0C\x0B\x0A\x0B\x0E"u8) >= 0) return "PyInstaller";
        if (head.IndexOf("electron.asar"u8) >= 0 || head.IndexOf("app.asar"u8) >= 0) return "Electron App";
        if (head.IndexOf("Go build ID:"u8) >= 0) return "Go Binary";
        if (head.IndexOf("7z\xBC\xAF\x27\x1C"u8) >= 0 && head.IndexOf("7-Zip"u8) >= 0) return "7-Zip SFX";
        if (head.IndexOf("WixBundle"u8) >= 0 || head.IndexOf("BurnStub"u8) >= 0) return "WiX Installer";
        if (head.IndexOf("InstallShield"u8) >= 0) return "InstallShield";
        if (head.IndexOf("SquirrelAware"u8) >= 0) return "Squirrel Installer";
        return null;
    }

    public static string? CheckUnicodeHomoglyph(string fileName)
    {
        string stem = Path.GetFileNameWithoutExtension(fileName);
        if (string.IsNullOrEmpty(stem)) return null;
        bool hasLatin = false, hasCyrillic = false, hasConfusable = false, hasInvisible = false;
        foreach (char c in stem)
        {
            if (c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z')) hasLatin = true;
            else if (c is (>= 'А' and <= 'Я') or (>= 'а' and <= 'я') or 'Ё' or 'ё') hasCyrillic = true;
            else if (c is >= '\u2160' and <= '\u2188' or >= '\uFF21' and <= '\uFF5A' or >= '\u0391' and <= '\u03C9') hasConfusable = true;
            else if (c is >= '\u200B' and <= '\u200F' or >= '\u202A' and <= '\u202E' or '\uFEFF') hasInvisible = true;
        }
        if (hasInvisible) return "Скрытые/bidi Unicode-символы в имени файла";
        if (hasConfusable) return "Unicode-гомоглифы в имени файла (маскировка от поиска)";
        if (hasLatin && hasCyrillic) return "Смешанные алфавиты (кириллица + латиница) в имени файла";
        string ext = Path.GetExtension(fileName).ToLowerInvariant();
        if (CheatSignatures.ExecutableExtensions.Contains(ext))
        {
            string stemTrim = stem.TrimEnd();
            if (stem.Length != stemTrim.Length && stem.Length - stemTrim.Length >= 2)
                return "Маскировка расширения пробелами перед " + ext;
            string innerExt = Path.GetExtension(stemTrim).ToLowerInvariant();
            if (innerExt is ".png" or ".jpg" or ".jpeg" or ".gif" or ".bmp" or ".txt" or ".pdf" or ".doc" or ".docx" or ".mp3" or ".mp4" or ".zip")
                return $"Двойное расширение ({innerExt}{ext})";
        }
        return null;
    }

    public static (bool HasCert, bool Valid, string Status, uint Code) VerifyAuthenticode(string path)
    {
        if (SigCache.TryGetValue(path, out var cached)) return cached;
        string publisher = "";
        try
        {
            using var cert = X509Certificate.CreateFromSignedFile(path);
            using var c2 = new X509Certificate2(cert);
            publisher = c2.GetNameInfo(X509NameType.SimpleName, false) ?? "";
        }
        catch
        {
            var none = (false, false, "Не подписан", 0u);
            SigCache[path] = none;
            return none;
        }

        (bool HasCert, bool Valid, string Status, uint Code) result;
        try
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = Marshal.StringToCoTaskMemUni(path)
            };
            IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            try
            {
                Marshal.StructureToPtr(fileInfo, pFile, false);
                var data = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                    dwUIChoice = 2,
                    fdwRevocationChecks = 0,
                    dwUnionChoice = 1,
                    pFile = pFile,
                    dwStateAction = 1,
                    dwProvFlags = 0x00001000 | 0x00000040 | 0x00000010
                };
                Guid action = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                int res = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                data.dwStateAction = 2;
                WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                if (res == 0)
                    result = (true, true, string.IsNullOrEmpty(publisher) ? "Подпись валидна" : publisher, 0);
                else
                {
                    uint code = (uint)res;
                    result = (true, false, string.IsNullOrEmpty(publisher) ? $"Подпись недействительна (0x{code:X})" : $"{publisher} (0x{code:X})", code);
                }
            }
            finally
            {
                if (fileInfo.pcwszFilePath != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
                Marshal.FreeHGlobal(pFile);
            }
        }
        catch
        {
            result = (true, false, string.IsNullOrEmpty(publisher) ? "Не удалось проверить подпись" : $"Не проверена: {publisher}", 0xFFFFFFFF);
        }
        if (SigCache.Count < 4096) SigCache[path] = result;
        return result;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO { public uint cbStruct; public IntPtr pcwszFilePath, hFile, pgKnownSubject; }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct; public IntPtr pPolicyCallbackData, pSIPClientData;
        public uint dwUIChoice, fdwRevocationChecks, dwUnionChoice; public IntPtr pFile;
        public uint dwStateAction; public IntPtr hWVTStateData, pwszURLReference;
        public uint dwProvFlags, dwUIContext; public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

    private static string? TrySha256(string path)
    {
        try { using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant(); }
        catch { return null; }
    }
}
