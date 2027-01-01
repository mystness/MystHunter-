using System.Text;
using System.Text.RegularExpressions;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.Analyzers;

public static class TextScriptAnalyzer
{
    private static readonly string[] NoisePaths =
    [
        @"\ac\inetcache\", @"\ac\inetcookies\", @"\ac\temp\", @"\ac\tokenbroker\", @"\ac\appcache\",
        @"\localcache\", @"\tempstate\", @"\settings\", @"\systemappdata\", @"\premium_cache\",
        @"\minecraftworlds\", @"\skin_packs\", @"\persona\", @"\plugin_data\", @"\configbackups\",
        @"\brave-browser\user data\", @"\google\chrome\user data\", @"\microsoft\edge\user data\",
        @"\microsoftwindows.client.cbs", @"\ow-electron\", @"\appdata\local\programs\",
        @"\windows\waas\", @"\.kiro\", @"\.vscode\", @"\.gemini\", @"\debugpy\", @"\pydevd\",
        @"\.minecraft\", @"\blockbench\", @"\roblox\", @"\appdata\local\temp\_mei",
        @"anticheat\", @"smpac\"
    ];

    private static readonly string[] NoiseFiles =
    [
        "loc_editorial", "editorial_strings", "translations", "localization", "marketplace",
        "telemetry", "package-lock", "tsconfig", "supportedapis", "readme.md", "upstream-readme.md",
        "changelog.md", "license.md", "contributing.md", "en_us", "ru_ru", "schema.json", "catalog"
    ];

    private static readonly Regex EncodedPsRegex = new(@"(?:-e(?:nc(?:odedcommand)?)?|frombase64string\s*\()\s*['""]?([A-Za-z0-9+/=]{28,})", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static List<Finding> AnalyzeFile(string path, ScanOptions options, ScanStats stats)
    {
        var findings = new List<Finding>();
        if (CheatSignatures.IsOwnScannerPath(path) || CheatSignatures.IsSystemTrustedPath(path)) return findings;
        FileInfo fi;
        try { fi = new FileInfo(path); if (!fi.Exists || fi.Length == 0 || fi.Length > 2 * 1024 * 1024) return findings; } catch { return findings; }

        string lp = path.ToLowerInvariant().Replace('/', '\\'), fn = fi.Name.ToLowerInvariant(), ext = fi.Extension.ToLowerInvariant();
        if (NoisePaths.Any(f => lp.Contains(f, StringComparison.Ordinal)) || NoiseFiles.Any(t => fn.Contains(t, StringComparison.Ordinal))) return findings;
        if (ext == ".xml" && lp.Contains(@"\program files", StringComparison.Ordinal)) return findings;
        if (ext is ".md" or ".log" or ".txt" && fi.Length > 256 * 1024 && !lp.Contains("roamingstate", StringComparison.Ordinal)) return findings;
        if (ext is ".md" or ".log" && !CheatSignatures.IsHighRiskUserLocation(path)) return findings;
        if (fn.EndsWith(".tmp.js", StringComparison.Ordinal) || fn.EndsWith(".tmp.mjs", StringComparison.Ordinal)) return findings;

        Interlocked.Increment(ref stats.ScriptsChecked);
        if (fi.Name.Equals("options.txt", StringComparison.OrdinalIgnoreCase) && lp.Contains("com.mojang", StringComparison.Ordinal))
        { findings.AddRange(ArchiveAndPackAnalyzer.CheckOptionsTxt(path)); return findings; }

        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var sr = new StreamReader(fs, Encoding.UTF8, true);
            string txt = sr.ReadToEnd();
            Interlocked.Add(ref stats.BytesScanned, fi.Length);
            findings.AddRange(AnalyzeTextContent(txt, path, fi.LastWriteTimeUtc, fi.Length));
        }
        catch { }
        return findings;
    }

    public static List<Finding> AnalyzeTextContent(string text, string path, DateTimeOffset? ts, long? size)
    {
        var findings = new List<Finding>();
        if (string.IsNullOrWhiteSpace(text)) return findings;

        string low = text.ToLowerInvariant(), lp = path.ToLowerInvariant(), ext = Path.GetExtension(path).ToLowerInvariant();
        if (ext == ".ct")
        {
            bool ctMcbe = low.Contains("minecraft.windows.exe", StringComparison.Ordinal) || low.Contains("minecraftuwp", StringComparison.Ordinal) || low.Contains("bedrock", StringComparison.Ordinal);
            bool ctStruct = low.Contains("<cheatentry>", StringComparison.Ordinal) || low.Contains("<assemblerscript>", StringComparison.Ordinal) || low.Contains("aobscan", StringComparison.Ordinal);
            if (ctMcbe && ctStruct)
            {
                findings.Add(new Finding
                {
                    Severity = Severity.Critical,
                    Category = FindingCategory.ScriptOrConfig,
                    Score = 92,
                    Title = $"Cheat Engine таблица: {Path.GetFileName(path)}",
                    Description = "Таблица памяти Cheat Engine (.CT) для Minecraft.Windows.exe (Freecam / Reach / Fly / Timer)",
                    TargetPath = path,
                    Timestamp = ts,
                    FileSize = size,
                    IsMcbeSpecific = true,
                    MatchKind = "MCBE",
                    Evidence = ["Формат Cheat Engine (.CT)", "Нацелена на Minecraft.Windows.exe", low.Contains("aobscan", StringComparison.Ordinal) ? "Содержит AOBScan / патчинг памяти" : "Содержит адреса/скрипты памяти"]
                });
            }
            return findings;
        }
        bool isScript = ext is ".ps1" or ".psm1" or ".bat" or ".cmd" or ".vbs" or ".vbe" or ".js" or ".mjs" or ".ts" or ".py" or ".pyw" or ".ahk" or ".au3" or ".lua";
        bool hasMc = CheatSignatures.HasMinecraftContext(low, lp), inRs = lp.Contains(@"\roamingstate\", StringComparison.Ordinal);
        int score = 0; var ev = new List<string>();

        string decoded = TryDecodeBase64Chunks(text);
        string scanText = string.IsNullOrEmpty(decoded) ? low : low + "\n" + decoded.ToLowerInvariant();
        bool hasDecodedHit = false;

        foreach (var r in CheatSignatures.ScriptSignatures)
        {
            if (r.RequiresMinecraftContext && !hasMc) continue;
            if (r.Token is "s-1-15-2-1" or "all application packages" && !hasMc && !scanText.Contains("icacls", StringComparison.Ordinal)) continue;
            if (CheatSignatures.MatchesToken(scanText, r.Token, r.WholeWord))
            {
                score += r.Weight;
                ev.Add(r.Description);
                if (!string.IsNullOrEmpty(decoded) && !CheatSignatures.MatchesToken(low, r.Token, r.WholeWord))
                    hasDecodedHit = true;
            }
        }

        if (hasDecodedHit)
        {
            score += 22;
            ev.Add("Base64 обфускация скрипта");
        }

        if (isScript && ext is ".ahk" or ".au3" or ".py" or ".pyw" or ".ps1" or ".vbs" or ".lua")
        {
            bool hasLoop = scanText.Contains("while", StringComparison.Ordinal) || scanText.Contains("loop", StringComparison.Ordinal) || scanText.Contains("settimer", StringComparison.Ordinal);
            bool hasClick = scanText.Contains("mouse_event", StringComparison.Ordinal) || scanText.Contains("sendinput", StringComparison.Ordinal)
                || scanText.Contains("click, left", StringComparison.Ordinal) || scanText.Contains("send {lbutton}", StringComparison.Ordinal)
                || scanText.Contains("mouse.click", StringComparison.Ordinal) || scanText.Contains("pyautogui.click", StringComparison.Ordinal)
                || scanText.Contains("win32api.mouse_event", StringComparison.Ordinal);
            bool hasRand = scanText.Contains("random", StringComparison.Ordinal) || scanText.Contains("randint", StringComparison.Ordinal) || scanText.Contains("uniform(", StringComparison.Ordinal);
            if (hasLoop && hasClick)
            {
                score += hasRand ? 62 : 46;
                ev.Add(hasRand ? "Кликер-скрипт с рандомизацией задержек" : "Цикл автоклика в скрипте");
            }
        }

        bool hasDownload = scanText.Contains("downloadstring", StringComparison.Ordinal) || scanText.Contains("downloadfile", StringComparison.Ordinal)
            || scanText.Contains("invoke-webrequest", StringComparison.Ordinal) || scanText.Contains("irm ", StringComparison.Ordinal)
            || scanText.Contains("curl ", StringComparison.Ordinal) || scanText.Contains("webclient", StringComparison.Ordinal);
        bool hasExec = scanText.Contains("invoke-expression", StringComparison.Ordinal) || scanText.Contains("iex", StringComparison.Ordinal)
            || scanText.Contains("start-process", StringComparison.Ordinal) || scanText.Contains("wscript.shell", StringComparison.Ordinal)
            || scanText.Contains("execute(", StringComparison.Ordinal) || scanText.Contains("subprocess", StringComparison.Ordinal);
        if (isScript && hasDownload && hasExec && (hasMc || scanText.Contains(".dll", StringComparison.Ordinal) || scanText.Contains(".exe", StringComparison.Ordinal) || hasDecodedHit))
        {
            score += 54;
            ev.Add("Логика загрузчика: скачивание + запуск в скрипте");
        }

        if (isScript && (scanText.Contains("openprocess", StringComparison.Ordinal) || scanText.Contains("virtualallocex", StringComparison.Ordinal))
            && (scanText.Contains("writeprocessmemory", StringComparison.Ordinal) || scanText.Contains("createremotethread", StringComparison.Ordinal)))
        {
            score += 68;
            ev.Add("Логика инжектора в скрипте (OpenProcess/Alloc/Write/Thread)");
        }

        if (isScript && scanText.Contains("setwindowdisplayaffinity", StringComparison.Ordinal))
        {
            score += 62;
            ev.Add("Скрипт скрывает окно от захвата экрана (SetWindowDisplayAffinity)");
        }

        if (isScript && (scanText.Contains("remove-item", StringComparison.Ordinal) || scanText.Contains("del /", StringComparison.Ordinal) || scanText.Contains("os.remove", StringComparison.Ordinal))
            && (scanText.Contains("$recycle.bin", StringComparison.Ordinal) || scanText.Contains("consolehost_history", StringComparison.Ordinal) || scanText.Contains(@"windows\prefetch", StringComparison.Ordinal)))
        {
            score += 58;
            ev.Add("Логика очистки следов в скрипте");
        }

        score = Math.Clamp(score, 0, 100);
        bool mcbeRelated = hasMc || inRs || scanText.Contains("s-1-15-2-1", StringComparison.Ordinal);
        bool isClickerOrClean = ev.Any(e => e.Contains("кликер", StringComparison.OrdinalIgnoreCase) || e.Contains("очистки", StringComparison.OrdinalIgnoreCase) || e.Contains("SetWindowDisplayAffinity", StringComparison.OrdinalIgnoreCase) || e.Contains("инжектора", StringComparison.OrdinalIgnoreCase));
        if (score < 45 || (!mcbeRelated && !isClickerOrClean && score < 68)) return findings;
        findings.Add(new Finding
        {
            Severity = score >= 80 ? Severity.Critical : score >= 60 ? Severity.High : Severity.Medium,
            Category = FindingCategory.ScriptOrConfig,
            Score = score,
            Title = Path.GetFileName(path),
            Description = isScript ? "Поведенческий скрипт" : "Подозрительный файл",
            TargetPath = path,
            Evidence = ev.Distinct().Take(10).ToList(),
            Timestamp = ts,
            FileSize = size,
            IsMcbeSpecific = mcbeRelated,
            MatchKind = mcbeRelated ? "MCBE" : isClickerOrClean ? "Кликер/Стример" : "Косвенный"
        });
        return findings;
    }

    private static string TryDecodeBase64Chunks(string text)
    {
        var sb = new StringBuilder();
        try
        {
            int count = 0;
            foreach (Match m in EncodedPsRegex.Matches(text))
            {
                if (++count > 4) break;
                string b64 = m.Groups[1].Value;
                if (b64.Length > 8192) continue;
                try
                {
                    byte[] raw = Convert.FromBase64String(b64);
                    string u = Encoding.Unicode.GetString(raw);
                    string a = Encoding.UTF8.GetString(raw);
                    if (u.Count(c => c is >= ' ' and <= '~') > u.Length / 2) sb.AppendLine(u);
                    else if (a.Count(c => c is >= ' ' and <= '~') > a.Length / 2) sb.AppendLine(a);
                }
                catch { }
            }
        }
        catch { }
        return sb.ToString();
    }
}
