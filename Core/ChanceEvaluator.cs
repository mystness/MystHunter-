using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.Core;

public sealed record ChancePillarRow(string Label, int Count, int ScorePercent);
public sealed record ChanceCategoryRow(string Label, int Count, int ContributionPercent);

public sealed class ChanceBreakdown
{
    public int Percent { get; init; }
    public int CleanScore { get; init; } = 100;
    public string Grade { get; init; } = "A+";
    public string Label { get; init; } = "Чист";
    public string Summary { get; init; } = "Признаков читов Minecraft Bedrock не обнаружено.";
    public string Recommendation { get; init; } = "Дополнительная проверка не требуется.";
    public string Confidence { get; init; } = "Высокая";
    public int ActivePillars { get; init; }
    public int CorroborationBonus { get; init; }
    public int McbeSpecificCount { get; init; }
    public int BehavioralCount { get; init; }
    public int IndirectCount { get; init; }
    public int CriticalCount { get; init; }
    public int HighCount { get; init; }
    public int MediumCount { get; init; }
    public int LowCount { get; init; }
    public string LatestHighRiskRun { get; init; } = "нет";
    public List<ChancePillarRow> Pillars { get; init; } = new();
    public List<ChanceCategoryRow> Rows { get; init; } = new();
    public List<string> TopReasons { get; init; } = new();
}

public static class ChanceEvaluator
{
    private const string PillarDirect = "Прямые улики MCBE (RAM / инжект)";
    private const string PillarStatic = "Файлы, SigScan, X-Ray и паки";
    private const string PillarForensic = "Следы запусков и удалений";
    private const string PillarAnti = "Зачистка следов / чистилка";

    public static string DescribeRiskScore(int score) => score switch
    {
        >= 80 => "Критический — прямые улики чита MCBE, инжекта, умной чистилки или клона подписи",
        >= 60 => "Высокий — сильная подозрительная логика, стример-мод или свежая зачистка",
        >= 35 => "Средний — косвенный признак, требуется ручная проверка",
        > 0 => "Низкий — слабая аномалия",
        _ => "Чисто — угроз не найдено"
    };

    public static ChanceBreakdown Evaluate(IReadOnlyList<Finding> findings)
    {
        var relevant = findings.Where(f => f.Severity > Severity.Info && f.Score > 0).ToList();
        if (relevant.Count == 0)
            return new ChanceBreakdown();

        int crit = relevant.Count(f => f.Score >= 80);
        int high = relevant.Count(f => f.Score is >= 60 and < 80);
        int med = relevant.Count(f => f.Score is >= 35 and < 60);
        int low = relevant.Count(f => f.Score < 35);

        int mcbeCount = relevant.Count(f => f.IsMcbeSpecific);
        int behavCount = relevant.Count(f => !f.IsMcbeSpecific && (f.MatchKind is "Кликер/Стример" or "Лагсвитч" or "Подпись/Крипт" or "Зашифрован" || f.Category is FindingCategory.AntiForensics or FindingCategory.ProcessAndMemory or FindingCategory.AlternateDataStream or FindingCategory.DisguisedBinary));
        int indirectCount = Math.Max(0, relevant.Count - mcbeCount - behavCount);
        int strongCheatItems = relevant.Count(f => f.IsMcbeSpecific || f.MatchKind is "Кликер/Стример" or "Лагсвитч" or "Зашифрован (MCBE)" || (f.MatchKind == "Зашифрован" && f.Score >= 80));

        DateTimeOffset? latestRun = null;
        string latestRunLabel = "нет";
        foreach (var f in relevant.Where(x => x.Score >= 55 && x.LastRunUtc.HasValue))
        {
            if (f.LastRunSource is not ("сейчас" or "BAM" or "PCA" or "UserAssist" or "Prefetch" or "WER")) continue;
            if (!latestRun.HasValue || f.LastRunUtc!.Value > latestRun.Value || f.LastRunSource == "сейчас")
            {
                if (latestRunLabel.StartsWith("сейчас", StringComparison.Ordinal) && f.LastRunSource != "сейчас") continue;
                latestRun = f.LastRunUtc!.Value;
                latestRunLabel = f.LastRunSource == "сейчас"
                    ? $"сейчас ({ShortName(f)})"
                    : $"{f.LastRunUtc.Value.ToLocalTime():dd.MM HH:mm} — {ShortName(f)} ({f.LastRunSource})";
            }
        }

        var ordered = relevant.OrderByDescending(f => f.IsMcbeSpecific).ThenByDescending(f => f.Score).ThenByDescending(f => f.Severity).ToList();
        var dupCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var containerCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var catMiss = new Dictionary<string, double>(StringComparer.Ordinal);
        var catCount = new Dictionary<string, int>(StringComparer.Ordinal);
        var pillarMiss = new Dictionary<string, double>(StringComparer.Ordinal);
        var pillarCount = new Dictionary<string, int>(StringComparer.Ordinal);
        var pillarStrong = new HashSet<string>(StringComparer.Ordinal);
        var topReasons = new List<string>();

        double totalMiss = 1.0;
        bool hasDirectMcbe = false;
        bool hasSigThiefEncrypted = false;
        bool hasAntiStrong = false;
        int strongestSingle = 0;

        foreach (var f in ordered)
        {
            string normTitle = f.Title.Contains(" :: ", StringComparison.Ordinal) ? Path.GetFileName(f.Title[(f.Title.LastIndexOf(" :: ", StringComparison.Ordinal) + 4)..]) : f.Title;
            string dupKey = !string.IsNullOrEmpty(f.Sha256)
                ? "SHA:" + f.Sha256
                : $"{f.Category}|{normTitle}";
            dupCounts.TryGetValue(dupKey, out int seen);
            dupCounts[dupKey] = seen + 1;

            double dupMult = seen switch { 0 => 1.0, 1 => 0.22, 2 => 0.08, _ => 0.0 };
            if (dupMult <= 0.0) continue;

            int sep = f.TargetPath.IndexOf(" :: ", StringComparison.Ordinal);
            if (sep > 0)
            {
                string container = f.TargetPath[..sep];
                containerCounts.TryGetValue(container, out int cSeen);
                containerCounts[container] = cSeen + 1;
                dupMult *= cSeen switch { 0 => 1.0, 1 => 0.45, 2 => 0.20, _ => 0.08 };
            }

            double baseP = BaseProbability(f.Score);
            double catW = CategoryWeight(f.Category);
            double mcbeW = McbeRelevanceWeight(f);
            double recMult = RecencyMultiplier(f);
            double p = Math.Clamp(baseP * catW * mcbeW * dupMult * recMult, 0.0, 0.94);
            if (p <= 0.01) continue;

            totalMiss *= (1.0 - p);
            if (f.Score > strongestSingle) strongestSingle = f.Score;

            string catLabel = f.CategoryLabel;
            catMiss[catLabel] = catMiss.TryGetValue(catLabel, out double cm) ? cm * (1.0 - p) : (1.0 - p);
            catCount[catLabel] = catCount.TryGetValue(catLabel, out int cc) ? cc + 1 : 1;

            string pillar = PillarOf(f.Category);
            pillarMiss[pillar] = pillarMiss.TryGetValue(pillar, out double pm) ? pm * (1.0 - p) : (1.0 - p);
            pillarCount[pillar] = pillarCount.TryGetValue(pillar, out int pc) ? pc + 1 : 1;
            if (f.Score >= 45 && mcbeW >= 0.85) pillarStrong.Add(pillar);

            if (f.IsMcbeSpecific && f.Category is FindingCategory.ProcessAndMemory or FindingCategory.UwpAclInjection or FindingCategory.XRayOrResourcePack && f.Score >= 78)
                hasDirectMcbe = true;
            if (f.Category == FindingCategory.AntiForensics && f.Score >= 52)
                hasAntiStrong = true;
            if (f.Score >= 85 && f.Evidence.Any(e => e.Contains("подпись", StringComparison.OrdinalIgnoreCase) && (e.Contains("поддель", StringComparison.OrdinalIgnoreCase) || e.Contains("клон", StringComparison.OrdinalIgnoreCase))))
                hasSigThiefEncrypted = true;

            if (topReasons.Count < 6 && dupMult >= 0.45 && f.Score >= 35)
            {
                string tag = f.IsMcbeSpecific ? " [MCBE]" : f.MatchKind == "Лагсвитч" ? " [ЛАГСВИТЧ]" : f.MatchKind == "Зашифрован" ? " [ШИФР]" : f.MatchKind == "Кликер/Стример" ? " [ПОВЕД.]" : "";
                string runTag = f.LastRunSource == "сейчас"
                    ? " [СЕЙЧАС]"
                    : f.LastRunUtc.HasValue && (DateTimeOffset.UtcNow - f.LastRunUtc.Value).TotalHours <= 24
                        ? $" [{f.LastRunUtc.Value.ToLocalTime():HH:mm}]"
                        : "";
                topReasons.Add($"[{f.Score,3}/100]{tag}{runTag} {ShortName(f)}");
            }
        }

        double combined = 1.0 - totalMiss;
        int activePillars = pillarStrong.Count;
        int corrBonus = 0;

        if (activePillars >= 3) corrBonus = 14;
        else if (activePillars == 2 && hasAntiStrong && (mcbeCount > 0 || behavCount > 0)) corrBonus = 10;
        else if (activePillars == 2 && mcbeCount > 0) corrBonus = 7;

        combined += corrBonus / 100.0;

        if (hasDirectMcbe && combined < 0.82) combined = 0.82;
        if (hasSigThiefEncrypted && combined < 0.78) combined = 0.78;
        if (strongCheatItems == 0 && !hasAntiStrong && combined > 0.24) combined = 0.24;
        else if (mcbeCount == 0 && behavCount == 0 && combined > 0.38) combined = 0.38;

        int pct = (int)Math.Round(Math.Clamp(combined, 0.0, 0.99) * 100.0);
        if (pct == 0 && relevant.Count > 0) pct = 1;

        var pillars = new List<ChancePillarRow>();
        foreach (string pName in new[] { PillarDirect, PillarStatic, PillarForensic, PillarAnti })
        {
            if (!pillarMiss.TryGetValue(pName, out double miss)) continue;
            pillars.Add(new ChancePillarRow(pName, pillarCount[pName], (int)Math.Round((1.0 - miss) * 100.0)));
        }

        var rows = catMiss
            .Select(kv => new ChanceCategoryRow(kv.Key, catCount[kv.Key], (int)Math.Round((1.0 - kv.Value) * 100.0)))
            .OrderByDescending(r => r.ContributionPercent)
            .ThenByDescending(r => r.Count)
            .ToList();

        string grade = pct switch
        {
            >= 85 => "F",
            >= 70 => "D",
            >= 45 => "C",
            >= 25 => "B",
            >= 10 => "A",
            _ => "A+"
        };

        string label = pct switch
        {
            >= 85 => "Читер (подтверждено)",
            >= 70 => "Читер (высокая увер.)",
            >= 45 => "Вероятно читер",
            >= 25 => "Под подозрением",
            >= 10 => "Чист (единичный фон)",
            _ => "Чист"
        };

        string summary = pct switch
        {
            >= 85 => "Подтверждённые улики читов Minecraft Bedrock или их сокрытия.",
            >= 70 => "Сильные признаки чита/инжекта/чистилки, нацеленные на MCBE.",
            >= 45 => "Существенные признаки читов, кликера или недавней зачистки следов.",
            >= 25 => "Есть подозрительные файлы или свежие удаления — проверьте вручную.",
            >= 10 => "Явных читов MCBE нет; найдены лишь незначительные косвенные сигналы.",
            _ => "Признаков читов Minecraft Bedrock не обнаружено."
        };

        string recommendation = pct switch
        {
            >= 85 => "Откройте верхние записи [MCBE] / 80–100 — факты очевидны.",
            >= 70 => "Сверьте верхние находки 70+ и время их последнего запуска.",
            >= 45 => "Проверьте файлы с метками [MCBE]/[ПОВЕД.] и блок USN/чистилка.",
            >= 25 => "Осмотрите вручную записи 35–79 и недавние удаления.",
            _ => "Дополнительная проверка не требуется."
        };

        string confidence = hasDirectMcbe || (activePillars >= 3 && mcbeCount > 0) || hasSigThiefEncrypted
            ? "Высокая"
            : activePillars >= 2 || mcbeCount > 0 || strongestSingle >= 65
                ? "Средняя"
                : "Низкая";

        return new ChanceBreakdown
        {
            Percent = pct,
            CleanScore = Math.Clamp(100 - pct, 0, 100),
            Grade = grade,
            Label = label,
            Summary = summary,
            Recommendation = recommendation,
            Confidence = confidence,
            ActivePillars = activePillars,
            CorroborationBonus = corrBonus,
            McbeSpecificCount = mcbeCount,
            BehavioralCount = behavCount,
            IndirectCount = indirectCount,
            CriticalCount = crit,
            HighCount = high,
            MediumCount = med,
            LowCount = low,
            LatestHighRiskRun = latestRunLabel,
            Pillars = pillars,
            Rows = rows,
            TopReasons = topReasons
        };
    }

    private static double McbeRelevanceWeight(Finding f)
    {
        if (f.IsMcbeSpecific) return 1.00;
        if (f.MatchKind is "Зашифрован (MCBE)") return 1.00;
        if (f.MatchKind is "Лагсвитч") return 0.95;
        if (f.MatchKind is "Кликер/Стример" or "Подпись/Крипт") return 0.92;
        if (f.MatchKind == "Зашифрован") return f.Score >= 80 ? 0.90 : 0.68;
        if (f.Category is FindingCategory.AntiForensics or FindingCategory.ProcessAndMemory or FindingCategory.AlternateDataStream or FindingCategory.DisguisedBinary) return 0.88;
        if (f.Category == FindingCategory.WindowsForensics && f.Title.StartsWith("Запущен и удалён", StringComparison.Ordinal)) return 0.90;
        return 0.45;
    }

    private static string ShortName(Finding f)
    {
        if (f.Title.Length <= 38) return f.Title;
        return f.Title[..35] + "...";
    }

    private static string PillarOf(FindingCategory c) => c switch
    {
        FindingCategory.ProcessAndMemory or FindingCategory.UwpAclInjection => PillarDirect,
        FindingCategory.AntiForensics => PillarAnti,
        FindingCategory.WindowsForensics or FindingCategory.NetworkAndSystem or FindingCategory.BrowserHistory => PillarForensic,
        _ => PillarStatic
    };

    private static double RecencyMultiplier(Finding f)
    {
        if (f.Category is FindingCategory.ProcessAndMemory or FindingCategory.AntiForensics) return 1.0;
        if (!f.LastRunUtc.HasValue) return 1.0;
        if (f.LastRunSource is not ("сейчас" or "BAM" or "PCA" or "UserAssist" or "Prefetch" or "WER")) return 1.0;
        double hours = (DateTimeOffset.UtcNow - f.LastRunUtc.Value).TotalHours;
        if (hours is >= 0 and <= 2) return 1.08;
        if (hours is > 2 and <= 24) return 1.03;
        if (hours > 24 * 30) return 0.90;
        return 1.0;
    }

    private static double BaseProbability(int score)
    {
        if (score >= 90) return 0.78 + Math.Min(score - 90, 10) * 0.014;
        if (score >= 75) return 0.56 + (score - 75) * (0.21 / 15.0);
        if (score >= 55) return 0.30 + (score - 55) * (0.25 / 20.0);
        if (score >= 35) return 0.11 + (score - 35) * (0.18 / 20.0);
        return Math.Clamp(score / 35.0 * 0.10, 0.02, 0.10);
    }

    private static double CategoryWeight(FindingCategory category) => category switch
    {
        FindingCategory.ProcessAndMemory => 1.00,
        FindingCategory.RecycleBin => 0.92,
        FindingCategory.DisguisedBinary => 0.92,
        FindingCategory.UwpAclInjection => 0.94,
        FindingCategory.AlternateDataStream => 0.90,
        FindingCategory.DotNetDecompilation => 0.84,
        FindingCategory.Executable => 0.84,
        FindingCategory.DynamicLibrary => 0.84,
        FindingCategory.XRayOrResourcePack => 0.88,
        FindingCategory.ClientArtifact => 0.78,
        FindingCategory.NetworkAndSystem => 0.65,
        FindingCategory.ScriptOrConfig => 0.70,
        FindingCategory.ArchiveOrPack => 0.68,
        FindingCategory.WindowsForensics => 0.62,
        FindingCategory.AntiForensics => 0.60,
        _ => 0.55
    };
}
