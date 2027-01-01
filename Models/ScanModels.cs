namespace BedrockCheatScanner.Models;

public enum Severity { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 }

public enum FindingCategory
{
    Executable, DynamicLibrary, DotNetDecompilation, DisguisedBinary, UwpAclInjection,
    ArchiveOrPack, XRayOrResourcePack, ScriptOrConfig, ProcessAndMemory, ClientArtifact,
    WindowsForensics, RecycleBin, BrowserHistory, AlternateDataStream, NetworkAndSystem, AntiForensics
}

public enum ScanMode { Quick, Full, Deep, CustomPath }

public sealed class Finding
{
    public Severity Severity { get; init; }
    public FindingCategory Category { get; init; }
    public int Score { get; init; }
    public string Title { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string TargetPath { get; init; } = string.Empty;
    public List<string> Evidence { get; init; } = new();
    public DateTimeOffset? Timestamp { get; init; }
    public DateTimeOffset? LastRunUtc { get; set; }
    public string LastRunSource { get; set; } = string.Empty;
    public int? RunCount { get; set; }
    public List<string> ExecutionSources { get; set; } = new();
    public bool IsMcbeSpecific { get; set; }
    public string MatchKind { get; set; } = string.Empty;
    public string? Sha256 { get; init; }
    public long? FileSize { get; init; }

    public string SeverityLabel => Severity switch
    {
        Severity.Critical => "КРИТ", Severity.High => "ВЫСОКИЙ", Severity.Medium => "СРЕДНИЙ", Severity.Low => "НИЗКИЙ", _ => "ИНФО"
    };

    public string CategoryLabel => Category switch
    {
        FindingCategory.Executable => "EXE / Программа", FindingCategory.DynamicLibrary => "DLL / Модуль", FindingCategory.DotNetDecompilation => ".NET",
        FindingCategory.DisguisedBinary => "Подменённый PE", FindingCategory.UwpAclInjection => "UWP ACL", FindingCategory.ArchiveOrPack => "Архив / Пак",
        FindingCategory.XRayOrResourcePack => "X-Ray / Текстуры", FindingCategory.ScriptOrConfig => "Скрипт / Конфиг", FindingCategory.ProcessAndMemory => "Процесс / Память",
        FindingCategory.ClientArtifact => "Артефакт клиента", FindingCategory.WindowsForensics => "Следы Windows", FindingCategory.RecycleBin => "Корзина",
        FindingCategory.BrowserHistory => "Браузер", FindingCategory.AlternateDataStream => "ADS", FindingCategory.NetworkAndSystem => "Сеть / Система",
        FindingCategory.AntiForensics => "Зачистка следов", _ => "Другое"
    };
}

public sealed class ScanOptions
{
    public ScanMode Mode { get; set; } = ScanMode.Quick;
    public string? CustomPath { get; set; }
    public bool ScanMemory { get; set; } = true;
    public bool ScanForensics { get; set; } = true;
    public bool ScanArchives { get; set; } = true;
    public bool ScanXRayTextures { get; set; } = true;
    public bool SniffMagicBytes { get; set; } = true;
    public bool ComputeHashesForHits { get; set; } = false;
    public long MaxFileSizeBytes { get; set; } = 64L * 1024 * 1024;
    public long MaxArchiveSizeBytes { get; set; } = 64L * 1024 * 1024;
    public int MaxArchiveDepth { get; set; } = 2;
    public int MaxParallelism { get; set; } = Math.Clamp(Environment.ProcessorCount, 4, 8);
    public string? OutputDirectory { get; set; }
}

public sealed class ScanStats
{
    public int FilesScanned, ExecutablesAnalyzed, DotNetDecompiled, DllsAnalyzed, DisguisedBinariesFound;
    public int ArchivesScanned, ResourcePacksChecked, ScriptsChecked, ProcessesChecked, ForensicItemsChecked;
    public int AccessDeniedCount, ErrorsCount, HitsFound;
    public long BytesScanned;
}

public sealed class ScanReport
{
    public string ScannerVersion { get; init; } = "4.0.0";
    public string MachineName { get; init; } = Environment.MachineName;
    public string UserName { get; init; } = Environment.UserName;
    public string OsVersion { get; init; } = Environment.OSVersion.ToString();
    public bool IsAdmin { get; init; }
    public ScanMode Mode { get; init; }
    public string? CustomPath { get; init; }
    public DateTimeOffset StartedAt { get; init; }
    public DateTimeOffset FinishedAt { get; set; }
    public TimeSpan Duration => FinishedAt - StartedAt;
    public ScanStats Stats { get; init; } = new();
    public List<Finding> Findings { get; init; } = new();
    public List<string> Warnings { get; init; } = new();
    public int OverallRiskScore { get; set; }
    public string Verdict { get; set; } = string.Empty;
    public BedrockCheatScanner.Core.ChanceBreakdown? Chance { get; set; }
}
