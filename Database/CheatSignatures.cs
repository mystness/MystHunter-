using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.Database;

public sealed record SignatureRule(string Token, int Weight, string Description, bool RequiresMinecraftContext = false, bool WholeWord = true);

public static class CheatSignatures
{
    public static readonly string[] BedrockContextTokens =
    [
        "minecraft.windows.exe", "minecraftuwp", "microsoft.minecraftuwp", "microsoft.minecraftwindowsbeta",
        "com.mojang", "clientinstance", "localplayer", "gamemode::attack", "playerauthinputpacket",
        "moveplayerpacket", "mobequipmentpacket", "inventorytransactionpacket", "blocksource",
        "getruntimeactorlist", "gethitresult", "raknet", "mcbe", "minecraft bedrock",
        "minecraft:bedrock", "bedrock edition", "levelrenderer", "levelrendererplayer", "levelrenderercamera",
        "cameracomponent", "cameradirectlookcomponent", "gamerenderer", "screenview", "minecraftgame",
        "minecraftuirendercontext", "baseactorrendercontext", "loopbackpacketsender", "minecraftpackets",
        "moveinputcomponent", "abilitiescomponent", "statevectorcomponent", "actorrotationcomponent",
        "swingduration", "actorflags", "mh_createhook", "mh_enablehook", "imgui_impl_dx11", "imgui_impl_dx12", "libhat"
    ];

    public static readonly HashSet<string> InjectionApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "OpenProcess", "VirtualAllocEx", "VirtualProtectEx", "WriteProcessMemory", "CreateRemoteThread",
        "CreateRemoteThreadEx", "NtCreateThreadEx", "NtWriteVirtualMemory", "NtAllocateVirtualMemory",
        "NtProtectVirtualMemory", "QueueUserAPC", "SetThreadContext", "RtlCreateUserThread", "LdrLoadDll",
        "SetNamedSecurityInfoW", "SetNamedSecurityInfoA", "SetEntriesInAclW", "SetEntriesInAclA"
    };

    public static readonly HashSet<string> MemoryReadApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "ReadProcessMemory", "NtReadVirtualMemory", "Toolhelp32ReadProcessMemory", "VirtualQueryEx",
        "CreateToolhelp32Snapshot", "Process32First", "Process32FirstW", "Process32Next", "Process32NextW",
        "Module32First", "Module32FirstW", "Module32Next", "Module32NextW", "EnumProcessModules", "EnumProcessModulesEx"
    };

    public static readonly HashSet<string> InputMacroApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "SendInput", "mouse_event", "keybd_event", "SetWindowsHookExA", "SetWindowsHookExW",
        "GetAsyncKeyState", "PostMessageA", "PostMessageW"
    };

    public static readonly HashSet<string> AntiDebugApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "NtSetInformationThread", "OutputDebugStringA", "OutputDebugStringW"
    };

    public static readonly string[] SuspiciousSectionNames =
    [
        "UPX0", "UPX1", "UPX2", ".vmp0", ".vmp1", ".vmp2", ".themida", ".winlice",
        ".enigma1", ".enigma2", ".mpress1", ".mpress2", ".aspack", ".adata", ".petite", ".nsp0", ".nsp1", ".obs"
    ];

    public static readonly SignatureRule[] ScriptSignatures =
    [
        new("s-1-15-2-1", 65, "UWP ACL S-1-15-2-1", WholeWord: false),
        new("all application packages", 55, "ALL APPLICATION PACKAGES", WholeWord: false),
        new("icacls", 18, "icacls"), new("virtualallocex", 40, "VirtualAllocEx"),
        new("writeprocessmemory", 45, "WriteProcessMemory"), new("createremotethread", 45, "CreateRemoteThread"),
        new("invoke-expression", 25, "Invoke-Expression"), new("iex ", 22, "PowerShell IEX", WholeWord: false),
        new("downloadstring", 25, "DownloadString"), new("downloadfile", 20, "DownloadFile"),
        new("certutil -urlcache", 45, "certutil -urlcache", WholeWord: false),
        new("bitsadmin /transfer", 40, "bitsadmin /transfer", WholeWord: false),
        new("add-mppreference -exclusion", 55, "Исключение Windows Defender", WholeWord: false),
        new("set-mppreference -disablerealtimemonitoring", 65, "Отключение Defender", WholeWord: false),
        new("wevtutil cl", 60, "Очистка журналов событий", WholeWord: false),
        new("mouse_event", 25, "mouse_event"), new("sendinput", 20, "SendInput"),
        new("click, left", 22, "AHK автокликер", WholeWord: false),
        new("send {lbutton}", 25, "AHK автокликер ЛКМ", WholeWord: false),
        new("minecraft.windows.exe", 20, "Minecraft.Windows.exe", WholeWord: false)
    ];

    public static readonly HashSet<string> XRayTargetBlockTextures = new(StringComparer.OrdinalIgnoreCase)
    {
        "stone.png", "dirt.png", "coarse_dirt.png", "cobblestone.png", "deepslate.png", "cobbled_deepslate.png",
        "netherrack.png", "sand.png", "red_sand.png", "gravel.png", "granite.png", "diorite.png", "andesite.png",
        "tuff.png", "basalt_side.png", "basalt_top.png", "blackstone.png", "end_stone.png", "grass_top.png",
        "soul_sand.png", "soul_soil.png", "calcite.png", "clay.png", "sandstone_normal.png"
    };

    public static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    { ".exe", ".dll", ".sys", ".asi", ".mix", ".scr", ".com", ".cpl", ".ocx", ".drv", ".pyd", ".node" };

    public static readonly HashSet<string> ZipLikeExtensions = new(StringComparer.OrdinalIgnoreCase)
    { ".zip", ".mcpack", ".mcaddon", ".mcworld", ".mctemplate" };

    public static readonly HashSet<string> ScriptAndConfigExtensions = new(StringComparer.OrdinalIgnoreCase)
    { ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".mjs", ".ts", ".py", ".pyw", ".ahk", ".au3", ".lua", ".json", ".ini", ".cfg", ".conf", ".toml", ".yaml", ".yml", ".xml", ".reg", ".mcfunction", ".ct", ".material", ".txt", ".log", ".md" };

    public static bool MatchesToken(string lowerText, string token, bool wholeWord)
    {
        if (string.IsNullOrEmpty(lowerText) || string.IsNullOrEmpty(token)) return false;
        string lt = token;
        for (int i = 0; i < token.Length; i++) if ((uint)(token[i] - 'A') <= ('Z' - 'A')) { lt = token.ToLowerInvariant(); break; }
        if (!wholeWord) return lowerText.Contains(lt, StringComparison.Ordinal);

        int tLen = lt.Length, start = 0, len = lowerText.Length;
        while (start <= len - tLen)
        {
            int idx = lowerText.IndexOf(lt, start, StringComparison.Ordinal);
            if (idx < 0) return false;
            bool leftOk = idx == 0 || !IsWordChar(lowerText[idx - 1]);
            bool rightOk = idx + tLen >= len || !IsWordChar(lowerText[idx + tLen]);
            if (leftOk && rightOk) return true;
            start = idx + 1;
        }
        return false;
    }

    private static bool IsWordChar(char c) => (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || (c >= 'а' && c <= 'я') || c == 'ё';

    public static bool IsSystemTrustedPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string lower = path.ToLowerInvariant().Replace('/', '\\');
        return lower.StartsWith(@"c:\windows\system32\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\windows\syswow64\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\windows\winsxs\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\windows\microsoft.net\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\windows\panther\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\windows\servicing\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\windows\atlasmodules\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\program files\dotnet\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\program files\windows defender\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\program files\reference assemblies\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\program files\common files\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\program files (x86)\windows kits\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\program files (x86)\microsoft visual studio\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\program files (x86)\reference assemblies\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\program files\windowsapps\microsoft.minecraft", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\programdata\ame\", StringComparison.Ordinal)
            || lower.StartsWith(@"c:\programdata\microsoft\windows\onesettings\", StringComparison.Ordinal)
            || lower.Contains(@"\mods\levilamina\crashlogger.exe", StringComparison.Ordinal);
    }

    public static bool IsHighRiskUserLocation(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string lower = path.ToLowerInvariant().Replace('/', '\\');
        return lower.Contains(@"\downloads\", StringComparison.Ordinal)
            || lower.Contains(@"\desktop\", StringComparison.Ordinal)
            || lower.Contains(@"\documents\", StringComparison.Ordinal)
            || lower.Contains(@"\music\", StringComparison.Ordinal)
            || lower.Contains(@"\videos\", StringComparison.Ordinal)
            || lower.Contains(@"\pictures\", StringComparison.Ordinal)
            || lower.Contains(@"\saved games\", StringComparison.Ordinal)
            || lower.Contains(@"\onedrive\", StringComparison.Ordinal)
            || lower.Contains(@"\рабочий стол\", StringComparison.Ordinal)
            || lower.Contains(@"\загрузки\", StringComparison.Ordinal)
            || lower.Contains(@"\документы\", StringComparison.Ordinal)
            || lower.Contains(@"\appdata\local\temp\", StringComparison.Ordinal)
            || lower.Contains(@"\appdata\roaming\", StringComparison.Ordinal)
            || lower.Contains(@"\roamingstate\", StringComparison.Ordinal)
            || lower.Contains(@"\com.mojang\", StringComparison.Ordinal)
            || lower.Contains(@"\$recycle.bin\", StringComparison.Ordinal)
            || lower.Contains(@"\windows\temp\", StringComparison.Ordinal);
    }

    public static bool IsOwnScannerPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string full; try { full = Path.GetFullPath(path); } catch { full = path; }
        string? exe = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(exe) && string.Equals(full, Path.GetFullPath(exe), StringComparison.OrdinalIgnoreCase)) return true;
        string lower = full.ToLowerInvariant().Replace('/', '\\');
        string name = Path.GetFileName(lower);
        return name.StartsWith("mysthunter", StringComparison.Ordinal) || name.StartsWith("bedrockcheatscanner", StringComparison.Ordinal)
            || lower.Contains(@"\bedrockcheatscanner\bin\", StringComparison.Ordinal) || lower.Contains(@"\bedrockcheatscanner\obj\", StringComparison.Ordinal)
            || lower.Contains(@"\.gemini\antigravity\brain\", StringComparison.Ordinal);
    }

    public static bool HasMinecraftContext(string lowerText, string lowerPath)
    {
        if (lowerPath.Contains("minecraft", StringComparison.Ordinal) || lowerPath.Contains("com.mojang", StringComparison.Ordinal)
            || lowerPath.Contains("roamingstate", StringComparison.Ordinal) || lowerPath.Contains("mcbe", StringComparison.Ordinal)
            || lowerPath.Contains(".mcpack", StringComparison.Ordinal) || lowerPath.Contains(".mcaddon", StringComparison.Ordinal))
            return true;
        foreach (string token in BedrockContextTokens)
            if (lowerText.Contains(token, StringComparison.Ordinal)) return true;
        return false;
    }
}
