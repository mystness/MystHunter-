using System.Text;
using System.Text.RegularExpressions;

namespace BedrockCheatScanner.Analyzers;

public sealed class McbeProfileResult
{
    public bool IsMcbeTarget { get; init; }
    public int Score { get; init; }
    public int SigPatternCount { get; init; }
    public string? OtherGameProfile { get; init; }
    public List<string> EngineHits { get; init; } = new();
    public List<string> PacketHits { get; init; } = new();
    public List<string> EcsHits { get; init; } = new();
    public List<string> RenderHits { get; init; } = new();
    public List<string> SigSamples { get; init; } = new();
    public List<string> Evidence { get; init; } = new();
}

public static class McbeInspector
{
    private static readonly string[] CoreEngineTokens =
    [
        "minecraft.windows.exe", "microsoft.minecraftuwp", "microsoft.minecraftwindowsbeta",
        "com.mojang", "roamingstate", "minecraft bedrock", "bedrock_runtime_data",
        "clientinstance", "minecraftgame", "localplayer", "gamemode", "blocksource",
        "levelrendererplayer", "levelrenderercamera", "levelrenderer", "gamerenderer",
        "screenview", "minecraftuiscene", "minecraftuirendercontext", "baseactorrendercontext",
        "actorrenderdispatcher", "screencontext", "uiscene", "tessellator", "raknet",
        "loopbackpacketsender", "packetsender", "minecraftpackets", "getruntimeactorlist",
        "gethitresult", "getcamerapos", "getfov", "getgamma", "getpickrange", "renderlevel",
        "swingduration", "actorflags", "lerpmotion", "bobhurt", "libhat"
    ];

    private static readonly string[] ProtocolPacketTokens =
    [
        "playerauthinputpacket", "moveplayerpacket", "inventorytransactionpacket",
        "mobequipmentpacket", "playeractionpacket", "interactpacket",
        "actorpickrequestpacket", "commandrequestpacket", "correctplayermovementpredictionpacket",
        "itemstackrequestpacket", "setlocalplayertypepacket", "removeactorpacket",
        "addactorpacket", "levelsoundeventpacket", "networkstacklatency",
        "cameraaimassistpacket", "camerainstructionpacket", "updateabilitiespacket",
        "setactormotionpacket", "animatepacket", "textpacket"
    ];

    private static readonly string[] EcsComponentTokens =
    [
        "aabbshapecomponent", "statevectorcomponent", "renderpositioncomponent",
        "rotationcomponent", "actorsetposrequestcomponent", "actorrotationcomponent",
        "actorheadrotationcomponent", "mobhurtcomponent", "moveinputcomponent",
        "abilitiescomponent", "cameracomponent", "cameradirectlookcomponent",
        "cameraproxycomponent", "runtimeidcomponent", "actoruniqueidcomponent",
        "entt::registry", "entt::basic_registry"
    ];

    private static readonly string[] RenderHookTokens =
    [
        "imgui_impl_dx11", "imgui_impl_dx12", "mh_createhook", "mh_enablehook",
        "safetyhook", "polyhook", "detourattach", "kiero::init", "libhat",
        "resizebuffers", "swapchain", "idxgiswapchain", "d3d11.dll", "d3d12.dll"
    ];

    private static readonly Regex IdaSigRegex = new(
        @"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}\s+){2,}(?:\?\?|\?)(?:\s+(?:[0-9A-Fa-f]{2}|\?\?|\?)){2,}(?![0-9A-Fa-f])",
        RegexOptions.Compiled);

    private static readonly (string Label, string[] Tokens)[] OtherGameSignatures =
    [
        ("Standoff 2 / Android", ["com.axlebolt.standoff2", "standoff2", "standoff 2", "axlebolt", "hd-player.exe", "bluestacks", "dnplayer.exe", "ldplayer", "noxplayer", "memuheadless", "gameloop", "libil2cpp.so", "gameguardian", "frida-server"]),
        ("CS2 / Source", ["cs2.exe", "csgo.exe", "engine2.dll", "schemasystem.dll", "c_csplayerpawn", "dwentitylist", "dwlocalplayerpawn", "dwviewmatrix"]),
        ("Valorant / Riot", ["valorant-win64-shipping", "vgk.sys", "riotclientservices"]),
        ("Roblox", ["robloxplayerbeta.exe", "robloxstudio", "hyperion", "byfron"]),
        ("GTA V / FiveM", ["gta5.exe", "fivem.exe", "citizen-scripting", "rage::", "altv-client"]),
        ("Unity / IL2CPP", ["gameassembly.dll", "unityplayer.dll", "il2cpp_domain_get", "il2cpp_class_from_name"]),
        ("Другие игры (Apex/Fortnite/Rust/Tarkov)", ["r5apex.exe", "fortniteclient-win64-shipping", "rustclient.exe", "tslgame.exe", "escapefromtarkov", "overwatch.exe", "warface.exe"])
    ];

    public static string? DetectOtherGameProfile(string lowText, string lowPath)
    {
        string combined = string.IsNullOrEmpty(lowPath) ? lowText : lowPath + "\n" + lowText;
        if (string.IsNullOrEmpty(combined)) return null;
        foreach (var (label, tokens) in OtherGameSignatures)
        {
            foreach (string t in tokens)
            {
                if (combined.Contains(t, StringComparison.Ordinal))
                    return label;
            }
        }
        bool ue4 = combined.Contains("uworld", StringComparison.Ordinal)
            && (combined.Contains("gnames", StringComparison.Ordinal) || combined.Contains("gobjects", StringComparison.Ordinal) || combined.Contains("fnamepool", StringComparison.Ordinal));
        return ue4 ? "Unreal Engine (не MCBE)" : null;
    }

    public static McbeProfileResult Analyze(byte[] data, string lowText, string lowPath, bool isSigned, bool hasUwpAcl, bool isDll)
    {
        var engineHits = new List<string>();
        var packetHits = new List<string>();
        var ecsHits = new List<string>();
        var renderHits = new List<string>();
        var sigSamples = new List<string>();
        var ev = new List<string>();

        if (isSigned && !hasUwpAcl)
            return new McbeProfileResult();

        bool inMcbePath = lowPath.Contains("com.mojang", StringComparison.Ordinal)
            || lowPath.Contains("roamingstate", StringComparison.Ordinal)
            || lowPath.Contains("minecraft bedrock", StringComparison.Ordinal)
            || lowPath.Contains("minecraftuwp", StringComparison.Ordinal);

        if (!string.IsNullOrEmpty(lowText))
        {
            foreach (string t in CoreEngineTokens)
                if (lowText.Contains(t, StringComparison.Ordinal)) engineHits.Add(t);
            foreach (string t in ProtocolPacketTokens)
                if (lowText.Contains(t, StringComparison.Ordinal)) packetHits.Add(t);
            foreach (string t in EcsComponentTokens)
                if (lowText.Contains(t, StringComparison.Ordinal)) ecsHits.Add(t);
            foreach (string t in RenderHookTokens)
                if (lowText.Contains(t, StringComparison.Ordinal)) renderHits.Add(t);
        }

        int sigCount = 0;
        if (!isSigned && data.Length >= 512)
        {
            string ascii = !string.IsNullOrEmpty(lowText) && lowText.Length >= 1024
                ? lowText
                : ExtractCandidateSigText(data, Math.Min(data.Length, 2 * 1024 * 1024));
            if (!string.IsNullOrEmpty(ascii))
            {
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (Match m in IdaSigRegex.Matches(ascii))
                {
                    string pat = m.Value.Trim();
                    if (pat.Length is < 11 or > 110) continue;
                    if (!pat.StartsWith("48 ", StringComparison.OrdinalIgnoreCase)
                        && !pat.StartsWith("40 ", StringComparison.OrdinalIgnoreCase)
                        && !pat.StartsWith("4C ", StringComparison.OrdinalIgnoreCase)
                        && !pat.StartsWith("44 ", StringComparison.OrdinalIgnoreCase)
                        && !pat.StartsWith("55 ", StringComparison.OrdinalIgnoreCase)
                        && !pat.StartsWith("56 ", StringComparison.OrdinalIgnoreCase)
                        && !pat.StartsWith("57 ", StringComparison.OrdinalIgnoreCase)
                        && !pat.StartsWith("E8 ", StringComparison.OrdinalIgnoreCase)
                        && !pat.StartsWith("F3 ", StringComparison.OrdinalIgnoreCase)
                        && !pat.StartsWith("0F ", StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (seen.Add(pat))
                    {
                        sigCount++;
                        if (sigSamples.Count < 6) sigSamples.Add(pat.Length > 52 ? pat[..52] + "..." : pat);
                        if (sigCount >= 12) break;
                    }
                }
            }
        }

        int score = 0;
        bool hasDirectMcbeTarget = engineHits.Any(t => t is "minecraft.windows.exe" or "microsoft.minecraftuwp" or "microsoft.minecraftwindowsbeta" or "com.mojang" or "roamingstate" or "clientinstance" or "localplayer" or "levelrendererplayer" or "levelrenderercamera" or "gamerenderer" or "minecraftgame" or "minecraftuirendercontext" or "loopbackpacketsender" or "minecraftpackets")
            || packetHits.Count >= 1
            || ecsHits.Count >= 1;

        if (packetHits.Count > 0)
        {
            score += Math.Min(28 + packetHits.Count * 14, 70);
            ev.Add($"MCBE пакеты ({packetHits.Count}): {string.Join(", ", packetHits.Take(5))}");
        }

        if (ecsHits.Count > 0)
        {
            score += Math.Min(18 + ecsHits.Count * 14, 56);
            ev.Add($"MCBE ECS/EnTT ({ecsHits.Count}): {string.Join(", ", ecsHits.Take(5))}");
        }

        if (engineHits.Count >= 2 || hasDirectMcbeTarget)
        {
            score += Math.Min(18 + engineHits.Count * 8, 52);
            ev.Add($"MCBE движок: {string.Join(", ", engineHits.Take(5))}");
        }

        if (sigCount >= 3)
        {
            int sigScore = sigCount >= 6 ? 62 : 46;
            if (hasDirectMcbeTarget || hasUwpAcl || inMcbePath) sigScore = Math.Min(sigScore + 22, 84);
            score += sigScore;
            ev.Add($"IDA SigScan паттерны ({sigCount}): {string.Join(" | ", sigSamples.Take(2))}");
        }

        bool hasImGuiHook = renderHits.Any(t => t is "imgui_impl_dx11" or "imgui_impl_dx12" or "mh_createhook" or "mh_enablehook" or "safetyhook" or "polyhook" or "detourattach" or "kiero::init" or "libhat")
            && renderHits.Any(t => t is "mh_createhook" or "mh_enablehook" or "safetyhook" or "polyhook" or "detourattach" or "swapchain" or "idxgiswapchain" or "resizebuffers" or "d3d11.dll" or "d3d12.dll");
        if (hasImGuiHook && (isDll || hasDirectMcbeTarget || hasUwpAcl || sigCount >= 2))
        {
            score += hasDirectMcbeTarget || hasUwpAcl ? 52 : 34;
            ev.Add($"RenderDragon/DX11-DX12 ImGui хук: {string.Join(", ", renderHits.Take(5))}");
        }

        if (hasUwpAcl && (hasDirectMcbeTarget || sigCount >= 2 || hasImGuiHook))
        {
            score = Math.Max(score, 95);
            ev.Add("UWP ACL + признаки внутреннего модуля MCBE");
        }

        string? otherGame = !hasDirectMcbeTarget && !inMcbePath && !hasUwpAcl ? DetectOtherGameProfile(lowText, lowPath) : null;
        if (otherGame != null)
            return new McbeProfileResult { OtherGameProfile = otherGame };

        bool isMcbeTarget = hasDirectMcbeTarget
            || hasUwpAcl
            || inMcbePath
            || (sigCount >= 3 && (isDll || renderHits.Count >= 1));

        return new McbeProfileResult
        {
            IsMcbeTarget = isMcbeTarget,
            Score = Math.Clamp(score, 0, 100),
            SigPatternCount = sigCount,
            OtherGameProfile = otherGame,
            EngineHits = engineHits,
            PacketHits = packetHits,
            EcsHits = ecsHits,
            RenderHits = renderHits,
            SigSamples = sigSamples,
            Evidence = ev
        };
    }

    private static string ExtractCandidateSigText(byte[] data, int limit)
    {
        var sb = new StringBuilder(Math.Min(limit / 6, 130_000));
        int st = -1;
        bool hasQ = false;
        for (int i = 0; i < limit && sb.Length < 130_000; i++)
        {
            byte b = data[i];
            if ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'F') || (b >= 'a' && b <= 'f') || b == ' ' || b == '?')
            {
                if (st < 0) { st = i; hasQ = false; }
                if (b == '?') hasQ = true;
            }
            else
            {
                if (st >= 0 && hasQ && i - st is >= 11 and <= 160)
                {
                    for (int j = st; j < i; j++) sb.Append((char)data[j]);
                    sb.Append('\n');
                }
                st = -1;
            }
        }
        return sb.ToString();
    }
}
