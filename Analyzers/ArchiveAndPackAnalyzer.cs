using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.Analyzers;

public static class ArchiveAndPackAnalyzer
{
    public static List<Finding> AnalyzeArchive(string path, ScanOptions options, ScanStats stats)
    {
        var findings = new List<Finding>();
        if (CheatSignatures.IsOwnScannerPath(path)) return findings;
        FileInfo fi;
        try { fi = new FileInfo(path); if (!fi.Exists || fi.Length == 0 || fi.Length > options.MaxArchiveSizeBytes) return findings; }
        catch { return findings; }

        Interlocked.Increment(ref stats.ArchivesScanned);
        string ext = fi.Extension.ToLowerInvariant();
        if (ext is ".mcpack" or ".mcaddon" or ".mcworld" or ".mctemplate") Interlocked.Increment(ref stats.ResourcePacksChecked);

        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var zip = new ZipArchive(fs, ZipArchiveMode.Read);
            ScanZip(zip, path, 0, options, stats, findings);
        }
        catch (InvalidDataException)
        {
            if (options.SniffMagicBytes && BinaryAnalyzer.HasMzPeHeader(path))
                findings.AddRange(BinaryAnalyzer.AnalyzeFile(path, options, stats, true));
        }
        catch { }
        return findings;
    }

    private static void ScanZip(ZipArchive zip, string container, int depth, ScanOptions options, ScanStats stats, List<Finding> findings)
    {
        int tc = 0, entries = 0, encryptedBins = 0;
        var tb = new List<string>();
        var encNames = new List<string>();
        bool isMcPack = Path.GetExtension(container).ToLowerInvariant() is ".mcpack" or ".mcaddon" or ".mcworld" or ".mctemplate";
        var sw = Stopwatch.StartNew();

        int maxEntries = isMcPack ? 2500 : 1000;
        int maxMs = isMcPack ? 1500 : 900;
        foreach (var e in zip.Entries)
        {
            if (++entries > maxEntries || sw.ElapsedMilliseconds >= maxMs || e.Length == 0 || e.FullName.EndsWith('/')) continue;
            string name = e.Name, full = e.FullName.Replace('\\', '/'), ext = Path.GetExtension(name).ToLowerInvariant(), vp = $"{container} :: {full}";
            string lf = full.ToLowerInvariant();
            bool skipBuildStub = lf.Contains("/obj/", StringComparison.Ordinal) || lf.Contains("/ref/", StringComparison.Ordinal) || lf.Contains("/refint/", StringComparison.Ordinal);

            if (CheatSignatures.ExecutableExtensions.Contains(ext) && e.Length <= 25 * 1024 * 1024)
            {
                if (skipBuildStub) continue;
                byte[]? b = ReadBytes(e, out bool isEncrypted);
                if (isEncrypted) { encryptedBins++; if (encNames.Count < 8) encNames.Add(full); }
                else if (b != null && b.Length >= 128) findings.AddRange(BinaryAnalyzer.AnalyzeBytes(b, vp, e.Length, e.LastWriteTime, options, stats));
            }
            else if (depth < options.MaxArchiveDepth && CheatSignatures.ZipLikeExtensions.Contains(ext) && e.Length <= 25 * 1024 * 1024)
            {
                byte[]? b = ReadBytes(e, out bool isEncrypted);
                if (isEncrypted && isMcPack) { encryptedBins++; if (encNames.Count < 8) encNames.Add(full); }
                else if (b != null) try { using var ms = new MemoryStream(b, false); using var nz = new ZipArchive(ms, ZipArchiveMode.Read); ScanZip(nz, vp, depth + 1, options, stats, findings); } catch { }
            }
            else if (options.ScanXRayTextures && ext == ".png" && CheatSignatures.XRayTargetBlockTextures.Contains(name) && lf.Contains("textures/blocks/", StringComparison.Ordinal) && e.Length <= 512 * 1024)
            { byte[]? p = ReadBytes(e, out _); if (p != null && IsPngTransparent(p, out double r)) { tc++; tb.Add($"{(lf.Contains("subpacks/", StringComparison.Ordinal) ? "[subpack] " : "")}{name} ({r:P0})"); } }
            else if (name.Equals("blocks.json", StringComparison.OrdinalIgnoreCase) && e.Length <= 512 * 1024)
            { string? bt = ReadText(e); if (!string.IsNullOrEmpty(bt)) CheckBlocksJsonXRay(bt, vp, findings); }
            else if (name.Equals("terrain_texture.json", StringComparison.OrdinalIgnoreCase) && e.Length <= 1024 * 1024)
            { string? tt = ReadText(e); if (!string.IsNullOrEmpty(tt)) CheckTerrainTextureXRay(tt, vp, findings); }
            else if (ext == ".material" && e.Length <= 512 * 1024)
            { string? mt = ReadText(e); if (!string.IsNullOrEmpty(mt)) CheckMaterialWallhack(mt, vp, findings); }
            else if (ext == ".json" && lf.Contains("cameras/presets/", StringComparison.Ordinal) && e.Length <= 256 * 1024)
            { string? ct = ReadText(e); if (!string.IsNullOrEmpty(ct)) CheckCameraPresetCheat(ct, vp, findings); }
            else if (ext == ".json" && lf.Contains("entities/", StringComparison.Ordinal) && e.Length <= 512 * 1024)
            { string? t = ReadText(e); if (!string.IsNullOrEmpty(t)) CheckEntityHitbox(t, vp, lf.EndsWith("player.json", StringComparison.Ordinal), findings); }
            else if (ext == ".js" && lf.Contains("scripts/", StringComparison.Ordinal) && e.Length <= 512 * 1024)
            { string? js = ReadText(e); if (!string.IsNullOrEmpty(js)) CheckPackScriptCheat(js, vp, findings); }
            else if (options.SniffMagicBytes && !skipBuildStub && e.Length is >= 4096 and <= 20 * 1024 * 1024 && ext is not (".png" or ".jpg" or ".jpeg" or ".gif" or ".bmp" or ".json" or ".txt" or ".md" or ".xml" or ".ogg" or ".wav" or ".mp3" or ".ttf" or ".otf" or ".pdb" or ".so" or ".winmd" or ".class"))
            {
                if (HasMzHeaderInZipEntry(e))
                {
                    byte[]? b = ReadBytes(e, out _);
                    if (b != null && b.Length >= 128)
                        findings.AddRange(BinaryAnalyzer.AnalyzeBytes(b, vp, e.Length, e.LastWriteTime, options, stats, disguised: true));
                }
            }
        }

        if (encryptedBins > 0 && CheatSignatures.IsHighRiskUserLocation(container))
        {
            findings.Add(new Finding
            {
                Severity = Severity.Medium,
                Category = FindingCategory.ArchiveOrPack,
                Score = Math.Min(45 + encryptedBins * 8, 72),
                Title = $"Шифр. архив: {Path.GetFileName(container)}",
                Description = $"Запароленный архив содержит EXE/DLL ({encryptedBins})",
                TargetPath = container,
                Evidence = encNames
            });
        }

        if (tc >= 2)
            findings.Add(new Finding
            {
                Severity = tc >= 3 ? Severity.Critical : Severity.High,
                Category = FindingCategory.XRayOrResourcePack,
                Score = Math.Min(60 + tc * 10, 96),
                Title = $"X-Ray: {Path.GetFileName(container)}",
                Description = $"Прозрачных блоков MCBE: {tc}",
                TargetPath = container,
                Evidence = tb.Take(10).ToList(),
                IsMcbeSpecific = true,
                MatchKind = "MCBE"
            });
    }

    public static List<Finding> AnalyzeUnpackedPackDirectory(string dir, ScanOptions options, ScanStats stats)
    {
        var findings = new List<Finding>();
        Interlocked.Increment(ref stats.ResourcePacksChecked);
        string entDir = Path.Combine(dir, "entities");
        if (Directory.Exists(entDir))
        {
            try
            {
                foreach (string ej in Directory.EnumerateFiles(entDir, "*.json", SearchOption.AllDirectories).Take(120))
                {
                    var fi = new FileInfo(ej);
                    if (fi.Length is > 0 and <= 512 * 1024)
                        CheckEntityHitbox(File.ReadAllText(ej), ej, fi.Name.Equals("player.json", StringComparison.OrdinalIgnoreCase), findings);
                }
            }
            catch { }
        }
        if (options.ScanXRayTextures)
        {
            var texDirs = new List<string>();
            string rootTex = Path.Combine(dir, "textures", "blocks");
            if (Directory.Exists(rootTex)) texDirs.Add(rootTex);
            string spRoot = Path.Combine(dir, "subpacks");
            if (Directory.Exists(spRoot))
            {
                try
                {
                    foreach (string sp in Directory.EnumerateDirectories(spRoot).Take(16))
                    {
                        string st = Path.Combine(sp, "textures", "blocks");
                        if (Directory.Exists(st)) texDirs.Add(st);
                    }
                }
                catch { }
            }
            int c = 0; var ns = new List<string>();
            foreach (string td in texDirs)
            {
                bool isSub = td.Contains(@"\subpacks\", StringComparison.OrdinalIgnoreCase);
                try { foreach (string pf in Directory.EnumerateFiles(td, "*.png")) { string n = Path.GetFileName(pf); if (!CheatSignatures.XRayTargetBlockTextures.Contains(n)) continue; var fi = new FileInfo(pf); if (fi.Length is > 0 and <= 512 * 1024 && IsPngTransparent(File.ReadAllBytes(pf), out double r)) { c++; ns.Add($"{(isSub ? "[subpack] " : "")}{n} ({r:P0})"); } } } catch { }
            }
            if (c >= 2) findings.Add(new Finding { Severity = c >= 3 ? Severity.Critical : Severity.High, Category = FindingCategory.XRayOrResourcePack, Score = Math.Min(62 + c * 10, 98), Title = $"X-Ray: {Path.GetFileName(dir)}", Description = $"Прозрачных блоков MCBE: {c}", TargetPath = dir, Evidence = ns.Take(10).ToList(), IsMcbeSpecific = true, MatchKind = "MCBE" });
        }
        string blocksJson = Path.Combine(dir, "blocks.json");
        if (File.Exists(blocksJson)) try { CheckBlocksJsonXRay(File.ReadAllText(blocksJson), blocksJson, findings); } catch { }
        string terrainJson = Path.Combine(dir, "textures", "terrain_texture.json");
        if (File.Exists(terrainJson)) try { CheckTerrainTextureXRay(File.ReadAllText(terrainJson), terrainJson, findings); } catch { }
        string matDir = Path.Combine(dir, "materials");
        if (Directory.Exists(matDir)) try { foreach (string mf in Directory.EnumerateFiles(matDir, "*.material", SearchOption.AllDirectories).Take(40)) CheckMaterialWallhack(File.ReadAllText(mf), mf, findings); } catch { }
        string camDir = Path.Combine(dir, "cameras", "presets");
        if (Directory.Exists(camDir)) try { foreach (string cf in Directory.EnumerateFiles(camDir, "*.json", SearchOption.AllDirectories).Take(40)) CheckCameraPresetCheat(File.ReadAllText(cf), cf, findings); } catch { }
        string scrDir = Path.Combine(dir, "scripts");
        if (Directory.Exists(scrDir)) try { foreach (string sf in Directory.EnumerateFiles(scrDir, "*.js", SearchOption.AllDirectories).Take(60)) CheckPackScriptCheat(File.ReadAllText(sf), sf, findings); } catch { }
        return findings;
    }

    private static void CheckBlocksJsonXRay(string json, string path, List<Finding> findings)
    {
        string low = json.ToLowerInvariant();
        string[] targets = ["stone", "deepslate", "dirt", "netherrack", "cobblestone", "sand", "gravel", "granite", "diorite", "andesite"];
        var hits = new List<string>();
        foreach (string blk in targets)
        {
            var m = Regex.Match(low, $"\"{blk}\"\\s*:\\s*\\{{[\\s\\S]{{0,320}}?\"textures\"\\s*:\\s*(\"(?<v>[^\"]+)\"|\\{{(?<v>[^}}]{{1,200}})\\}}|\\[(?<v>[^\\]]{{1,200}})\\])");
            if (!m.Success) continue;
            string tex = m.Groups["v"].Value;
            if (tex.Contains("transparent", StringComparison.Ordinal) || tex.Contains("\"air\"", StringComparison.Ordinal) || tex is "air" or "empty" or "barrier" or "glass" or "structure_void" || tex.Contains("structure_void", StringComparison.Ordinal))
                hits.Add($"{blk} -> {tex.Trim()}");
        }
        if (hits.Count >= 2)
            findings.Add(new Finding
            {
                Severity = Severity.Critical,
                Category = FindingCategory.XRayOrResourcePack,
                Score = Math.Min(74 + hits.Count * 6, 96),
                Title = "X-Ray (blocks.json)",
                Description = "Подмена текстур базовых блоков на прозрачные/air",
                TargetPath = path,
                Evidence = hits.Take(10).ToList(),
                IsMcbeSpecific = true,
                MatchKind = "MCBE"
            });
    }

    private static void CheckTerrainTextureXRay(string json, string path, List<Finding> findings)
    {
        string low = json.ToLowerInvariant();
        string[] targets = ["stone", "deepslate", "dirt", "netherrack", "cobblestone", "sand", "gravel"];
        var hits = new List<string>();
        foreach (string blk in targets)
        {
            var m = Regex.Match(low, $"\"{blk}\"\\s*:\\s*\\{{[\\s\\S]{{0,320}}?\"textures\"\\s*:\\s*(\"(?<v>[^\"]+)\"|\\[(?<v>[^\\]]{{1,200}})\\])");
            if (!m.Success) continue;
            string tex = m.Groups["v"].Value;
            if (tex.Contains("transparent", StringComparison.Ordinal) || tex.Contains("empty", StringComparison.Ordinal) || tex.Contains("air", StringComparison.Ordinal) || tex.Contains("/glass", StringComparison.Ordinal))
                hits.Add($"{blk} -> {tex.Trim()}");
        }
        if (hits.Count >= 2)
            findings.Add(new Finding
            {
                Severity = Severity.Critical,
                Category = FindingCategory.XRayOrResourcePack,
                Score = Math.Min(74 + hits.Count * 6, 96),
                Title = "X-Ray (terrain_texture.json)",
                Description = "Подмена UV-текстур камня/породы на прозрачные",
                TargetPath = path,
                Evidence = hits.Take(10).ToList(),
                IsMcbeSpecific = true,
                MatchKind = "MCBE"
            });
    }

    private static void CheckMaterialWallhack(string text, string path, List<Finding> findings)
    {
        string low = text.ToLowerInvariant();
        bool entityOrTerrain = low.Contains("entity", StringComparison.Ordinal) || low.Contains("terrain", StringComparison.Ordinal) || low.Contains("player", StringComparison.Ordinal);
        bool depthBypass = low.Contains("disabledepthtest", StringComparison.Ordinal) || low.Contains("\"depthfunc\"\\s*:\\s*\"always\"") || (low.Contains("depthfunc", StringComparison.Ordinal) && low.Contains("\"always\"", StringComparison.Ordinal));
        if (!entityOrTerrain || !depthBypass) return;
        findings.Add(new Finding
        {
            Severity = Severity.Critical,
            Category = FindingCategory.XRayOrResourcePack,
            Score = 88,
            Title = $"Материал Wallhack/X-Ray ({Path.GetFileName(path)})",
            Description = "Отключён тест глубины (DisableDepthTest / depthFunc: Always) в материале MCBE",
            TargetPath = path,
            Evidence = ["Отключение буфера глубины позволяет видеть игроков/руды сквозь стены"],
            IsMcbeSpecific = true,
            MatchKind = "MCBE"
        });
    }

    private static void CheckCameraPresetCheat(string json, string path, List<Finding> findings)
    {
        string low = json.ToLowerInvariant();
        if (!low.Contains("minecraft:camera_preset", StringComparison.Ordinal)) return;
        bool freeCam = low.Contains("minecraft:free", StringComparison.Ordinal)
            || low.Contains("free_camera", StringComparison.Ordinal)
            || (low.Contains("pos_x", StringComparison.Ordinal) && low.Contains("pos_y", StringComparison.Ordinal) && low.Contains("pos_z", StringComparison.Ordinal));
        if (!freeCam) return;
        findings.Add(new Finding
        {
            Severity = Severity.High,
            Category = FindingCategory.XRayOrResourcePack,
            Score = 78,
            Title = $"Пак камеры / Freecam ({Path.GetFileName(path)})",
            Description = "Кастомный пресет свободной камеры в ресурспаке/аддоне MCBE",
            TargetPath = path,
            Evidence = ["minecraft:camera_preset / свободная камера (Freecam)"],
            IsMcbeSpecific = true,
            MatchKind = "MCBE"
        });
    }

    private static void CheckPackScriptCheat(string js, string path, List<Finding> findings)
    {
        string low = js.ToLowerInvariant();
        if (!low.Contains("@minecraft/server", StringComparison.Ordinal)) return;
        var ev = new List<string>();
        if (low.Contains("setcamera(", StringComparison.Ordinal) && low.Contains("minecraft:free", StringComparison.Ordinal))
            ev.Add("camera.setCamera('minecraft:free') — свободная камера");
        if (low.Contains("applyimpulse(", StringComparison.Ordinal) && low.Contains("runinterval(", StringComparison.Ordinal))
            ev.Add("runInterval + applyImpulse — модификация движения/полёта");
        if (ev.Count == 0) return;
        findings.Add(new Finding
        {
            Severity = Severity.High,
            Category = FindingCategory.ScriptOrConfig,
            Score = 76,
            Title = $"Скрипт-пак MCBE ({Path.GetFileName(path)})",
            Description = "Скрипт @minecraft/server с управлением свободной камерой/движением",
            TargetPath = path,
            Evidence = ev,
            IsMcbeSpecific = true,
            MatchKind = "MCBE"
        });
    }

    private static void CheckEntityHitbox(string json, string path, bool isPlayer, List<Finding> findings)
    {
        string low = json.ToLowerInvariant();
        if (!low.Contains("collision_box", StringComparison.Ordinal)) return;
        if (!isPlayer)
        {
            if (!low.Contains("minecraft:player", StringComparison.Ordinal) && !low.Contains("minecraft:zombie", StringComparison.Ordinal)
                && !low.Contains("minecraft:skeleton", StringComparison.Ordinal) && !low.Contains("minecraft:creeper", StringComparison.Ordinal))
                return;
        }
        int cbIdx = low.IndexOf("collision_box", StringComparison.Ordinal);
        string slice = low.Substring(cbIdx, Math.Min(220, low.Length - cbIdx));
        var mw = Regex.Match(slice, "\"width\"\\s*:\\s*([0-9]+\\.?[0-9]*)");
        var mh = Regex.Match(slice, "\"height\"\\s*:\\s*([0-9]+\\.?[0-9]*)");
        var ev = new List<string>();
        bool abnormal = false;
        if (mw.Success && double.TryParse(mw.Groups[1].Value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double w))
        {
            if (isPlayer || low.Contains("minecraft:player", StringComparison.Ordinal)) { if (w > 0.78 || w < 0.45) { abnormal = true; ev.Add($"collision_box width={w}"); } }
            else if (w > 2.2) { abnormal = true; ev.Add($"entity collision_box width={w}"); }
        }
        if (mh.Success && double.TryParse(mh.Groups[1].Value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double h))
        {
            if (isPlayer || low.Contains("minecraft:player", StringComparison.Ordinal)) { if (h > 2.05 || h < 1.5) { abnormal = true; ev.Add($"collision_box height={h}"); } }
            else if (h > 4.0) { abnormal = true; ev.Add($"entity collision_box height={h}"); }
        }
        if (abnormal)
            findings.Add(new Finding { Severity = Severity.Critical, Category = FindingCategory.XRayOrResourcePack, Score = 90, Title = $"Hitbox ({Path.GetFileName(path)})", Description = "Изменён collision_box сущности MCBE", TargetPath = path, Evidence = ev, IsMcbeSpecific = true, MatchKind = "MCBE" });
    }

    public static List<Finding> CheckOptionsTxt(string path)
    {
        var f = new List<Finding>();
        if (!File.Exists(path)) return f;
        try { foreach (string l in File.ReadLines(path)) if (l.StartsWith("gfx_gamma:", StringComparison.OrdinalIgnoreCase) && double.TryParse(l[10..].Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double g) && g > 1.5) f.Add(new Finding { Severity = g >= 5.0 ? Severity.High : Severity.Medium, Category = FindingCategory.ScriptOrConfig, Score = g >= 5.0 ? 60 : 38, Title = $"options.txt ({g:F1})", Description = "Fullbright гамма MCBE", TargetPath = path, Evidence = [l.Trim()], IsMcbeSpecific = true, MatchKind = "MCBE" }); } catch { }
        return f;
    }

    private static bool HasMzHeaderInZipEntry(ZipArchiveEntry e)
    {
        try
        {
            using var s = e.Open();
            byte[] h = new byte[64];
            int r = s.Read(h, 0, h.Length);
            if (r < 64 || h[0] != 'M' || h[1] != 'Z') return false;
            int pe = BinaryPrimitives.ReadInt32LittleEndian(h.AsSpan(0x3C, 4));
            return pe >= 64 && pe < e.Length - 4;
        }
        catch { return false; }
    }

    private static bool IsPngTransparent(byte[] png, out double ratio)
    {
        ratio = 0;
        try
        {
            if (png.Length < 45 || png[0] != 0x89 || png[1] != 0x50 || png[2] != 0x4E || png[3] != 0x47) return false;
            int p = 8, w = 0, h = 0; byte bd = 0, ct = 0; byte[]? trns = null; using var idat = new MemoryStream();
            while (p + 12 <= png.Length)
            {
                uint l = BinaryPrimitives.ReadUInt32BigEndian(png.AsSpan(p, 4)); string t = Encoding.ASCII.GetString(png, p + 4, 4); p += 8;
                if (l > (uint)(png.Length - p - 4)) break;
                if (t == "IHDR" && l >= 13) { w = BinaryPrimitives.ReadInt32BigEndian(png.AsSpan(p, 4)); h = BinaryPrimitives.ReadInt32BigEndian(png.AsSpan(p + 4, 4)); bd = png[p + 8]; ct = png[p + 9]; }
                else if (t == "tRNS") trns = png.AsSpan(p, (int)l).ToArray();
                else if (t == "IDAT") idat.Write(png, p, (int)l);
                else if (t == "IEND") break;
                p += (int)l + 4;
            }
            if (w <= 0 || h <= 0 || w > 256 || h > 256 || bd != 8 || idat.Length == 0) return false;
            int bpp = ct switch { 6 => 4, 4 => 2, 3 when trns != null => 1, _ => 0 }; if (bpp == 0) return false;
            idat.Position = 0; using var z = new ZLibStream(idat, CompressionMode.Decompress);
            int rb = w * bpp, exp = (rb + 1) * h; byte[] raw = new byte[exp]; int tr = 0;
            while (tr < exp) { int r = z.Read(raw, tr, exp - tr); if (r == 0) break; tr += r; } if (tr < exp) return false;
            byte[] prev = new byte[rb], cur = new byte[rb]; long tp = 0;
            for (int y = 0; y < h; y++)
            {
                int src = y * (rb + 1); byte fl = raw[src]; Array.Copy(raw, src + 1, cur, 0, rb);
                for (int x = 0; x < rb; x++) { byte a = x >= bpp ? cur[x - bpp] : (byte)0, b = prev[x], c = x >= bpp ? prev[x - bpp] : (byte)0; cur[x] = fl switch { 1 => (byte)(cur[x] + a), 2 => (byte)(cur[x] + b), 3 => (byte)(cur[x] + ((a + b) >> 1)), 4 => (byte)(cur[x] + Paeth(a, b, c)), _ => cur[x] }; }
                if (ct == 6) { for (int x = 3; x < rb; x += 4) if (cur[x] < 128) tp++; }
                else if (ct == 4) { for (int x = 1; x < rb; x += 2) if (cur[x] < 128) tp++; }
                else if (ct == 3 && trns != null) { for (int x = 0; x < rb; x++) if ((cur[x] < trns.Length ? trns[cur[x]] : (byte)255) < 128) tp++; }
                Buffer.BlockCopy(cur, 0, prev, 0, rb);
            }
            ratio = (double)tp / ((long)w * h); return ratio >= 0.55;
        }
        catch { return false; }
    }

    private static byte Paeth(int a, int b, int c) { int p = a + b - c, pa = Math.Abs(p - a), pb = Math.Abs(p - b), pc = Math.Abs(p - c); return (byte)(pa <= pb && pa <= pc ? a : (pb <= pc ? b : c)); }

    private static byte[]? ReadBytes(ZipArchiveEntry e, out bool encrypted)
    {
        encrypted = false;
        try { using var s = e.Open(); using var ms = new MemoryStream((int)Math.Min(e.Length, 25 * 1024 * 1024)); s.CopyTo(ms); return ms.ToArray(); }
        catch (InvalidDataException) { encrypted = true; return null; }
        catch (NotSupportedException) { encrypted = true; return null; }
        catch { return null; }
    }

    private static string? ReadText(ZipArchiveEntry e) { try { using var s = e.Open(); using var sr = new StreamReader(s, Encoding.UTF8, true); return sr.ReadToEnd(); } catch { return null; } }
}
