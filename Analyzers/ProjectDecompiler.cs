using System.Buffers.Binary;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text;

namespace BedrockCheatScanner.Analyzers;

public static class ProjectDecompiler
{
    public static string BuildWhyCheatBlock(
        List<LogicFinding> logic,
        McbeProfileResult? mcbe,
        bool hasUwpAcl,
        bool sigTampered,
        bool isDisguised,
        bool isEncrypted,
        string? homoglyph)
    {
        var reasons = new List<string>();
        int idx = 1;

        if (mcbe != null && mcbe.IsMcbeTarget)
        {
            var parts = new List<string>();
            if (mcbe.PacketHits.Count > 0) parts.Add($"сетевые пакеты MCBE ({string.Join(", ", mcbe.PacketHits.Take(3))})");
            if (mcbe.EcsHits.Count > 0) parts.Add($"компоненты EnTT ECS ({string.Join(", ", mcbe.EcsHits.Take(3))})");
            if (mcbe.EngineHits.Count > 0) parts.Add($"структуры движка ({string.Join(", ", mcbe.EngineHits.Take(4))})");
            if (mcbe.SigPatternCount >= 3) parts.Add($"{mcbe.SigPatternCount} IDA SigScan паттернов памяти");
            if (mcbe.RenderHits.Any(r => r.Contains("imgui", StringComparison.OrdinalIgnoreCase))) parts.Add("RenderDragon/DirectX ImGui хук");
            if (parts.Count > 0)
                reasons.Add($"{idx++}. Прямая привязка к Minecraft Bedrock: внутри найдены {string.Join("; ", parts)}.");
        }

        if (hasUwpAcl)
            reasons.Add($"{idx++}. Права UWP ACL (S-1-15-2-1 / ALL APPLICATION PACKAGES): их выдают DLL вручную или инжектором, чтобы UWP-процесс Minecraft.Windows.exe смог загрузить её в свою память.");

        foreach (var lf in logic.OrderByDescending(x => x.Score).Take(6))
        {
            string why = !string.IsNullOrWhiteSpace(lf.WhyCheat) ? lf.WhyCheat : lf.Detail;
            reasons.Add($"{idx++}. [{lf.Category} @ {lf.Location}] {why}");
        }

        if (sigTampered)
            reasons.Add($"{idx++}. Поддельная/клонированная цифровая подпись (SigThief): сертификат скопирован с чужой программы для обхода проверок, но хеш файла не совпадает.");

        if (isDisguised)
            reasons.Add($"{idx++}. Подмена формата: файл замаскирован под неисполняемое расширение, но внутри находится настоящий исполняемый заголовок MZ/PE.");

        if (!string.IsNullOrEmpty(homoglyph))
            reasons.Add($"{idx++}. Маскировка имени: {homoglyph} (используется, чтобы спрятать файл от поиска по имени).");

        if (isEncrypted && reasons.Count == 0)
            reasons.Add($"{idx++}. Файл зашифрован/упакован протектором — исходный код скрыт от статического чтения. Оценка построена по внешним признакам структуры PE и окружения.");

        return string.Join(Environment.NewLine, reasons);
    }

    public static string BuildDecompiledProject(
        string filePath,
        byte[] data,
        bool isDotNet,
        List<(string Name, byte[] Bytes)>? bundleAsms,
        List<LogicFinding> logic,
        McbeProfileResult? mcbe,
        string pdb)
    {
        var sb = new StringBuilder(4096);
        var detectedLocs = logic.Select(l => l.Location).ToList();

        if (bundleAsms != null && bundleAsms.Count > 0)
        {
            sb.AppendLine($"[Распакован .NET Single-File бандл: {bundleAsms.Count} пользовательск. сборок]");
            foreach (var (asmName, asmBytes) in bundleAsms)
            {
                sb.AppendLine();
                sb.AppendLine($"Сборка: {asmName} ({asmBytes.Length / 1024} КБ)");
                AppendDotNetTree(sb, asmBytes, asmName, detectedLocs);
            }
        }
        else if (isDotNet && data.Length >= 256)
        {
            sb.AppendLine($"Сборка: {Path.GetFileName(filePath)} ({data.Length / 1024} КБ, .NET IL)");
            AppendDotNetTree(sb, data, "", detectedLocs);
        }
        else if (data.Length >= 256 && data[0] == 'M' && data[1] == 'Z')
        {
            sb.AppendLine($"Модуль: {Path.GetFileName(filePath)} (Native PE)");
            if (!string.IsNullOrWhiteSpace(pdb))
                sb.AppendLine($"PDB-путь исходников: {pdb}");
            AppendNativeMap(sb, data, logic, mcbe);
        }

        var withCode = logic.Where(l => !string.IsNullOrWhiteSpace(l.CodeSnippet)).Take(6).ToList();
        if (withCode.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("ТОЧКИ ДЕТЕКТА В КОДЕ (ВОССТАНОВЛЕННАЯ ЛОГИКА)");
            foreach (var lf in withCode)
            {
                sb.AppendLine();
                sb.AppendLine($"--- [{lf.Category}] @ {lf.Location} (риск {lf.Score}/100) ---");
                sb.AppendLine(lf.CodeSnippet);
            }
        }

        return sb.ToString().TrimEnd();
    }

    private static void AppendDotNetTree(StringBuilder sb, byte[] asmBytes, string asmPrefix, List<string> detectedLocs)
    {
        try
        {
            using var ms = new MemoryStream(asmBytes, false);
            using var pe = new PEReader(ms);
            if (!pe.HasMetadata) return;
            var md = pe.GetMetadataReader();

            var pinvokes = new List<string>();
            var types = new List<(string FullName, List<string> Methods, bool Hit)>();

            foreach (var th in md.TypeDefinitions)
            {
                var td = md.GetTypeDefinition(th);
                string tn = md.GetString(td.Name);
                if (string.IsNullOrEmpty(tn) || tn.StartsWith('<') || tn.StartsWith("__", StringComparison.Ordinal)) continue;
                string ns = md.GetString(td.Namespace);
                if (ns.StartsWith("System", StringComparison.Ordinal) || ns.StartsWith("Microsoft", StringComparison.Ordinal)) continue;
                string full = string.IsNullOrEmpty(ns) ? tn : $"{ns}.{tn}";

                var methods = new List<string>();
                bool typeHit = false;
                foreach (var mh in td.GetMethods())
                {
                    var mDef = md.GetMethodDefinition(mh);
                    string mn = md.GetString(mDef.Name);
                    if (string.IsNullOrEmpty(mn) || mn is ".ctor" or ".cctor" || mn.StartsWith("get_") || mn.StartsWith("set_") || mn.StartsWith('<')) continue;
                    var imp = mDef.GetImport();
                    if (!imp.Name.IsNil)
                    {
                        string impFn = md.GetString(imp.Name);
                        string dllName = "";
                        try { dllName = md.GetString(md.GetModuleReference(imp.Module).Name); } catch { }
                        if (pinvokes.Count < 20) pinvokes.Add($"[DllImport(\"{dllName}\")] {impFn}()");
                    }
                    string mKey = $"{full}.{mn}";
                    bool mHit = detectedLocs.Any(d => d.Contains(mKey, StringComparison.OrdinalIgnoreCase));
                    if (mHit) typeHit = true;
                    methods.Add(mHit ? $"{mn}()  <-- [ДЕТЕКТ]" : $"{mn}()");
                }
                if (methods.Count > 0 || typeHit)
                    types.Add((full, methods, typeHit));
            }

            foreach (var t in types.OrderByDescending(x => x.Hit).Take(14))
            {
                sb.AppendLine($"  {(t.Hit ? "[!]" : "   ")} class {t.FullName}");
                foreach (string m in t.Methods.OrderByDescending(x => x.Contains("[ДЕТЕКТ]")).Take(8))
                    sb.AppendLine($"        |- {m}");
                if (t.Methods.Count > 8)
                    sb.AppendLine($"        |- ... (+{t.Methods.Count - 8} методов)");
            }

            if (pinvokes.Count > 0)
            {
                sb.AppendLine("  Импортируемые Win32 API (P/Invoke):");
                foreach (string pi in pinvokes.Distinct(StringComparer.OrdinalIgnoreCase).Take(14))
                    sb.AppendLine($"    • {pi}");
            }
        }
        catch { }
    }

    private static void AppendNativeMap(StringBuilder sb, byte[] data, List<LogicFinding> logic, McbeProfileResult? mcbe)
    {
        try
        {
            using var ms = new MemoryStream(data, false);
            using var pe = new PEReader(ms);
            if (pe.PEHeaders.PEHeader == null) return;
            var hdr = pe.PEHeaders;

            sb.AppendLine("  Секции PE:");
            foreach (var s in hdr.SectionHeaders.Take(12))
            {
                string sn = (s.Name ?? "").Trim('\0', ' ');
                string fl = ((s.SectionCharacteristics & SectionCharacteristics.MemRead) != 0 ? "R" : "-")
                    + ((s.SectionCharacteristics & SectionCharacteristics.MemWrite) != 0 ? "W" : "-")
                    + ((s.SectionCharacteristics & SectionCharacteristics.MemExecute) != 0 ? "X" : "-");
                string rwxTag = fl == "RWX" ? "  <-- [ОПАСНО: RWX]" : "";
                sb.AppendLine($"    |- {sn,-10} VA=0x{s.VirtualAddress,-8:X} Size={s.SizeOfRawData / 1024,5} КБ  [{fl}]{rwxTag}");
            }

            var impList = new List<string>();
            var impDir = hdr.PEHeader.ImportTableDirectory;
            if (impDir.Size > 0 && impDir.RelativeVirtualAddress > 0)
            {
                bool x64 = hdr.PEHeader.Magic == PEMagic.PE32Plus;
                int step = x64 ? 8 : 4;
                int d = RvaOff(hdr, impDir.RelativeVirtualAddress);
                int c = 0;
                while (d >= 0 && d + 20 <= data.Length && c++ < 96)
                {
                    uint oft = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(d, 4));
                    uint nr = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(d + 12, 4));
                    uint ft = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(d + 16, 4));
                    if (oft == 0 && nr == 0 && ft == 0) break;
                    int no = RvaOff(hdr, (int)nr);
                    string dll = no >= 0 ? (AsciiZ(data, no, 64) ?? "") : "";
                    int lp = RvaOff(hdr, (int)(oft != 0 ? oft : ft));
                    int fc = 0;
                    while (lp >= 0 && lp + step <= data.Length && fc++ < 512)
                    {
                        ulong th = x64 ? BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(lp, 8)) : BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(lp, 4));
                        if (th == 0) break;
                        if ((x64 ? (th & 0x8000000000000000UL) : (th & 0x80000000UL)) == 0)
                        {
                            int hn = RvaOff(hdr, (int)(th & 0x7FFFFFFFUL));
                            if (hn >= 0 && hn + 3 < data.Length)
                            {
                                string? fn = AsciiZ(data, hn + 2, 128);
                                if (!string.IsNullOrEmpty(fn) && IsKeyNativeApi(fn))
                                    impList.Add($"{dll}!{fn}");
                            }
                        }
                        lp += step;
                    }
                    d += 20;
                }
            }

            if (impList.Count > 0)
            {
                sb.AppendLine("  Ключевые импорты (IAT):");
                foreach (string api in impList.Distinct(StringComparer.OrdinalIgnoreCase).Take(18))
                    sb.AppendLine($"    • {api}");
            }

            if (mcbe != null && mcbe.SigSamples.Count > 0)
            {
                sb.AppendLine($"  IDA SigScan паттерны ({mcbe.SigPatternCount}):");
                foreach (string sig in mcbe.SigSamples.Take(5))
                    sb.AppendLine($"    • {sig}");
            }
        }
        catch { }
    }

    private static bool IsKeyNativeApi(string fn) => fn is
        "OpenProcess" or "VirtualAllocEx" or "NtAllocateVirtualMemory" or "WriteProcessMemory"
        or "NtWriteVirtualMemory" or "ReadProcessMemory" or "NtReadVirtualMemory"
        or "CreateRemoteThread" or "CreateRemoteThreadEx" or "NtCreateThreadEx" or "QueueUserAPC"
        or "VirtualProtect" or "VirtualProtectEx" or "NtUnmapViewOfSection" or "SetThreadContext"
        or "ResumeThread" or "SetWindowDisplayAffinity" or "SendInput" or "mouse_event"
        or "GetAsyncKeyState" or "SetWindowsHookExW" or "SetWindowsHookExA" or "GetRawInputData"
        or "ClipCursor" or "SetNamedSecurityInfoW" or "SetEntriesInAclW" or "ConvertStringSidToSidW"
        or "LoadLibraryW" or "LoadLibraryA" or "GetProcAddress" or "D3D11CreateDeviceAndSwapChain";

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
}
