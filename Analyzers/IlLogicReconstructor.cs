using System.Buffers.Binary;
using System.Diagnostics;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;

namespace BedrockCheatScanner.Analyzers;

public sealed record LogicFinding(
    string Category,
    int Score,
    string Detail,
    string Location,
    string WhyCheat = "",
    string CodeSnippet = "");

public static class IlLogicReconstructor
{
    private sealed class MethodFacts
    {
        public MethodDefinitionHandle Handle;
        public string FullName = "";
        public bool HasLoop, HasXor, HasFloatOps;
        public List<string> Calls = new();
        public List<string> LoopCalls = new();
        public List<MethodDefinitionHandle> InternalCallees = new();
        public List<int> IntConsts = new();
        public List<string> Strings = new();
    }

    public static List<LogicFinding> Analyze(byte[] data, bool isSigned, bool isHighRisk)
    {
        var results = new List<LogicFinding>();
        if (isSigned || data.Length < 256) return results;

        try
        {
            using var ms = new MemoryStream(data, false);
            using var pe = new PEReader(ms);
            if (!pe.HasMetadata) return results;

            var md = pe.GetMetadataReader();
            var ownerMap = BuildMethodOwnerMap(md);
            var factsMap = new Dictionary<MethodDefinitionHandle, MethodFacts>();
            var factsList = new List<MethodFacts>();

            var sw = Stopwatch.StartNew();
            int methodCount = 0;
            foreach (var mh in md.MethodDefinitions)
            {
                if (++methodCount > (isHighRisk ? 4000 : 1600) || sw.ElapsedMilliseconds >= 300) break;
                var mDef = md.GetMethodDefinition(mh);
                if (mDef.RelativeVirtualAddress == 0) continue;

                MethodBodyBlock body;
                try { body = pe.GetMethodBody(mDef.RelativeVirtualAddress); }
                catch { continue; }

                byte[]? il = body.GetILBytes();
                if (il == null || il.Length < 4) continue;

                var f = DisassembleMethod(il, md, mh, FormatFullMethodName(md, mh, mDef, ownerMap));
                if (f.Calls.Count == 0 && f.InternalCallees.Count == 0 && !f.HasLoop) continue;
                factsMap[mh] = f;
                factsList.Add(f);
            }

            bool hasClicker = false;
            bool hasMouseHookClicker = false;
            bool hasInjector = false;
            bool hasHollowing = false;
            bool hasMemMath = false;
            bool hasSigScan = false;
            bool hasStreamer = false;
            bool hasOverlay = false;
            bool hasUwpAcl = false;
            bool hasDynApi = false;
            bool hasDecryptRun = false;
            bool hasSelfDelete = false;

            foreach (var f in factsList)
            {
                var effCalls = new List<string>(f.Calls);
                var effLoopCalls = new List<string>(f.LoopCalls);
                var effConsts = new List<int>(f.IntConsts);
                var effStrings = new List<string>(f.Strings);
                var callChain = new List<string>();
                bool effXor = f.HasXor;
                bool effFloat = f.HasFloatOps;

                var visited = new HashSet<MethodDefinitionHandle> { f.Handle };
                var queue = new Queue<(MethodDefinitionHandle H, int Depth, bool InLoop)>();
                foreach (var ch in f.InternalCallees)
                    if (visited.Add(ch)) queue.Enqueue((ch, 1, f.HasLoop));

                while (queue.Count > 0 && callChain.Count < 8)
                {
                    var (ch, depth, inLoop) = queue.Dequeue();
                    if (!factsMap.TryGetValue(ch, out var cf)) continue;
                    callChain.Add(cf.FullName);
                    effCalls.AddRange(cf.Calls);
                    if (inLoop || cf.HasLoop) effLoopCalls.AddRange(cf.Calls);
                    effConsts.AddRange(cf.IntConsts);
                    effStrings.AddRange(cf.Strings);
                    if (cf.HasXor) effXor = true;
                    if (cf.HasFloatOps) effFloat = true;
                    if (depth < 2)
                    {
                        foreach (var sub in cf.InternalCallees)
                            if (visited.Add(sub)) queue.Enqueue((sub, depth + 1, inLoop || cf.HasLoop));
                    }
                }

                bool hasClickDownUp = (effConsts.Contains(0x0201) && effConsts.Contains(0x0202))
                    || (effConsts.Contains(0x0204) && effConsts.Contains(0x0205));
                bool hasMouseFlags = (effConsts.Contains(0x0002) && effConsts.Contains(0x0004))
                    || (effConsts.Contains(0x0008) && effConsts.Contains(0x0010));

                bool callsMouseDirect = HasCall(effCalls, "mouse_event", "SendInput");
                bool callsMsgClick = HasCall(effCalls, "PostMessage", "PostMessageA", "PostMessageW", "SendMessage", "SendMessageA", "SendMessageW") && hasClickDownUp;
                bool callsInput = callsMouseDirect || callsMsgClick;
                bool inputInLoop = HasCall(effLoopCalls, "mouse_event", "SendInput")
                    || (HasCall(effLoopCalls, "PostMessage", "PostMessageA", "PostMessageW", "SendMessage", "SendMessageA", "SendMessageW") && hasClickDownUp);

                bool callsKeyPoll = HasCall(effCalls, "GetAsyncKeyState", "get_MouseButtons", "SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW");
                bool callsLlHook = HasCall(effCalls, "SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW") && effConsts.Any(v => v is 13 or 14);
                bool callsSleep = HasQualifiedCall(effCalls, "Thread.Sleep", "Task.Delay", "Sleep", "timeBeginPeriod", "NtDelayExecution", "Stopwatch.get_ElapsedMilliseconds");
                bool callsRandom = HasQualifiedCall(effCalls, "Random.Next", "Random.NextDouble", "Random.NextInt64", "Random.NextSingle", "RandomNumberGenerator.GetInt32");
                bool callsWinBind = HasCall(effCalls, "GetForegroundWindow", "FindWindow", "FindWindowA", "FindWindowW", "GetWindowText", "GetWindowTextW");

                bool callsOpenProc = HasCall(effCalls, "OpenProcess", "Process.GetProcessesByName");
                bool callsAlloc = HasCall(effCalls, "VirtualAllocEx", "NtAllocateVirtualMemory");
                bool callsWpm = HasCall(effCalls, "WriteProcessMemory", "NtWriteVirtualMemory");
                bool callsRpm = HasCall(effCalls, "ReadProcessMemory", "NtReadVirtualMemory", "Toolhelp32ReadProcessMemory");
                bool callsRemoteThread = HasCall(effCalls, "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC");
                bool callsProtect = HasCall(effCalls, "VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory");
                bool callsVQuery = HasCall(effCalls, "VirtualQueryEx", "VirtualQuery");
                bool callsFloatMath = effFloat && HasQualifiedCall(effCalls, "Math.Sqrt", "Math.Atan2", "Math.Sin", "Math.Cos", "Math.Acos", "MathF.Sqrt", "MathF.Atan2", "Vector3.Distance");
                bool callsLoadLib = HasCall(effCalls, "LoadLibrary", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExW");
                bool callsGetProc = HasCall(effCalls, "GetProcAddress");
                bool callsDelegate = HasQualifiedCall(effCalls, "Marshal.GetDelegateForFunctionPointer");
                bool callsAsmLoad = HasQualifiedCall(effCalls, "Assembly.Load");
                bool callsDecrypt = (f.HasLoop && effXor) || HasQualifiedCall(effCalls, "SymmetricAlgorithm.CreateDecryptor", "Aes.Create", "Convert.FromBase64String", "DeflateStream..ctor", "GZipStream..ctor");
                bool callsAffinity = HasCall(effCalls, "SetWindowDisplayAffinity");
                bool callsOverlay = HasCall(effCalls, "SetWindowLong", "SetWindowLongPtr", "UpdateLayeredWindow", "DwmExtendFrameIntoClientArea");
                bool callsUwpAcl = HasCall(effCalls, "SetNamedSecurityInfo", "SetNamedSecurityInfoW", "SetEntriesInAcl", "SetEntriesInAclW", "ConvertStringSidToSid", "FileSystemSecurity.AddAccessRule");
                bool callsUnmap = HasCall(effCalls, "NtUnmapViewOfSection", "ZwUnmapViewOfSection");
                bool callsSetCtx = HasCall(effCalls, "SetThreadContext") && HasCall(effCalls, "ResumeThread");
                bool callsWipe = HasQualifiedCall(effCalls, "File.Delete", "Directory.Delete", "SHEmptyRecycleBin", "SHEmptyRecycleBinW", "EventLog.Clear");
                bool hasWipeStr = effStrings.Any(s => s.Contains("prefetch", StringComparison.OrdinalIgnoreCase) || s.Contains("$recycle.bin", StringComparison.OrdinalIgnoreCase) || s.Contains("consolehost_history", StringComparison.OrdinalIgnoreCase) || s.Contains("wevtutil", StringComparison.OrdinalIgnoreCase));
                bool hasMcStr = effStrings.Any(s => s.Contains("minecraft", StringComparison.OrdinalIgnoreCase) || s.Contains("s-1-15-2-1", StringComparison.OrdinalIgnoreCase));

                if (!hasClicker && callsInput && ((f.HasLoop && (inputInLoop || callsSleep)) || (callsSleep && (callsKeyPoll || callsRandom || hasMouseFlags || hasClickDownUp))) && (callsKeyPoll || callsRandom || hasMouseFlags || hasClickDownUp || callsWinBind))
                {
                    hasClicker = true;
                    int sc = Math.Min(82 + (callsRandom ? 10 : 0) + (callsKeyPoll ? 8 : 0) + (hasClickDownUp || hasMouseFlags ? 10 : 0) + (hasMcStr || callsWinBind ? 8 : 0), 100);
                    results.Add(new("IL: Автокликер", sc,
                        $"Декомпилирован цикл автоклика: {(f.HasLoop ? "цикл + " : "")}{(callsKeyPoll ? "опрос клавиш + " : "")}инъекция клика мыши{(hasClickDownUp ? " (WM_LBUTTON/RBUTTON)" : hasMouseFlags ? " (MOUSEEVENTF)" : "")}{(callsRandom ? " + Random-задержка" : "")}{(hasMcStr ? " + MCBE" : "")}",
                        f.FullName,
                        "Декомпиляция графа вызовов подтвердила цикл генерации искусственных кликов мыши (SendInput/mouse_event/WM_LBUTTON) с таймером и опросом клавиш/рандомизацией задержек.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "АВТОКЛИКЕР")));
                }

                if (!hasMouseHookClicker && callsLlHook && callsInput)
                {
                    hasMouseHookClicker = true;
                    results.Add(new("IL: Автокликер (LL-Hook)", 96,
                        "Низкоуровневый перехват ввода (WH_MOUSE_LL / WH_KEYBOARD_LL) + программная генерация кликов",
                        f.FullName,
                        "Ставит глобальный Win32-хук на физическую мышь/клавиатуру (SetWindowsHookEx 13/14) и генерирует программные клики.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "LL-HOOK КЛИКЕР")));
                }

                if (!hasInjector && callsOpenProc && callsAlloc && callsWpm && callsRemoteThread)
                {
                    hasInjector = true;
                    results.Add(new("IL: Инжектор", 96,
                        "Декомпилирована цепочка инжекта: OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread",
                        f.FullName,
                        "Открывает целевой процесс, выделяет память, записывает DLL/шеллкод и запускает удалённый поток — прямая реализация инжектора.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "ИНЖЕКТОР DLL")));
                }

                if (!hasHollowing && callsUnmap && callsWpm && callsSetCtx)
                {
                    hasHollowing = true;
                    results.Add(new("IL: Hollowing", 95,
                        "Декомпилирован Process Hollowing: UnmapViewOfSection -> WriteProcessMemory -> SetThreadContext -> ResumeThread",
                        f.FullName,
                        "Выгружает легитимный образ процесса и подменяет его скрытым кодом в памяти.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "PROCESS HOLLOWING")));
                }

                if (!hasMemMath && (callsRpm || callsWpm) && (callsFloatMath || (f.HasLoop && callsWpm)))
                {
                    hasMemMath = true;
                    results.Add(new("IL: Память+математика", callsWpm ? 86 : 76,
                        $"Декомпилирован цикл работы с памятью процесса {(callsFloatMath ? "+ векторная математика (Sqrt/Atan2/Sin/Cos)" : "+ запись в память")}",
                        f.FullName,
                        "Читает/изменяет память игры и вычисляет координаты/дистанции/углы — логика Aim/Reach/Hitbox/ESP.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "ПАМЯТЬ + МАТЕМАТИКА")));
                }

                if (!hasSigScan && callsRpm && callsVQuery && f.HasLoop)
                {
                    hasSigScan = true;
                    results.Add(new("IL: Сигнатурный сканер RAM", 82,
                        "Декомпилирован обход страниц памяти процесса (VirtualQueryEx + ReadProcessMemory в цикле)",
                        f.FullName,
                        "Сканирует виртуальную память процесса для поиска смещений/сигнатур игры.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "RAM SIGSCAN")));
                }

                if (!hasStreamer && callsAffinity && effConsts.Contains(0x11))
                {
                    hasStreamer = true;
                    results.Add(new("IL: Стример-мод", 90,
                        "Декомпилирован вызов SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE = 0x11)",
                        f.FullName,
                        "Скрывает окно программы от записи экрана (OBS, Discord, демонстрация экрана) через флаг 0x11.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "СТРИМЕР-МОД (0x11)")));
                }

                if (!hasOverlay && callsOverlay && effConsts.Any(v => v is 0x80020 or 0x80028 or 0x800A8))
                {
                    hasOverlay = true;
                    results.Add(new("IL: Прозрачный оверлей", 68,
                        "Декомпилировано создание клик-сквозного TOPMOST|LAYERED|TRANSPARENT окна",
                        f.FullName,
                        "Создаёт прозрачное окно поверх игры, пропускающее клики — используется для отрисовки ESP/меню.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "ESP-ОВЕРЛЕЙ")));
                }

                if (!hasUwpAcl && callsUwpAcl && (hasMcStr || effStrings.Any(s => s.Contains("s-1-15-2-1", StringComparison.OrdinalIgnoreCase) || s.Contains("all application packages", StringComparison.OrdinalIgnoreCase)) || HasCall(effCalls, "SetNamedSecurityInfo", "SetNamedSecurityInfoW", "SetEntriesInAclW")))
                {
                    hasUwpAcl = true;
                    results.Add(new("IL: UWP ACL", 88,
                        "Декомпилирована выдача прав UWP ACL (S-1-15-2-1 / ALL APPLICATION PACKAGES)",
                        f.FullName,
                        "Выдаёт DLL права ALL APPLICATION PACKAGES, без которых UWP-процесс Minecraft.Windows.exe не загрузит внедряемый модуль.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "UWP ACL")));
                }

                if (!hasDynApi && callsLoadLib && callsGetProc && (callsDelegate || callsProtect))
                {
                    hasDynApi = true;
                    results.Add(new("IL: Скрытый API", 68,
                        "Декомпилировано динамическое разрешение Win32 API: LoadLibrary -> GetProcAddress -> Delegate/VirtualProtect",
                        f.FullName,
                        "Загружает Win32 API во время выполнения, скрывая их от статической таблицы импорта.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "СКРЫТЫЙ API")));
                }

                if (!hasDecryptRun && callsDecrypt && (callsAsmLoad || callsDelegate || callsAlloc))
                {
                    hasDecryptRun = true;
                    results.Add(new("IL: Расшифровка+запуск", 86,
                        $"Декомпилирована расшифровка нагрузки с запуском в памяти ({(callsAsmLoad ? "Assembly.Load" : "Delegate/VirtualAllocEx")})",
                        f.FullName,
                        "Расшифровывает скрытый модуль в оперативной памяти и исполняет его без записи на диск.",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "РАСШИФРОВКА В RAM")));
                }

                if (!hasSelfDelete && callsWipe && hasWipeStr)
                {
                    hasSelfDelete = true;
                    results.Add(new("IL: Зачистка следов", 84,
                        "Декомпилирована логика удаления Prefetch / корзины / журналов истории",
                        f.FullName,
                        "Целенаправленно очищает артефакты запуска Windows (Prefetch, корзину, историю PowerShell или журналы событий).",
                        BuildPseudo(f, callChain, effCalls, effConsts, effStrings, "ЗАЧИСТКА СЛЕДОВ")));
                }
            }
        }
        catch { }
        return results;
    }

    private static string BuildPseudo(MethodFacts f, List<string> chain, List<string> calls, List<int> consts, List<string> strings, string tag)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"void {f.FullName}()");
        sb.AppendLine("{");
        if (chain.Count > 0)
            sb.AppendLine($"    [вызывает -> {string.Join(" -> ", chain.Take(4))}]");
        if (strings.Count > 0)
            sb.AppendLine($"    [строки: {string.Join(", ", strings.Distinct().Take(4).Select(s => $"\"{s}\""))}]");
        var keyConsts = consts.Where(c => c is 0x11 or 0x201 or 0x202 or 0x204 or 0x205 or 0x0002 or 0x0004 or 0x80020 or 0x80028 or 13 or 14).Distinct().Take(6).ToList();
        if (keyConsts.Count > 0)
            sb.AppendLine($"    [константы: {string.Join(", ", keyConsts.Select(FormatConst))}]");
        if (f.HasLoop) sb.AppendLine("    while (...) {");
        string ind = f.HasLoop ? "        " : "    ";
        var shown = calls.Where(IsInterestingCall).Distinct(StringComparer.OrdinalIgnoreCase).Take(8).ToList();
        if (shown.Count == 0) shown = calls.Distinct(StringComparer.OrdinalIgnoreCase).Take(6).ToList();
        for (int i = 0; i < shown.Count; i++)
        {
            string mark = i == shown.Count - 1 ? $"   <-- ДЕТЕКТ: {tag}" : "";
            sb.AppendLine($"{ind}{shown[i]}(...);{mark}");
        }
        if (f.HasLoop) sb.AppendLine("    }");
        sb.Append("}");
        return sb.ToString();
    }

    private static string FormatConst(int c) => c switch
    {
        0x11 => "0x11 (WDA_EXCLUDEFROMCAPTURE)",
        0x201 => "0x201 (WM_LBUTTONDOWN)",
        0x202 => "0x202 (WM_LBUTTONUP)",
        0x204 => "0x204 (WM_RBUTTONDOWN)",
        0x205 => "0x205 (WM_RBUTTONUP)",
        0x0002 => "0x02 (MOUSEEVENTF_LEFTDOWN)",
        0x0004 => "0x04 (MOUSEEVENTF_LEFTUP)",
        13 => "13 (WH_KEYBOARD_LL)",
        14 => "14 (WH_MOUSE_LL)",
        _ => $"0x{c:X}"
    };

    private static bool IsInterestingCall(string c)
    {
        string shortName = ShortName(c);
        return shortName is
            "mouse_event" or "SendInput" or "PostMessage" or "PostMessageA" or "PostMessageW"
            or "SendMessage" or "SendMessageA" or "SendMessageW" or "GetAsyncKeyState"
            or "SetWindowsHookEx" or "SetWindowsHookExA" or "SetWindowsHookExW" or "Sleep" or "Delay"
            or "Next" or "NextDouble" or "OpenProcess" or "GetProcessesByName" or "VirtualAllocEx"
            or "NtAllocateVirtualMemory" or "WriteProcessMemory" or "NtWriteVirtualMemory"
            or "ReadProcessMemory" or "NtReadVirtualMemory" or "CreateRemoteThread" or "NtCreateThreadEx"
            or "VirtualProtect" or "VirtualProtectEx" or "VirtualQueryEx" or "SetWindowDisplayAffinity"
            or "SetWindowLong" or "SetWindowLongPtr" or "UpdateLayeredWindow" or "DwmExtendFrameIntoClientArea"
            or "SetNamedSecurityInfo" or "SetNamedSecurityInfoW" or "SetEntriesInAclW" or "ConvertStringSidToSid"
            or "LoadLibrary" or "LoadLibraryA" or "LoadLibraryW" or "GetProcAddress" or "GetDelegateForFunctionPointer"
            or "Load" or "CreateDecryptor" or "FromBase64String" or "NtUnmapViewOfSection"
            or "SetThreadContext" or "ResumeThread" or "FindWindow" or "FindWindowW" or "GetForegroundWindow"
            or "Sqrt" or "Atan2" or "Sin" or "Cos" or "Delete" or "SHEmptyRecycleBinW" or "timeBeginPeriod" or "Clear";
    }

    private static Dictionary<MethodDefinitionHandle, string> BuildMethodOwnerMap(MetadataReader md)
    {
        var map = new Dictionary<MethodDefinitionHandle, string>();
        try
        {
            foreach (var th in md.TypeDefinitions)
            {
                var td = md.GetTypeDefinition(th);
                string ns = md.GetString(td.Namespace);
                string tn = md.GetString(td.Name);
                string full = string.IsNullOrEmpty(ns) ? tn : $"{ns}.{tn}";
                foreach (var mh in td.GetMethods())
                    map[mh] = full;
            }
        }
        catch { }
        return map;
    }

    private static string FormatFullMethodName(MetadataReader md, MethodDefinitionHandle mh, MethodDefinition mDef, Dictionary<MethodDefinitionHandle, string> ownerMap)
    {
        try
        {
            string name = md.GetString(mDef.Name);
            if (ownerMap.TryGetValue(mh, out string? owner) && !string.IsNullOrEmpty(owner))
                return $"{owner}.{name}";
            return string.IsNullOrWhiteSpace(name) ? "<method>" : name;
        }
        catch { return "<method>"; }
    }

    private static MethodFacts DisassembleMethod(byte[] il, MetadataReader md, MethodDefinitionHandle handle, string fullName)
    {
        var f = new MethodFacts { Handle = handle, FullName = fullName };
        var callEvents = new List<(int Offset, string Name)>();
        var loopRanges = new List<(int Start, int End)>();
        int i = 0, len = il.Length;

        while (i < len)
        {
            int opStart = i;
            byte op = il[i++];
            if (op == 0xFE)
            {
                if (i >= len) break;
                byte op2 = il[i++];
                if (op2 is 0x06 or 0x07 or 0x15 or 0x16 or 0x1C or 0x1A) { if (i + 4 <= len) i += 4; }
                else if (op2 is 0x09 or 0x0A or 0x0B or 0x0C or 0x0D or 0x0E) { if (i + 2 <= len) i += 2; }
                continue;
            }

            switch (op)
            {
                case 0x61: f.HasXor = true; break;
                case 0x6B or 0x6C or 0x6D: f.HasFloatOps = true; break;
                case 0x16 or 0x17 or 0x18 or 0x19 or 0x1A or 0x1B or 0x1C or 0x1D or 0x1E: f.IntConsts.Add(op - 0x16); break;
                case 0x1F: if (i < len) f.IntConsts.Add((sbyte)il[i++]); break;
                case 0x20: if (i + 4 <= len) { f.IntConsts.Add(BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(i, 4))); i += 4; } break;
                case 0x22: f.HasFloatOps = true; if (i + 4 <= len) i += 4; break;
                case 0x23: f.HasFloatOps = true; if (i + 8 <= len) i += 8; break;
                case 0x21: if (i + 8 <= len) i += 8; break;
                case 0x28 or 0x6F or 0x73:
                    if (i + 4 <= len)
                    {
                        int tok = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(i, 4));
                        i += 4;
                        var (qName, localHandle) = ResolveCall(md, tok);
                        if (!string.IsNullOrEmpty(qName))
                        {
                            f.Calls.Add(qName);
                            callEvents.Add((opStart, qName));
                        }
                        if (localHandle.HasValue && localHandle.Value != handle && f.InternalCallees.Count < 12)
                            f.InternalCallees.Add(localHandle.Value);
                    }
                    break;
                case 0x72:
                    if (i + 4 <= len)
                    {
                        int tok = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(i, 4));
                        i += 4;
                        try
                        {
                            var uh = MetadataTokens.UserStringHandle(tok & 0x00FFFFFF);
                            if (!uh.IsNil)
                            {
                                string us = md.GetUserString(uh);
                                if (us.Length is >= 4 and <= 120 && f.Strings.Count < 16) f.Strings.Add(us);
                            }
                        }
                        catch { }
                    }
                    break;
                case 0x29 or 0x27 or 0x6E or 0x70 or 0x71 or 0x74 or 0x75 or 0x79 or 0x7B or 0x7C or 0x7D or 0x7E or 0x7F or 0x80 or 0x81 or 0x8C or 0x8D or 0x8F or 0xA3 or 0xA4 or 0xA5 or 0xC2 or 0xC6 or 0xD0:
                    if (i + 4 <= len) i += 4;
                    break;
                case 0x2B or 0x2C or 0x2D or 0x2E or 0x2F or 0x30 or 0x31 or 0x32 or 0x33 or 0x34 or 0x35 or 0x36 or 0x37 or 0xDE:
                    if (i < len)
                    {
                        int rel = (sbyte)il[i++];
                        int target = i + rel;
                        if (target >= 0 && target < opStart) { f.HasLoop = true; loopRanges.Add((target, opStart)); }
                    }
                    break;
                case 0x38 or 0x39 or 0x3A or 0x3B or 0x3C or 0x3D or 0x3E or 0x3F or 0x40 or 0x41 or 0x42 or 0x43 or 0x44 or 0xDD:
                    if (i + 4 <= len)
                    {
                        int rel = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(i, 4));
                        i += 4;
                        int target = i + rel;
                        if (target >= 0 && target < opStart) { f.HasLoop = true; loopRanges.Add((target, opStart)); }
                    }
                    break;
                case 0x45:
                    if (i + 4 <= len) { int count = BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(i, 4)); i += 4 + Math.Max(0, count) * 4; }
                    break;
                case 0x0E or 0x0F or 0x10 or 0x11 or 0x12 or 0x13:
                    if (i < len) i++;
                    break;
                default:
                    break;
            }
        }

        if (loopRanges.Count > 0)
        {
            foreach (var (off, name) in callEvents)
            {
                foreach (var (s, e) in loopRanges)
                {
                    if (off >= s && off <= e) { f.LoopCalls.Add(name); break; }
                }
            }
        }
        return f;
    }

    private static (string? QualifiedName, MethodDefinitionHandle? LocalHandle) ResolveCall(MetadataReader md, int token)
    {
        try
        {
            var handle = MetadataTokens.EntityHandle(token);
            if (handle.Kind == HandleKind.MemberReference)
            {
                var mr = md.GetMemberReference((MemberReferenceHandle)handle);
                string mName = md.GetString(mr.Name);
                string pName = ResolveParentName(md, mr.Parent);
                return (string.IsNullOrEmpty(pName) ? mName : $"{pName}.{mName}", null);
            }
            if (handle.Kind == HandleKind.MethodDefinition)
            {
                var mh = (MethodDefinitionHandle)handle;
                return (md.GetString(md.GetMethodDefinition(mh).Name), mh);
            }
            if (handle.Kind == HandleKind.MethodSpecification)
            {
                var ms = md.GetMethodSpecification((MethodSpecificationHandle)handle);
                return ResolveCall(md, MetadataTokens.GetToken(ms.Method));
            }
        }
        catch { }
        return (null, null);
    }

    private static string ResolveParentName(MetadataReader md, EntityHandle parent)
    {
        try
        {
            if (parent.Kind == HandleKind.TypeReference)
                return md.GetString(md.GetTypeReference((TypeReferenceHandle)parent).Name);
            if (parent.Kind == HandleKind.TypeDefinition)
                return md.GetString(md.GetTypeDefinition((TypeDefinitionHandle)parent).Name);
        }
        catch { }
        return "";
    }

    private static string ShortName(string qName)
    {
        int dot = qName.LastIndexOf('.');
        return dot >= 0 ? qName[(dot + 1)..] : qName;
    }

    private static bool HasCall(List<string> calls, params string[] names)
    {
        foreach (string c in calls)
        {
            string s = ShortName(c);
            foreach (string n in names)
                if (s.Equals(n, StringComparison.OrdinalIgnoreCase) || c.Equals(n, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static bool HasQualifiedCall(List<string> calls, params string[] qualifiedOrShort)
    {
        foreach (string c in calls)
        {
            foreach (string q in qualifiedOrShort)
            {
                if (q.Contains('.'))
                {
                    if (c.Equals(q, StringComparison.OrdinalIgnoreCase)) return true;
                }
                else
                {
                    if (ShortName(c).Equals(q, StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
        }
        return false;
    }
}
