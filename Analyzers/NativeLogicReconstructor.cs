using System.Buffers.Binary;
using System.Diagnostics;
using System.Reflection.PortableExecutable;
using System.Text;

namespace BedrockCheatScanner.Analyzers;

public static class NativeLogicReconstructor
{
    public static List<LogicFinding> Analyze(byte[] data, bool isSigned, bool isHighRisk, bool isDll, double maxEnt)
    {
        var results = new List<LogicFinding>();
        if (isSigned || data.Length < 256 || data[0] != 'M' || data[1] != 'Z') return results;

        try
        {
            using var ms = new MemoryStream(data, false);
            using var pe = new PEReader(ms);
            if (pe.PEHeaders.PEHeader == null || pe.HasMetadata) return results;

            var hdr = pe.PEHeaders;
            bool isX64 = hdr.PEHeader.Magic == PEMagic.PE32Plus;
            var iatSlots = MapIatSlots(data, hdr, out var importedDlls, out var importedFns);
            if (!isHighRisk && isDll && maxEnt < 7.1
                && !HasAny(importedFns, "OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "ReadProcessMemory",
                    "CreateRemoteThread", "NtCreateThreadEx", "SetWindowDisplayAffinity", "VirtualProtect",
                    "NtUnmapViewOfSection", "SetNamedSecurityInfoW", "SetEntriesInAclW", "SendInput", "mouse_event"))
                return results;

            int execSyscalls = 0;
            int pebWalks = 0;
            int trampolineBuilders = 0;
            int wdaExcludeCalls = 0;
            bool hasOverlayWindowConst = false;
            bool hasClickerFunc = false;
            bool hasInjectorFunc = false;
            bool hasHollowingFunc = false;
            bool hasMemMathFunc = false;
            bool hasDynResolverFunc = false;
            bool hasHookFunc = false;
            bool hasMemPatchFunc = false;
            bool hasUwpAclFunc = false;
            bool hasSelfDestructFunc = false;
            bool hasDxHook = false;
            bool hasDirectInputDll = importedDlls.Any(d => d is "user32.dll" or "dinput8.dll");
            bool hasDxDll = importedDlls.Any(d => d is "d3d11.dll" or "d3d12.dll" or "dxgi.dll" or "opengl32.dll");

            var functions = isX64 ? ReadPdataFunctions(data, hdr) : new List<(int StartRva, int EndRva)>();
            if (functions.Count == 0)
            {
                foreach (var sec in hdr.SectionHeaders)
                {
                    if ((sec.SectionCharacteristics & SectionCharacteristics.MemExecute) != 0 && sec.SizeOfRawData >= 64)
                    {
                        int chunk = Math.Min(sec.SizeOfRawData, 512 * 1024);
                        functions.Add((sec.VirtualAddress, sec.VirtualAddress + chunk));
                    }
                }
            }

            var sw = Stopwatch.StartNew();
            var funcMap = new Dictionary<int, (List<string> Calls, List<int> DirectCallees, bool HasLoop, bool HasSse, bool HasWda, bool HasExOverlay, bool HasClickDownUp, bool HasTrampoline)>();
            var fnCalls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var fnOrdered = new List<string>(16);
            int funcLimit = Math.Min(functions.Count, isHighRisk ? 2500 : 800);
            var funcRvaSet = new HashSet<int>(functions.Take(funcLimit).Select(x => x.StartRva));

            for (int fi = 0; fi < funcLimit && sw.ElapsedMilliseconds < 220; fi++)
            {
                var (startRva, endRva) = functions[fi];
                int rawStart = RvaToOff(hdr, startRva);
                int fLen = Math.Min(endRva - startRva, 32768);
                if (rawStart < 0 || fLen < 16 || rawStart + fLen > data.Length) continue;

                fnCalls.Clear();
                fnOrdered.Clear();
                var directCallees = new List<int>(8);
                bool hasBackwardBranch = false;
                bool hasSseFloat = false;
                bool hasWdaConst = false;
                bool hasLDown = false, hasLUp = false, hasRDown = false, hasRUp = false;
                bool hasExStyleOverlay = false;
                bool hasPeb = false;
                bool hasSyscall = false;
                bool hasTrampoline = false;

                int end = rawStart + fLen;
                for (int i = rawStart; i < end; i++)
                {
                    byte b = data[i];

                    if (b == 0xE8 && i + 5 <= end)
                    {
                        int rel = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(i + 1, 4));
                        int calleeRva = startRva + (i - rawStart) + 5 + rel;
                        if (calleeRva != startRva && funcRvaSet.Contains(calleeRva) && directCallees.Count < 10 && !directCallees.Contains(calleeRva))
                            directCallees.Add(calleeRva);
                    }

                    if (isX64 && b == 0xFF && i + 6 <= end && (data[i + 1] == 0x15 || data[i + 1] == 0x25))
                    {
                        int disp = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(i + 2, 4));
                        int targetRva = startRva + (i - rawStart) + 6 + disp;
                        if (iatSlots.TryGetValue(targetRva, out string? apiName))
                        {
                            if (fnCalls.Add(apiName) && fnOrdered.Count < 14) fnOrdered.Add(apiName);
                        }
                        i += 5;
                        continue;
                    }

                    if (isX64 && b == 0x48 && i + 7 <= end && data[i + 1] == 0x8B && (data[i + 2] & 0xC7) == 0x05)
                    {
                        int disp = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(i + 3, 4));
                        int targetRva = startRva + (i - rawStart) + 7 + disp;
                        if (iatSlots.TryGetValue(targetRva, out string? apiName))
                        {
                            if (fnCalls.Add(apiName) && fnOrdered.Count < 14) fnOrdered.Add(apiName);
                        }
                        i += 6;
                        continue;
                    }

                    if (b == 0x4C && i + 10 <= end && data[i + 1] == 0x8B && data[i + 2] == 0xD1 && data[i + 3] == 0xB8)
                    {
                        for (int k = i + 8; k < Math.Min(i + 24, end - 1); k++)
                        {
                            if (data[k] == 0x0F && data[k + 1] == 0x05)
                            {
                                hasSyscall = true;
                                execSyscalls++;
                                break;
                            }
                        }
                    }

                    if (isX64 && b == 0x65 && i + 9 <= end && data[i + 1] == 0x48 && data[i + 2] == 0x8B && data[i + 3] == 0x04 && data[i + 4] == 0x25 && data[i + 5] == 0x60 && data[i + 6] == 0x00 && data[i + 7] == 0x00 && data[i + 8] == 0x00)
                    {
                        hasPeb = true;
                        pebWalks++;
                    }

                    if (isX64 && b == 0x48 && i + 12 <= end && data[i + 1] == 0xB8 && data[i + 10] == 0xFF && data[i + 11] == 0xE0)
                    {
                        hasTrampoline = true;
                        trampolineBuilders++;
                    }
                    else if (b == 0xFF && i + 6 <= end && data[i + 1] == 0x25 && data[i + 2] == 0 && data[i + 3] == 0 && data[i + 4] == 0 && data[i + 5] == 0)
                    {
                        hasTrampoline = true;
                        trampolineBuilders++;
                    }

                    if (b == 0xF3 && i + 3 <= end && data[i + 1] == 0x0F && data[i + 2] is 0x58 or 0x59 or 0x5C or 0x5E or 0x51 or 0x10 or 0x11)
                        hasSseFloat = true;

                    if (b == 0xBA && i + 5 <= end && data[i + 1] == 0x11 && data[i + 2] == 0x00 && data[i + 3] == 0x00 && data[i + 4] == 0x00)
                        hasWdaConst = true;

                    if (b is 0xB8 or 0xB9 or 0xBA or 0x41 && i + 5 <= end)
                    {
                        uint imm = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(i + 1, 4));
                        if (imm is 0x00080028 or 0x00080020 or 0x000800A8) hasExStyleOverlay = true;
                        if (imm == 0x00000201) hasLDown = true;
                        else if (imm == 0x00000202) hasLUp = true;
                        else if (imm == 0x00000204) hasRDown = true;
                        else if (imm == 0x00000205) hasRUp = true;
                    }

                    if ((b == 0xEB || b is >= 0x70 and <= 0x7F) && i + 1 < end && (sbyte)data[i + 1] < -4)
                        hasBackwardBranch = true;
                }

                if (fnOrdered.Count > 0 || directCallees.Count > 0)
                    funcMap[startRva] = (fnOrdered.ToList(), directCallees, hasBackwardBranch, hasSseFloat, hasWdaConst, hasExStyleOverlay, (hasLDown && hasLUp) || (hasRDown && hasRUp), hasTrampoline);

                string loc = $"0x{startRva:X}";
                bool hasClickDownUp = (hasLDown && hasLUp) || (hasRDown && hasRUp);
                bool fDirectInput = HasAny(fnCalls, "SendInput", "mouse_event");
                bool fMsgInput = HasAny(fnCalls, "PostMessageA", "PostMessageW", "SendMessageA", "SendMessageW") && hasClickDownUp;
                bool fInput = fDirectInput || fMsgInput;
                bool fPoll = HasAny(fnCalls, "GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW");
                bool fTime = HasAny(fnCalls, "Sleep", "QueryPerformanceCounter", "GetTickCount", "GetTickCount64", "timeGetTime", "timeBeginPeriod", "NtDelayExecution");
                bool fRpm = HasAny(fnCalls, "ReadProcessMemory", "NtReadVirtualMemory");
                bool fWpm = HasAny(fnCalls, "WriteProcessMemory", "NtWriteVirtualMemory");
                bool fOpen = HasAny(fnCalls, "OpenProcess");
                bool fAlloc = HasAny(fnCalls, "VirtualAllocEx", "NtAllocateVirtualMemory", "VirtualAlloc");
                bool fProtect = HasAny(fnCalls, "VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory");
                bool fThread = HasAny(fnCalls, "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC");
                bool fLoadLib = HasAny(fnCalls, "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW");
                bool fGetProc = HasAny(fnCalls, "GetProcAddress");
                bool fAff = HasAny(fnCalls, "SetWindowDisplayAffinity");
                bool fWinLong = HasAny(fnCalls, "SetWindowLongA", "SetWindowLongW", "SetWindowLongPtrA", "SetWindowLongPtrW", "CreateWindowExW", "CreateWindowExA");
                bool fUwp = HasAny(fnCalls, "SetNamedSecurityInfoW", "SetNamedSecurityInfoA", "SetEntriesInAclW", "SetEntriesInAclA", "ConvertStringSidToSidW", "ConvertStringSidToSidA");
                bool fUnmap = HasAny(fnCalls, "NtUnmapViewOfSection", "ZwUnmapViewOfSection");
                bool fCtx = HasAny(fnCalls, "SetThreadContext") && HasAny(fnCalls, "ResumeThread");
                bool fDel = HasAny(fnCalls, "DeleteFileW", "DeleteFileA", "MoveFileExW", "SHEmptyRecycleBinW", "SHEmptyRecycleBinA");
                bool fSelf = HasAny(fnCalls, "GetModuleFileNameW", "GetModuleFileNameA");

                if (fInput && hasBackwardBranch && fTime && (fPoll || hasClickDownUp) && !hasClickerFunc && isHighRisk)
                {
                    hasClickerFunc = true;
                    int cScore = Math.Min(86 + (fPoll ? 8 : 0) + (fTime ? 6 : 0) + (hasClickDownUp ? 8 : 0), 100);
                    results.Add(new("Native: Автокликер", cScore,
                        $"Функция автоклика: цикл + {(fPoll ? "опрос клавиш + " : "")}ввод мыши{(hasClickDownUp ? " (WM_LBUTTON/RBUTTON)" : "")} + таймер",
                        loc,
                        "Нативная x64-функция в цикле опрашивает клавиши и программно генерирует клики мыши через Win32 API с таймером.",
                        BuildNativePseudo(loc, fnOrdered, hasBackwardBranch, hasSseFloat, hasTrampoline, "АВТОКЛИКЕР")));
                }

                if (fOpen && fAlloc && fWpm && fThread && !hasInjectorFunc)
                {
                    hasInjectorFunc = true;
                    results.Add(new("Native: Инжектор", 96,
                        "Функция инжекта DLL: OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread",
                        loc,
                        "Полная цепочка внедрения DLL/шеллкода в чужой процесс внутри одной функции — прямой механизм инжектора для Minecraft.Windows.exe.",
                        BuildNativePseudo(loc, fnOrdered, hasBackwardBranch, false, false, "ИНЖЕКТОР DLL")));
                }

                if (fUnmap && fWpm && fCtx && !hasHollowingFunc)
                {
                    hasHollowingFunc = true;
                    results.Add(new("Native: Hollowing", 94,
                        "Функция Process Hollowing: UnmapViewOfSection -> WriteProcessMemory -> SetThreadContext -> ResumeThread",
                        loc,
                        "Заменяет образ легитимного процесса в оперативной памяти скрытым кодом.",
                        BuildNativePseudo(loc, fnOrdered, false, false, false, "PROCESS HOLLOWING")));
                }

                if ((fRpm || fWpm) && hasSseFloat && (hasBackwardBranch || fInput || fPoll) && !hasMemMathFunc)
                {
                    hasMemMathFunc = true;
                    results.Add(new("Native: Память+векторы", fWpm ? 86 : 74,
                        "Работа с памятью процесса + SSE-математика (типично для Aim/ESP/Reach/Freecam)",
                        loc,
                        "Читает/меняет память игры и выполняет SSE-вычисления с плавающей точкой (дистанции, координаты, положение камеры, углы).",
                        BuildNativePseudo(loc, fnOrdered, hasBackwardBranch, true, false, "ПАМЯТЬ + ВЕКТОРЫ")));
                }

                if (fOpen && fWpm && fProtect && !hasInjectorFunc && !hasMemPatchFunc)
                {
                    hasMemPatchFunc = true;
                    results.Add(new("Native: Патчер памяти", 88,
                        "Патч памяти/инструкций чужого процесса (OpenProcess -> VirtualProtectEx/Read -> WriteProcessMemory)",
                        loc,
                        "Открывает процесс игры и перезаписывает инструкции или значения в памяти (Freecam, Fly, NoClip, Reach, Timer, Fullbright).",
                        BuildNativePseudo(loc, fnOrdered, hasBackwardBranch, hasSseFloat, false, "ПАТЧЕР ПАМЯТИ")));
                }

                if (isDll && fProtect && hasSseFloat && !hasHookFunc && !hasMemPatchFunc && isHighRisk)
                {
                    hasMemPatchFunc = true;
                    results.Add(new("Native: Внутренний патч DLL", 84,
                        "Внутренний патч кода/памяти (VirtualProtect + SSE-вычисления координат/камеры)",
                        loc,
                        "Внедряемая DLL снимает защиту памяти через VirtualProtect и изменяет инструкции/координаты/камеру внутри процесса Minecraft.",
                        BuildNativePseudo(loc, fnOrdered, hasBackwardBranch, true, hasTrampoline, "ВНУТРЕННИЙ ПАТЧ")));
                }

                if (fAff && wdaExcludeCalls == 0)
                {
                    wdaExcludeCalls++;
                    results.Add(new("Native: Стример-мод", hasWdaConst ? 88 : 66,
                        hasWdaConst
                            ? "Вызов SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE = 0x11) — скрытие от OBS/Discord"
                            : "Вызов SetWindowDisplayAffinity (скрытие от захвата экрана)",
                        loc,
                        "Скрывает окно программы от записи экрана, OBS, Discord и демонстрации экрана при проверке.",
                        BuildNativePseudo(loc, fnOrdered, false, false, false, "СТРИМЕР-МОД (0x11)")));
                }

                if (fWinLong && hasExStyleOverlay && !hasOverlayWindowConst && isHighRisk)
                {
                    hasOverlayWindowConst = true;
                    results.Add(new("Native: ESP-оверлей", 68,
                        "Прозрачное клик-сквозное TOPMOST|LAYERED|TRANSPARENT окно",
                        loc,
                        "Создаёт прозрачное окно поверх игры для отрисовки ESP/боксов/меню.",
                        BuildNativePseudo(loc, fnOrdered, false, false, false, "ESP-ОВЕРЛЕЙ")));
                }

                if (fProtect && hasTrampoline && !hasHookFunc)
                {
                    hasHookFunc = true;
                    results.Add(new("Native: Хук-движок", 84,
                        "Патч кода с VirtualProtect и трамплином JMP (MinHook / Detours / VTable hook)",
                        loc,
                        "Снимает защиту страниц кода и переписывает прологи функций через JMP-трамплин для перехвата движка MCBE / DirectX.",
                        BuildNativePseudo(loc, fnOrdered, false, false, true, "ХУК-ДВИЖОК")));
                }

                if (fLoadLib && fGetProc && (fProtect || fAlloc) && (maxEnt >= 7.15 || importedFns.Count <= 10) && !hasDynResolverFunc && isHighRisk)
                {
                    hasDynResolverFunc = true;
                    results.Add(new("Native: Скрытый API", 48,
                        "Скрытое разрешение Win32 API: LoadLibrary + GetProcAddress + VirtualProtect/Alloc (в упакованном/малом модуле)",
                        loc,
                        "Динамически подгружает системные функции во время работы, скрывая их из таблицы импорта.",
                        BuildNativePseudo(loc, fnOrdered, false, false, false, "СКРЫТЫЙ API")));
                }

                if (fUwp && !hasUwpAclFunc && isHighRisk)
                {
                    hasUwpAclFunc = true;
                    results.Add(new("Native: UWP ACL", 86,
                        "Программная настройка ACL прав для инжекта в UWP процесс",
                        loc,
                        "Выставляет права ALL APPLICATION PACKAGES (S-1-15-2-1), чтобы UWP-процесс Minecraft.Windows.exe смог загрузить внедряемую DLL.",
                        BuildNativePseudo(loc, fnOrdered, false, false, false, "UWP ACL")));
                }

                if (fDel && fSelf && !hasSelfDestructFunc && isHighRisk)
                {
                    hasSelfDestructFunc = true;
                    results.Add(new("Native: Самоудаление", 68,
                        "Логика самоудаления файла или очистки корзины",
                        loc,
                        "Содержит вызовы удаления собственного EXE/DLL или очистки корзины.",
                        BuildNativePseudo(loc, fnOrdered, false, false, false, "САМОУДАЛЕНИЕ")));
                }

                if (hasSyscall && hasPeb && !hasDxHook)
                {
                    hasDxHook = true;
                }
            }

            if (!hasClickerFunc && !hasInjectorFunc && funcMap.Count > 0)
            {
                foreach (var kv in funcMap)
                {
                    var fm = kv.Value;
                    if (fm.DirectCallees.Count == 0) continue;
                    var combined = new HashSet<string>(fm.Calls, StringComparer.OrdinalIgnoreCase);
                    bool cClickDownUp = fm.HasClickDownUp;
                    string? helperRva = null;
                    foreach (int crva in fm.DirectCallees)
                    {
                        if (!funcMap.TryGetValue(crva, out var cf)) continue;
                        foreach (string c in cf.Calls) combined.Add(c);
                        if (cf.HasClickDownUp) cClickDownUp = true;
                        if (cf.Calls.Any(x => x is "SendInput" or "mouse_event" or "WriteProcessMemory" or "CreateRemoteThread") && helperRva == null)
                            helperRva = $"0x{crva:X}";
                    }
                    string loc = $"0x{kv.Key:X}";
                    bool cDirectIn = HasAny(combined, "SendInput", "mouse_event") || (HasAny(combined, "PostMessageA", "PostMessageW", "SendMessageA", "SendMessageW") && cClickDownUp);
                    bool cPoll = HasAny(combined, "GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW");
                    bool cTime = HasAny(combined, "Sleep", "QueryPerformanceCounter", "timeBeginPeriod", "NtDelayExecution");
                    if (!hasClickerFunc && isHighRisk && fm.HasLoop && cDirectIn && cPoll && cTime)
                    {
                        hasClickerFunc = true;
                        results.Add(new("Native: Автокликер", 96,
                            $"Декомпилирован граф кликера: sub_{kv.Key:X} (цикл+таймер) -> {(helperRva != null ? $"sub_{helperRva.TrimStart('0', 'x')} (ввод мыши)" : "ввод мыши")}",
                            loc,
                            "Нативная функция в цикле опрашивает клавишу и вызывает подфункцию генерации кликов мыши с таймером.",
                            BuildNativePseudo(loc, combined.Take(8).ToList(), true, false, false, "АВТОКЛИКЕР (ГРАФ)")));
                    }
                    if (!hasInjectorFunc && HasAny(combined, "OpenProcess") && HasAny(combined, "VirtualAllocEx", "NtAllocateVirtualMemory") && HasAny(combined, "WriteProcessMemory", "NtWriteVirtualMemory") && HasAny(combined, "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx"))
                    {
                        hasInjectorFunc = true;
                        results.Add(new("Native: Инжектор", 96,
                            $"Декомпилирован граф инжекта: sub_{kv.Key:X} -> {(helperRva ?? "IAT")} (OpenProcess -> Alloc -> Write -> RemoteThread)",
                            loc,
                            "Граф вызовов подтверждает полную цепочку внедрения DLL/кода в процесс Minecraft.Windows.exe.",
                            BuildNativePseudo(loc, combined.Take(8).ToList(), false, false, false, "ИНЖЕКТОР (ГРАФ)")));
                    }
                }
            }

            if (execSyscalls >= 2)
                results.Add(new("Native: Direct Syscall", 82,
                    $"Найдено прямых системных вызовов (syscall): {execSyscalls} (обход хуков/EDR)",
                    "Секция кода"));

            if (pebWalks >= 1 && (maxEnt >= 7.1 || importedFns.Count <= 12) && isHighRisk)
                results.Add(new("Native: PEB-обход", 58,
                    $"Чтение структуры PEB (gs:[0x60]) в зашифрованном/скрытом модуле ({pebWalks} мест)",
                    "Секция кода"));

            if (isDll && hasDxDll && hasDirectInputDll && HasAny(importedFns, "VirtualProtect", "VirtualAlloc") && !hasHookFunc && isHighRisk)
                results.Add(new("Native: DX-хук оверлей", 70,
                    "DLL с рендерингом DirectX/OpenGL + VirtualProtect + перехват ввода (внутриигровое меню/ESP)",
                    "IAT"));

            if (isDll && HasAny(importedFns, "GetRawInputData", "ClipCursor") && HasAny(importedFns, "VirtualProtect", "SetWindowLongPtrW", "SetWindowLongW") && isHighRisk)
                results.Add(new("Native: Перехват ввода MCBE", 74,
                    "DLL с перехватом RawInput/ClipCursor + патч/подмена окна (внутренний модуль управления вводом)",
                    "IAT"));

            bool gOpen = HasAny(importedFns, "OpenProcess");
            bool gAlloc = HasAny(importedFns, "VirtualAllocEx", "NtAllocateVirtualMemory");
            bool gWrite = HasAny(importedFns, "WriteProcessMemory", "NtWriteVirtualMemory");
            bool gThread = HasAny(importedFns, "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC");
            if (!hasInjectorFunc && gOpen && gAlloc && gWrite && gThread)
                results.Add(new("Native: Инжектор", 88,
                    "Межфункциональная цепочка инжекта: OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread",
                    "IAT"));

            bool gWinDivert = HasAny(importedFns, "WinDivertOpen") && HasAny(importedFns, "WinDivertRecv", "WinDivertSend");
            if (gWinDivert || importedDlls.Any(d => d.StartsWith("windivert", StringComparison.OrdinalIgnoreCase)))
                results.Add(new("Native: Лагсвитч (WinDivert)", 92,
                    "Перехват и задержка/дроп сетевых пакетов через драйвер WinDivert (лагсвитч / blink / fake-lag)",
                    "IAT",
                    "Использует WinDivert для перехвата, задержки или сброса сетевых пакетов игры на уровне ядра — классический механизм лагсвитча (Clumsy / Fake-Lag / Blink).",
                    "WinDivertOpen(...) -> WinDivertRecv(...) -> [drop/delay/duplicate] -> WinDivertSend(...)   <-- ДЕТЕКТ: ЛАГСВИТЧ"));
        }
        catch { }
        return results;
    }

    private static string BuildNativePseudo(string rva, List<string> calls, bool hasLoop, bool hasSse, bool hasTrampoline, string tag)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"sub_{rva.TrimStart('0', 'x')}()  [RVA {rva}]");
        sb.AppendLine("{");
        if (hasLoop) sb.AppendLine("    loop {");
        string ind = hasLoop ? "        " : "    ";
        foreach (string c in calls.Take(8))
            sb.AppendLine($"{ind}call [IAT::{c}];");
        if (hasSse) sb.AppendLine($"{ind}sse_float_math(movss / addss / sqrtss);");
        if (hasTrampoline) sb.AppendLine($"{ind}jmp_trampoline(48 B8 .. FF E0);");
        sb.AppendLine($"{ind}// <-- ДЕТЕКТ: {tag}");
        if (hasLoop) sb.AppendLine("    }");
        sb.Append("}");
        return sb.ToString();
    }

    private static List<(int StartRva, int EndRva)> ReadPdataFunctions(byte[] data, PEHeaders hdr)
    {
        var list = new List<(int, int)>();
        try
        {
            var exc = hdr.PEHeader!.ExceptionTableDirectory;
            if (exc.RelativeVirtualAddress == 0 || exc.Size < 12) return list;
            int off = RvaToOff(hdr, exc.RelativeVirtualAddress);
            if (off < 0) return list;
            int count = Math.Min(exc.Size / 12, 4000);
            for (int i = 0; i < count && off + (i + 1) * 12 <= data.Length; i++)
            {
                int start = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(off + i * 12, 4));
                int end = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(off + i * 12 + 4, 4));
                if (start > 0 && end > start) list.Add((start, end));
            }
        }
        catch { }
        return list;
    }

    private static Dictionary<int, string> MapIatSlots(byte[] data, PEHeaders hdr, out HashSet<string> dlls, out HashSet<string> fns)
    {
        var slots = new Dictionary<int, string>();
        dlls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        fns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var imp = hdr.PEHeader!.ImportTableDirectory;
            if (imp.RelativeVirtualAddress == 0 || imp.Size < 20) return slots;
            bool x64 = hdr.PEHeader.Magic == PEMagic.PE32Plus;
            int step = x64 ? 8 : 4;
            int descOff = RvaToOff(hdr, imp.RelativeVirtualAddress);
            if (descOff < 0) return slots;

            for (int d = 0; d < 128 && descOff + d * 20 + 20 <= data.Length; d++)
            {
                int pos = descOff + d * 20;
                uint oft = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos, 4));
                uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos + 12, 4));
                uint ftRva = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos + 16, 4));
                if (oft == 0 && nameRva == 0 && ftRva == 0) break;

                int dllNameOff = RvaToOff(hdr, (int)nameRva);
                if (dllNameOff >= 0)
                {
                    string? dn = AsciiZ(data, dllNameOff, 64);
                    if (!string.IsNullOrEmpty(dn)) dlls.Add(dn);
                }

                int iltOff = RvaToOff(hdr, (int)(oft != 0 ? oft : ftRva));
                for (int k = 0; iltOff >= 0 && iltOff + k * step + step <= data.Length && k < 512; k++)
                {
                    ulong th = x64
                        ? BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(iltOff + k * step, 8))
                        : BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(iltOff + k * step, 4));
                    if (th == 0) break;
                    bool isOrd = x64 ? (th & 0x8000000000000000UL) != 0 : (th & 0x80000000UL) != 0;
                    if (isOrd) continue;
                    int hnOff = RvaToOff(hdr, (int)(th & 0x7FFFFFFFUL));
                    if (hnOff >= 0 && hnOff + 3 < data.Length)
                    {
                        string? fn = AsciiZ(data, hnOff + 2, 96);
                        if (!string.IsNullOrEmpty(fn))
                        {
                            fns.Add(fn);
                            slots[(int)ftRva + k * step] = fn;
                        }
                    }
                }
            }
        }
        catch { }
        return slots;
    }

    private static int RvaToOff(PEHeaders h, int rva)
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

    private static bool HasAny(HashSet<string> set, params string[] names)
    {
        foreach (string n in names) if (set.Contains(n)) return true;
        return false;
    }
}
