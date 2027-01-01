using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.Analyzers;

public static class ProcessMemoryScanner
{
    public static bool IsMinecraftRunning()
    {
        try { return Process.GetProcessesByName("Minecraft.Windows").Length > 0; }
        catch { return false; }
    }

    public static List<Finding> ScanRunningProcesses(ScanOptions options, ScanStats stats)
    {
        var findings = new List<Finding>();
        Process[] procs;
        try { procs = Process.GetProcesses(); } catch { return findings; }

        foreach (var proc in procs)
        {
            try
            {
                Interlocked.Increment(ref stats.ProcessesChecked);
                if (proc.Id == Environment.ProcessId) continue;
                if (proc.ProcessName.Equals("Minecraft.Windows", StringComparison.OrdinalIgnoreCase))
                    InspectMinecraftProcess(proc, options, stats, findings);
            }
            catch { }
            finally { try { proc.Dispose(); } catch { } }
        }
        return findings;
    }

    private static void InspectMinecraftProcess(Process mcProc, ScanOptions options, ScanStats stats, List<Finding> findings)
    {
        string? mcMain = null, mcDir = null;
        var moduleRanges = new List<(long Start, long End, string Path)>();
        try
        {
            mcMain = mcProc.MainModule?.FileName;
            if (!string.IsNullOrEmpty(mcMain)) mcDir = Path.GetDirectoryName(mcMain);
            foreach (ProcessModule mod in mcProc.Modules)
            {
                try
                {
                    string mp = mod.FileName ?? "";
                    long start = mod.BaseAddress.ToInt64();
                    moduleRanges.Add((start, start + mod.ModuleMemorySize, mp));
                    if (string.IsNullOrEmpty(mp) || (!string.IsNullOrEmpty(mcMain) && mp.Equals(mcMain, StringComparison.OrdinalIgnoreCase))) continue;
                    string low = mp.ToLowerInvariant(), mn = Path.GetFileName(low);
                    if (mn is "minecraft.windows.exe" or "levilauncher.dll" or "levilamina.dll" or "preloader.dll" or "bedrocklauncher.dll" or "cohtml.windowsdesktop.dll" or "cohtml_icuuc.dll"
                        or "renoircore.windowsdesktop.dll" or "mediadecoders.windowsdesktop.dll" or "fmod.dll" or "v8.dll" or "v8_libbase.dll"
                        or "v8_libplatform.dll" or "playfabmultiplayergdk.dll" or "libhttpclient.gdk.dll" or "microsoft.windowsappruntime.bootstrap.dll" or "microsoft.xbox.services.gdk.c.thunks.dll")
                        continue;
                    if (CheatSignatures.IsSystemTrustedPath(mp) || CatalogVerifier.IsCatalogSigned(mp) || BinaryAnalyzer.VerifyAuthenticode(mp).Valid)
                        continue;

                    bool inGameDir = !string.IsNullOrEmpty(mcDir) && mp.StartsWith(mcDir, StringComparison.OrdinalIgnoreCase);
                    if ((CheatSignatures.IsHighRiskUserLocation(mp) || !low.StartsWith(@"c:\program files", StringComparison.Ordinal)) && File.Exists(mp))
                    {
                        var hits = BinaryAnalyzer.AnalyzeFile(mp, options, stats);
                        if (hits.Count > 0)
                            foreach (var h in hits) findings.Add(new Finding { Severity = Severity.Critical, Category = FindingCategory.ProcessAndMemory, Score = Math.Min(h.Score + 20, 100), Title = Path.GetFileName(mp), Description = $"Внедрена в Minecraft (PID {mcProc.Id})", TargetPath = mp, Evidence = h.Evidence, Sha256 = h.Sha256, FileSize = h.FileSize, IsMcbeSpecific = true, MatchKind = "MCBE" });
                        else if (!inGameDir)
                            findings.Add(new Finding { Severity = Severity.High, Category = FindingCategory.ProcessAndMemory, Score = 74, Title = Path.GetFileName(mp), Description = $"Сторонняя DLL в Minecraft (PID {mcProc.Id})", TargetPath = mp, Evidence = [$"Адрес: 0x{start:X}"], IsMcbeSpecific = true, MatchKind = "MCBE" });
                    }
                }
                catch { }
            }
        }
        catch { }

        IntPtr hProc = IntPtr.Zero;
        try
        {
            hProc = OpenProcess(0x0410, false, mcProc.Id);
            if (hProc == IntPtr.Zero) hProc = OpenProcess(0x0400, false, mcProc.Id);
            if (hProc == IntPtr.Zero) return;

            CheckInlineHooks(hProc, mcProc, moduleRanges, findings);
            CheckSuspiciousThreads(hProc, mcProc, moduleRanges, findings);

            long addr = 0, totalRwx = 0, bytesReadTotal = 0;
            int rwxRegions = 0, iterations = 0, manualMapCount = 0, privSyscalls = 0, privTrampolines = 0;
            var rwxSamples = new List<string>();
            var manualMapSamples = new List<string>();
            var codeLogicSamples = new List<string>();
            byte[] buf = new byte[256 * 1024];

            int mbiSize = Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
            while (addr < 0x7FFFFFFFFFFF && iterations++ < 30000)
            {
                if (VirtualQueryEx(hProc, (IntPtr)addr, out var mbi, (UIntPtr)mbiSize) == IntPtr.Zero) break;
                long regSize = (long)mbi.RegionSize;
                if (regSize <= 0) break;

                if (mbi.State == 0x1000 && mbi.Type == 0x20000)
                {
                    bool isExec = (mbi.Protect & (0x10 | 0x20 | 0x40 | 0x80)) != 0;
                    if ((mbi.Protect & 0x40) != 0 && regSize >= 0x10000)
                    {
                        rwxRegions++;
                        totalRwx += regSize;
                        if (rwxSamples.Count < 6) rwxSamples.Add($"0x{mbi.BaseAddress.ToInt64():X} ({regSize / 1024} КБ)");
                    }

                    if (isExec && regSize >= 0x10000)
                    {
                        byte[] hdr = new byte[512];
                        if (ReadProcessMemory(hProc, mbi.BaseAddress, hdr, hdr.Length, out int hr) && hr >= 128 && hdr[0] == 'M' && hdr[1] == 'Z')
                        {
                            int peOff = BinaryPrimitives.ReadInt32LittleEndian(hdr.AsSpan(0x3C, 4));
                            if (peOff >= 64 && peOff <= hr - 4 && hdr[peOff] == 'P' && hdr[peOff + 1] == 'E' && hdr[peOff + 2] == 0 && hdr[peOff + 3] == 0)
                            {
                                manualMapCount++;
                                if (manualMapSamples.Count < 6) manualMapSamples.Add($"Manual-map PE @ 0x{mbi.BaseAddress.ToInt64():X} ({regSize / 1024} КБ)");
                            }
                        }
                    }

                    if (isExec && regSize >= 0x1000 && regSize <= 8 * 1024 * 1024 && bytesReadTotal < 64L * 1024 * 1024)
                    {
                        long regLimit = Math.Min(regSize, 512 * 1024);
                        int regPrologues = 0;
                        bool regHasStealth = false;
                        for (long off = 0; off < regLimit && bytesReadTotal < 64L * 1024 * 1024; off += buf.Length)
                        {
                            int toRead = (int)Math.Min(regLimit - off, buf.Length);
                            if (!ReadProcessMemory(hProc, (IntPtr)(mbi.BaseAddress.ToInt64() + off), buf, toRead, out int read) || read < 32) break;
                            bytesReadTotal += read;
                            for (int i = 0; i < read - 16; i++)
                            {
                                byte b = buf[i];
                                if (b == 0x48 && buf[i + 1] == 0x89 && buf[i + 2] == 0x5C && buf[i + 3] == 0x24)
                                    regPrologues++;
                                else if (b == 0x40 && buf[i + 1] == 0x53 && buf[i + 2] == 0x48 && buf[i + 3] == 0x83 && buf[i + 4] == 0xEC)
                                    regPrologues++;
                                else if (b == 0x4C && buf[i + 1] == 0x8B && buf[i + 2] == 0xD1 && buf[i + 3] == 0xB8)
                                {
                                    for (int k = i + 8; k < Math.Min(i + 24, read - 1); k++)
                                    {
                                        if (buf[k] == 0x0F && buf[k + 1] == 0x05)
                                        {
                                            privSyscalls++;
                                            regHasStealth = true;
                                            if (codeLogicSamples.Count < 6) codeLogicSamples.Add($"syscall stub @ 0x{mbi.BaseAddress.ToInt64() + off + i:X}");
                                            break;
                                        }
                                    }
                                }
                                else if (b == 0x48 && buf[i + 1] == 0xB8 && buf[i + 10] == 0xFF && buf[i + 11] == 0xE0)
                                {
                                    privTrampolines++;
                                    regHasStealth = true;
                                    if (codeLogicSamples.Count < 6) codeLogicSamples.Add($"trampoline @ 0x{mbi.BaseAddress.ToInt64() + off + i:X}");
                                }
                            }
                        }
                        if (regSize >= 0x10000 && regPrologues >= 12 && regHasStealth && manualMapCount < 4)
                        {
                            manualMapCount++;
                            if (manualMapSamples.Count < 6) manualMapSamples.Add($"Стёртый PE-код ({regPrologues} прологов) @ 0x{mbi.BaseAddress.ToInt64():X} ({regSize / 1024} КБ)");
                        }
                    }
                }
                long next = mbi.BaseAddress.ToInt64() + regSize;
                if (next <= addr) break;
                addr = next;
            }

            if (manualMapCount > 0)
                findings.Add(new Finding { Severity = Severity.Critical, Category = FindingCategory.ProcessAndMemory, Score = 96, Title = $"Manual-map DLL в Minecraft ({manualMapCount})", Description = "Скрытый PE-модуль в приватной исполняемой памяти (не виден в списке модулей)", TargetPath = $"Minecraft.Windows.exe (PID {mcProc.Id})", Evidence = manualMapSamples, IsMcbeSpecific = true, MatchKind = "MCBE" });
            if (privSyscalls >= 2 || privTrampolines >= 3)
                findings.Add(new Finding { Severity = Severity.Critical, Category = FindingCategory.ProcessAndMemory, Score = Math.Min(82 + (privSyscalls + privTrampolines) * 2, 98), Title = $"Шеллкод/хуки в RAM ({privSyscalls + privTrampolines})", Description = "В приватной исполняемой памяти Minecraft найдены syscall-стабы или трамплины", TargetPath = $"Minecraft.Windows.exe (PID {mcProc.Id})", Evidence = codeLogicSamples, IsMcbeSpecific = true, MatchKind = "MCBE" });
            if (rwxRegions >= 2 || totalRwx >= 512 * 1024)
                findings.Add(new Finding { Severity = rwxRegions >= 4 || totalRwx >= 2 * 1024 * 1024 ? Severity.High : Severity.Medium, Category = FindingCategory.ProcessAndMemory, Score = rwxRegions >= 4 ? 70 : 48, Title = $"RWX память Minecraft ({rwxRegions})", Description = $"Приватные RWX области ({totalRwx / 1024} КБ)", TargetPath = $"Minecraft.Windows.exe (PID {mcProc.Id})", Evidence = rwxSamples, IsMcbeSpecific = true, MatchKind = "MCBE" });
        }
        catch { }
        finally { if (hProc != IntPtr.Zero) CloseHandle(hProc); }
    }

    private static void CheckInlineHooks(IntPtr hProc, Process mcProc, List<(long Start, long End, string Path)> mods, List<Finding> findings)
    {
        var hookHits = new List<string>();
        bool hitsPrivateMemory = false;
        var targets = new (string Dll, string Fn)[]
        {
            ("user32.dll", "GetAsyncKeyState"),
            ("user32.dll", "GetKeyState"),
            ("user32.dll", "GetRawInputData"),
            ("user32.dll", "ClipCursor"),
            ("user32.dll", "SetWindowDisplayAffinity"),
            ("kernel32.dll", "QueryPerformanceCounter"),
            ("kernel32.dll", "GetTickCount64")
        };

        byte[] remoteBytes = new byte[14];
        byte[] localBytes = new byte[14];
        int mbiSz = Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();

        foreach (var (dll, fn) in targets)
        {
            try
            {
                IntPtr hLocal = GetModuleHandle(dll);
                if (hLocal == IntPtr.Zero) continue;
                IntPtr localProc = GetProcAddress(hLocal, fn);
                if (localProc == IntPtr.Zero) continue;
                Marshal.Copy(localProc, localBytes, 0, 14);
                if (!ReadProcessMemory(hProc, localProc, remoteBytes, 14, out int read) || read < 6) continue;

                bool differs = remoteBytes[0] != localBytes[0] || remoteBytes[1] != localBytes[1];
                if (!differs) continue;

                long jmpTarget = 0;
                if (remoteBytes[0] == 0xE9)
                    jmpTarget = localProc.ToInt64() + 5 + BinaryPrimitives.ReadInt32LittleEndian(remoteBytes.AsSpan(1, 4));
                else if (remoteBytes[0] == 0xFF && remoteBytes[1] == 0x25 && read >= 14)
                {
                    int disp = BinaryPrimitives.ReadInt32LittleEndian(remoteBytes.AsSpan(2, 4));
                    byte[] ptrBuf = new byte[8];
                    if (ReadProcessMemory(hProc, (IntPtr)(localProc.ToInt64() + 6 + disp), ptrBuf, 8, out int pr) && pr == 8)
                        jmpTarget = BinaryPrimitives.ReadInt64LittleEndian(ptrBuf);
                }
                else if (remoteBytes[0] == 0x48 && remoteBytes[1] == 0xB8 && read >= 12 && remoteBytes[10] == 0xFF && remoteBytes[11] == 0xE0)
                    jmpTarget = BinaryPrimitives.ReadInt64LittleEndian(remoteBytes.AsSpan(2, 8));
                else
                    continue;

                if (jmpTarget <= 0) continue;
                var owner = mods.FirstOrDefault(m => jmpTarget >= m.Start && jmpTarget < m.End);
                if (!string.IsNullOrEmpty(owner.Path))
                {
                    if (CheatSignatures.IsSystemTrustedPath(owner.Path) || CatalogVerifier.IsCatalogSigned(owner.Path) || BinaryAnalyzer.VerifyAuthenticode(owner.Path).Valid)
                        continue;
                    hookHits.Add($"{dll}!{fn} -> {Path.GetFileName(owner.Path)}");
                }
                else if (VirtualQueryEx(hProc, (IntPtr)jmpTarget, out var destMbi, (UIntPtr)mbiSz) != IntPtr.Zero && destMbi.Type == 0x20000)
                {
                    hitsPrivateMemory = true;
                    hookHits.Add($"{dll}!{fn} -> MEM_PRIVATE 0x{jmpTarget:X}");
                }
            }
            catch { }
        }

        if (hookHits.Count > 0)
        {
            findings.Add(new Finding
            {
                Severity = hitsPrivateMemory ? Severity.Critical : Severity.High,
                Category = FindingCategory.ProcessAndMemory,
                Score = hitsPrivateMemory ? 92 : 82,
                Title = $"Inline-хуки в Minecraft ({hookHits.Count})",
                Description = hitsPrivateMemory ? "Перехваты API ведут в скрытую приватную память." : "Перехваты API сторонним модулем в памяти процесса.",
                TargetPath = $"Minecraft.Windows.exe (PID {mcProc.Id})",
                Evidence = hookHits,
                IsMcbeSpecific = true,
                MatchKind = "MCBE"
            });
        }
    }

    private static void CheckSuspiciousThreads(IntPtr hProc, Process mcProc, List<(long Start, long End, string Path)> mods, List<Finding> findings)
    {
        IntPtr snap = CreateToolhelp32Snapshot(0x00000004, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return;
        var hits = new List<string>();
        int mbiSz = Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
        try
        {
            var te = new THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<THREADENTRY32>() };
            if (!Thread32First(snap, ref te)) return;
            do
            {
                if (te.th32OwnerProcessID != (uint)mcProc.Id) continue;
                IntPtr hThread = OpenThread(0x0040, false, te.th32ThreadID);
                if (hThread == IntPtr.Zero) continue;
                try
                {
                    IntPtr startAddr = IntPtr.Zero;
                    int status = NtQueryInformationThread(hThread, 9, ref startAddr, IntPtr.Size, out _);
                    long sa = startAddr.ToInt64();
                    if (status != 0 || sa <= 0x10000) continue;
                    bool inModule = mods.Any(m => sa >= m.Start && sa < m.End);
                    if (inModule) continue;
                    if (VirtualQueryEx(hProc, startAddr, out var mbi, (UIntPtr)mbiSz) != IntPtr.Zero && mbi.Type == 0x20000)
                        hits.Add($"TID {te.th32ThreadID} -> MEM_PRIVATE 0x{sa:X}");
                }
                finally { CloseHandle(hThread); }
            }
            while (Thread32Next(snap, ref te) && hits.Count < 8);
        }
        catch { }
        finally { CloseHandle(snap); }

        if (hits.Count > 0)
        {
            findings.Add(new Finding
            {
                Severity = Severity.Critical,
                Category = FindingCategory.ProcessAndMemory,
                Score = 94,
                Title = $"Скрытый поток в Minecraft ({hits.Count})",
                Description = "Поток запущен из приватной памяти вне модулей (manual-map / shellcode).",
                TargetPath = $"Minecraft.Windows.exe (PID {mcProc.Id})",
                Evidence = hits,
                IsMcbeSpecific = true,
                MatchKind = "MCBE"
            });
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct THREADENTRY32
    {
        public uint dwSize, cntUsage, th32ThreadID, th32OwnerProcessID;
        public int tpBasePri, tpDeltaPri;
        public uint dwFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION { public IntPtr BaseAddress, AllocationBase; public uint AllocationProtect; public IntPtr RegionSize; public uint State, Protect, Type; }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr VirtualQueryEx(IntPtr hProc, IntPtr addr, out MEMORY_BASIC_INFORMATION mbi, UIntPtr len);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ReadProcessMemory(IntPtr hProc, IntPtr baseAddr, byte[] buf, int size, out int read);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr GetModuleHandle(string lpModuleName);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)] private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool Thread32First(IntPtr snap, ref THREADENTRY32 te);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool Thread32Next(IntPtr snap, ref THREADENTRY32 te);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenThread(uint access, bool inherit, uint threadId);
    [DllImport("ntdll.dll")] private static extern int NtQueryInformationThread(IntPtr hThread, int infoClass, ref IntPtr info, int infoLen, out int retLen);
}
