using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using BedrockCheatScanner.Core;
using BedrockCheatScanner.Models;
using BedrockCheatScanner.UI;

namespace BedrockCheatScanner;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length > 0) return RunCli(args);
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
        return 0;
    }

    private static int RunCli(string[] args)
    {
        try { AttachConsole(-1); } catch { }
        try { Console.OutputEncoding = Encoding.UTF8; } catch { }
        var options = new ScanOptions();
        bool html = false, json = false, txt = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i].ToLowerInvariant())
            {
                case "--quick": options.Mode = ScanMode.Quick; break;
                case "--full": options.Mode = ScanMode.Full; break;
                case "--deep": options.Mode = ScanMode.Deep; break;
                case "--path": if (i + 1 < args.Length) { options.Mode = ScanMode.CustomPath; options.CustomPath = args[++i]; options.ScanForensics = false; options.ScanMemory = false; } break;
                case "--html": html = true; options.ComputeHashesForHits = true; break;
                case "--json": json = true; options.ComputeHashesForHits = true; break;
                case "--txt": txt = true; options.ComputeHashesForHits = true; break;
                case "--out": if (i + 1 < args.Length) options.OutputDirectory = args[++i]; break;
            }
        }
        var report = ScanEngine.Run(options);
        string outDir = options.OutputDirectory ?? Path.GetDirectoryName(Environment.ProcessPath) ?? Environment.CurrentDirectory;
        if (html) ReportExporter.ExportHtml(report, outDir);
        if (txt) ReportExporter.ExportTxt(report, outDir);
        if (json) ReportExporter.ExportJson(report, outDir);
        Console.WriteLine($"MystHunter | {report.Verdict} | {report.Duration.TotalSeconds:F1} с | {report.Stats.FilesScanned} файлов");
        foreach (var f in report.Findings) Console.WriteLine($"  [{f.SeverityLabel} {f.Score}] {f.TargetPath}");
        return report.Findings.Any(f => f.Severity == Severity.Critical) ? 2 : report.Findings.Any(f => f.Severity == Severity.High) ? 1 : 0;
    }

    [DllImport("kernel32.dll")] private static extern bool AttachConsole(int dwProcessId);
}
