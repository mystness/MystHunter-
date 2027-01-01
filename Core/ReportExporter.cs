using System.Net;
using System.Text;
using System.Text.Json;
using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.Core;

public static class ReportExporter
{
    public static string ExportHtml(ScanReport report, string outputDir)
    {
        Directory.CreateDirectory(outputDir);
        string p = Path.Combine(outputDir, $"MystHunter_{DateTime.Now:yyyyMMdd_HHmmss}.html");
        var sb = new StringBuilder();
        foreach (var f in report.Findings) { sb.AppendLine($"<div class='c'><b>[{WebUtility.HtmlEncode(f.SeverityLabel)} {f.Score}]</b> {WebUtility.HtmlEncode(f.Title)}<br><code>{WebUtility.HtmlEncode(f.TargetPath)}</code><ul>"); foreach (var e in f.Evidence) sb.AppendLine($"<li>{WebUtility.HtmlEncode(e)}</li>"); sb.AppendLine("</ul></div>"); }
        File.WriteAllText(p, $"<!DOCTYPE html><html lang='ru'><head><meta charset='UTF-8'><title>MystHunter</title><style>body{{background:#1c1c1c;color:#e4e4e4;font-family:'Segoe UI',sans-serif;padding:20px}}.c{{background:#252526;border:1px solid #3c3c3e;padding:12px;margin:8px 0}}code{{color:#9cdcfe}}</style></head><body><h2>MystHunter — {WebUtility.HtmlEncode(report.Verdict)}</h2>{sb}</body></html>", Encoding.UTF8);
        return p;
    }
    public static string ExportJson(ScanReport report, string outputDir) { Directory.CreateDirectory(outputDir); string p = Path.Combine(outputDir, $"MystHunter_{DateTime.Now:yyyyMMdd_HHmmss}.json"); File.WriteAllText(p, JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }), Encoding.UTF8); return p; }
    public static string ExportTxt(ScanReport report, string outputDir) { Directory.CreateDirectory(outputDir); string p = Path.Combine(outputDir, $"MystHunter_{DateTime.Now:yyyyMMdd_HHmmss}.txt"); var sb = new StringBuilder(); sb.AppendLine($"MystHunter | {report.Verdict} | {report.Duration.TotalSeconds:F1} с"); foreach (var f in report.Findings) { sb.AppendLine($"[{f.SeverityLabel} {f.Score}] {f.TargetPath}"); foreach (var e in f.Evidence) sb.AppendLine($"  - {e}"); } File.WriteAllText(p, sb.ToString(), Encoding.UTF8); return p; }
}
