using System.Diagnostics;
using System.Drawing;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;
using BedrockCheatScanner.Analyzers;
using BedrockCheatScanner.Core;
using BedrockCheatScanner.Database;
using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.UI;

internal sealed class ItemViewerForm : Form
{
    private readonly string _realPath, _targetPath;
    private readonly TextBox _box;
    private static readonly Color Bg = Color.FromArgb(28, 28, 28), BarBg = Color.FromArgb(37, 37, 38), Border = Color.FromArgb(60, 60, 62), TextCol = Color.FromArgb(228, 228, 228);

    public ItemViewerForm(Finding f)
    {
        _targetPath = f.TargetPath;
        _realPath = ResolvePath(f.TargetPath);
        Text = Path.GetFileName(_realPath.Length > 0 ? _realPath : f.Title);
        StartPosition = FormStartPosition.CenterParent;
        Size = new Size(760, 520);
        MinimumSize = new Size(520, 360);
        BackColor = Bg; ForeColor = TextCol; Font = new Font("Segoe UI", 9f);
        KeyPreview = true; KeyDown += (_, e) => { if (e.KeyCode == Keys.Escape) Close(); };

        var host = new Panel { Dock = DockStyle.Fill, BackColor = Bg, Padding = new Padding(12, 10, 4, 10) };
        _box = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, WordWrap = true, BackColor = Bg, ForeColor = TextCol, BorderStyle = BorderStyle.None, Font = new Font("Consolas", 9.5f) };
        host.Controls.Add(_box);

        var bottom = new Panel { Dock = DockStyle.Bottom, Height = 42, BackColor = BarBg };
        var line = new Panel { Dock = DockStyle.Top, Height = 1, BackColor = Border };
        bool exists = !string.IsNullOrEmpty(_realPath) && (File.Exists(_realPath) || Directory.Exists(_realPath));
        bool isFile = !string.IsNullOrEmpty(_realPath) && File.Exists(_realPath);
        var bF = Btn("В проводнике", 10, 110, exists); var bO = Btn("Открыть", 128, 86, exists);
        var bD = Btn("Разобрать...", 222, 102, isFile);
        var bC = Btn("Копировать путь", 332, 126, true); var bX = Btn("Закрыть", bottom.Width - 96, 86, true);
        bX.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        bF.Click += (_, _) => { try { Process.Start(new ProcessStartInfo("explorer.exe", File.Exists(_realPath) ? $"/select,\"{_realPath}\"" : $"\"{_realPath}\"") { UseShellExecute = true }); } catch { } };
        bO.Click += (_, _) => { try { Process.Start(new ProcessStartInfo(_realPath) { UseShellExecute = true }); } catch { } };
        bD.Click += (_, _) => { if (!isFile) return; Cursor = Cursors.WaitCursor; try { var rep = SingleFileInspector.Inspect(_realPath); using var d = new FileCheckForm(rep); d.ShowDialog(this); } catch { } finally { Cursor = Cursors.Default; } };
        bC.Click += (_, _) => { try { Clipboard.SetText(string.IsNullOrEmpty(_realPath) ? _targetPath : _realPath); } catch { } };
        bX.Click += (_, _) => Close();
        bottom.Controls.AddRange([bF, bO, bD, bC, bX, line]);

        Controls.Add(host); Controls.Add(bottom);
        _box.Text = BuildText(f); _box.SelectionStart = 0; _box.SelectionLength = 0;
        ApplyDark(); Shown += (_, _) => ApplyDark();
    }

    private void ApplyDark() { try { int v = 1; DwmSetWindowAttribute(Handle, 20, ref v, sizeof(int)); if (_box.IsHandleCreated) SetWindowTheme(_box.Handle, "DarkMode_Explorer", null); } catch { } }

    private string BuildText(Finding f)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Файл:   {f.TargetPath}");
        sb.AppendLine($"Риск:   {f.Score}/100 ({f.CategoryLabel}){(!string.IsNullOrEmpty(f.MatchKind) ? $"  •  [{f.MatchKind}]" : "")}");
        sb.AppendLine($"Смысл:  {ChanceEvaluator.DescribeRiskScore(f.Score)}");
        if (f.Timestamp.HasValue && f.Timestamp.Value > DateTimeOffset.MinValue) sb.AppendLine($"Дата:   {f.Timestamp.Value.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
        if (f.LastRunUtc.HasValue) sb.AppendLine($"Запуск: {f.LastRunUtc.Value.ToLocalTime():dd.MM.yyyy HH:mm:ss} ({f.LastRunSource}){(f.RunCount > 0 ? $"  •  запусков: {f.RunCount}" : "")}");
        if (f.FileSize.HasValue && f.FileSize.Value > 0) sb.AppendLine($"Размер: {FmtBytes(f.FileSize.Value)}");
        string? sha = f.Sha256;
        if (string.IsNullOrEmpty(sha) && !string.IsNullOrEmpty(_realPath) && File.Exists(_realPath))
            try { if (new FileInfo(_realPath).Length <= 80L * 1024 * 1024) { using var fs = new FileStream(_realPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); sha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant(); } } catch { }
        if (!string.IsNullOrEmpty(sha)) sb.AppendLine($"SHA256: {sha}");
        if (f.ExecutionSources.Count > 0) { sb.AppendLine(); sb.AppendLine("ИСТОРИЯ ИСПОЛЬЗОВАНИЯ"); foreach (var s in f.ExecutionSources) sb.AppendLine($"- {s}"); }
        if (f.Evidence.Count > 0) { sb.AppendLine(); sb.AppendLine("УЛИКИ И ПРИЗНАКИ"); foreach (var e in f.Evidence) sb.AppendLine($"- {e}"); }
        if (!string.IsNullOrEmpty(_realPath) && File.Exists(_realPath) && BinaryAnalyzer.HasMzPeHeader(_realPath))
        {
            try
            {
                var rep = SingleFileInspector.Inspect(_realPath);
                if (!string.IsNullOrWhiteSpace(rep.WhyCheatText))
                {
                    sb.AppendLine();
                    sb.AppendLine("ПОЧЕМУ ЭТО ЧИТ");
                    foreach (string l in rep.WhyCheatText.Split('\n')) sb.AppendLine("  " + l.TrimEnd());
                }
                if (!string.IsNullOrWhiteSpace(rep.DecompiledProject))
                {
                    sb.AppendLine();
                    sb.AppendLine("РАЗОБРАННЫЙ ПРОЕКТ");
                    foreach (string l in rep.DecompiledProject.Split('\n')) sb.AppendLine("  " + l.TrimEnd());
                }
            }
            catch { }
        }
        else
        {
            string prev = Preview();
            if (!string.IsNullOrEmpty(prev)) { sb.AppendLine(); sb.AppendLine(prev); }
        }
        return sb.ToString();
    }

    private string Preview()
    {
        if (_targetPath.Contains(" :: ", StringComparison.Ordinal))
        {
            var p = _targetPath.Split(" :: ", 2);
            if (File.Exists(p[0])) try { using var fs = new FileStream(p[0], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); using var z = new ZipArchive(fs, ZipArchiveMode.Read); var e = z.Entries.FirstOrDefault(x => x.FullName.Replace('\\', '/').Equals(p[1].Replace('\\', '/'), StringComparison.OrdinalIgnoreCase)); if (e != null && e.Length <= 512 * 1024) { using var s = e.Open(); using var sr = new StreamReader(s, Encoding.UTF8, true); return sr.ReadToEnd(); } } catch { }
        }
        if (string.IsNullOrEmpty(_realPath)) return "";
        if (Directory.Exists(_realPath)) { var sb = new StringBuilder(); try { foreach (var e in Directory.EnumerateFileSystemEntries(_realPath).Take(100)) sb.AppendLine(Path.GetFileName(e) + (Directory.Exists(e) ? "\\" : "")); } catch { } return sb.ToString(); }
        if (!File.Exists(_realPath)) return "";
        string ext = Path.GetExtension(_realPath).ToLowerInvariant();
        if (CheatSignatures.ScriptAndConfigExtensions.Contains(ext)) try { using var fs = new FileStream(_realPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); using var sr = new StreamReader(fs, Encoding.UTF8, true); char[] b = new char[16384]; return new string(b, 0, sr.Read(b, 0, b.Length)); } catch { }
        else if (CheatSignatures.ZipLikeExtensions.Contains(ext)) try { using var fs = new FileStream(_realPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); using var z = new ZipArchive(fs, ZipArchiveMode.Read); var sb = new StringBuilder(); foreach (var e in z.Entries.Take(100)) sb.AppendLine($"{e.FullName} ({FmtBytes(e.Length)})"); return sb.ToString(); } catch { }
        else try { using var fs = new FileStream(_realPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); int tr = (int)Math.Min(fs.Length, 512 * 1024); byte[] buf = new byte[tr]; int r = fs.Read(buf, 0, tr); return string.Join(Environment.NewLine, SampleStr(buf, r)); } catch { }
        return "";
    }

    private static List<string> SampleStr(byte[] buf, int len)
    {
        string[] kw = ["minecraft", "s-1-15-2-1", "clientinstance", "localplayer", ".pdb", "virtualallocex", "writeprocessmemory", "readprocessmemory", "createremotethread", "setwindowdisplayaffinity", "getasynckeystate", "virtualprotect", "ntunmapviewofsection", "icacls"];
        var h = new HashSet<string>(StringComparer.OrdinalIgnoreCase); int st = -1;
        for (int i = 0; i < len && h.Count < 30; i++)
        {
            if (buf[i] >= 0x20 && buf[i] <= 0x7E) { if (st < 0) st = i; }
            else { if (st >= 0 && i - st is >= 6 and <= 140) { string s = Encoding.ASCII.GetString(buf, st, i - st), l = s.ToLowerInvariant(); if (kw.Any(k => l.Contains(k, StringComparison.Ordinal))) h.Add(s); } st = -1; }
        }
        return h.ToList();
    }

    private static string ResolvePath(string tp)
    {
        if (string.IsNullOrWhiteSpace(tp)) return "";
        int rb = tp.IndexOf("[в корзине: ", StringComparison.OrdinalIgnoreCase);
        if (rb >= 0) { int e = tp.IndexOf(']', rb); if (e > rb + 12) return tp[(rb + 12)..e].Trim(); }
        int sp = tp.IndexOf(" :: ", StringComparison.Ordinal);
        return sp > 0 ? tp[..sp].Trim() : tp.Trim();
    }

    private static Button Btn(string t, int x, int w, bool en) { var b = new Button { Text = t, Location = new Point(x, 8), Size = new Size(w, 26), BackColor = Color.FromArgb(50, 50, 52), ForeColor = TextCol, FlatStyle = FlatStyle.Flat, Enabled = en, Cursor = Cursors.Hand }; b.FlatAppearance.BorderColor = Border; b.FlatAppearance.BorderSize = 1; return b; }
    private static string FmtBytes(long b) => b < 1024 ? $"{b} Б" : b < 1048576 ? $"{b / 1024.0:F0} КБ" : $"{b / 1048576.0:F1} МБ";

    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int val, int size);
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] private static extern int SetWindowTheme(IntPtr hWnd, string sub, string? list);
}
