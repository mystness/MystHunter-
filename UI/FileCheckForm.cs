using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using BedrockCheatScanner.Analyzers;
using BedrockCheatScanner.Core;
using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.UI;

internal sealed class FileCheckForm : Form
{
    private static readonly Color Bg = Color.FromArgb(28, 28, 28);
    private static readonly Color BarBg = Color.FromArgb(37, 37, 38);
    private static readonly Color Border = Color.FromArgb(60, 60, 62);
    private static readonly Color TextCol = Color.FromArgb(228, 228, 228);
    private static readonly Color MutedCol = Color.FromArgb(148, 148, 152);

    private readonly Label _lblVerdict;
    private readonly Label _lblMeta;
    private readonly TextBox _box;
    private readonly Button _btnExplorer;
    private FileInspectionReport _report;

    public FileCheckForm(FileInspectionReport report)
    {
        _report = report;
        Text = $"Проверка: {report.FileName}";
        StartPosition = FormStartPosition.CenterParent;
        Size = new Size(760, 560);
        MinimumSize = new Size(560, 380);
        BackColor = Bg;
        ForeColor = TextCol;
        Font = new Font("Segoe UI", 9f);
        KeyPreview = true;
        KeyDown += (_, e) => { if (e.KeyCode == Keys.Escape) Close(); };

        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Margin = Padding.Empty, Padding = Padding.Empty, BackColor = Bg };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 54f));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 1f));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 1f));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 42f));

        var header = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, BackColor = BarBg, Padding = new Padding(14, 0, 14, 0), Margin = Padding.Empty };
        header.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 150f));
        _lblMeta = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = TextCol, Font = new Font("Segoe UI", 9.5f), AutoEllipsis = true };
        _lblVerdict = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleRight, Font = new Font("Segoe UI", 10.5f, FontStyle.Bold) };
        header.Controls.Add(_lblMeta, 0, 0);
        header.Controls.Add(_lblVerdict, 1, 0);

        var host = new Panel { Dock = DockStyle.Fill, BackColor = Bg, Padding = new Padding(14, 10, 6, 10) };
        _box = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            WordWrap = true,
            BackColor = Bg,
            ForeColor = TextCol,
            BorderStyle = BorderStyle.None,
            Font = new Font("Consolas", 9.5f)
        };
        host.Controls.Add(_box);

        var bottom = new Panel { Dock = DockStyle.Fill, BackColor = BarBg };
        _btnExplorer = Btn("В проводнике", 10, 110);
        var btnCopy = Btn("Копировать", 128, 96);
        var btnOther = Btn("Другой файл...", 232, 116);
        var btnClose = Btn("Закрыть", bottom.Width - 96, 86);
        btnClose.Anchor = AnchorStyles.Top | AnchorStyles.Right;

        _btnExplorer.Click += (_, _) =>
        {
            try
            {
                if (File.Exists(_report.FilePath))
                    Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{_report.FilePath}\"") { UseShellExecute = true });
            }
            catch { }
        };
        btnCopy.Click += (_, _) => { try { Clipboard.SetText(_box.Text); } catch { } };
        btnOther.Click += (_, _) =>
        {
            using var dlg = new OpenFileDialog { Filter = "Программы и модули (*.exe;*.dll;*.asi;*.sys)|*.exe;*.dll;*.asi;*.sys|Все файлы (*.*)|*.*" };
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            Cursor = Cursors.WaitCursor;
            try { _report = SingleFileInspector.Inspect(dlg.FileName); RenderReport(); }
            finally { Cursor = Cursors.Default; }
        };
        btnClose.Click += (_, _) => Close();
        bottom.Controls.AddRange([_btnExplorer, btnCopy, btnOther, btnClose]);

        root.Controls.Add(header, 0, 0);
        root.Controls.Add(new Panel { Dock = DockStyle.Fill, BackColor = Border, Margin = Padding.Empty }, 0, 1);
        root.Controls.Add(host, 0, 2);
        root.Controls.Add(new Panel { Dock = DockStyle.Fill, BackColor = Border, Margin = Padding.Empty }, 0, 3);
        root.Controls.Add(bottom, 0, 4);
        Controls.Add(root);

        RenderReport();
        ApplyDark();
        Shown += (_, _) => ApplyDark();
    }

    private void RenderReport()
    {
        var r = _report;
        Text = $"Проверка: {r.FileName}";
        _lblMeta.Text = $"{r.FileName}\n{r.Summary}";
        _lblVerdict.Text = $"{r.Verdict}\nРиск: {r.RiskScore}/100";
        _lblVerdict.ForeColor = r.RiskScore == 0
            ? Color.FromArgb(107, 196, 141)
            : r.Severity switch
            {
                Severity.Critical => Color.FromArgb(232, 92, 92),
                Severity.High => Color.FromArgb(228, 158, 76),
                Severity.Medium => Color.FromArgb(216, 196, 94),
                _ => MutedCol
            };
        _btnExplorer.Enabled = File.Exists(r.FilePath);
        _box.Text = BuildText(r);
        _box.SelectionStart = 0;
        _box.SelectionLength = 0;
    }

    private static string BuildText(FileInspectionReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("ИНФОРМАЦИЯ");
        sb.AppendLine($"  Вердикт:    {r.Verdict} ({r.RiskScore}/100)");
        sb.AppendLine($"  Смысл:      {ChanceEvaluator.DescribeRiskScore(r.RiskScore)}");
        sb.AppendLine($"  Файл:       {r.FilePath}");
        sb.AppendLine($"  Размер:     {FmtBytes(r.FileSize)}");
        sb.AppendLine($"  Создан:     {r.CreatedUtc.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
        sb.AppendLine($"  Изменён:    {r.ModifiedUtc.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
        if (!string.IsNullOrEmpty(r.Sha256)) sb.AppendLine($"  SHA-256:    {r.Sha256}");
        sb.AppendLine($"  Формат:     {(r.IsPe ? (r.IsDotNet ? $".NET ({r.Arch})" : $"Native PE ({r.Arch})") : "Не PE")}");
        sb.AppendLine($"  Подпись:    {r.SignatureStatus}");
        if (r.IsPe)
        {
            sb.AppendLine($"  Энтропия:   {r.GlobalEntropy:F2}/8.0 (макс. секции: {r.MaxSectionEntropy:F2})");
            sb.AppendLine($"  Секции:     {r.SectionCount} | Импорты: {r.ImportCount} | Экспорт: {(r.ExportCount > 0 ? "есть" : "нет")}");
            if (r.OverlaySize > 0) sb.AppendLine($"  Overlay:    {FmtBytes(r.OverlaySize)} (энтр. {r.OverlayEntropy:F2})");
        }

        sb.AppendLine();
        sb.AppendLine("ПОСЛЕДНИЙ ЗАПУСК / ИСПОЛЬЗОВАНИЕ");
        if (r.LastRunUtc.HasValue)
            sb.AppendLine($"  Последний:  {r.LastRunUtc.Value.ToLocalTime():dd.MM.yyyy HH:mm:ss} ({r.LastRunSource})");
        else
            sb.AppendLine("  Последний:  нет записей о запуске");
        if (r.FirstRunUtc.HasValue)
            sb.AppendLine($"  Первый:     {r.FirstRunUtc.Value.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
        if (r.RunCount.HasValue && r.RunCount.Value > 0)
            sb.AppendLine($"  Запусков:   {r.RunCount.Value}");
        foreach (var src in r.ExecutionSources)
            sb.AppendLine($"  - {src}");

        if (!string.IsNullOrWhiteSpace(r.WhyCheatText))
        {
            sb.AppendLine();
            sb.AppendLine("ПОЧЕМУ ЭТО ЧИТ");
            foreach (string line in r.WhyCheatText.Split('\n'))
                sb.AppendLine($"  {line.TrimEnd()}");
        }

        if (r.McbeProfile != null)
        {
            sb.AppendLine();
            sb.AppendLine($"MCBE ПРОФИЛЬ: {(r.McbeProfile.IsMcbeTarget ? $"ДА — нацелен на Minecraft Bedrock (оценка {r.McbeProfile.Score}/100)" : !string.IsNullOrEmpty(r.McbeProfile.OtherGameProfile) ? $"НЕТ — другая игра ({r.McbeProfile.OtherGameProfile})" : "НЕТ — явных признаков движка MCBE не найдено")}");
            foreach (var me in r.McbeProfile.Evidence)
                sb.AppendLine($"  • {me}");
        }

        if (!string.IsNullOrWhiteSpace(r.DecompiledProject))
        {
            sb.AppendLine();
            sb.AppendLine("РАЗОБРАННЫЙ ПРОЕКТ");
            foreach (string line in r.DecompiledProject.Split('\n'))
                sb.AppendLine($"  {line.TrimEnd()}");
        }
        else if (r.ReconstructedLogic.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine($"ВОССТАНОВЛЕННАЯ ЛОГИКА ({r.ReconstructedLogic.Count})");
            foreach (var lf in r.ReconstructedLogic)
                sb.AppendLine($"  [{lf.Category} @ {lf.Location}] {lf.Detail}");
        }

        if (r.Suspicions.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine($"ПОДОЗРЕНИЯ ({r.Suspicions.Count})");
            foreach (var s in r.Suspicions) sb.AppendLine($"  [!] {s}");
        }

        if (r.CleanReasons.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine(r.RiskScore == 0 ? "ПОЧЕМУ ФАЙЛ ЧИСТЫЙ" : "ПРИЗНАКИ НОРМЫ");
            foreach (var c in r.CleanReasons) sb.AppendLine($"  [OK] {c}");
        }

        sb.AppendLine();
        sb.AppendLine("ВЫПОЛНЕННЫЕ ПРОВЕРКИ");
        foreach (var ch in r.Checks)
            sb.AppendLine($"  [{ch.Status,-2}] {ch.Name,-20} {ch.Detail}");

        if (r.MatchedStrings.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("НАЙДЕННЫЕ ВНУТРЕННИЕ СТРОКИ");
            foreach (var s in r.MatchedStrings) sb.AppendLine($"  - {s}");
        }
        return sb.ToString();
    }

    private void ApplyDark()
    {
        try
        {
            int v = 1;
            DwmSetWindowAttribute(Handle, 20, ref v, sizeof(int));
            if (_box.IsHandleCreated) SetWindowTheme(_box.Handle, "DarkMode_Explorer", null);
        }
        catch { }
    }

    private static Button Btn(string t, int x, int w)
    {
        var b = new Button { Text = t, Location = new Point(x, 8), Size = new Size(w, 26), BackColor = Color.FromArgb(50, 50, 52), ForeColor = TextCol, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
        b.FlatAppearance.BorderColor = Border;
        b.FlatAppearance.BorderSize = 1;
        return b;
    }

    private static string FmtBytes(long b) => b < 1024 ? $"{b} Б" : b < 1048576 ? $"{b / 1024.0:F0} КБ" : $"{b / 1048576.0:F1} МБ";

    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int val, int size);
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] private static extern int SetWindowTheme(IntPtr hWnd, string sub, string? list);
}
