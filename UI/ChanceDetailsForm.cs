using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using BedrockCheatScanner.Core;

namespace BedrockCheatScanner.UI;

internal sealed class ChanceDetailsForm : Form
{
    private static readonly Color Bg = Color.FromArgb(28, 28, 28);
    private static readonly Color BarBg = Color.FromArgb(37, 37, 38);
    private static readonly Color Border = Color.FromArgb(60, 60, 62);
    private static readonly Color TextCol = Color.FromArgb(228, 228, 228);

    public ChanceDetailsForm(ChanceBreakdown b)
    {
        Text = "Общая оценка ПК — MystHunter";
        StartPosition = FormStartPosition.CenterParent;
        Size = new Size(600, 520);
        MinimumSize = new Size(480, 360);
        BackColor = Bg;
        ForeColor = TextCol;
        Font = new Font("Segoe UI", 9f);
        KeyPreview = true;
        KeyDown += (_, e) => { if (e.KeyCode == Keys.Escape) Close(); };

        var header = new TableLayoutPanel { Dock = DockStyle.Top, Height = 58, ColumnCount = 2, RowCount = 1, BackColor = BarBg, Padding = new Padding(14, 0, 14, 0), Margin = Padding.Empty };
        header.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 140f));
        var lblTitle = new Label
        {
            Text = $"{b.Label}  •  Оценка ПК: {b.Grade} ({b.CleanScore}/100 чистоты)\nУверенность: {b.Confidence}  •  Групп улик: {b.ActivePillars}",
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft,
            ForeColor = TextCol,
            Font = new Font("Segoe UI", 9.5f)
        };
        var lblPct = new Label
        {
            Text = $"{b.Percent}%",
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleRight,
            Font = new Font("Segoe UI", 17f, FontStyle.Bold),
            ForeColor = b.Percent >= 70 ? Color.FromArgb(232, 92, 92) : b.Percent >= 45 ? Color.FromArgb(228, 158, 76) : b.Percent >= 25 ? Color.FromArgb(216, 196, 94) : Color.FromArgb(107, 196, 141)
        };
        header.Controls.Add(lblTitle, 0, 0);
        header.Controls.Add(lblPct, 1, 0);

        var lineTop = new Panel { Dock = DockStyle.Top, Height = 1, BackColor = Border };
        var host = new Panel { Dock = DockStyle.Fill, BackColor = Bg, Padding = new Padding(14, 10, 6, 10) };
        var box = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            WordWrap = true,
            BackColor = Bg,
            ForeColor = TextCol,
            BorderStyle = BorderStyle.None,
            Font = new Font("Consolas", 9.5f),
            Text = BuildText(b)
        };
        box.SelectionStart = 0;
        box.SelectionLength = 0;
        host.Controls.Add(box);

        var bottom = new Panel { Dock = DockStyle.Bottom, Height = 42, BackColor = BarBg };
        var lineBot = new Panel { Dock = DockStyle.Top, Height = 1, BackColor = Border };
        var btnCopy = MakeBtn("Копировать", 10, 96);
        var btnClose = MakeBtn("Закрыть", bottom.Width - 96, 86);
        btnClose.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        btnCopy.Click += (_, _) => { try { Clipboard.SetText(box.Text); } catch { } };
        btnClose.Click += (_, _) => Close();
        bottom.Controls.AddRange([btnCopy, btnClose, lineBot]);

        Controls.Add(host);
        Controls.Add(lineTop);
        Controls.Add(header);
        Controls.Add(bottom);

        void ApplyDark()
        {
            try
            {
                int v = 1;
                DwmSetWindowAttribute(Handle, 20, ref v, sizeof(int));
                if (box.IsHandleCreated) SetWindowTheme(box.Handle, "DarkMode_Explorer", null);
            }
            catch { }
        }
        ApplyDark();
        Shown += (_, _) => ApplyDark();
    }

    private static Button MakeBtn(string text, int x, int w)
    {
        var b = new Button { Text = text, Size = new Size(w, 26), Location = new Point(x, 8), BackColor = Color.FromArgb(50, 50, 52), ForeColor = TextCol, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
        b.FlatAppearance.BorderColor = Border;
        b.FlatAppearance.BorderSize = 1;
        return b;
    }

    private static string Bar(int pct)
    {
        int filled = Math.Clamp((int)Math.Round(pct / 10.0), 0, 10);
        return new string('█', filled) + new string('░', 10 - filled);
    }

    private static string BuildText(ChanceBreakdown b)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Вердикт:      {b.Label}  ({b.Percent}% шанс чита MCBE)");
        sb.AppendLine($"Оценка ПК:    {b.Grade}  ({b.CleanScore}/100 чистоты)");
        sb.AppendLine($"Совет:        {b.Recommendation}");
        sb.AppendLine($"Запуски 55+:  {b.LatestHighRiskRun}");
        sb.AppendLine($"Прицельность: MCBE: {b.McbeSpecificCount}  |  Повед.: {b.BehavioralCount}  |  Косвен.: {b.IndirectCount}");
        sb.AppendLine($"Сводка:       Крит: {b.CriticalCount}  |  Высок: {b.HighCount}  |  Сред: {b.MediumCount}  |  Низк: {b.LowCount}");

        if (b.Pillars.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("ГРУППЫ УЛИК");
            foreach (var p in b.Pillars)
                sb.AppendLine($"  {Bar(p.ScorePercent)} {p.ScorePercent,3}%  {p.Label} ({p.Count})");
        }

        if (b.TopReasons.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("ГЛАВНЫЕ ПРИЧИНЫ");
            foreach (var r in b.TopReasons)
                sb.AppendLine($"  • {r}");
        }

        if (b.Rows.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("ВКЛАД КАТЕГОРИЙ");
            foreach (var r in b.Rows)
                sb.AppendLine($"  - {r.Label,-24} {r.ContributionPercent,3}%  ({r.Count} шт.)");
        }

        if (b.CorroborationBonus > 0)
        {
            sb.AppendLine();
            sb.AppendLine($"Бонус подтверждения: +{b.CorroborationBonus}% (совпадение {b.ActivePillars} независимых групп улик).");
        }

        sb.AppendLine();
        sb.AppendLine("ШКАЛА РИСКА (1-100)");
        sb.AppendLine("  80-100  Критический — прямые улики чита, инжекта или клона подписи");
        sb.AppendLine("  60-79   Высокий     — сильная подозрительная логика или зачистка следов");
        sb.AppendLine("  35-59   Средний     — косвенный признак, проверьте вручную");
        sb.AppendLine("   1-34   Низкий      — слабая аномалия");
        return sb.ToString();
    }

    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int val, int size);
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] private static extern int SetWindowTheme(IntPtr hWnd, string sub, string? list);
}
