using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using BedrockCheatScanner.Analyzers;
using BedrockCheatScanner.Core;
using BedrockCheatScanner.Models;

namespace BedrockCheatScanner.UI;

internal sealed class MainForm : Form
{
    private static readonly Color Bg = Color.FromArgb(28, 28, 28);
    private static readonly Color BarBg = Color.FromArgb(37, 37, 38);
    private static readonly Color RowAlt = Color.FromArgb(32, 32, 33);
    private static readonly Color RowLine = Color.FromArgb(40, 40, 42);
    private static readonly Color Border = Color.FromArgb(60, 60, 62);
    private static readonly Color InputBg = Color.FromArgb(30, 30, 30);
    private static readonly Color BtnActiveBg = Color.FromArgb(66, 66, 70);
    private static readonly Color SelBg = Color.FromArgb(49, 73, 102);
    private static readonly Color TextCol = Color.FromArgb(228, 228, 228);
    private static readonly Color MutedCol = Color.FromArgb(148, 148, 152);

    private readonly Button _btnRun;
    private readonly Button _btnChance;
    private readonly Button _btnFilter;
    private readonly ContextMenuStrip _filterMenu;
    private int _filterIdx;
    private readonly TextBox _txtSearch;
    private readonly ToolTip _tip;
    private readonly ListView _list;
    private readonly ProgressBar _progress;
    private readonly Label _lblStatus;

    private CancellationTokenSource? _cts;
    private List<Finding> _findings = new();
    private ChanceBreakdown? _lastChance;
    private bool _scanning, _fittingColumns, _sortAsc, _autoStarted;
    private int _sortCol = 4;
    private DarkHeaderWindow? _darkHeader;

    public MainForm()
    {
        Text = "MystHunter";
        StartPosition = FormStartPosition.CenterScreen;
        Size = new Size(1080, 620);
        MinimumSize = new Size(830, 400);
        BackColor = Bg;
        ForeColor = TextCol;
        Font = new Font("Segoe UI", 9f);
        DoubleBuffered = true;
        AllowDrop = true;
        DragEnter += (_, e) => { if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true) e.Effect = DragDropEffects.Copy; };
        DragDrop += (_, e) =>
        {
            if (e.Data?.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0 && File.Exists(files[0]))
                InspectSingleFile(files[0]);
        };

        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Margin = Padding.Empty, Padding = Padding.Empty, BackColor = Bg };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 44f));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 1f));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 1f));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 28f));

        var topBar = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 6, RowCount = 1, BackColor = BarBg, Padding = new Padding(10, 7, 10, 7), Margin = Padding.Empty };
        topBar.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        topBar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 112f));
        topBar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 82f));
        topBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        topBar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 168f));
        topBar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 180f));
        topBar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 142f));

        _btnRun = new Button { Text = "Сканировать", Dock = DockStyle.Fill, Margin = new Padding(0, 0, 6, 0), BackColor = Color.FromArgb(58, 86, 122), ForeColor = Color.White, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
        _btnRun.FlatAppearance.BorderColor = Color.FromArgb(78, 112, 154);
        _btnRun.FlatAppearance.BorderSize = 1;
        _btnRun.FlatAppearance.MouseOverBackColor = Color.FromArgb(68, 98, 138);
        _btnRun.Click += (_, _) => OnRunOrStop();

        var bFile = new Button { Text = "Файл...", Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, 0), BackColor = BarBg, ForeColor = TextCol, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
        bFile.FlatAppearance.BorderColor = Border;
        bFile.FlatAppearance.BorderSize = 1;
        bFile.FlatAppearance.MouseOverBackColor = BtnActiveBg;
        bFile.Click += (_, _) =>
        {
            using var dlg = new OpenFileDialog { Filter = "Программы и модули (*.exe;*.dll;*.asi;*.sys)|*.exe;*.dll;*.asi;*.sys|Все файлы (*.*)|*.*" };
            if (dlg.ShowDialog(this) == DialogResult.OK && File.Exists(dlg.FileName))
                InspectSingleFile(dlg.FileName);
        };

        string[] filterNames = ["Все категории", "Читы MCBE", "Кликеры / Лагсвитчи", "Зашифрованные", "Паки / X-Ray / Камера", "Следы / USN"];
        _btnFilter = new Button { Text = filterNames[0] + " ▾", Dock = DockStyle.Fill, Margin = new Padding(0, 0, 8, 0), BackColor = InputBg, ForeColor = TextCol, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(6, 0, 4, 0) };
        _btnFilter.FlatAppearance.BorderColor = Border;
        _btnFilter.FlatAppearance.BorderSize = 1;
        _btnFilter.FlatAppearance.MouseOverBackColor = BtnActiveBg;
        _btnFilter.FlatAppearance.MouseDownBackColor = SelBg;
        _filterMenu = new ContextMenuStrip { ShowImageMargin = false, BackColor = BarBg, ForeColor = TextCol, Renderer = new DarkMenuRenderer() };
        for (int i = 0; i < filterNames.Length; i++)
        {
            int idx = i;
            var mi = new ToolStripMenuItem(filterNames[i]) { ForeColor = TextCol, BackColor = BarBg };
            mi.Click += (_, _) => { _filterIdx = idx; _btnFilter.Text = filterNames[idx] + " ▾"; PopulateList(); };
            _filterMenu.Items.Add(mi);
        }
        _btnFilter.Click += (_, _) => _filterMenu.Show(_btnFilter, new Point(0, _btnFilter.Height));

        var searchHost = new Panel { Dock = DockStyle.Fill, Margin = new Padding(0, 1, 0, 1), Padding = new Padding(7, 4, 7, 3), BackColor = InputBg };
        searchHost.Paint += (_, e) => { using var pen = new Pen(Border); e.Graphics.DrawRectangle(pen, 0, 0, searchHost.Width - 1, searchHost.Height - 1); };
        _txtSearch = new TextBox { Dock = DockStyle.Fill, BackColor = InputBg, ForeColor = TextCol, BorderStyle = BorderStyle.None, PlaceholderText = "Поиск" };
        _txtSearch.TextChanged += (_, _) => PopulateList();
        searchHost.Controls.Add(_txtSearch);

        _tip = new ToolTip { InitialDelay = 250, AutoPopDelay = 8000 };
        _btnChance = new Button { Text = "Оценка: —", Dock = DockStyle.Fill, Margin = new Padding(8, 0, 0, 0), BackColor = InputBg, ForeColor = MutedCol, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand, Font = new Font("Segoe UI", 9f, FontStyle.Bold) };
        _btnChance.FlatAppearance.BorderColor = Border;
        _btnChance.FlatAppearance.BorderSize = 1;
        _btnChance.FlatAppearance.MouseOverBackColor = BtnActiveBg;
        _btnChance.Click += (_, _) => { if (_lastChance != null) { using var dlg = new ChanceDetailsForm(_lastChance); dlg.ShowDialog(this); } };
        _tip.SetToolTip(_btnChance, "Нажмите для подробного расчёта вероятности чита");

        topBar.Controls.Add(_btnRun, 0, 0);
        topBar.Controls.Add(bFile, 1, 0);
        topBar.Controls.Add(new Panel { Dock = DockStyle.Fill, BackColor = Color.Transparent }, 2, 0);
        topBar.Controls.Add(_btnFilter, 3, 0);
        topBar.Controls.Add(searchHost, 4, 0);
        topBar.Controls.Add(_btnChance, 5, 0);

        _list = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false, BorderStyle = BorderStyle.None, BackColor = Bg, ForeColor = TextCol, HeaderStyle = ColumnHeaderStyle.Clickable, OwnerDraw = true, Margin = Padding.Empty };
        typeof(Control).GetProperty("DoubleBuffered", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)?.SetValue(_list, true, null);
        _list.Columns.Add("Файл", 210, HorizontalAlignment.Left);
        _list.Columns.Add("Причина", 230, HorizontalAlignment.Left);
        _list.Columns.Add("Путь", 370, HorizontalAlignment.Left);
        _list.Columns.Add("Запуск", 104, HorizontalAlignment.Right);
        _list.Columns.Add("Риск", 62, HorizontalAlignment.Right);

        _list.DrawColumnHeader += (_, e) =>
        {
            using var bg = new SolidBrush(BarBg);
            e.Graphics.FillRectangle(bg, e.Bounds);
            using var pen = new Pen(Border);
            e.Graphics.DrawLine(pen, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
            if (e.ColumnIndex < _list.Columns.Count - 1) e.Graphics.DrawLine(pen, e.Bounds.Right - 1, e.Bounds.Top + 4, e.Bounds.Right - 1, e.Bounds.Bottom - 5);
            var align = e.ColumnIndex is 3 or 4 ? TextFormatFlags.Right : TextFormatFlags.Left;
            int pr = e.ColumnIndex is 3 or 4 ? 10 : 8;
            TextRenderer.DrawText(e.Graphics, e.Header?.Text ?? "", Font, new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(0, e.Bounds.Width - 8 - pr), e.Bounds.Height), MutedCol, TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | align);
        };
        _list.DrawItem += (_, e) => e.DrawDefault = false;
        _list.DrawSubItem += (_, e) =>
        {
            bool sel = e.Item != null && e.Item.Selected;
            using var bg = new SolidBrush(sel ? SelBg : (e.ItemIndex % 2 == 1 ? RowAlt : Bg));
            e.Graphics.FillRectangle(bg, e.Bounds);
            using var pen = new Pen(RowLine);
            e.Graphics.DrawLine(pen, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
            Color fg = TextCol;
            if (e.ColumnIndex == 4 && e.Item?.Tag is Finding f)
                fg = sel ? Color.White : f.Score switch { >= 80 => Color.FromArgb(232, 92, 92), >= 60 => Color.FromArgb(228, 158, 76), >= 35 => Color.FromArgb(216, 196, 94), _ => MutedCol };
            else if (e.ColumnIndex == 3 && e.Item?.Tag is Finding f2 && f2.LastRunSource == "сейчас")
                fg = sel ? Color.White : Color.FromArgb(232, 130, 100);
            else if (e.ColumnIndex is 1 or 2 or 3 && !sel) fg = MutedCol;
            var align = e.ColumnIndex is 3 or 4 ? TextFormatFlags.Right : TextFormatFlags.Left;
            int pr = e.ColumnIndex is 3 or 4 ? 10 : 8;
            TextRenderer.DrawText(e.Graphics, e.SubItem?.Text ?? "", Font, new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(0, e.Bounds.Width - 8 - pr), e.Bounds.Height), fg, TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | align);
        };
        _list.ColumnClick += (_, e) => { if (_sortCol == e.Column) _sortAsc = !_sortAsc; else { _sortCol = e.Column; _sortAsc = e.Column is not (3 or 4); } PopulateList(); };
        _list.ColumnWidthChanged += (_, e) =>
        {
            if (_fittingColumns || _list.Columns.Count < 5) return;
            int w = _list.ClientSize.Width; if (w <= 160) return;
            int used = _list.Columns[0].Width + _list.Columns[1].Width + _list.Columns[3].Width + _list.Columns[4].Width;
            int newPath = w - 2 - used;
            _fittingColumns = true;
            try
            {
                if (newPath >= 80 && e.ColumnIndex != 2) _list.Columns[2].Width = newPath;
                else if (e.ColumnIndex == 2) { int minS = Math.Max(62, w - 2 - (_list.Columns[0].Width + _list.Columns[1].Width + _list.Columns[2].Width + _list.Columns[3].Width)); if (_list.Columns[4].Width < minS) _list.Columns[4].Width = minS; }
            }
            finally { _fittingColumns = false; }
            if (_darkHeader != null && _darkHeader.Handle != IntPtr.Zero) InvalidateRect(_darkHeader.Handle, IntPtr.Zero, true);
        };
        _list.ItemActivate += (_, _) => { if (_list.SelectedItems.Count > 0 && _list.SelectedItems[0].Tag is Finding f) { using var v = new ItemViewerForm(f); v.ShowDialog(this); } };
        _list.SizeChanged += (_, _) => FitColumns();
        _list.HandleCreated += (_, _) => ApplyDarkChrome();

        var bottom = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, BackColor = BarBg, Padding = new Padding(10, 0, 10, 0), Margin = Padding.Empty };
        bottom.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 180f));
        _lblStatus = new Label { Text = "Готово", ForeColor = MutedCol, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Margin = Padding.Empty, Font = new Font("Segoe UI", 8.5f) };
        _progress = new ProgressBar { Dock = DockStyle.Fill, Margin = new Padding(0, 8, 0, 8), Minimum = 0, Maximum = 100, Style = ProgressBarStyle.Continuous, Visible = false };
        bottom.Controls.Add(_lblStatus, 0, 0);
        bottom.Controls.Add(_progress, 1, 0);

        root.Controls.Add(topBar, 0, 0);
        root.Controls.Add(new Panel { Dock = DockStyle.Fill, BackColor = Border, Margin = Padding.Empty }, 0, 1);
        root.Controls.Add(_list, 0, 2);
        root.Controls.Add(new Panel { Dock = DockStyle.Fill, BackColor = Border, Margin = Padding.Empty }, 0, 3);
        root.Controls.Add(bottom, 0, 4);
        Controls.Add(root);

        ApplyDarkChrome();
        Shown += (_, _) =>
        {
            ApplyDarkChrome();
            FitColumns();
            if (!_autoStarted) { _autoStarted = true; RunScan(ScanMode.Deep, null); }
        };
        SizeChanged += (_, _) => { FitColumns(); if (_darkHeader != null && _darkHeader.Handle != IntPtr.Zero) InvalidateRect(_darkHeader.Handle, IntPtr.Zero, true); };
    }

    private void FitColumns()
    {
        if (_fittingColumns || _list.Columns.Count < 5) return;
        int w = _list.ClientSize.Width; if (w <= 160) return;
        _fittingColumns = true;
        try
        {
            int usable = Math.Max(260, w - 2), runW = 104, scoreW = 62;
            int nameW = Math.Clamp((int)(usable * 0.21), 150, 280);
            int reasonW = Math.Clamp((int)(usable * 0.23), 180, 310);
            _list.Columns[0].Width = nameW;
            _list.Columns[1].Width = reasonW;
            _list.Columns[2].Width = Math.Max(140, usable - runW - scoreW - nameW - reasonW);
            _list.Columns[3].Width = runW;
            _list.Columns[4].Width = scoreW;
        }
        finally { _fittingColumns = false; }
    }

    private async void InspectSingleFile(string filePath)
    {
        if (_scanning) return;
        string prev = _lblStatus.Text;
        _lblStatus.Text = $"Проверка файла: {Path.GetFileName(filePath)}...";
        Cursor = Cursors.WaitCursor;
        FileInspectionReport? report = null;
        try { report = await Task.Run(() => SingleFileInspector.Inspect(filePath)); }
        catch { }
        finally { Cursor = Cursors.Default; _lblStatus.Text = prev; }
        if (report == null) return;
        using var dlg = new FileCheckForm(report);
        dlg.ShowDialog(this);
    }

    private void OnRunOrStop()
    {
        if (_scanning) { _cts?.Cancel(); return; }
        RunScan(ScanMode.Deep, null);
    }

    private async void RunScan(ScanMode mode, string? customPath)
    {
        _scanning = true; _cts = new CancellationTokenSource();
        _btnRun.Text = "Стоп"; _btnRun.BackColor = Color.FromArgb(132, 54, 58); _btnRun.FlatAppearance.BorderColor = Color.FromArgb(164, 68, 72);
        _progress.Value = 0; _progress.Visible = true; _lblStatus.Text = "Сканирование... 0%";
        _findings.Clear(); _list.Items.Clear(); _lastChance = null; UpdateChanceReadout(null);

        var opt = new ScanOptions { Mode = mode, CustomPath = customPath, ScanForensics = mode != ScanMode.CustomPath, ScanMemory = mode != ScanMode.CustomPath };
        ScanReport? report = null;
        try
        {
            report = await Task.Run(() => ScanEngine.Run(opt, (cur, total, _) =>
            {
                if (total <= 0) return;
                int pct = Math.Clamp((int)((long)cur * 100 / total), 0, 100);
                BeginInvoke(() => { if (!_scanning) return; _progress.Value = pct; _lblStatus.Text = $"Сканирование... {pct}%  ({cur:N0} / {total:N0})"; });
            }, _cts.Token));
        }
        catch { }

        _scanning = false; _progress.Visible = false;
        _btnRun.Text = "Сканировать"; _btnRun.BackColor = Color.FromArgb(58, 86, 122); _btnRun.FlatAppearance.BorderColor = Color.FromArgb(78, 112, 154);

        if (report == null) { _lblStatus.Text = "Ошибка"; return; }
        _findings = report.Findings; _lastChance = report.Chance; UpdateChanceReadout(_lastChance); PopulateList(); FitColumns();
        _lblStatus.Text = $"100%  •  Оценка ПК: {report.Chance?.Grade ?? "A+"} ({report.Chance?.CleanScore ?? 100}/100)  •  MCBE: {report.Chance?.McbeSpecificCount ?? 0}  •  Всего: {_list.Items.Count}  •  {Math.Max(report.Duration.TotalSeconds, 0.01):F1} с{(report.Stats.FilesScanned > 0 ? $"  •  {report.Stats.FilesScanned:N0} файлов" : "")}";
    }

    private void UpdateChanceReadout(ChanceBreakdown? c)
    {
        if (c == null)
        {
            _btnChance.Text = "Оценка: —";
            _btnChance.ForeColor = MutedCol;
            _btnChance.FlatAppearance.BorderColor = Border;
            _tip.SetToolTip(_btnChance, "Выполните сканирование для оценки ПК и шанса чита");
            return;
        }
        _btnChance.Text = $"Шанс: {c.Percent}%  [{c.Grade}]";
        Color fg = c.Percent switch
        {
            >= 70 => Color.FromArgb(232, 92, 92),
            >= 45 => Color.FromArgb(228, 158, 76),
            >= 25 => Color.FromArgb(216, 196, 94),
            _ => Color.FromArgb(107, 196, 141)
        };
        _btnChance.ForeColor = fg;
        _btnChance.FlatAppearance.BorderColor = c.Percent >= 45 ? fg : Border;
        _tip.SetToolTip(_btnChance, $"{c.Label} ({c.Percent}%) • Чистота ПК: {c.CleanScore}/100 ({c.Grade})\n{c.Recommendation}\nНажмите для подробной разбивки");
    }

    private void PopulateList()
    {
        string q = _txtSearch.Text.Trim();
        int catIdx = _filterIdx;
        IEnumerable<Finding> filtered = string.IsNullOrEmpty(q)
            ? _findings.Where(f => f.Severity > Severity.Info && (f.IsMcbeSpecific || f.Score >= 40 || f.Category is FindingCategory.ProcessAndMemory or FindingCategory.AntiForensics or FindingCategory.RecycleBin or FindingCategory.AlternateDataStream))
            : _findings.Where(f => f.Title.Contains(q, StringComparison.OrdinalIgnoreCase) || f.TargetPath.Contains(q, StringComparison.OrdinalIgnoreCase) || f.Evidence.Any(e => e.Contains(q, StringComparison.OrdinalIgnoreCase)));
        if (catIdx == 1) filtered = filtered.Where(f => f.IsMcbeSpecific && f.Category != FindingCategory.XRayOrResourcePack);
        else if (catIdx == 2) filtered = filtered.Where(f => f.MatchKind is "Кликер/Стример" or "Лагсвитч" || f.Evidence.Any(e => e.Contains("Автокликер", StringComparison.OrdinalIgnoreCase) || e.Contains("Лагсвитч", StringComparison.OrdinalIgnoreCase)));
        else if (catIdx == 3) filtered = filtered.Where(f => f.MatchKind is "Зашифрован" or "Зашифрован (MCBE)");
        else if (catIdx == 4) filtered = filtered.Where(f => f.Category == FindingCategory.XRayOrResourcePack || f.Title.Contains("камеры", StringComparison.OrdinalIgnoreCase) || f.Title.Contains("Материал", StringComparison.OrdinalIgnoreCase));
        else if (catIdx == 5) filtered = filtered.Where(f => f.Category is FindingCategory.AntiForensics or FindingCategory.WindowsForensics or FindingCategory.RecycleBin);
        filtered = _sortCol switch
        {
            0 => _sortAsc ? filtered.OrderBy(NameOf, StringComparer.OrdinalIgnoreCase) : filtered.OrderByDescending(NameOf, StringComparer.OrdinalIgnoreCase),
            1 => _sortAsc ? filtered.OrderBy(ReasonOf, StringComparer.OrdinalIgnoreCase) : filtered.OrderByDescending(ReasonOf, StringComparer.OrdinalIgnoreCase),
            2 => _sortAsc ? filtered.OrderBy(f => f.TargetPath, StringComparer.OrdinalIgnoreCase) : filtered.OrderByDescending(f => f.TargetPath, StringComparer.OrdinalIgnoreCase),
            3 => _sortAsc ? filtered.OrderBy(f => f.LastRunUtc ?? DateTimeOffset.MinValue) : filtered.OrderByDescending(f => f.LastRunUtc ?? DateTimeOffset.MinValue),
            _ => _sortAsc ? filtered.OrderBy(f => f.Score).ThenBy(f => f.Severity) : filtered.OrderByDescending(f => f.Severity).ThenByDescending(f => f.Score)
        };
        _list.BeginUpdate(); _list.Items.Clear();
        foreach (var f in filtered) { var it = new ListViewItem(NameOf(f)) { Tag = f }; it.SubItems.Add(ReasonOf(f)); it.SubItems.Add(ShortPath(f.TargetPath)); it.SubItems.Add(FormatLastRun(f)); it.SubItems.Add($"{f.Score}"); _list.Items.Add(it); }
        _list.EndUpdate();
    }

    private static string FormatLastRun(Finding f)
    {
        if (f.LastRunSource == "сейчас") return "сейчас";
        if (!f.LastRunUtc.HasValue) return "—";
        var lt = f.LastRunUtc.Value.ToLocalTime();
        return lt.Date == DateTime.Now.Date ? lt.ToString("HH:mm") : lt.ToString("dd.MM HH:mm");
    }

    private static string NameOf(Finding f)
    {
        if (f.Title.StartsWith("USN") || f.Title.StartsWith("Корзина очищена") || f.Title.StartsWith("Частичная очистка") || f.Title.StartsWith("Команды удаления") || f.Title.StartsWith("Запущен и удалён") || f.Title.StartsWith("Выборочная очистка") || f.Title.StartsWith("Возможная очистка") || f.Title.StartsWith("Умная чистилка") || f.Title.StartsWith("Manual-map") || f.Title.StartsWith("Скрытый поток") || f.Title.StartsWith("Шеллкод/хуки") || f.Title.StartsWith("Крипт/шеллкод") || f.Title.StartsWith("WER:") || f.Title.StartsWith("Удалён при работе") || f.Title.StartsWith("Активный подозрительный") || f.Title.StartsWith("ADS:"))
            return f.Title;
        string fn = Path.GetFileName(f.TargetPath.Split('[')[0].Trim());
        return string.IsNullOrEmpty(fn) ? f.Title : fn;
    }

    private static string ReasonOf(Finding f)
    {
        var p = new List<string>(3);
        string low = string.Join(" | ", f.Evidence).ToLowerInvariant();
        if (f.MatchKind == "Лагсвитч") p.Add("Лагсвитч");
        else if (f.MatchKind == "Зашифрован (MCBE)") { p.Add("MCBE"); p.Add("Зашифрован"); }
        else if (f.MatchKind == "Зашифрован") p.Add("Зашифрован");
        else if (f.IsMcbeSpecific) p.Add("MCBE");
        if (low.Contains("ida sigscan")) p.Add("SigScan");
        if (low.Contains("mcbe пакеты")) p.Add("пакеты");
        if (low.Contains("ecs/entt")) p.Add("EnTT");
        if (low.Contains("renderdragon")) p.Add("RenderDragon");
        if (low.Contains("[subpack]")) p.Add("subpack");
        if (f.Title.Contains("Пак камеры")) p.Add("Freecam-пак");
        if (f.Title.Contains("Материал Wallhack")) p.Add("Wallhack-материал");
        if (f.Title.Contains("Cheat Engine")) p.Add("Cheat Engine (.CT)");
        if (low.Contains("патчер памяти") || low.Contains("внутренний патч")) p.Add("патч памяти");
        if (f.Title.Contains("blocks.json") || f.Title.Contains("terrain_texture")) p.Add("X-Ray");
        if (f.Title.Contains("Proxy/hijack")) p.Add("proxy DLL");
        if (f.Title.Contains("Стример-мод")) p.Add("стример-мод");
        if (f.Title.Contains("Шеллкод/хуки") || f.Title.Contains("Крипт/шеллкод")) p.Add("шеллкод в RAM");
        if (f.Title.Contains("Скрытый поток")) p.Add("скрытый поток");
        if (f.Title.Contains("Manual-map")) p.Add("manual-map");
        if (f.Title.Contains("WER:")) p.Add("краш удал. EXE");
        if (low.Contains("автокликер")) p.Add("логика кликера");
        if (low.Contains("инжектор")) p.Add("логика инжекта");
        if (low.Contains("хук-движок")) p.Add("хук-движок");
        if (low.Contains("direct syscall")) p.Add("syscall");
        if (low.Contains("расшифровка+запуск")) p.Add("расшифр.+запуск");
        if (low.Contains("память+векторы") || low.Contains("память+математика")) p.Add("память+математика");
        if (f.Title.Contains("Удалён при работе")) p.Add("удалён на лету");
        if (f.Title.Contains("Активный подозрительный")) p.Add("крипт в RAM");
        if (f.Title.Contains("Подмена системного")) p.Add("подмена сист.");
        if (f.Title.Contains("Inline-хуки")) p.Add("хук в памяти");
        if (f.Title.Contains("Гост/чит в памяти")) p.Add("чит в RAM");
        if (f.Title.Contains("USN: очистка корзины") || f.Title.Contains("Корзина очищена") || f.Title.Contains("Частичная очистка корзины")) p.Add("очистка корзины");
        if (f.Title.Contains("Запущен и удалён")) p.Add("запущен и удалён");
        if (f.Title.Contains("Выборочная очистка") || f.Title.Contains("Умная чистилка") || f.Title.Contains("USN: удаление Prefetch") || f.Title.Contains("Возможная очистка BAM")) p.Add("умная чистилка");
        if (f.Title.Contains("USN: удалено файлов")) p.Add("удаление файлов");
        if (f.Title.Contains("USN журнал отключён")) p.Add("USN отключён");
        if (f.Title.Contains("USN журнал сброшен")) p.Add("USN сброшен");
        if (f.Title.Contains("Команды удаления")) p.Add("команды зачистки");
        if (f.Title.Contains("Шифр. архив")) p.Add("шифр. архив");
        if (f.Title.Contains("Defender детект") || f.Title.Contains("ScriptBlock") || f.Title.Contains("Журнал Security очищен") || f.Title.Contains("Журнал System очищен")) p.Add("EventLog");
        if (f.Title.Contains("Служба отключена")) p.Add("служба");
        if (f.Title.Contains("Драйвер:")) p.Add("драйвер");
        if (f.Title.Contains("Задача:")) p.Add("задача");
        if (f.Title.Contains("USB:")) p.Add("USB");
        if (f.Category == FindingCategory.AlternateDataStream) p.Add("ADS");
        else if (f.Category == FindingCategory.ClientArtifact) p.Add("структура клиента");
        else if (f.Category == FindingCategory.RecycleBin) p.Add("корзина");
        else if (f.Category == FindingCategory.DisguisedBinary) p.Add("подмена MZ");
        else if (f.Category == FindingCategory.XRayOrResourcePack) p.Add("X-Ray");
        else if (f.Category == FindingCategory.AntiForensics) p.Add("зачистка следов");

        if (low.Contains("поддельная/повреждённая подпись")) p.Add("клон подписи");
        if (low.Contains("process hollowing")) p.Add("hollowing");
        if (low.Contains("аномальное сжатие")) p.Add("распаковщик");
        if (low.Contains("двойное расширение")) p.Add("двойн. расш.");
        if (low.Contains("гомоглиф") || low.Contains("смешанные алфавиты")) p.Add("гомоглифы");
        if (low.Contains("base64")) p.Add("Base64");
        if (low.Contains("кликер-скрипт")) p.Add("кликер-скрипт");
        if (low.Contains("wda_excludefromcapture")) p.Add("WDA_EXCLUDE");
        if (low.Contains("all application packages") || low.Contains("s-1-15-2-1")) p.Add("UWP ACL");
        if (low.Contains(".themida")) p.Add("Themida"); else if (low.Contains(".vmp")) p.Add("VMProtect");
        if (low.Contains("энтропия") || low.Contains("шифрован")) p.Add("шифрован");
        if (low.Contains("скрытый iat") || low.Contains("минимальный")) p.Add("малый IAT");
        if (low.Contains("rwx")) p.Add("RWX");
        if (low.Contains("tls-коллбэки")) p.Add("TLS");
        if (low.Contains("hidden + system")) p.Add("скрытый файл");
        if (f.Category == FindingCategory.DotNetDecompilation) p.Add(".NET");
        if (p.Count == 0 && f.Evidence.Count > 0) p.Add(f.Evidence[0]);
        return string.Join(", ", p.Distinct(StringComparer.OrdinalIgnoreCase).Take(3));
    }

    private static string ShortPath(string path)
    {
        if (string.IsNullOrEmpty(path)) return path;
        string p = path, up = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(up) && p.StartsWith(up, StringComparison.OrdinalIgnoreCase)) p = "~" + p[up.Length..];
        p = p.Replace(@"~\AppData\Local\Packages\Microsoft.MinecraftUWP_8wekyb3d8bbwe\RoamingState\", @"MCBE\Roaming\", StringComparison.OrdinalIgnoreCase)
             .Replace(@"~\AppData\Local\Packages\Microsoft.MinecraftUWP_8wekyb3d8bbwe\LocalState\games\com.mojang\", @"MCBE\com.mojang\", StringComparison.OrdinalIgnoreCase)
             .Replace(@"~\AppData\Local\", @"LocalAppData\", StringComparison.OrdinalIgnoreCase)
             .Replace(@"~\AppData\Roaming\", @"Roaming\", StringComparison.OrdinalIgnoreCase)
             .Replace(@"~\OneDrive\Рабочий стол\", @"Desktop\", StringComparison.OrdinalIgnoreCase)
             .Replace(@"~\Desktop\", @"Desktop\", StringComparison.OrdinalIgnoreCase)
             .Replace(@"~\Downloads\", @"Downloads\", StringComparison.OrdinalIgnoreCase);
        int rb = p.IndexOf(@"$Recycle.Bin\", StringComparison.OrdinalIgnoreCase);
        if (rb >= 0) { int a = p.IndexOf('\\', rb + 13); if (a > 0 && a + 1 < p.Length) p = @"Корзина\" + p[(a + 1)..]; }
        return p;
    }

    private void ApplyDarkChrome()
    {
        try
        {
            int val = 1;
            DwmSetWindowAttribute(Handle, 20, ref val, sizeof(int));
            if (_list.IsHandleCreated)
            {
                SetWindowTheme(_list.Handle, "DarkMode_Explorer", null);
                IntPtr hh = SendMessage(_list.Handle, 0x101F, IntPtr.Zero, IntPtr.Zero);
                if (hh != IntPtr.Zero) { _darkHeader?.ReleaseHandle(); _darkHeader = new DarkHeaderWindow(hh, BarBg, Border); }
            }
        }
        catch { }
    }

    private sealed class DarkMenuRenderer : ToolStripProfessionalRenderer
    {
        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
        {
            using var br = new SolidBrush(BarBg);
            e.Graphics.FillRectangle(br, e.AffectedBounds);
        }
        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            using var pen = new Pen(Border);
            e.Graphics.DrawRectangle(pen, 0, 0, e.AffectedBounds.Width - 1, e.AffectedBounds.Height - 1);
        }
        protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
        {
            Color bg = e.Item.Selected ? SelBg : BarBg;
            using var br = new SolidBrush(bg);
            e.Graphics.FillRectangle(br, new Rectangle(Point.Empty, e.Item.Size));
        }
    }

    private sealed class DarkHeaderWindow : NativeWindow
    {
        private readonly Color _bg, _border;
        public DarkHeaderWindow(IntPtr h, Color bg, Color border) { _bg = bg; _border = border; AssignHandle(h); }
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == 0x0014)
            {
                using var g = Graphics.FromHdc(m.WParam);
                if (GetClientRect(Handle, out RECT rc)) { using var br = new SolidBrush(_bg); g.FillRectangle(br, 0, 0, rc.Right, rc.Bottom); using var pen = new Pen(_border); g.DrawLine(pen, 0, rc.Bottom - 1, rc.Right, rc.Bottom - 1); }
                m.Result = (IntPtr)1; return;
            }
            base.WndProc(ref m);
            if (m.Msg == 0x000F && GetClientRect(Handle, out RECT rect))
            {
                int cc = (int)SendMessage(Handle, 0x1200, IntPtr.Zero, IntPtr.Zero), mr = 0;
                for (int i = 0; i < cc; i++) if (SendMessage(Handle, 0x1207, (IntPtr)i, out RECT ir) != IntPtr.Zero && ir.Right > mr) mr = ir.Right;
                if (mr < rect.Right) { using var g = Graphics.FromHwnd(Handle); using var br = new SolidBrush(_bg); g.FillRectangle(br, mr, 0, rect.Right - mr, rect.Bottom); using var pen = new Pen(_border); g.DrawLine(pen, mr, rect.Bottom - 1, rect.Right, rect.Bottom - 1); }
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)] private struct RECT { public int Left, Top, Right, Bottom; }
    [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int val, int size);
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] private static extern int SetWindowTheme(IntPtr hWnd, string sub, string? list);
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wp, out RECT lp);
    [DllImport("user32.dll")] private static extern bool GetClientRect(IntPtr hWnd, out RECT rc);
    [DllImport("user32.dll")] private static extern bool InvalidateRect(IntPtr hWnd, IntPtr rc, bool erase);
}
