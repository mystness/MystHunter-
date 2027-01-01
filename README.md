# MystHunter

<p align="left">
  <img src="https://img.shields.io/badge/.NET-8.0-512BD4?style=flat-square" alt=".NET 8" />
  <img src="https://img.shields.io/badge/Platform-Windows%20x64-0078D6?style=flat-square" alt="Windows x64" />
  <img src="https://img.shields.io/badge/Target-Minecraft%20Bedrock-3C8527?style=flat-square" alt="Minecraft Bedrock" />
  <img src="https://img.shields.io/badge/Size-~507%20KB-2B2B2E?style=flat-square" alt="Size" />
  <img src="https://img.shields.io/badge/License-Proprietary%20(No%20Resale)-B33A3A?style=flat-square" alt="License" />
</p>

Легковесная утилита для проверки ПК на читы для **Minecraft Bedrock Edition**.  
Один исполняемый файл без сторонних зависимостей, нативный тёмный интерфейс WinForms, автоматический запуск полного сканирования с правами администратора.

---

## Возможности

| Модуль | Что анализирует |
| :--- | :--- |
| **Декомпиляция и граф вызовов** | `.NET IL` (разрешение полных `Тип.Метод`, вызовы внутри циклов, 2-уровневый граф вызовов, распаковка `PublishSingleFile`-бандлов на диске и в `.zip`) и `Native x64` (`.pdata`, RIP-relative IAT, декодирование внутренних `E8 rel32` вызовов, SSE-математика, `syscall`, трамплины, патчи памяти, встроенные PE внутри EXE). |
| **Разобранный проект** | При открытии любого EXE/DLL показывает блок **«Почему это чит»**, дерево `Namespace -> Class -> Methods` с пометками `[ДЕТЕКТ]` и P/Invoke API (для `.NET`) или карту секций PE, `.pdb`, ключевые импорты IAT, IDA SigScan и псевдокод функций (для Native). |
| **Профиль Minecraft Bedrock** | Сетевые пакеты MCBE (`PlayerAuthInputPacket`, `CameraInstructionPacket`, `UpdateAbilitiesPacket` и др.), компоненты `EnTT ECS`, классы движка и камеры (`LevelRendererCamera`, `CameraComponent`, `GameRenderer`), хуки RenderDragon / DX11–DX12 / ImGui / MinHook / SafetyHook / libhat, IDA x64 SigScan. Отсекает профили других игр и легитные лаунчеры. |
| **Кликеры, лагсвитчи и стример-мод** | Декомпилированные циклы кликеров (`SendInput`, `mouse_event`, `WM_LBUTTONDOWN/UP`, `WH_MOUSE_LL`), сетевые лагсвитчи (`WinDivert`), скрытие окон (`SetWindowDisplayAffinity 0x11`). |
| **Паки, шейдеры, камера и Cheat Engine** | `textures/blocks/*.png` (включая `subpacks/`), `blocks.json`, `terrain_texture.json`, `materials/*.material` (Wallhack / `DisableDepthTest`), `cameras/presets/*.json` (Freecam-паки), `entities/*.json` (hitbox), `scripts/*.js` (`@minecraft/server`), `options.txt`, таблицы `.CT` (Cheat Engine), а также инстансы UWP, GDK и LeviLauncher. |
| **Подписи и зашифрованные файлы** | Сверка с каталогами безопасности Windows (`CatRoot`) и `WinVerifyTrust`, детект подмены/клона сертификата (`SigThief`), proxy/hijack DLL (`dxgi.dll`, `d3d11.dll`, `version.dll` и др.), честная маркировка зашифрованных модулей (`Зашифрован` / `Зашифрован (MCBE)`). |
| **Память `Minecraft.Windows.exe`** | Криптографическая проверка загруженных модулей (включая моды), inline-хуки (`GetAsyncKeyState`, `GetRawInputData`, `ClipCursor`, `SetWindowDisplayAffinity`, `QueryPerformanceCounter`), скрытые потоки вне модулей, manual-map PE и стёртый PE-заголовок. |
| **USN Journal, корзина и запуски** | Бинарный поиск по хвосту NTFS USN Journal (v2/v3), цепочки событий по `FRN` (`CREATE`, `DELETE`, `RENAME_OLD` → `RENAME_NEW`, `SECURITY_CHANGE`, `OVERWRITE`, `TRUNCATION`), разбор `$I*`/`$R*` в `$Recycle.Bin`, корреляция с `BAM/DAM`, `PcaAppLaunchDic.txt`, `UserAssist`, `Prefetch`, `AppCompat`, `MUICache` и `Recent`. |

---

## Структура проекта

```text
Analyzers/
  ArchiveAndPackAnalyzer.cs   — .zip/.mcpack/.mcaddon, X-Ray, subpacks, материалы, камеры, скрипты
  BinaryAnalyzer.cs           — PE/.NET анализ, встроенные PE, UWP ACL, подписи, proxy DLL
  CatalogVerifier.cs          — проверка хешей в Windows Security Catalog (CatRoot)
  DeepAdminScanner.cs         — службы, драйверы, планировщик, EventLog, WER, USB
  DeletionTracker.cs          — USN Journal (v2/v3), FRN-цепочки, $Recycle.Bin ($I/$R)
  DotNetBundleExtractor.cs    — распаковка .NET PublishSingleFile-бандлов в памяти
  ExecutionHistoryLookup.cs   — BAM/DAM, PCA, UserAssist, Prefetch, AppCompat, MUICache, Recent
  ForensicsScanner.cs         — папки клиентов, корзина, автозагрузка, Defender, NTFS ADS
  IlLogicReconstructor.cs     — .NET IL декомпилятор и 2-уровневый граф вызовов
  McbeInspector.cs            — профиль MCBE (пакеты, EnTT, камера, RenderDragon, SigScan)
  NativeLogicReconstructor.cs — x64 native анализ (.pdata, IAT, E8 call-graph, SSE, WinDivert)
  ProcessMemoryScanner.cs     — живая память Minecraft.Windows.exe (модули, хуки, потоки, RAM)
  ProjectDecompiler.cs        — дерево проекта, точки детекта и объяснение «Почему это чит»
  SingleFileInspector.cs      — детальная проверка отдельного файла (кнопка «Файл...» / Drag & Drop)
  StealthAndGhostScanner.cs   — подмена системных процессов, стример-оверлеи, скрытый код в RAM
  TextScriptAnalyzer.cs       — .CT (Cheat Engine), PowerShell/AHK/Python/JS скрипты, Base64
Core/
  ChanceEvaluator.cs          — итоговый шанс (0–100%) и оценка ПК (A+–F)
  ScanEngine.cs               — параллельный обход дисков и оркестрация проверок
UI/
  MainForm.cs                 — главное окно, фильтр категорий, поиск, тёмная тема
  ItemViewerForm.cs           — просмотр находки с разбором проекта и историей запусков
  FileCheckForm.cs            — детальный отчёт проверки одного файла
  ChanceDetailsForm.cs        — подробная разбивка итоговой оценки ПК
```

---

## Сборка из исходников

Требуется [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (Windows x64):

```powershell
dotnet publish BedrockCheatScanner.csproj -c Release -r win-x64 --no-self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=false -o out
```

## Актуальная сборка

- **Релиз:** [Скачать MystHunter.exe](https://github.com/mystness/MystHunter-/releases/latest)
- **Размер:** `507.2 KB` (`519 400` байт)
- **SHA-256:** `25f1ce19a50517312e4911d708da3df69ad86f5bc54be3708c470fb0f5e9e00b`
- **Требования:** Windows 10/11 x64, [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/8.0), запуск от имени администратора.

## Лицензия

Copyright © 2026–2027 **mystness**. Все права защищены ([LICENSE](LICENSE)).

- **Разрешено:** просмотр исходного кода и бесплатное личное (некоммерческое) использование.
- **Запрещено без письменного разрешения автора:** продажа и любая монетизация (включая подписки и платные услуги), выдача программы или кода за свою разработку, удаление/подмена авторства и ребрендинг.
