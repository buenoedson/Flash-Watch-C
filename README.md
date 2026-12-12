# FlashWatch (.NET 8 + WPF) — Detector de Janelas Efêmeras

**Versão:** 1.1.0 (`schema_version`: `1.1`)  
**Alvo:** Windows 10/11 x64, .NET 8 SDK (`net8.0-windows`), zero pacotes NuGet externos (100% BCL + WPF + P/Invoke Win32). Para coleta completa via ETW, execute como **Administrador**.

---

## 1. Visão Geral

O **FlashWatch** identifica qual programa abre janelas que aparecem e somem em frações de segundo no Windows (por exemplo, `cmd.exe`, `powershell.exe` ou `conhost.exe` piscando na tela) e também registra em aba dedicada processos efêmeros que executam sem criar janela (`CREATE_NO_WINDOW`).

Para cada janela detectada, registra:
- Executável, caminho completo (com normalização de caminhos NT `\??\` e `\Device\HarddiskVolumeX\`) e linha de comando com argumentos;
- Processo pai, avô e cadeia real de console (`conhost.exe` / `openconsole.exe` / `windowsterminal.exe`);
- Confiabilidade offline (`TrustEvaluator`): assinatura Authenticode embutida (PE) + Catálogo do Windows (`WinVerifyTrust` / `CryptCATAdmin` SHA-256 com fallback SHA-1), extração do signatário folha, reputação de diretório, detecção de *masquerading* / LOLBins e hash `SHA-256` em cache;
- Título (com histórico de alterações via `EVENT_OBJECT_NAMECHANGE`), classe Win32 e flags (`WS_EX_TOOLWINDOW`, `WS_EX_NOACTIVATE`, `DWMWA_CLOAKED`, classes de ruído);
- Métricas de duração (`first_visible_ms`, `visible_total_ms`, `lifetime_ms` e `process_lifetime_ms`), garantindo que janelas ainda abertas ao parar (`ended = false`) nunca sejam classificadas como rápidas;
- Captura de tela em RAM via GDI (`BitBlt`) e gravação em PNG (`PngBitmapEncoder`, `PixelFormats.Bgr32`) apenas para janelas rápidas (`<= limite_s`), com refresh assíncrono após `45 ms` e `NAMECHANGE`;
- Persistência *append-only* em `eventos.jsonl` (UTF-8 sem BOM, com `Flush()` a cada linha) e exportação derivada para `eventos.json`, `janelas.csv` / `processos.csv` (UTF-8 com BOM para Excel PT-BR, delimitador `;` e proteção contra *Formula Injection*) e `relatorio.html` interativo autocontido.

---

## 2. Requisitos, Compilação e Execução

### Pré-requisitos
- Windows 10/11 x64
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (para compilar) ou .NET 8 Desktop Runtime x64 (para executar build *framework-dependent*)
- Privilégios de **Administrador** para sessão ETW `NT Kernel Logger` (`logman.exe` / `tracerpt.exe` nativos do Windows). Sem elevação, o aplicativo opera em **Modo Limitado** (via `Toolhelp32` + `NtQueryInformationProcess`) e oferece botão na interface para reiniciar elevado via UAC.

### Compilação (`dotnet build`)

```powershell
# Build Release (gera src\FlashWatch\bin\x64\Release\net8.0-windows\FlashWatch.exe)
dotnet build FlashWatch.sln -c Release

# Build Debug
dotnet build FlashWatch.sln -c Debug
```

### Execução (GUI e CLI)

```powershell
$exe = ".\src\FlashWatch\bin\x64\Release\net8.0-windows\FlashWatch.exe"

# 1. Abrir a GUI desktop WPF (use prompt elevado para ETW ou eleve pelo banner da GUI)
& $exe

# 2. Consultar opções e versão
& $exe --help
& $exe --version

# 3. Modo headless (monitora por N segundos, decodifica ETW, exporta artefatos e imprime JSON)
& $exe --headless 10 --limite 5.0

# 4. Reexportar artefatos de uma sessão existente a partir do eventos.jsonl
& $exe --export "$env:USERPROFILE\Documents\FlashWatch\sessoes\AAAAMMDD_HHMMSS"

# 5. Utilitários de diagnóstico e autoteste
& $exe --probe-foreground
& $exe --flash-window 50 --title FLASHWATCH_TEST --rename-to FLASHWATCH_TEST_2
```

---

## 3. Empacotamento (`dotnet publish` `win-x64`)

```powershell
# Framework-dependent (menor tamanho; requer .NET 8 Desktop Runtime x64 instalado)
dotnet publish src\FlashWatch\FlashWatch.csproj -c Release -r win-x64 --self-contained false -o publish\win-x64-fdd

# Self-contained Single-File (executável autossuficiente sem exigir .NET instalado)
dotnet publish src\FlashWatch\FlashWatch.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false -o publish\win-x64-standalone
```

---

## 4. Arquitetura e Divisão de Threads

1. **UI Thread WPF (`Views/MainWindow.xaml`, `ViewModels/MainViewModel.cs`):** padrão MVVM pragmático com `DataGrid` virtualizado (limite de 10.000 linhas), `DispatcherTimer` (100 ms) drenando `Channel<UiMessage>` em lotes, KPIs reativos e carregamento assíncrono de thumbnails (`BitmapCacheOption.OnLoad` + `Freeze()`).
2. **Thread do Hook (`Services/WindowMonitor.cs`):** thread dedicada executando `SetWinEventHook` (`EVENT_OBJECT_CREATE..HIDE` e `EVENT_OBJECT_NAMECHANGE`) com loop `GetMessageW` e encerramento via `PostThreadMessageW(WM_QUIT)`. Zero I/O de disco ou `SendMessage` no callback.
3. **Captura em RAM (`Services/ScreenCaptureService.cs`):** cópia GDI em `t=0 ms` no modo `callback` (ou `Channel` dedicado no modo `thread` / `> 2 MP`) e refresh pós-`WM_PAINT` agendado assincronamente via `Task.Delay` cancelável, sem bloquear novas capturas.
4. **Worker da Engine (`Services/FlashWatchEngine.cs`):** consome `Channel<EngineItem>`, correlaciona `(PID, FILETIME)` em `ProcessRegistry`, avalia confiabilidade em `TrustEvaluator`, executa *sweeper* de RAM (250 ms) e grava `eventos.jsonl`.
5. **Poller e Coletor ETW (`Services/ProcessSnapshotService.cs`, `Services/EtwKernelSession.cs`):** snapshot inicial e polling provisório via `CreateToolhelp32Snapshot`, sessão `NT Kernel Logger` via `logman`/`tracerpt` (com arquivo `.etw_session.lock` para limpeza de órfãs) e parser `XmlReader` em streaming O(1) (`CheckCharacters = false`).
6. **Tratamento Global (`App.xaml.cs`):** captura exceções em `DispatcherUnhandledException`, `AppDomain.UnhandledException` e `TaskScheduler.UnobservedTaskException` executando `EmergencyCleanup()` para não deixar sessão ETW ativa.

---

## 5. Artefatos de Sessão e Governança LGPD

Cada sessão cria uma subpasta em `%USERPROFILE%\Documents\FlashWatch\sessoes\<AAAAMMDD_HHMMSS>` (configurável via `--output-dir` ou botão `📁 Pasta…`) contendo:
- `eventos.jsonl` — log *append-only* (fonte de verdade)
- `eventos.json`, `janelas.csv`, `processos.csv`, `relatorio.html` — artefatos derivados
- `shots/*.png` — capturas de janelas rápidas
- `etl/kernel.etl` e `etl/kernel.xml` — rastros ETW (quando executado como Administrador)

> [!WARNING]
> Os artefatos gerados em tempo de execução contêm linhas de comando completas, `UserSID`, caminhos locais do usuário e capturas de tela, podendo incluir dados pessoais (PII) ou segredos passados via linha de comando. Todos os diretórios e extensões de runtime estão bloqueados no `.gitignore`.
