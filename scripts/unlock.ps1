<#
    СНЯТЬ БЛОКИРОВКУ ТРАФИКА. Вернуть интернет.

    Запустите этот файл, если интернет пропал из-за proxyapp: правой кнопкой →
    «Выполнить с помощью PowerShell», или из консоли администратора:

        powershell -ExecutionPolicy Bypass -File scripts\unlock.ps1

    Что он делает: удаляет правила Windows Filtering Platform, которые
    поставило приложение, и выключает строгий режим, чтобы служба не поставила
    их обратно при следующем запуске. Ничего, кроме правил самого proxyapp, не
    трогает: ни брандмауэр Windows, ни чужие VPN.

    Нужны права администратора — правила брандмауэра иначе не снять.
#>
[CmdletBinding()]
param([switch]$KeepStrictMode, [switch]$Pause)

$ErrorActionPreference = 'Continue'

function Write-Step([string]$Text) { Write-Host "==> $Text" -ForegroundColor Cyan }

# Пауза в конце — только когда окно открыл человек. У запуска из планировщика
# (сторож от SYSTEM) консоли нет, и Read-Host повис бы там навсегда.
function Exit-Script([int]$Code) {
    if ($Pause) {
        Write-Host ''
        Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null
    }
    exit $Code
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)

if (-not $isAdmin) {
    # Человек, у которого пропал интернет, запускает это из меню «Пуск» или
    # правой кнопкой по файлу — то есть без прав администратора. Раньше здесь
    # печаталась красная строка и окно тут же закрывалось: он видел вспышку и
    # оставался без интернета. Теперь скрипт просит повышение сам.
    Write-Host 'Нужны права администратора, запрашиваю…' -ForegroundColor Yellow
    $elevated = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'), '-Pause')
    if ($KeepStrictMode) { $elevated += '-KeepStrictMode' }
    try {
        $child = Start-Process -FilePath 'powershell.exe' -ArgumentList $elevated -Verb RunAs -Wait -PassThru
        exit $child.ExitCode
    } catch {
        Write-Host ''
        Write-Host 'Повышение прав отклонено, снять блокировку не удалось.' -ForegroundColor Red
        Write-Host 'Откройте PowerShell от имени администратора и запустите этот файл оттуда.'
        Exit-Script 1
    }
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $scriptDir

# Первый, который найдётся. Порядок — от установленного к собранному.
# Установленная копия лежит рядом со скриптом: тогда $root — это уже
# C:\Program Files, а не каталог проекта. Принять его за «своё» значило бы
# считать своим всё, что установлено в Program Files.
$installDir = if (Test-Path (Join-Path $scriptDir 'proxyapp-service.exe')) { $scriptDir } else { $null }
$repoRoot   = if (Test-Path (Join-Path $root 'Cargo.toml')) { $root } else { $null }

$candidates = @(
    (Join-Path $env:ProgramFiles 'proxyapp\proxyapp-service.exe'),
    (Join-Path $root 'target\release\proxyapp-service.exe'),
    (Join-Path $root 'target\debug\proxyapp-service.exe')
)
$labs = @(
    (Join-Path $root 'target\release\examples\killswitch_lab.exe'),
    (Join-Path $root 'target\debug\examples\killswitch_lab.exe')
)

$done = $false

# Сначала остановить то, что умеет поставить блокировку обратно.
#
# Фильтры без этого снимаются «взаймы»: живая служба в состоянии
# «Переподключение» на следующей попытке снова вызовет установку правил, и
# человеку, которому только что вернули интернет, его отнимут через секунды.
# А если службу убили принудительно, ядро sing-box остаётся жить вместе со
# своим туннелем, поэтому его тоже нужно остановить.
Write-Step 'Останавливаю службу и сетевое ядро, иначе они вернут блокировку'
$serviceWasRunning = $false
$registered = Get-Service -Name 'proxyapp' -ErrorAction SilentlyContinue
if ($registered -and $registered.Status -eq 'Running') { $serviceWasRunning = $true }
Stop-Service -Name 'proxyapp' -Force -ErrorAction SilentlyContinue
Get-Process -Name 'proxyapp-service' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
# Только своё ядро: на машине может работать чужой sing-box, и его трогать нельзя.
$ours = @($installDir, $repoRoot, (Join-Path $env:ProgramFiles 'proxyapp')) |
    Where-Object { $_ } | Select-Object -Unique
Get-Process -Name 'sing-box' -ErrorAction SilentlyContinue |
    Where-Object {
        $path = $_.Path
        $path -and ($ours | Where-Object { $path -like "$_\*" })
    } |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

foreach ($exe in $candidates) {
    if (Test-Path $exe) {
        Write-Step "Снимаю блокировку через $exe"
        & $exe --release-lockdown
        if ($LASTEXITCODE -eq 0) { $done = $true; break }
    }
}

if (-not $done) {
    foreach ($exe in $labs) {
        if (Test-Path $exe) {
            Write-Step "Снимаю блокировку через $exe"
            & $exe release
            if ($LASTEXITCODE -eq 0) { $done = $true; break }
        }
    }
}

if (-not $done) {
    Write-Host ''
    Write-Host 'Ни одной программы proxyapp не найдено.' -ForegroundColor Red
    Write-Host 'Соберите стенд и повторите:'
    Write-Host '    cargo build -p proxy-platform --example killswitch_lab'
    Write-Host '    .\target\debug\examples\killswitch_lab.exe release'
    Write-Host ''
    Write-Host 'Посмотреть, стоят ли правила, можно и без наших программ:'
    Write-Host '    netsh wfp show filters file=- | Select-String proxyapp'
    Exit-Script 1
}

# Служба восстановит блокировку при запуске, если в состоянии записано,
# что она нужна. Обезвреживаем.
$dataDir = Join-Path $env:ProgramData 'proxyapp'
$statePath = Join-Path $dataDir 'state.json'
if (Test-Path $statePath) {
    Write-Step 'Снимаю признак «блокировка нужна» в сохранённом состоянии'
    # Меняются только два флага. Файл хранит ещё и запомненные адреса
    # серверов, на которых держится строгий режим для профилей с доменным
    # именем: стереть их значило бы починить одно и сломать другое.
    try {
        $raw = (Get-Content $statePath -Raw -ErrorAction Stop).TrimStart([char]0xFEFF)
        $state = $raw | ConvertFrom-Json -ErrorAction Stop
        $state.lockdown_wanted = $false
        $state.connect_wanted = $false
        $state | ConvertTo-Json -Depth 5 | Set-Content -Path $statePath -Encoding ascii
    } catch {
        # Файл повреждён или нечитаем: важнее снять флаг, чем сохранить остальное.
        @'
{
  "lockdown_wanted": false,
  "active_profile": null,
  "connect_wanted": false
}
'@ | Set-Content -Path $statePath -Encoding ascii
    }
}

if (-not $KeepStrictMode) {
    $settingsPath = Join-Path $dataDir 'settings.json'
    if (Test-Path $settingsPath) {
        try {
            $raw = Get-Content $settingsPath -Raw
            $settings = $raw.TrimStart([char]0xFEFF) | ConvertFrom-Json
            if ($settings.strict_kill_switch) {
                Write-Step 'Выключаю строгий режим, иначе блокировка вернётся при запуске службы'
                $settings.strict_kill_switch = $false
                $settings | ConvertTo-Json -Depth 5 | Set-Content -Path $settingsPath -Encoding ascii
            }
        } catch {
            Write-Warning "настройки прочитать не удалось: $_"
        }
    }
}

# Конфигурация ядра содержит пароль открытым текстом; если прошлый запуск
# убили, она осталась на диске.
$engineConfig = Join-Path $dataDir 'engine\engine.json'
if (Test-Path $engineConfig) {
    Write-Step 'Удаляю файл конфигурации ядра: в нём пароль открытым текстом'
    Remove-Item $engineConfig -Force -ErrorAction SilentlyContinue
}

# Сторож из планировщика, если он остался от прерванной проверки. Через
# cmdlet, а не schtasks: тот при отсутствии задачи возвращает ненулевой код,
# и скрипт заканчивался бы «ошибкой» после полностью удавшегося снятия.
Unregister-ScheduledTask -TaskName 'proxyapp-killswitch-watchdog' -Confirm:$false `
    -ErrorAction SilentlyContinue

# Вернуть службу, если она работала. Оставленная остановленной, она заставила
# бы окно писать «служба не отвечает» до перезагрузки — сразу после команды,
# которая должна была всё починить. Запускать её теперь безопасно: намерение
# снято выше (lockdown_wanted сброшен, строгий режим выключен), и при старте
# служба не найдёт ничего, что требовало бы блокировки.
if ($serviceWasRunning -and (Get-Service -Name 'proxyapp' -ErrorAction SilentlyContinue)) {
    Write-Step 'Запускаю службу снова: блокировки она не ставит'
    Start-Service -Name 'proxyapp' -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host 'Готово. Интернет должен работать.' -ForegroundColor Green
Write-Host ''
Write-Host 'Если не заработал сразу, подождите несколько секунд: уже открытые'
Write-Host 'соединения были разорваны и программам нужно переподключиться.'
Write-Host 'Проверить: ping 1.1.1.1'

# Явный успех: всё, что могло пойти не так, уже отчиталось выше.
Exit-Script 0
