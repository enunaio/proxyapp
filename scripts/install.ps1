<#
    Установка proxyapp на эту машину.

    Работает в двух режимах, и выбирает сам:
      • готовый пакет (рядом есть bin\proxyapp-service.exe) — ничего не
        собирает, компилятор не нужен;
      • дерево исходников — собирает службу и интерфейс, потом ставит.

    Что делает:
      1. Кладёт программу в C:\Program Files\proxyapp.
      2. Закрывает C:\ProgramData\proxyapp правами: читать и писать могут
         только SYSTEM и администраторы. Там лежат зашифрованные пароли.
      3. Регистрирует службу с автозапуском.
      4. Делает ярлыки в меню «Пуск», включая аварийное снятие блокировки и
         удаление, и запись в «Параметры → Приложения».

    Удалить: «Пуск» → proxyapp → «proxyapp — удалить», либо
             «Параметры → Приложения», либо  install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$Destination = (Join-Path $env:ProgramFiles 'proxyapp'),
    [switch]$Uninstall,
    [switch]$SkipBuild,
    [switch]$Pause
)

$ErrorActionPreference = 'Stop'

function Write-Step([string]$Text) {
    Write-Host ''
    Write-Host "==> $Text" -ForegroundColor Cyan
}

# Пауза в конце — только когда окно открыл человек: при запуске двойным щелчком
# окно закрылось бы раньше, чем он успеет прочитать результат или ошибку.
function Exit-Script([int]$Code) {
    if ($Pause) {
        Write-Host ''
        Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null
    }
    exit $Code
}

# Любая необработанная ошибка: сказать об этом по-русски и не закрывать окно.
trap {
    Write-Host ''
    Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red
    Exit-Script 1
}

# ── Права ────────────────────────────────────────────────────────────────────
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
if (-not $isAdmin) {
    # Двойной щелчок по install.cmd или правая кнопка по файлу запускают скрипт
    # без прав администратора. Просить повышение сам удобнее, чем объяснять.
    Write-Host 'Нужны права администратора, запрашиваю…' -ForegroundColor Yellow
    $again = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'), '-Pause',
               '-Destination', ('"' + $Destination + '"'))
    if ($Uninstall) { $again += '-Uninstall' }
    if ($SkipBuild) { $again += '-SkipBuild' }
    try {
        $child = Start-Process -FilePath 'powershell.exe' -ArgumentList $again -Verb RunAs -Wait -PassThru
        exit $child.ExitCode
    } catch {
        throw 'Повышение прав отклонено. Запустите установку от имени администратора.'
    }
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $scriptDir
$dataDir = Join-Path $env:ProgramData 'proxyapp'
$startMenu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\proxyapp'
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\proxyapp'

# Запуск от имени администратора для ярлыка. У WScript.Shell для этого нет
# свойства, и без флага ярлык из меню «Пуск» стартует без прав: скрипт не может
# снять фильтры и закрывается вспышкой, а человек остаётся без интернета. Флаг
# лежит в бите 0x20 байта 0x15 файла .lnk (SLDF_RUNAS_USER).
function Set-RunAsAdmin([string]$LinkPath) {
    $bytes = [IO.File]::ReadAllBytes($LinkPath)
    $bytes[0x15] = $bytes[0x15] -bor 0x20
    [IO.File]::WriteAllBytes($LinkPath, $bytes)
    $check = [IO.File]::ReadAllBytes($LinkPath)
    if (($check[0x15] -band 0x20) -eq 0) {
        throw "не удалось пометить ярлык «$(Split-Path -Leaf $LinkPath)» как запускаемый от администратора"
    }
}

# ── Удаление ─────────────────────────────────────────────────────────────────
if ($Uninstall) {
    $service = Join-Path $Destination 'proxyapp-service.exe'

    Write-Step 'Закрываю окно приложения'
    # Окно держит свой exe открытым, и без этого удаление каталога упало бы.
    Get-Process -Name 'proxyapp' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path -like "$Destination\*" } |
        Stop-Process -Force -ErrorAction SilentlyContinue

    Write-Step 'Снимаю блокировку трафика'
    # Первой: правила переживают и службу, и удаление программы, и без этой
    # строки человек остался бы без сети после «удаления».
    if (Test-Path $service) {
        & $service --release-lockdown
    } else {
        Write-Warning 'proxyapp-service.exe не найден; если интернета нет, выполните unlock.ps1'
    }

    Write-Step 'Останавливаю и удаляю службу'
    # Спрашиваем у диспетчера служб, а не у программы: если службы нет, та
    # отвечает ошибкой, а при ErrorActionPreference = Stop PowerShell 5.1
    # превращает любой stderr нативной команды в аварию.
    if (Get-Service -Name 'proxyapp' -ErrorAction SilentlyContinue) {
        if (Test-Path $service) {
            & $service --uninstall
        } else {
            $null = sc.exe stop proxyapp
            $null = sc.exe delete proxyapp
        }
    } else {
        Write-Host '    службы нет'
    }

    Write-Step 'Убираю остатки'
    # Ядро могло пережить принудительно убитую службу и держит туннель.
    Get-Process -Name 'sing-box' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path -like "$Destination\*" } |
        Stop-Process -Force -ErrorAction SilentlyContinue
    # Сторож от прерванной проверки.
    Unregister-ScheduledTask -TaskName 'proxyapp-killswitch-watchdog' -Confirm:$false `
        -ErrorAction SilentlyContinue
    # Автозапуск окна: запись указывала бы на файл, которого больше нет, и при
    # каждом входе в систему Windows показывала бы ошибку. Лежит в HKCU того,
    # кто запустил скрипт; у другого пользователя машины её придётся убрать
    # самому (Параметры → Приложения → Автозагрузка).
    Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' `
        -Name 'proxyapp' -ErrorAction SilentlyContinue
    # Запись в «Параметры → Приложения».
    Remove-Item -Path $uninstallKey -Recurse -Force -ErrorAction SilentlyContinue

    Write-Step 'Удаляю файлы программы'
    if (Test-Path $startMenu) { Remove-Item $startMenu -Recurse -Force }
    # Скрипт мог быть запущен из самого каталога установки (через uninstall.ps1
    # он копирует себя во временную папку, но на всякий случай уходим из него).
    Set-Location $env:SystemRoot
    if (Test-Path $Destination) { Remove-Item $Destination -Recurse -Force }

    Write-Host ''
    Write-Host "Данные и сохранённые пароли остались в $dataDir." -ForegroundColor Yellow
    Write-Host 'Удалить их полностью:'
    Write-Host "    Remove-Item '$dataDir' -Recurse -Force"
    Write-Host ''
    Write-Host 'Удаление завершено.' -ForegroundColor Green
    Exit-Script 0
}

# ── Откуда брать файлы ───────────────────────────────────────────────────────
$packaged = Test-Path (Join-Path $root 'bin\proxyapp-service.exe')
if ($packaged) {
    # Готовый пакет: всё уже собрано, компилятор не нужен.
    $SkipBuild = $true
    $serviceSource = Join-Path $root 'bin\proxyapp-service.exe'
    $uiSource      = Join-Path $root 'bin\proxyapp.exe'
    Write-Host 'Режим: готовый пакет' -ForegroundColor DarkGray
} else {
    $serviceSource = Join-Path $root 'target\release\proxyapp-service.exe'
    $uiSource      = Join-Path $root 'ui\src-tauri\target\release\proxyapp-ui.exe'
    Write-Host 'Режим: сборка из исходников' -ForegroundColor DarkGray
}

# ── Сборка ───────────────────────────────────────────────────────────────────
if (-not $SkipBuild) {
    Write-Step 'Собираю службу'
    Push-Location $root
    try {
        cargo build --release -p proxyapp-service
        if ($LASTEXITCODE -ne 0) { throw "сборка службы вернула код $LASTEXITCODE" }
    } finally { Pop-Location }

    Write-Step 'Собираю интерфейс'
    Push-Location (Join-Path $root 'ui')
    try {
        # Именно `tauri build`, а не `cargo build --release`.
        #
        # Голый cargo собирает оболочку без встроенного фронтенда: Tauri
        # включает его в исполняемый файл только при сборке через свой CLI
        # (признак custom-protocol). Такой файл запускается, но вместо
        # интерфейса открывает адрес сервера разработки localhost:5183 и
        # показывает «отказано в подключении» всем, у кого не запущен Vite.
        # Так выглядела первая установка: скрипт перезаписал правильный файл
        # неправильным. --no-bundle: нужен сам exe, а не NSIS-пакет.
        # Фронтенд соберёт сам CLI через beforeBuildCommand.
        npx tauri build --no-bundle
        if ($LASTEXITCODE -ne 0) { throw "сборка интерфейса вернула код $LASTEXITCODE" }
    } finally { Pop-Location }
}

foreach ($needed in @($serviceSource, $uiSource)) {
    if (-not (Test-Path $needed)) {
        throw "не найден $needed. Соберите проект или используйте готовый пакет."
    }
}

# ── WebView2 ─────────────────────────────────────────────────────────────────
# Окно приложения рисуется системным компонентом WebView2. В Windows 11 он есть
# всегда, в Windows 10 почти всегда; без него служба работает, а окно не
# откроется.
$webview = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}',
           'HKCU:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
if (-not ($webview | Where-Object { (Get-ItemProperty $_ -ErrorAction SilentlyContinue).pv })) {
    Write-Warning 'Не найден Microsoft Edge WebView2: окно приложения не откроется.'
    Write-Warning 'Скачайте «Evergreen Bootstrapper»: https://developer.microsoft.com/microsoft-edge/webview2/'
}

# ── Проверка сетевого ядра ───────────────────────────────────────────────────
Write-Step 'Проверяю сетевое ядро'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $scriptDir 'fetch-vendor.ps1')
if ($LASTEXITCODE -ne 0) { throw 'ядро не прошло проверку' }

# ── Копирование ──────────────────────────────────────────────────────────────
Write-Step "Копирую в $Destination"
# Служба могла работать с прошлого раза; иначе файл не перезаписать.
$existing = Join-Path $Destination 'proxyapp-service.exe'
# Спрашиваем у диспетчера служб, а не у самой программы: при первой установке
# службы ещё нет, программа отвечает на это ошибкой, и при
# ErrorActionPreference = 'Stop' PowerShell 5.1 превращает любой вывод
# нативной команды в stderr в аварию.
if ((Test-Path $existing) -and (Get-Service -Name 'proxyapp' -ErrorAction SilentlyContinue)) {
    & $existing --uninstall
}
# И окно, если оно открыто: оно держит свой exe.
Get-Process -Name 'proxyapp' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path -like "$Destination\*" } |
    Stop-Process -Force -ErrorAction SilentlyContinue

New-Item -ItemType Directory -Force -Path $Destination, (Join-Path $Destination 'vendor') | Out-Null

$files = @(
    @{ From = $serviceSource;                  To = 'proxyapp-service.exe' },
    @{ From = $uiSource;                       To = 'proxyapp.exe' },
    @{ From = (Join-Path $root 'VERSION');     To = 'VERSION' },
    @{ From = (Join-Path $root 'README.md');   To = 'README.md' },
    @{ From = (Join-Path $scriptDir 'unlock.ps1');  To = 'unlock.ps1' },
    # Сам установщик остаётся на машине: без него программа не удалила бы себя.
    @{ From = (Join-Path $scriptDir 'install.ps1'); To = 'install.ps1' }
)
foreach ($f in $files) {
    if (Test-Path $f.From) {
        Copy-Item $f.From (Join-Path $Destination $f.To) -Force
        Write-Host "    $($f.To)"
    } else {
        Write-Warning "не найден: $($f.From)"
    }
}
# Только сами бинарники, лицензии и манифест. Каталог .cache с архивами на
# 34 МБ в установке не нужен, а -Exclude в Copy-Item на каталогах срабатывает
# не всегда, поэтому список задан явно.
$vendorFiles = Get-ChildItem (Join-Path $root 'vendor') -File |
    Where-Object { $_.Extension -in '.exe', '.dll', '.txt', '.json' }
foreach ($f in $vendorFiles) {
    Copy-Item $f.FullName (Join-Path $Destination 'vendor') -Force
    Write-Host ("    vendor\{0}" -f $f.Name)
}
# Документация: пригодится тому, у кого нет исходников.
$docsDest = Join-Path $Destination 'docs'
New-Item -ItemType Directory -Force -Path $docsDest | Out-Null
foreach ($doc in 'USER-GUIDE.md', 'KILL-SWITCH.md', 'SECURITY.md', 'REBOOT-TEST.md') {
    $src = Join-Path $root "docs\$doc"
    if (Test-Path $src) { Copy-Item $src $docsDest -Force }
}

# Удаление запускается из временной копии: скрипт стирает каталог, в котором
# лежит, и из самого себя сделать это не может.
$wrapper = @'
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$copy = Join-Path $env:TEMP 'proxyapp-uninstall.ps1'
Copy-Item (Join-Path $here 'install.ps1') $copy -Force
Set-Location $env:TEMP
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $copy -Uninstall -Pause -Destination $here
exit $LASTEXITCODE
'@
[IO.File]::WriteAllText((Join-Path $Destination 'uninstall.ps1'), $wrapper, (New-Object Text.UTF8Encoding($true)))

# ── Права на каталог данных ──────────────────────────────────────────────────
# Там лежат зашифрованные пароли. DPAPI с машинной областью видимости защищает
# от копирования на другую машину, но не от чтения локальным пользователем,
# поэтому наследование прав отключается, а список доступа задаётся явно.
Write-Step 'Закрываю каталог данных правами'
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
$acl = Get-Acl $dataDir
$acl.SetAccessRuleProtection($true, $false)   # не наследовать ничего
foreach ($rule in @($acl.Access)) { $null = $acl.RemoveAccessRule($rule) }
# По SID, а не по имени: «BUILTIN\Administrators» на русской Windows называется
# «Администраторы», и сопоставление по английскому имени падает с
# IdentityNotMappedException. SID одинаковы на любой локали.
#   S-1-5-18     — SYSTEM
#   S-1-5-32-544 — группа «Администраторы»
foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
    $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
Set-Acl -Path $dataDir -AclObject $acl
Write-Host '    доступ: только SYSTEM и администраторы'

# ── Служба ───────────────────────────────────────────────────────────────────
Write-Step 'Регистрирую службу'
& (Join-Path $Destination 'proxyapp-service.exe') --install
if ($LASTEXITCODE -ne 0) { throw "регистрация службы вернула код $LASTEXITCODE" }

# ── Ярлыки ───────────────────────────────────────────────────────────────────
Write-Step 'Создаю ярлыки'
New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
$shell = New-Object -ComObject WScript.Shell

$app = $shell.CreateShortcut((Join-Path $startMenu 'proxyapp.lnk'))
$app.TargetPath = Join-Path $Destination 'proxyapp.exe'
$app.WorkingDirectory = $Destination
$app.Description = 'Личный защищённый туннель'
$app.Save()

# Ярлык аварийного снятия блокировки — на видном месте намеренно: человек,
# у которого пропал интернет, не должен искать команду в документации.
$rescuePath = Join-Path $startMenu 'proxyapp — вернуть интернет.lnk'
$rescue = $shell.CreateShortcut($rescuePath)
$rescue.TargetPath = 'powershell.exe'
# -Pause: окно ждёт нажатия клавиши, чтобы человек успел прочитать результат.
# Только здесь, а не по умолчанию: у запуска от сторожа в планировщике нет
# консоли, и ожидание ввода повесило бы его навсегда.
$rescue.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Destination 'unlock.ps1')`" -Pause"
$rescue.WorkingDirectory = $env:SystemRoot
$rescue.Description = 'Снять блокировку трафика и вернуть обычный интернет'
$rescue.Save()
Set-RunAsAdmin $rescuePath

$removePath = Join-Path $startMenu 'proxyapp — удалить.lnk'
$remove = $shell.CreateShortcut($removePath)
$remove.TargetPath = 'powershell.exe'
$remove.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Destination 'uninstall.ps1')`""
$remove.WorkingDirectory = $env:SystemRoot
$remove.Description = 'Удалить proxyapp (сохранённые серверы и пароли останутся)'
$remove.Save()
Set-RunAsAdmin $removePath

Write-Host '    proxyapp'
Write-Host '    proxyapp — вернуть интернет (от имени администратора)'
Write-Host '    proxyapp — удалить (от имени администратора)'

# ── «Параметры → Приложения» ─────────────────────────────────────────────────
Write-Step 'Регистрирую в списке установленных программ'
$version = if (Test-Path (Join-Path $root 'VERSION')) { (Get-Content (Join-Path $root 'VERSION') -Raw).Trim() } else { '0' }
New-Item -Path $uninstallKey -Force | Out-Null
$entries = @{
    DisplayName     = 'proxyapp'
    DisplayVersion  = $version
    Publisher       = 'proxyapp'
    InstallLocation = $Destination
    DisplayIcon     = (Join-Path $Destination 'proxyapp.exe')
    UninstallString = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Destination 'uninstall.ps1')`""
}
foreach ($name in $entries.Keys) {
    New-ItemProperty -Path $uninstallKey -Name $name -Value $entries[$name] -PropertyType String -Force | Out-Null
}
New-ItemProperty -Path $uninstallKey -Name 'NoModify' -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name 'NoRepair' -Value 1 -PropertyType DWord -Force | Out-Null
Write-Host "    версия $version"

Write-Host ''
Write-Host 'Готово.' -ForegroundColor Green
Write-Host ''
Write-Host 'Запустить: меню «Пуск» → proxyapp'
Write-Host 'Если интернет пропал: «Пуск» → proxyapp — вернуть интернет'
Exit-Script 0
