<#
    Проверяет собранный выпуск до установки.

    Ничего не меняет на машине: только читает файлы и задаёт вопросы самим
    программам. Запускать после `cargo build --release` и `npx tauri build`.

        powershell -ExecutionPolicy Bypass -File scripts\check-release.ps1

    Что проверяется:
      • все файлы, которые копирует установщик, существуют и не пустые;
      • хеши сетевого ядра совпадают с vendor\manifest.json;
      • служба отвечает на --status и знает свою версию;
      • в выпуск не попало ничего лишнего: ни паролей, ни данных, ни .env.
#>
[CmdletBinding()]
param([switch]$Quiet)

$ErrorActionPreference = 'Continue'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $scriptDir

$problems = New-Object System.Collections.Generic.List[string]
$checked = 0

function Test-Item {
    param([string]$Name, [scriptblock]$Check)
    $script:checked++
    try {
        $result = & $Check
        if ($result -eq $true) {
            if (-not $Quiet) { Write-Host "  [ок]  $Name" -ForegroundColor Green }
        } else {
            $problems.Add("$Name — $result")
            Write-Host "  [ОШ]  $Name — $result" -ForegroundColor Red
        }
    } catch {
        $problems.Add("$Name — $_")
        Write-Host "  [ОШ]  $Name — $_" -ForegroundColor Red
    }
}

Write-Host ''
Write-Host 'Файлы выпуска' -ForegroundColor Cyan

$artifacts = @(
    @{ Path = 'target\release\proxyapp-service.exe';                 Min = 1MB; Name = 'служба' },
    @{ Path = 'ui\src-tauri\target\release\proxyapp-ui.exe';         Min = 1MB; Name = 'интерфейс' },
    @{ Path = 'vendor\sing-box.exe';                                 Min = 50MB; Name = 'сетевое ядро' },
    @{ Path = 'vendor\wintun.dll';                                   Min = 100KB; Name = 'wintun' },
    @{ Path = 'vendor\libcronet.dll';                                Min = 1MB; Name = 'libcronet' },
    @{ Path = 'vendor\manifest.json';                                Min = 100; Name = 'манифест ядра' },
    @{ Path = 'vendor\sing-box-LICENSE.txt';                         Min = 100; Name = 'лицензия sing-box' },
    @{ Path = 'vendor\wintun-LICENSE.txt';                           Min = 100; Name = 'лицензия wintun' },
    @{ Path = 'scripts\unlock.ps1';                                  Min = 100; Name = 'аварийный скрипт' },
    @{ Path = 'README.md';                                           Min = 100; Name = 'README' }
)

foreach ($a in $artifacts) {
    $full = Join-Path $root $a.Path
    Test-Item -Name "$($a.Name): $($a.Path)" -Check {
        if (-not (Test-Path $full)) { return 'файла нет' }
        $size = (Get-Item $full).Length
        if ($size -lt $a.Min) { return "слишком мал: $size байт" }
        return $true
    }
}

Write-Host ''
Write-Host 'Целостность сетевого ядра' -ForegroundColor Cyan

$manifestPath = Join-Path $root 'vendor\manifest.json'
if (Test-Path $manifestPath) {
    $manifest = Get-Content $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($package in $manifest.packages) {
        foreach ($file in $package.files) {
            $full = Join-Path $root "vendor\$($file.to)"
            Test-Item -Name "хеш $($file.to)" -Check {
                if (-not (Test-Path $full)) { return 'файла нет' }
                $actual = (Get-FileHash $full -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actual -ne $file.sha256.ToLowerInvariant()) {
                    return "не совпал: $actual"
                }
                return $true
            }
        }
    }
} else {
    $problems.Add('манифест ядра не прочитан')
}

# Скрипт, который не разбирается, обнаруживается только при запуске, то есть
# тогда, когда он нужен. Так и вышло с set-version.ps1: «$Version:» PowerShell
# читает как ссылку на диск, и файл не стартовал.
Test-Item -Name 'все скрипты разбираются без ошибок' -Check {
    $bad = @()
    foreach ($f in Get-ChildItem (Join-Path $root 'scripts') -Filter '*.ps1') {
        $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errors)
        if ($errors) { $bad += "$($f.Name): $($errors[0].Message) (строка $($errors[0].Extent.StartLineNumber))" }
    }
    if ($bad) { return $bad -join '; ' }
    return $true
}

Write-Host ''
Write-Host 'Версии' -ForegroundColor Cyan

Test-Item -Name 'версия одна и та же во всех пяти местах' -Check {
    $want = (Get-Content (Join-Path $root 'VERSION') -Raw).Trim()
    $found = [ordered]@{
        'VERSION'                    = $want
        'Cargo.toml'                 = ([regex]::Match((Get-Content (Join-Path $root 'Cargo.toml') -Raw), '(?m)^version = "([^"]+)"')).Groups[1].Value
        'ui\src-tauri\Cargo.toml'    = ([regex]::Match((Get-Content (Join-Path $root 'ui\src-tauri\Cargo.toml') -Raw), '(?m)^version = "([^"]+)"')).Groups[1].Value
        'ui\src-tauri\tauri.conf.json' = ([regex]::Match((Get-Content (Join-Path $root 'ui\src-tauri\tauri.conf.json') -Raw), '"version":\s*"([^"]+)"')).Groups[1].Value
        'ui\package.json'            = ([regex]::Match((Get-Content (Join-Path $root 'ui\package.json') -Raw), '"version":\s*"([^"]+)"')).Groups[1].Value
    }
    $off = $found.GetEnumerator() | Where-Object { $_.Value -ne $want }
    if ($off) { return 'расходится с VERSION (' + $want + '): ' + (($off | ForEach-Object { $_.Key + ' = ' + $_.Value }) -join '; ') }
    return $true
}

Write-Host ''
Write-Host 'Программы отвечают' -ForegroundColor Cyan

$service = Join-Path $root 'target\release\proxyapp-service.exe'
Test-Item -Name 'служба отвечает на --status' -Check {
    if (-not (Test-Path $service)) { return 'службы нет' }
    $output = & $service --status 2>&1 | Out-String
    if ($output -notmatch 'proxyapp-service') { return 'ответ не распознан' }
    return $true
}

Test-Item -Name 'служба знает аварийную команду' -Check {
    if (-not (Test-Path $service)) { return 'службы нет' }
    $output = & $service --help 2>&1 | Out-String
    if ($output -notmatch 'release-lockdown') { return 'ключ --release-lockdown не упомянут' }
    return $true
}

Write-Host ''
Write-Host 'Скрипты' -ForegroundColor Cyan

# Windows PowerShell 5.1 читает файл без BOM как ANSI. Скрипт с русским текстом
# без BOM на чужой машине напечатает кракозябры, а аварийный скрипт нужен
# именно тогда, когда человек не в настроении разбираться.
Test-Item -Name 'скрипты с русским текстом сохранены с BOM' -Check {
    $bad = @()
    foreach ($f in Get-ChildItem (Join-Path $root 'scripts') -Filter '*.ps1') {
        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
        $nonAscii = $false
        foreach ($b in $bytes) { if ($b -gt 127) { $nonAscii = $true; break } }
        if ($nonAscii -and -not $hasBom) { $bad += $f.Name }
    }
    if ($bad) { return "без BOM: $($bad -join ', ')" }
    return $true
}

# Регрессия, которая уже случалась: голый `cargo build --release` собирает
# оболочку без встроенного фронтенда, и окно открывает localhost:5183 вместо
# интерфейса. Файл при этом запускается и выглядит исправным, поэтому поймать
# это по самому exe нечем; защита — в том, как его собирает установщик.
Test-Item -Name 'установщик собирает интерфейс через tauri build' -Check {
    $install = Get-Content (Join-Path $root 'scripts\install.ps1') -Raw -Encoding UTF8
    # Только строки кода: упоминание в комментарии не считается.
    $code = ($install -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    if ($code -notmatch 'tauri build') { return 'нет вызова `tauri build`' }
    if ($code -match 'src-tauri[\s\S]{0,80}cargo build --release') {
        return 'интерфейс собирается голым cargo: окно откроет localhost'
    }
    return $true
}

Write-Host ''
Write-Host 'Ничего лишнего' -ForegroundColor Cyan

# Кеш скачанных архивов — обычное дело при разработке: он в .gitignore и
# установщик его не копирует. Поэтому это заметка, а не проблема; иначе
# проверка кричала бы на каждой машине разработчика и её перестали бы читать.
$cache = Join-Path $root 'vendor\.cache'
if (Test-Path $cache) {
    $size = (Get-ChildItem $cache -Recurse -File | Measure-Object Length -Sum).Sum
    Write-Host ("  [—]   кеш загрузок на месте: {0} МБ. В установку и в git не попадает." -f [math]::Round($size / 1MB)) -ForegroundColor DarkGray
} else {
    Write-Host '  [—]   кеша загрузок нет' -ForegroundColor DarkGray
}

Test-Item -Name 'в репозитории нет файла .env' -Check {
    if (Test-Path (Join-Path $root '.env')) { return 'файл .env существует' }
    return $true
}

Test-Item -Name 'в документации и коде нет адресов и паролей из живых проверок' -Check {
    # Проверки шли на настоящем VPS. Его адрес и пароль не должны жить в файлах,
    # которые однажды отдадут другому человеку. Шаблон — не сам адрес, а то,
    # что его выдаёт: учётная запись из строки подключения и публичный адрес
    # вида «число.число.число.число» с портом проверочного сервера.
    $hits = Get-ChildItem $root -Recurse -File -Include *.md,*.rs,*.ts,*.tsx,*.ps1,*.json,*.toml `
              -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '\\(target|node_modules|dist|\.cache)\\' -and $_.Name -ne 'check-release.ps1' } |
            # Общий признак, без частей настоящих данных: строка подключения, где
            # пароль похож на настоящий (длинный набор шестнадцатеричных знаков).
            Select-String -Pattern '[^\s/:]+:[0-9a-fA-F]{24,}@' -ErrorAction SilentlyContinue
    if ($hits) { return "найдено: $(($hits | ForEach-Object { $_.Path + ':' + $_.LineNumber }) -join ', ')" }
    return $true
}

Test-Item -Name 'в репозитории нет сохранённых паролей' -Check {
    $found = Get-ChildItem $root -Recurse -File -Include 'secrets.dat','entropy.bin','engine.json' `
                 -ErrorAction SilentlyContinue |
             Where-Object { $_.FullName -notlike '*\target\*' }
    if ($found) { return "найдено: $($found.FullName -join ', ')" }
    return $true
}

Test-Item -Name 'аварийная команда описана в README первым разделом' -Check {
    $readme = Get-Content (Join-Path $root 'README.md') -Raw
    $index = $readme.IndexOf('unlock.ps1')
    if ($index -lt 0) { return 'unlock.ps1 в README не упомянут' }
    if ($index -gt 1500) { return "упомянут слишком поздно: символ $index" }
    return $true
}

Write-Host ''
if ($problems.Count -eq 0) {
    Write-Host "Проверок пройдено: $checked. Выпуск готов к установке." -ForegroundColor Green
    Write-Host ''
    Write-Host 'Установить:'
    Write-Host '    powershell -ExecutionPolicy Bypass -File scripts\install.ps1'
    exit 0
} else {
    Write-Host "Проблем: $($problems.Count) из $checked проверок." -ForegroundColor Red
    exit 1
}
