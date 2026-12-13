<#
    Собирает готовый пакет для установки на машину БЕЗ компилятора.

        powershell -ExecutionPolicy Bypass -File scripts\make-package.ps1

    Результат — dist\proxyapp-<версия>-win-x64.zip и рядом файл SHA256SUMS.txt.
    Получатель распаковывает архив и запускает install.cmd. Ни Rust, ни Node,
    ни интернет ему не нужны: сетевое ядро лежит внутри и проверяется по хешу.

    Что в пакете:
      bin\      — служба и окно приложения
      vendor\   — sing-box, wintun и лицензии (проверяются по manifest.json)
      scripts\  — install.ps1, unlock.ps1, fetch-vendor.ps1
      docs\     — руководство и описание защиты
      install.cmd, README.md, VERSION

    В пакет НЕ попадает: исходный код, каталог target, node_modules, кеш
    загрузок, файлы .env, любые данные и пароли. Это проверяется ниже, а не
    предполагается.
#>
[CmdletBinding()]
param(
    [string]$OutDir,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

function Write-Step([string]$Text) {
    Write-Host ''
    Write-Host "==> $Text" -ForegroundColor Cyan
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $scriptDir
if (-not $OutDir) { $OutDir = Join-Path $root 'dist' }

$version = (Get-Content (Join-Path $root 'VERSION') -Raw).Trim()
$name = "proxyapp-$version-win-x64"
$stage = Join-Path $OutDir $name

# ── Сборка ───────────────────────────────────────────────────────────────────
if (-not $SkipBuild) {
    Write-Step 'Собираю службу'
    Push-Location $root
    try {
        cargo build --release -p proxyapp-service
        if ($LASTEXITCODE -ne 0) { throw "сборка службы вернула код $LASTEXITCODE" }
    } finally { Pop-Location }

    Write-Step 'Собираю интерфейс (tauri build, не голый cargo: иначе без встроенного фронтенда)'
    Push-Location (Join-Path $root 'ui')
    try {
        npx tauri build --no-bundle
        if ($LASTEXITCODE -ne 0) { throw "сборка интерфейса вернула код $LASTEXITCODE" }
    } finally { Pop-Location }
}

$service = Join-Path $root 'target\release\proxyapp-service.exe'
$ui = Join-Path $root 'ui\src-tauri\target\release\proxyapp-ui.exe'
foreach ($f in @($service, $ui)) {
    if (-not (Test-Path $f)) { throw "не найден $f; соберите без -SkipBuild" }
}

# ── Ядро ─────────────────────────────────────────────────────────────────────
Write-Step 'Проверяю сетевое ядро по хешам'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $scriptDir 'fetch-vendor.ps1')
if ($LASTEXITCODE -ne 0) { throw 'ядро не прошло проверку' }

# ── Раскладка ────────────────────────────────────────────────────────────────
Write-Step "Собираю каталог пакета: $stage"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
foreach ($d in 'bin', 'vendor', 'scripts', 'docs') {
    New-Item -ItemType Directory -Force -Path (Join-Path $stage $d) | Out-Null
}

Copy-Item $service (Join-Path $stage 'bin\proxyapp-service.exe')
Copy-Item $ui (Join-Path $stage 'bin\proxyapp.exe')

# Только бинарники, лицензии и манифест: каталог .cache с архивами в пакет не
# нужен, а получатель получает уже проверенные файлы.
Get-ChildItem (Join-Path $root 'vendor') -File |
    Where-Object { $_.Extension -in '.exe', '.dll', '.txt', '.json' } |
    ForEach-Object { Copy-Item $_.FullName (Join-Path $stage 'vendor') }

foreach ($s in 'install.ps1', 'unlock.ps1', 'fetch-vendor.ps1') {
    Copy-Item (Join-Path $scriptDir $s) (Join-Path $stage 'scripts')
}
foreach ($d in 'USER-GUIDE.md', 'KILL-SWITCH.md', 'SECURITY.md', 'REBOOT-TEST.md') {
    $src = Join-Path $root "docs\$d"
    if (Test-Path $src) { Copy-Item $src (Join-Path $stage 'docs') }
}
Copy-Item (Join-Path $root 'README.md') $stage
Copy-Item (Join-Path $root 'VERSION') $stage

# install.cmd: двойной щелчок. Сам ничего не делает, кроме запуска PowerShell с
# обходом политики выполнения скриптов: install.ps1 попросит повышение прав сам.
$cmd = "@echo off`r`nchcp 65001 >nul`r`ncd /d `"%~dp0`"`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0scripts\install.ps1`" -Pause`r`n"
[IO.File]::WriteAllText((Join-Path $stage 'install.cmd'), $cmd, (New-Object Text.UTF8Encoding($false)))

# ── Проверка содержимого ─────────────────────────────────────────────────────
Write-Step 'Проверяю, что в пакете нет лишнего'
$problems = New-Object System.Collections.Generic.List[string]
$all = Get-ChildItem $stage -Recurse -File

foreach ($f in $all) {
    $rel = $f.FullName.Substring($stage.Length + 1)
    if ($f.Name -in '.env', 'secrets.dat', 'entropy.bin', 'engine.json', 'state.json', 'settings.json', 'profiles.json') {
        $problems.Add("данные или секреты: $rel")
    }
    if ($rel -match '^(target|node_modules|src|crates|service|ui)\\') { $problems.Add("исходники или сборочный мусор: $rel") }
    if ($rel -like 'vendor\.cache*') { $problems.Add("кеш загрузок: $rel") }
}
# Ни одного адреса из тестов: пароль не должен переехать в пакет текстом.
# Строка подключения с настоящим на вид паролем (длинный шестнадцатеричный).
$secretHit = $all | Where-Object { $_.Extension -in '.ps1', '.md', '.json', '.cmd', '.txt' } |
    Select-String -Pattern '[^\s/:]+:[0-9a-fA-F]{24,}@' -ErrorAction SilentlyContinue
foreach ($hit in $secretHit) { $problems.Add("похоже на настоящий пароль: $($hit.Path):$($hit.LineNumber)") }

# Хеши ядра внутри пакета должны сходиться с манифестом.
$manifest = Get-Content (Join-Path $stage 'vendor\manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
foreach ($package in $manifest.packages) {
    foreach ($file in $package.files) {
        $p = Join-Path $stage "vendor\$($file.to)"
        if (-not (Test-Path $p)) { $problems.Add("нет файла ядра: vendor\$($file.to)"); continue }
        $actual = (Get-FileHash $p -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $file.sha256.ToLowerInvariant()) { $problems.Add("хеш не совпал: vendor\$($file.to)") }
    }
}

# Файл-экзешники должны быть настоящими программами, а не пустышками.
foreach ($pair in @(@('bin\proxyapp-service.exe', 1MB), @('bin\proxyapp.exe', 1MB), @('vendor\sing-box.exe', 50MB))) {
    $p = Join-Path $stage $pair[0]
    if (-not (Test-Path $p) -or (Get-Item $p).Length -lt $pair[1]) { $problems.Add("слишком мал или отсутствует: $($pair[0])") }
}

# Программы не должны требовать библиотеку Visual C++: на чистой Windows её
# может не быть, и служба там просто не запустится (.cargo\config.toml).
foreach ($exe in 'bin\proxyapp-service.exe', 'bin\proxyapp.exe') {
    $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes((Join-Path $stage $exe)))
    if ($text -match '(?i)vcruntime140\.dll') { $problems.Add("$exe требует vcruntime140.dll: на чистой Windows не запустится") }
}

if ($problems.Count -gt 0) {
    $problems | ForEach-Object { Write-Host "  ✗ $_" -ForegroundColor Red }
    throw "пакет не собран: проблем $($problems.Count)"
}
Write-Host "    файлов: $($all.Count); лишнего нет, хеши ядра сходятся" -ForegroundColor Green

# ── Архив ────────────────────────────────────────────────────────────────────
Write-Step 'Упаковываю'
$zip = Join-Path $OutDir "$name.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $stage -DestinationPath $zip -CompressionLevel Optimal

# Распакованный каталог больше не нужен: оставленный, он выглядит как вторая копия
# приложения, и её запускают вместо установленной.
Remove-Item $stage -Recurse -Force

$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
$sums = Join-Path $OutDir 'SHA256SUMS.txt'
Set-Content -Path $sums -Value "$hash  $name.zip" -Encoding ASCII

Write-Host ''
Write-Host ('Готово: {0} ({1:N1} МБ)' -f $zip, ((Get-Item $zip).Length / 1MB)) -ForegroundColor Green
Write-Host "SHA-256: $hash"
Write-Host ''
Write-Host 'Программа не подписана сертификатом: при первом запуске Windows покажет'
Write-Host 'предупреждение SmartScreen («Подробнее» → «Выполнить в любом случае»).'
