<#
    Ставит тулчейн сборки proxyapp на диск D.

    Зачем отдельный скрипт, а не winget: winget кладёт Rust в профиль
    пользователя на C, а Visual Studio Build Tools — в Program Files.
    Здесь и то и другое уезжает на D, где больше места.

    Остаётся на C в любом случае, перенести нельзя:
      • Windows SDK  — C:\Program Files (x86)\Windows Kits\10  (~1.5 ГБ)
      • VS Installer — C:\Program Files (x86)\Microsoft Visual Studio\Installer (~1 ГБ)
    Эти два пути зашиты в установщиках Microsoft.
#>
[CmdletBinding()]
param(
    [string]$Root = 'D:\toolchain',
    [switch]$SkipVisualStudio,
    [switch]$SkipRust
)

$ErrorActionPreference = 'Stop'

function Write-Step([string]$Text) {
    Write-Host ''
    Write-Host "==> $Text" -ForegroundColor Cyan
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
    throw 'Нужны права администратора: установка пишет в Program Files и в системные переменные.'
}

$rustupHome = Join-Path $Root 'rustup'
$cargoHome  = Join-Path $Root 'cargo'
$vsPath     = Join-Path $Root 'BuildTools'
$vsShared   = Join-Path $Root 'VS\Shared'
$downloads  = Join-Path $Root 'downloads'

New-Item -ItemType Directory -Force -Path $Root, $downloads | Out-Null

# ── Rust ─────────────────────────────────────────────────────────────────────
if (-not $SkipRust) {
    Write-Step 'Переменные окружения для Rust'
    [Environment]::SetEnvironmentVariable('RUSTUP_HOME', $rustupHome, 'Machine')
    [Environment]::SetEnvironmentVariable('CARGO_HOME',  $cargoHome,  'Machine')
    $env:RUSTUP_HOME = $rustupHome
    $env:CARGO_HOME  = $cargoHome

    $cargoBin = Join-Path $cargoHome 'bin'
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if (($machinePath -split ';') -notcontains $cargoBin) {
        [Environment]::SetEnvironmentVariable('Path', "$machinePath;$cargoBin", 'Machine')
        Write-Host "   в PATH добавлено: $cargoBin"
    }
    $env:Path = "$env:Path;$cargoBin"

    Write-Step 'Установка Rust (stable, msvc)'
    $rustupInit = Join-Path $downloads 'rustup-init.exe'
    if (-not (Test-Path $rustupInit)) {
        Invoke-WebRequest -Uri 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe' `
            -OutFile $rustupInit -UseBasicParsing
    }
    & $rustupInit -y --no-modify-path --default-host x86_64-pc-windows-msvc `
        --default-toolchain stable --profile minimal --component clippy --component rustfmt
    if ($LASTEXITCODE -ne 0) { throw "rustup-init завершился с кодом $LASTEXITCODE" }
}

# ── Visual Studio Build Tools ────────────────────────────────────────────────
if (-not $SkipVisualStudio) {
    Write-Step 'Ожидание установщиков Visual Studio, если они ещё работают'
    # msiexec.exe висит в системе и просто так, поэтому он ждётся отдельно и
    # с меньшим терпением, чем процессы самого установщика Visual Studio.
    $deadline      = (Get-Date).AddMinutes(45)
    $msiexecCutoff = (Get-Date).AddMinutes(20)
    while ((Get-Date) -lt $deadline) {
        $vsBusy = Get-Process -Name 'vs_BuildTools','vs_installer','vs_setup_bootstrapper','setup' `
                      -ErrorAction SilentlyContinue
        $msiBusy = @(Get-Process -Name 'msiexec' -ErrorAction SilentlyContinue |
                     Where-Object { $_.Path -and (Get-Date) -lt $msiexecCutoff })
        if (-not $vsBusy -and -not $msiBusy) { break }
        $names = (@($vsBusy) + @($msiBusy) | Select-Object -Expand Name -Unique) -join ', '
        Write-Host "   ещё работают: $names"
        Start-Sleep -Seconds 20
    }

    $vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
    $vsSetup = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\setup.exe'

    if (Test-Path $vswhere) {
        $existing = & $vswhere -all -products * -format json | ConvertFrom-Json
        foreach ($inst in $existing) {
            if ($inst.installationPath -eq $vsPath) { continue }
            Write-Step "Удаление прежней установки: $($inst.installationPath)"
            & $vsSetup uninstall --installPath $inst.installationPath --quiet --wait --norestart | Out-Null
            # Код 3010 означает «успешно, нужна перезагрузка» — это не ошибка.
            if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3010) {
                Write-Warning "удаление вернуло код $LASTEXITCODE, продолжаю"
            }
        }
    }

    Write-Step "Установка Build Tools в $vsPath"
    $bootstrapper = Join-Path $downloads 'vs_BuildTools.exe'
    if (-not (Test-Path $bootstrapper)) {
        Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vs_BuildTools.exe' `
            -OutFile $bootstrapper -UseBasicParsing
    }

    $vsArgs = @(
        '--quiet', '--wait', '--norestart', '--nocache',
        '--installPath', $vsPath,
        '--path', "shared=$vsShared",
        '--add', 'Microsoft.VisualStudio.Workload.VCTools',
        '--add', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
        '--add', 'Microsoft.VisualStudio.Component.Windows11SDK.26100'
    )
    $proc = Start-Process -FilePath $bootstrapper -ArgumentList $vsArgs -Wait -PassThru -NoNewWindow
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
        throw "установщик Build Tools завершился с кодом $($proc.ExitCode)"
    }
}

Write-Step 'Проверка'
$cargoExe = Join-Path $cargoHome 'bin\cargo.exe'
if (Test-Path $cargoExe) { & $cargoExe --version } else { Write-Warning 'cargo.exe не найден' }
$link = Get-ChildItem -Path (Join-Path $vsPath 'VC\Tools\MSVC') -Directory -ErrorAction SilentlyContinue |
        Select-Object -Last 1
if ($link) { Write-Host "   MSVC: $($link.Name)" } else { Write-Warning 'MSVC не найден' }

Write-Host ''
Write-Host 'Готово.' -ForegroundColor Green
