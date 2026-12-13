<#
    Скачивает сторонние бинарники, описанные в vendor\manifest.json.

    Ничего не берётся «как есть»: сверяется хеш архива целиком, а потом хеш
    каждого извлечённого файла. Несовпадение — остановка, а не предупреждение.
    Служба проверяет те же хеши ещё раз перед каждым запуском ядра.

    Бинарники не лежат в репозитории: вместе они весят около 93 МБ.
#>
[CmdletBinding()]
param(
    [string]$VendorDir,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # иначе загрузка идёт в разы медленнее

# $PSScriptRoot в блоке param ещё не заполнен, поэтому путь считается здесь.
if (-not $VendorDir) {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $VendorDir = Join-Path $scriptDir '..\vendor'
}
$VendorDir = (Resolve-Path $VendorDir).Path
$manifestPath = Join-Path $VendorDir 'manifest.json'
if (-not (Test-Path $manifestPath)) {
    throw "не найден $manifestPath"
}

$manifest = Get-Content $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$cacheDir = Join-Path $VendorDir '.cache'
New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null

function Get-RemoteFile {
    <#
        Invoke-WebRequest в Windows PowerShell 5.1 буферизует ответ в памяти
        и на архиве в 33 МБ выдаёт около мегабайта в минуту. curl.exe есть в
        Windows начиная с 1803 и качает те же файлы за секунды; WebClient
        оставлен как запасной путь.
    #>
    param([string]$Uri, [string]$OutFile)

    $curl = (Get-Command curl.exe -ErrorAction SilentlyContinue).Source
    if ($curl) {
        & $curl --location --fail --silent --show-error --max-time 600 --output $OutFile $Uri
        if ($LASTEXITCODE -eq 0) { return }
        Write-Warning "curl.exe вернул код $LASTEXITCODE, пробую WebClient"
    }

    $client = New-Object System.Net.WebClient
    try {
        $client.DownloadFile($Uri, $OutFile)
    } finally {
        $client.Dispose()
    }
}

function Test-FileHash256 {
    param([string]$Path, [string]$Expected)
    if (-not (Test-Path $Path)) { return $false }
    $actual = (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    return $actual -eq $Expected.ToLowerInvariant()
}

$allOk = $true

foreach ($package in $manifest.packages) {
    Write-Host ''
    Write-Host "==> $($package.name) $($package.version)" -ForegroundColor Cyan

    # Уже на месте и сходится по хешу — не трогаем.
    $needed = $false
    foreach ($file in $package.files) {
        $target = Join-Path $VendorDir $file.to
        if (-not (Test-FileHash256 -Path $target -Expected $file.sha256)) { $needed = $true }
    }
    if (-not $needed -and -not $Force) {
        Write-Host '    уже на месте, хеши сходятся'
        continue
    }

    $archive = Join-Path $cacheDir ([IO.Path]::GetFileName($package.url))

    if (-not (Test-FileHash256 -Path $archive -Expected $package.archive_sha256)) {
        Write-Host "    загрузка $($package.url)"
        Get-RemoteFile -Uri $package.url -OutFile $archive
    } else {
        Write-Host '    архив уже скачан'
    }

    $actual = (Get-FileHash -Path $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $package.archive_sha256.ToLowerInvariant()) {
        Remove-Item $archive -Force
        throw @"
хеш архива $($package.name) не совпал.
  ожидался: $($package.archive_sha256)
  получен:  $actual
Файл удалён. Либо поднялась версия и manifest.json устарел, либо загрузку
подменили. Разберитесь до того, как запускать приложение.
"@
    }
    Write-Host '    хеш архива совпал'

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        foreach ($file in $package.files) {
            $entry = $zip.Entries | Where-Object { $_.FullName -eq $file.from }
            if (-not $entry) {
                throw "в архиве $($package.name) нет файла $($file.from)"
            }
            $target = Join-Path $VendorDir $file.to
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)

            if (-not (Test-FileHash256 -Path $target -Expected $file.sha256)) {
                $got = (Get-FileHash -Path $target -Algorithm SHA256).Hash.ToLowerInvariant()
                Remove-Item $target -Force
                throw @"
хеш файла $($file.to) не совпал.
  ожидался: $($file.sha256)
  получен:  $got
"@
            }
            $kb = [math]::Round($file.size / 1KB)
            Write-Host "    $($file.to) — $kb КБ, хеш совпал"
        }
    } finally {
        $zip.Dispose()
    }
}

Write-Host ''
if ($allOk) {
    Write-Host 'Все бинарники на месте и проверены.' -ForegroundColor Green
    Write-Host ''
    Write-Host 'sing-box распространяется по GPL-3.0. Его лицензия лежит рядом'
    Write-Host 'в vendor\sing-box-LICENSE.txt, исходный код — на github.com/SagerNet/sing-box.'
}
