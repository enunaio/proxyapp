<#
    Выкладывает версию из VERSION на GitHub как релиз.

        powershell -ExecutionPolicy Bypass -File scripts\publish-release.ps1 -Notes "что нового"

    Перед этим: поднять номер (scripts\set-version.ps1), закоммитить и запушить.
    Пакет подписывается ключом из профиля владельца; без подписи установленные
    копии релиз не примут. Токен берётся из хранилища Git и никуда не пишется.
#>
[CmdletBinding()]
param([string]$Notes = '', [switch]$SkipBuild)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# git и cargo пишут в stderr и при успехе; при Stop это выглядело бы аварией.
function Invoke-Tool([string]$Exe, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $out = & $Exe @Arguments 2>$null
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') вернул код $LASTEXITCODE" }
    return $out
}

$repo = 'enunaio/proxyapp'
$version = (Get-Content VERSION -Raw).Trim()
$tag = "v$version"

if (Invoke-Tool git @('status', '--porcelain')) { throw 'есть незакоммиченные изменения' }
Invoke-Tool git @('fetch', '-q', 'origin') | Out-Null
$head = Invoke-Tool git @('rev-parse', 'HEAD')
if ($head -ne (Invoke-Tool git @('rev-parse', 'origin/main'))) { throw 'локальная ветка и GitHub расходятся: сначала git push' }
if (Invoke-Tool git @('ls-remote', '--tags', 'origin', $tag)) { throw "тег $tag уже есть: поднимите версию" }

if (-not $SkipBuild) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\make-package.ps1
    if ($LASTEXITCODE -ne 0) { throw 'пакет не собрался' }
}
$zip = Join-Path $root "dist\proxyapp-$version-win-x64.zip"
if (-not (Test-Path $zip)) { throw "нет $zip" }

Invoke-Tool cargo @('run', '-q', '-p', 'proxy-update', '--example', 'release_tool', '--', 'sign', $zip)
Invoke-Tool cargo @('run', '-q', '-p', 'proxy-update', '--example', 'release_tool', '--', 'check', $zip)

# Токен — только в переменной: не печатается, не пишется в файлы и не
# передаётся аргументом программы.
$env:GCM_INTERACTIVE = 'never'
$env:GIT_TERMINAL_PROMPT = '0'
# Запрос пишется байтами: конвейер PowerShell 5.1 добавляет в начало метку
# кодировки, и git не узнаёт поле protocol.
$info = New-Object Diagnostics.ProcessStartInfo 'git', 'credential fill'
$info.RedirectStandardInput = $true
$info.RedirectStandardOutput = $true
$info.UseShellExecute = $false
$git = [Diagnostics.Process]::Start($info)
$request = [Text.Encoding]::ASCII.GetBytes("protocol=https`nhost=github.com`n`n")
$git.StandardInput.BaseStream.Write($request, 0, $request.Length)
$git.StandardInput.Close()
$answer = $git.StandardOutput.ReadToEnd() -split "`r?`n"
$git.WaitForExit()
$token = ($answer | Where-Object { $_ -like 'password=*' }) -replace '^password=', ''
if (-not $token) { throw 'в хранилище Git нет токена GitHub' }
$headers = @{ Authorization = "Bearer $token"; Accept = 'application/vnd.github+json'; 'User-Agent' = 'proxyapp-release' }

$body = @{ tag_name = $tag; target_commitish = $head; name = "proxyapp $version"; body = $Notes; draft = $true } | ConvertTo-Json
$release = Invoke-RestMethod -Method Post -Uri "https://api.github.com/repos/$repo/releases" -Headers $headers `
    -Body ([Text.Encoding]::UTF8.GetBytes($body)) -ContentType 'application/json'

$upload = $release.upload_url -replace '\{.*$', ''
foreach ($file in $zip, "$zip.sig", (Join-Path $root 'dist\SHA256SUMS.txt')) {
    $name = Split-Path -Leaf $file
    Write-Host "загружаю $name"
    Invoke-RestMethod -Method Post -Uri "${upload}?name=$name" -Headers $headers -InFile $file `
        -ContentType 'application/octet-stream' | Out-Null
}
# Опубликовать только когда всё загружено: иначе служба могла бы увидеть релиз
# без подписи.
Invoke-RestMethod -Method Patch -Uri $release.url -Headers $headers -Body '{"draft":false}' -ContentType 'application/json' | Out-Null
Write-Host "Готово: https://github.com/$repo/releases/tag/$tag" -ForegroundColor Green
