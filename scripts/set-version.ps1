<#
    Выставляет одну версию везде, где она записана.

        powershell -ExecutionPolicy Bypass -File scripts\set-version.ps1 0.2.0

    Версия лежит в пяти местах, и они обязаны совпадать: VERSION (его читает
    установщик и показывает в «Приложениях»), Cargo.toml рабочей области (её
    видит служба по `--status`), Cargo.toml и tauri.conf.json оболочки
    (имя установщика Tauri) и package.json. Расхождение никто бы не заметил,
    пока пользователь не увидел бы две разные версии в одном окне;
    check-release.ps1 это проверяет.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Version)

$ErrorActionPreference = 'Stop'

if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "версия должна быть вида 1.2.3, получено «$Version»" }

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$utf8 = New-Object Text.UTF8Encoding($false)

function Set-InFile([string]$Relative, [string]$Pattern, [string]$Replacement) {
    $path = Join-Path $root $Relative
    $text = [IO.File]::ReadAllText($path)
    if ($text -notmatch $Pattern) { throw "в $Relative не нашлась строка с версией" }
    # Заменяется только первое вхождение: версии зависимостей идут ниже.
    $re = New-Object Text.RegularExpressions.Regex($Pattern)
    [IO.File]::WriteAllText($path, $re.Replace($text, $Replacement, 1), $utf8)
    Write-Host "    $Relative"
}

Write-Host "Версия ${Version}:"
[IO.File]::WriteAllText((Join-Path $root 'VERSION'), "$Version`n", $utf8)
Write-Host '    VERSION'
Set-InFile 'Cargo.toml'                  '(?m)^version = "[^"]+"'  "version = `"$Version`""
Set-InFile 'ui\src-tauri\Cargo.toml'     '(?m)^version = "[^"]+"'  "version = `"$Version`""
Set-InFile 'ui\src-tauri\tauri.conf.json' '(?m)^(\s*)"version": "[^"]+"' "`$1`"version`": `"$Version`""
Set-InFile 'ui\package.json'             '(?m)^(\s*)"version": "[^"]+"' "`$1`"version`": `"$Version`""

Write-Host ''
Write-Host 'Cargo.lock обновится при следующей сборке. Пересоберите и упакуйте:'
Write-Host '    powershell -ExecutionPolicy Bypass -File scripts\make-package.ps1'
