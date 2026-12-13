<#
    Ставит проверенный пакет обновления. Запускается службой через задачу
    планировщика от SYSTEM; руками запускать не нужно.

    Правило одно: после этого скрипта на машине обязана работать служба —
    новая или прежняя, — и не должно остаться блокировки без того, кто умеет
    её снять.
#>
param(
    [Parameter(Mandatory = $true)][string]$PackageRoot,
    [Parameter(Mandatory = $true)][string]$Version
)

$ErrorActionPreference = 'Stop'
$updates = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $updates 'apply.log'
$dest = Join-Path $env:ProgramFiles 'proxyapp'
$backup = Join-Path $updates 'previous'
$service = Join-Path $dest 'proxyapp-service.exe'

function Log([string]$Text) {
    Add-Content -Path $log -Value ("{0:yyyy-MM-dd HH:mm:ss}  {1}" -f (Get-Date), $Text) -Encoding UTF8
}

# Вывод нативной программы в stderr при Stop был бы аварией, а здесь нужен код.
function Test-Native([string[]]$Arguments) {
    $p = Start-Process -FilePath $service -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden
    return $p.ExitCode -eq 0
}

$ui = $false
$user = $null
try {
    Log "обновление до $Version"
    if (-not (Test-Native '--is-idle')) {
        Log 'туннель или блокировка активны: откладываю'
        Remove-Item (Join-Path $updates 'attempted.txt') -ErrorAction SilentlyContinue
        return
    }

    $ui = [bool](Get-Process -Name 'proxyapp' -ErrorAction SilentlyContinue |
                 Where-Object { $_.Path -like "$dest\*" })
    $user = (Get-CimInstance Win32_ComputerSystem).UserName

    if (Test-Path $backup) { Remove-Item $backup -Recurse -Force }
    Copy-Item $dest $backup -Recurse -Force
    Log 'прежняя версия сохранена'

    try {
        $install = Join-Path $PackageRoot 'scripts\install.ps1'
        $p = Start-Process -FilePath 'powershell.exe' -Wait -PassThru -WindowStyle Hidden `
            -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$install`""
        if ($p.ExitCode -ne 0) { throw "установщик вернул код $($p.ExitCode)" }

        $healthy = $false
        for ($i = 0; $i -lt 20 -and -not $healthy; $i++) {
            Start-Sleep -Seconds 2
            $healthy = Test-Native '--health', $Version
        }
        if (-not $healthy) { throw 'новая служба не отвечает' }
        Log "готово: версия $Version работает"
    }
    catch {
        Log "НЕ УДАЛОСЬ: $($_.Exception.Message). Возвращаю прежнюю версию."
        Stop-Service -Name 'proxyapp' -Force -ErrorAction SilentlyContinue
        Get-Process -Name 'proxyapp-service', 'proxyapp', 'sing-box' -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -like "$dest\*" } | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        Copy-Item (Join-Path $backup '*') $dest -Recurse -Force
        if (Test-Native '--install') { Log 'прежняя версия снова работает' }
        else {
            Log 'прежняя служба не запустилась; снимаю блокировку, чтобы не оставить без сети'
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dest 'unlock.ps1') | Out-Null
        }
    }
}
catch {
    Log "ошибка обновления: $($_.Exception.Message)"
}
finally {
    # Окно было открыто: вернуть его в сеансе человека, а не в невидимом
    # сеансе SYSTEM.
    if ($ui -and $user -and -not (Get-Process -Name 'proxyapp' -ErrorAction SilentlyContinue)) {
        try {
            $action = New-ScheduledTaskAction -Execute (Join-Path $dest 'proxyapp.exe') -Argument '--minimized'
            $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive
            Register-ScheduledTask -TaskName 'proxyapp-reopen' -Action $action -Principal $principal -Force | Out-Null
            Start-ScheduledTask -TaskName 'proxyapp-reopen'
            Start-Sleep -Seconds 3
            Unregister-ScheduledTask -TaskName 'proxyapp-reopen' -Confirm:$false
        } catch { Log "окно открыть не удалось: $($_.Exception.Message)" }
    }
    Unregister-ScheduledTask -TaskName 'proxyapp-update' -Confirm:$false -ErrorAction SilentlyContinue
}
