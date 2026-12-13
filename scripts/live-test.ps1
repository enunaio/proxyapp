<#
    Живое испытание УСТАНОВЛЕННОЙ службы (LocalSystem) на настоящем VPS.

        powershell -ExecutionPolicy Bypass -File scripts\live-test.ps1
        powershell -ExecutionPolicy Bypass -File scripts\live-test.ps1 -ProfileId <id> -ExpectedIp 203.0.113.10

    БЛОКИРУЕТ ТРАФИК на машине на время работы (около трёх минут).

    Условия:
      • proxyapp установлен, служба работает, сервер добавлен как профиль;
      • собраны стенды: cargo build --workspace --examples
        (нужны target\debug\examples\proxyctl.exe и killswitch_lab.exe);
      • запуск от имени администратора.

    Страховка: задача планировщика от SYSTEM через 6 минут запускает
    установленный unlock.ps1 из защищённого каталога. Скрипт сам укладывается в
    три минуты, а в finally возвращает машину в исходное состояние; сторож нужен
    только если сам скрипт будет убит.

    Что проверяется: подключение; удержание 45 с без единого выхода из
    «Подключено»; отсутствие engine.json (в нём пароль) при подключённом
    туннеле; диагностика из измерений; гибель ядра на ходу (прямой доступ не
    должен появиться ни разу, служба обязана вернуться сама); аварийный
    unlock.ps1 при подключённом туннеле (фильтры 0 и остаются 0, служба
    запущена снова и блокировку не возвращает).
#>
[CmdletBinding()]
param(
    [string]$ProfileId,
    # Адрес, который должен увидеть интернет. По умолчанию — адрес сервера из
    # профиля, если он записан IP-адресом; у прокси с другим адресом выхода его
    # нужно указать самому.
    [string]$ExpectedIp
)

$ErrorActionPreference = 'Continue'

$root     = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$proxyctl = Join-Path $root 'target\debug\examples\proxyctl.exe'
$lab      = Join-Path $root 'target\debug\examples\killswitch_lab.exe'
foreach ($tool in $proxyctl, $lab) {
    if (-not (Test-Path $tool)) { throw "нет ${tool}: выполните cargo build --workspace --examples" }
}
$unlock   = 'C:\Program Files\proxyapp\unlock.ps1'
$engineJson = 'C:\ProgramData\proxyapp\engine\engine.json'
# Профиль и ожидаемый адрес: из параметров, иначе первый сохранённый профиль.
if (-not $ProfileId -or -not $ExpectedIp) {
    $line = (& $proxyctl profiles 2>$null | Where-Object { $_ -match '^\S+\s+.+\s+\S+:\d+' } | Select-Object -First 1)
    if (-not $line) { throw 'в службе нет ни одного профиля: добавьте сервер и повторите' }
    $parts = $line -split '\s+'
    if (-not $ProfileId) { $ProfileId = $parts[0] }
    if (-not $ExpectedIp) {
        $endpoint = ($parts | Where-Object { $_ -match ':\d+$' } | Select-Object -First 1)
        $hostPart = $endpoint -replace ':\d+$', ''
        if ($hostPart -match '^\d{1,3}(\.\d{1,3}){3}$') { $ExpectedIp = $hostPart }
        else { throw "сервер записан именем ($hostPart): укажите -ExpectedIp, адрес, который должен увидеть интернет" }
    }
}
$profileId = $ProfileId
$expectedIp = $ExpectedIp
$failures = New-Object System.Collections.Generic.List[string]
$notes    = New-Object System.Collections.Generic.List[string]

function Ctl { & $proxyctl @args 2>$null }
function Get-Status {
    $out = Ctl status | Out-String
    [pscustomobject]@{
        State   = ([regex]::Match($out, 'состояние:\s+(.+)')).Groups[1].Value.Trim()
        Filters = [int](([regex]::Match($out, 'фильтров (\d+)')).Groups[1].Value)
        Ip      = ([regex]::Match($out, 'внешний IP:\s+(\S+)')).Groups[1].Value
        Raw     = $out
    }
}
function Test-Tcp([string]$ip, [int]$port, [int]$ms) {
    $c = New-Object Net.Sockets.TcpClient
    try { $t = $c.BeginConnect($ip, $port, $null, $null); return ($t.AsyncWaitHandle.WaitOne($ms) -and $c.Connected) }
    catch { return $false } finally { $c.Close() }
}
function Get-Filters { ([regex]::Match((& $lab state | Out-String), 'фильтров: (\d+)')).Groups[1].Value }

try {
    Write-Output "=== ПРЕДУСЛОВИЯ ==="
    $svc = Get-Service proxyapp -ErrorAction Stop
    "служба: $($svc.Status)"
    if ($svc.Status -ne 'Running') { throw 'установленная служба не запущена' }
    if ((Get-Filters) -ne '0') { throw 'в системе уже есть фильтры' }
    if (Get-Process -Name 'sing-box' -ErrorAction SilentlyContinue) { throw 'sing-box уже запущен' }
    if (-not (Test-Path $unlock)) { throw "нет $unlock" }
    $pidBefore = (Get-CimInstance Win32_Service -Filter "Name='proxyapp'").ProcessId
    "pid службы: $pidBefore"

    Write-Output "`n=== СТОРОЖ: установленный unlock.ps1 через 6 минут, от SYSTEM ==="
    $at = (Get-Date).AddMinutes(6)
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$unlock`""
    $trigger = New-ScheduledTaskTrigger -Once -At $at
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName 'proxyapp-killswitch-watchdog' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    "сторож зарегистрирован, сработает в $($at.ToString('HH:mm:ss'))"

    Write-Output "`n=== ПОДКЛЮЧЕНИЕ через службу от LocalSystem ==="
    $t0 = Get-Date
    $r = Ctl connect $profileId | Out-String
    "connect вернул за {0:N1} с: {1}" -f ((Get-Date) - $t0).TotalSeconds, $r.Trim()
    if ($r -notmatch 'готово') { $failures.Add("connect не вернул «готово»: $($r.Trim())") }

    Write-Output "`n=== УДЕРЖАНИЕ 45 с (опрос каждые 5) ==="
    $engineJsonSeen = $false
    for ($t = 0; $t -le 45; $t += 5) {
        $s = Get-Status
        $leftover = Test-Path $engineJson
        if ($leftover) { $engineJsonSeen = $true }
        "{0,3} с  {1,-24} фильтров {2,-3} IP {3,-16} engine.json: {4}" -f $t, $s.State, $s.Filters, $(if ($s.Ip) {$s.Ip} else {'—'}), $(if ($leftover) {'ЛЕЖИТ'} else {'нет'})
        if ($s.State -ne 'Подключено') { $failures.Add("на {0}-й секунде состояние «{1}»" -f $t, $s.State) }
        if ($t -lt 45) { Start-Sleep -Seconds 5 }
    }
    if ($engineJsonSeen) { $failures.Add('engine.json с паролем лежал на диске при подключённом туннеле (forget_config не сработал)') }
    $s = Get-Status
    if ($s.Ip -ne $expectedIp) { $failures.Add("внешний IP «$($s.Ip)» вместо $expectedIp") }

    Write-Output "`n=== ДИАГНОСТИКА ПРИ ПОДКЛЮЧЕНИИ (измерения) ==="
    $diag = Ctl diagnose | Out-String
    $diag
    if ($diag -match '\[ОШ\]') { $failures.Add('диагностика: есть ошибка: ' + (($diag -split "`n" | Where-Object { $_ -match '\[ОШ\]' }) -join ' | ')) }
    if ($diag -notmatch '\[ок\]\s+Защита DNS: перехват подтверждён') { $failures.Add('перехват DNS не подтверждён измерением') }
    if ($diag -notmatch '\[ок\]\s+IPv6:') { $failures.Add('IPv6 не получил зелёного при поднятом туннеле') }
    if ($diag -notmatch 'Прокси-сервер: отвечает') { $failures.Add('прокси-сервер не ответил при живом туннеле') }

    Write-Output "`n=== УДАР: убиваю ядро на ходу (так выглядит пропавший VPS) ==="
    $core = Get-Process -Name 'sing-box' -ErrorAction SilentlyContinue
    if (-not $core) { $failures.Add('sing-box не найден: нечего убивать') }
    else {
        # Что считать утечкой и восстановлением, нельзя выводить из опроса
        # статуса: служба замечает гибель ядра раз в секунду, и первый опрос
        # легко застаёт ещё старое «Подключено». Так однажды скрипт объявил
        # восстановление, которого не было, и проверку утечки не выполнил.
        #   • утечка — любое успешное соединение, пока нового ядра ещё нет:
        #     туннеля не существует, значит пакет ушёл напрямую;
        #   • восстановление — запись «переподключено» в журнале службы,
        #     сделанная после момента удара.
        function Get-LogTimes([string]$Pattern, [datetime]$Since) {
            $log = Get-ChildItem 'C:\ProgramData\proxyapp\logs' | Sort-Object Name | Select-Object -Last 1
            Select-String -Path $log.FullName -Pattern $Pattern -ErrorAction SilentlyContinue |
                ForEach-Object { [datetime]::Parse(($_.Line -split '\s+')[0], $null, 'AdjustToUniversal') } |
                Where-Object { $_ -ge $Since }
        }

        $oldIds = @($core.Id)
        $tKill = (Get-Date).ToUniversalTime()
        $core | Stop-Process -Force
        $leaked = $false; $probesWithoutCore = 0; $filtersDuring = @(); $recoveredAt = $null
        $deadline = (Get-Date).AddSeconds(40)
        while ((Get-Date) -lt $deadline) {
            $reach = Test-Tcp '1.1.1.1' 443 700
            # Ядро смотрим ПОСЛЕ пробы: если новое уже появилось, соединение
            # могло пройти через него, и такую пробу в утечки не записываем.
            $newCore = @(Get-Process -Name 'sing-box' -ErrorAction SilentlyContinue | Where-Object { $oldIds -notcontains $_.Id })
            if (-not $newCore) {
                $probesWithoutCore++
                if ($reach) { $leaked = $true }
                $filtersDuring += [int](Get-Filters)
            }
            $done = Get-LogTimes 'переподключено' $tKill | Select-Object -First 1
            if ($done) { $recoveredAt = $done; break }
            Start-Sleep -Milliseconds 150
        }
        "проб без ядра: {0}, из них успешных соединений: {1}; фильтров в это время: {2}" -f $probesWithoutCore, $(if ($leaked) {'ЕСТЬ'} else {'нет'}), (($filtersDuring | Select-Object -Unique) -join ', ')

        if (-not (Get-LogTimes 'туннель потерян' $tKill)) { $failures.Add('служба не отметила потерю туннеля в журнале') }
        if ($probesWithoutCore -eq 0) { $failures.Add('не удалось сделать ни одной пробы, пока ядра не было: утечка не проверена') }
        if ($leaked) { $failures.Add('ПРИ ПЕРЕПОДКЛЮЧЕНИИ ТРАФИК ПОШЁЛ НАПРЯМУЮ') }
        if ($filtersDuring | Where-Object { $_ -eq 0 }) { $failures.Add('во время переподключения фильтров было 0') }

        if (-not $recoveredAt) { $failures.Add('служба не переподключилась за 40 секунд') }
        else {
            $took = ($recoveredAt - $tKill).TotalSeconds
            "переподключено через {0:N1} с после удара" -f $took
            $notes.Add(("переподключение после гибели ядра заняло {0:N1} с" -f $took))
            # Внешний адрес служба измеряет на первой проверке связи, то есть
            # не раньше чем через интервал после восстановления.
            $s = Get-Status
            for ($i = 0; $i -lt 15 -and -not $s.Ip; $i++) { Start-Sleep -Seconds 2; $s = Get-Status }
            if ($s.State -ne 'Подключено') { $failures.Add("после переподключения состояние «$($s.State)»") }
            if ($s.Ip -ne $expectedIp) { $failures.Add("после переподключения внешний IP «$($s.Ip)»") }
            else { $notes.Add("после переподключения внешний IP снова $($s.Ip)") }
        }
    }

    Write-Output "`n=== УДАР 2: установленный unlock.ps1 ПРИ ПОДКЛЮЧЁННОМ туннеле ==="
    $s = Get-Status
    "до: {0}, фильтров {1}" -f $s.State, $s.Filters
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $unlock 2>&1 | Out-Null
    "код возврата скрипта: $LASTEXITCODE"
    if ($LASTEXITCODE -ne 0) { $failures.Add("unlock.ps1 вернул $LASTEXITCODE") }
    $zero = $true
    for ($t = 0; $t -le 35; $t += 5) {
        Start-Sleep -Seconds 5
        $f = Get-Filters
        $s = Get-Status
        "{0,3} с  фильтров {1,-3} служба: {2,-8} состояние: {3}" -f ($t + 5), $f, (Get-Service proxyapp).Status, $s.State
        if ($f -ne '0') { $zero = $false }
    }
    if (-not $zero) { $failures.Add('после unlock.ps1 фильтры вернулись (служба поставила блокировку обратно)') }
    if ((Get-Service proxyapp).Status -ne 'Running') { $failures.Add('служба не запущена после unlock.ps1') }
    $s = Get-Status
    if ($s.State -ne 'Отключено') { $failures.Add("после unlock.ps1 состояние «$($s.State)», а не «Отключено»") }
    $pidAfter = (Get-CimInstance Win32_Service -Filter "Name='proxyapp'").ProcessId
    if ($pidAfter -eq $pidBefore) { $failures.Add('служба не перезапускалась') }
    $direct = try { (Invoke-RestMethod 'https://api.ipify.org' -TimeoutSec 8) } catch { $null }
    "прямой внешний адрес после unlock.ps1: $direct"
    if (-not $direct) { $failures.Add('после unlock.ps1 нет прямого доступа в интернет') }
    elseif ($direct -eq $expectedIp) { $failures.Add('после unlock.ps1 трафик всё ещё идёт через VPS') }

    Write-Output "`n=== ЖУРНАЛ СЛУЖБЫ: потери туннеля ==="
    $log = Get-ChildItem 'C:\ProgramData\proxyapp\logs' | Sort-Object Name | Select-Object -Last 1
    $lost = Select-String -Path $log.FullName -Pattern 'туннель потерян|попытка переподключения|переподключено' -ErrorAction SilentlyContinue | Select-Object -Last 8
    if ($lost) { $lost | ForEach-Object { $_.Line } } else { 'записей нет' }
}
catch { $failures.Add("исключение в испытании: $_") }
finally {
    Write-Output "`n=== ВОЗВРАТ МАШИНЫ В ИСХОДНОЕ СОСТОЯНИЕ ==="
    try { Ctl disconnect | Out-Null } catch {}
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $unlock 2>&1 | Out-Null
    Unregister-ScheduledTask -TaskName 'proxyapp-killswitch-watchdog' -Confirm:$false -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3
    $f = Get-Filters
    "фильтров: $f"
    $stateFile = Get-Content 'C:\ProgramData\proxyapp\state.json' -Raw -ErrorAction SilentlyContinue
    if ($f -ne '0') { $failures.Add('ПОСЛЕ ИСПЫТАНИЯ ФИЛЬТРЫ ОСТАЛИСЬ') }
    if ($stateFile -match '"lockdown_wanted":\s*true') { $failures.Add('ПОСЛЕ ИСПЫТАНИЯ lockdown_wanted = true') }
    if (Get-Process -Name 'sing-box' -ErrorAction SilentlyContinue) { $failures.Add('sing-box остался жить') }
    if (Get-ScheduledTask -TaskName 'proxyapp-killswitch-watchdog' -ErrorAction SilentlyContinue) { $failures.Add('задача-сторож осталась') }
    if (Test-Path $engineJson) { $failures.Add('engine.json остался на диске') }
    if ((Get-Service proxyapp -ErrorAction SilentlyContinue).Status -ne 'Running') { $failures.Add('служба не работает') }
    $net = Test-Connection 1.1.1.1 -Count 2 -Quiet -ErrorAction SilentlyContinue
    "интернет работает: $net"
    if (-not $net) { $failures.Add('интернет не вернулся') }

    Write-Output "`n=== ИТОГ ==="
    $notes | ForEach-Object { "  · $_" }
    if ($failures.Count -eq 0) { Write-Output 'ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ' }
    else { $failures | ForEach-Object { Write-Output "  ПРОВАЛ: $_" } }
}
