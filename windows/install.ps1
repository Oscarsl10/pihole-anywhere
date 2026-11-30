<#
  Installs "PC as DNS server" mode for Pi-hole. Requires administrator rights
  (relaunches itself through UAC if needed).

  - Scheduled task "PiHole DNS Watchdog" (SYSTEM, at Windows startup).
  - Firewall rules: inbound DNS (TCP/UDP 53) from the local subnet only.
  - Docker Desktop starts at sign-in (so Pi-hole is available).
#>
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$($MyInvocation.MyCommand.Path)`""
    return
}

$Here     = Split-Path -Parent $MyInvocation.MyCommand.Path
$Exe      = Join-Path $Here 'PiholeDnsWatchdog.exe'
$TaskName = 'PiHole DNS Watchdog'

Write-Host '1/3 Scheduled task...' -ForegroundColor Cyan
if (-not (Test-Path $Exe)) { & (Join-Path $Here 'build.ps1') }
$action    = New-ScheduledTaskAction -Execute $Exe -WorkingDirectory $Here
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
                -StartWhenAvailable -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Get-Process PiholeDnsWatchdog -ErrorAction SilentlyContinue | Stop-Process -Force
Start-ScheduledTask -TaskName $TaskName

Write-Host '2/3 Firewall (DNS 53 from the local network only)...' -ForegroundColor Cyan
foreach ($proto in 'UDP', 'TCP') {
    $name = "Pi-hole DNS ($proto 53)"
    Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName $name -Group 'Pi-hole' -Direction Inbound -Action Allow `
        -Protocol $proto -LocalPort 53 -RemoteAddress LocalSubnet -Profile Any | Out-Null
}

Write-Host '3/3 Docker Desktop at sign-in...' -ForegroundColor Cyan
$dockerExe = 'C:\Program Files\Docker\Docker\Docker Desktop.exe'
if (Test-Path $dockerExe) {
    Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'Docker Desktop' -Value "`"$dockerExe`""
}

Start-Sleep 5
Write-Host ''
Write-Host 'Done. Current state:' -ForegroundColor Green
Get-ScheduledTask -TaskName $TaskName | Select-Object TaskName, State | Format-Table -AutoSize
if (Test-Path (Join-Path $Here 'watchdog.log')) { Get-Content (Join-Path $Here 'watchdog.log') -Tail 10 }
