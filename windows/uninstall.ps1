<#
  Reverts install.ps1: removes the scheduled task and the firewall rules, and
  restores each adapter's DNS to what it was before (DHCP or the saved static servers).
#>
$ErrorActionPreference = 'Continue'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$($MyInvocation.MyCommand.Path)`""
    return
}

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$TaskName = 'PiHole DNS Watchdog'

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Get-Process PiholeDnsWatchdog -ErrorAction SilentlyContinue | Stop-Process -Force
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Get-NetFirewallRule -Group 'Pi-hole' -ErrorAction SilentlyContinue | Remove-NetFirewallRule

$backupFile = Join-Path $Here 'dns-backup.json'
$backup = if (Test-Path $backupFile) { Get-Content $backupFile -Raw | ConvertFrom-Json } else { $null }
foreach ($a in Get-NetAdapter -Physical) {
    $cur = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses -join ','
    if ($cur -ne '127.0.0.1') { continue }
    $orig = if ($backup) { $backup.($a.InterfaceGuid) } else { $null }
    $servers = if ($orig) { @($orig.v4) + @($orig.v6) | Where-Object { $_ } } else { @() }
    if ($servers.Count -gt 0) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $servers }
    else { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses }
    Write-Host "DNS of '$($a.Name)' restored"
}
Clear-DnsClientCache
Write-Host 'Uninstalled. (Docker Desktop still starts with Windows; disable it in its settings if you want.)' -ForegroundColor Green
