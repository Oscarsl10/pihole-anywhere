<#
.SYNOPSIS
  Generates PiholeDNS.mobileconfig for iPhone/iPad (free, no app required).

.DESCRIPTION
  - Installs your own CA (certs\ca.crt, created by make-certs.ps1) to validate encrypted DNS.
  - DNS-over-TLS to the PC (port 853, "dot" container -> Pi-hole).
  - On-demand rules: on the listed Wi-Fi networks -> Pi-hole; anywhere else -> default DNS.

  Limitation: iOS 18 ignores URLStringProbe in DNS settings profiles, so the device
  cannot detect that the PC is off. On the home Wi-Fi it then has no DNS until the
  profile is disabled (Settings > General > VPN & Device Management > DNS > Automatic).

.EXAMPLE
  .\make-profile.ps1 -PcIp 192.168.1.10 -Ssids 'MyHomeWiFi','MyHomeWiFi_5G'
#>
param(
    [Parameter(Mandatory)][string]$PcIp,
    [Parameter(Mandatory)][string[]]$Ssids,
    [string]$ServerName = 'pihole.lan'
)

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$caFile = Join-Path $Here 'certs\ca.crt'
if (-not (Test-Path $caFile)) { throw "Missing $caFile. Run make-certs.ps1 first." }
$caB64 = ((Get-Content $caFile -Raw) -replace '-----[^-]+-----', '' -replace '\s', '')
$ssidXml = ($Ssids | ForEach-Object { "<string>$([Security.SecurityElement]::Escape($_))</string>" }) -join ''
# Fresh UUIDs per profile; reinstalling the same file replaces the previous one
$uRoot = [guid]::NewGuid().ToString().ToUpper()
$uCa   = [guid]::NewGuid().ToString().ToUpper()
$uDns  = [guid]::NewGuid().ToString().ToUpper()

$xml = @"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key><string>pihole-ca.cer</string>
      <key>PayloadContent</key><data>$caB64</data>
      <key>PayloadDescription</key><string>Private CA used to validate the encrypted DNS server on the PC.</string>
      <key>PayloadDisplayName</key><string>Pi-hole CA</string>
      <key>PayloadIdentifier</key><string>com.piholedns.profile.ca</string>
      <key>PayloadType</key><string>com.apple.security.root</string>
      <key>PayloadUUID</key><string>$uCa</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key><string>TLS</string>
        <key>ServerAddresses</key><array><string>$PcIp</string></array>
        <key>ServerName</key><string>$ServerName</string>
      </dict>
      <key>OnDemandRules</key>
      <array>
        <dict>
          <key>Action</key><string>Connect</string>
          <key>InterfaceTypeMatch</key><string>WiFi</string>
          <key>SSIDMatch</key><array>$ssidXml</array>
        </dict>
        <dict>
          <key>Action</key><string>Disconnect</string>
        </dict>
      </array>
      <key>PayloadDescription</key><string>Uses Pi-hole (encrypted) on the home Wi-Fi. Default DNS everywhere else.</string>
      <key>PayloadDisplayName</key><string>Pi-hole DNS (encrypted)</string>
      <key>PayloadIdentifier</key><string>com.piholedns.profile.dns</string>
      <key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key><string>$uDns</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>ProhibitDisablement</key><false/>
    </dict>
  </array>
  <key>PayloadDescription</key><string>Blocks ads and malicious sites with your home Pi-hole.</string>
  <key>PayloadDisplayName</key><string>Pi-hole DNS</string>
  <key>PayloadIdentifier</key><string>com.piholedns.profile</string>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>$uRoot</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
"@
$out = Join-Path $Here 'PiholeDNS.mobileconfig'
[IO.File]::WriteAllText($out, $xml, (New-Object Text.UTF8Encoding($false)))
"Profile written: $out (PC $PcIp, networks: $($Ssids -join ', '))"
