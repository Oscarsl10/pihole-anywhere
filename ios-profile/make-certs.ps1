<#
.SYNOPSIS
  Creates a private CA and a DNS-over-TLS server certificate in .\certs (requires openssl,
  e.g. the one bundled with Git for Windows).

.DESCRIPTION
  iOS only accepts server certificates valid for at most 825 days with the serverAuth EKU.
  Never commit or share certs\ca.key or certs\server.key.

.EXAMPLE
  .\make-certs.ps1 -PcIp 192.168.1.10
#>
param(
    [Parameter(Mandatory)][string]$PcIp,
    [string]$ServerName = 'pihole.lan',
    [string]$OpenSsl = 'openssl'
)
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'certs'
New-Item -ItemType Directory -Force $dir | Out-Null
Push-Location $dir
try {
    & $OpenSsl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt `
        -days 3650 -subj '/CN=Pi-hole Private CA' `
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
    & $OpenSsl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr -subj "/CN=$ServerName"
    @(
        'basicConstraints=CA:FALSE'
        'keyUsage=critical,digitalSignature,keyEncipherment'
        'extendedKeyUsage=serverAuth'
        "subjectAltName=DNS:$ServerName,IP:$PcIp"
    ) | Set-Content -Encoding ascii server.ext
    & $OpenSsl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 825 -extfile server.ext
    & $OpenSsl verify -CAfile ca.crt server.crt
    Remove-Item server.csr
    "Certificates written to $dir"
} finally {
    Pop-Location
}
