# iOS DNS-over-TLS profile

A free alternative to the iOS app: a configuration profile that sends DNS over
TLS to a small proxy (`adguard/dnsproxy`) in front of Pi-hole.

> **Limitation:** iOS 18 ignores `URLStringProbe` in DNS settings profiles
> ([Apple Developer Forums](https://developer.apple.com/forums/thread/764878)),
> so the device cannot tell that the PC is off. On the listed Wi-Fi networks it
> keeps using the PC and has **no DNS while the PC is down** until you switch to
> Settings → General → VPN & Device Management → DNS → Automatic.
> Other networks and mobile data are not affected.

## Setup

1. Create the certificates (needs `openssl`, e.g. from Git for Windows):
   ```powershell
   .\make-certs.ps1 -PcIp 192.168.1.10
   ```
2. Start the proxy (Compose profile `ios`):
   ```powershell
   docker compose --profile ios up -d
   ```
3. Generate the profile for your home Wi-Fi network names:
   ```powershell
   .\make-profile.ps1 -PcIp 192.168.1.10 -Ssids 'MyHomeWiFi','MyHomeWiFi_5G'
   ```
4. Send `PiholeDNS.mobileconfig` to the device and open it with Safari or the
   Files app, then Settings → Profile Downloaded → Install.
5. Settings → General → About → Certificate Trust Settings → enable "Pi-hole CA".

Notes:
- If Pi-hole is down but the proxy is up, the proxy answers with Google DNS, so
  the device keeps working.
- The profile points at a fixed PC IP. If the PC gets a new IP, regenerate the
  certificates/profile and reinstall it.
- The server certificate is valid for 825 days (iOS maximum).
- Never share `certs/ca.key` or `certs/server.key`.
