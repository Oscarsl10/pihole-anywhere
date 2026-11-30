# pihole-anywhere

Network-wide ad blocking with [Pi-hole](https://pi-hole.net/) **without touching
your router**. Pi-hole runs on a Windows PC with Docker Desktop, and each device
points itself at the PC automatically, falling back to its normal DNS whenever
Pi-hole is unreachable.

```
 Android (app) ──DNS──► Windows PC: Docker Desktop ► Pi-hole :53 ──► upstream DNS
      │                                   ▲
      └─ Pi-hole unreachable ──► network's default DNS (router)
 PC (watchdog) ── 127.0.0.1 / ::1 while Pi-hole answers, original DNS otherwise
```

| Component | Folder | What it does |
|---|---|---|
| Pi-hole stack | `docker-compose.yml` | Pi-hole with settings tuned for Docker Desktop |
| Windows watchdog | `windows/` | Points the PC's DNS at Pi-hole while it answers, restores the original DNS when it doesn't |
| Android app | `android/` | Local DNS-only VPN that discovers Pi-hole on the Wi-Fi and falls back automatically |
| iOS app | `ios/` | Same idea with a Packet Tunnel (needs a Mac and a paid Apple Developer account) |
| iOS profile | `ios-profile/` | Free DNS-over-TLS configuration profile (with an important limitation) |

## 1. Pi-hole on the PC

Requirements: Windows 10/11 with [Docker Desktop](https://www.docker.com/products/docker-desktop/).

```powershell
Copy-Item .env.example .env   # then edit PIHOLE_PASSWORD and TZ
docker compose up -d
```

Web admin: `http://<pc-ip>:8085/admin`

Notes for Docker Desktop:
- Every LAN client reaches Pi-hole from the same IP (Docker NAT), so the
  per-client rate limit is raised to 20000 queries/min.
- The Android app sends each device's real IP as EDNS Client Subnet, so Pi-hole
  shows the real client. `strip-subnet` removes it before queries go upstream.
- To show names instead of IPs, add local DNS records in Pi-hole
  (Settings → Local DNS Records), e.g. `172.19.0.1 my-pc` (queries from the PC
  itself arrive from the Docker gateway).

### Suggested blocklists

Add them in the admin panel (Lists) and run `docker exec pihole pihole -g`:

| List | Purpose |
|---|---|
| `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` | Ads and malware (default) |
| `https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/domains/pro.txt` | HaGeZi Multi PRO: ads, trackers, malware, phishing, scams |
| `https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/domains/tif.txt` | HaGeZi Threat Intelligence Feeds: active malicious domains |
| `https://phishing.army/download/phishing_army_blocklist_extended.txt` | Phishing |
| `https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/domains/doh.txt` | Stops apps from bypassing Pi-hole with encrypted DNS |

HaGeZi also publishes vendor tracker lists (`native.xiaomi.txt`,
`native.samsung.txt`, ...) in the same folder.

DNS blocking cannot remove YouTube ads (they are served from the same domains as
the videos). Use an in-browser blocker such as uBlock Origin or Brave for that.

## 2. Windows watchdog

A tiny compiled program (`windows/src/PiholeDnsWatchdog.cs`, < 2 MB of RAM) that
runs as SYSTEM from a scheduled task. Every 15 s it checks Pi-hole on
`127.0.0.1`:

- answering → Wi-Fi/Ethernet adapters use `127.0.0.1` / `::1` (including adapters
  connected later);
- 2 failures in a row → each adapter gets its original DNS back (DHCP or its
  previous static servers, saved in `dns-backup.json`).

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\install.ps1     # asks for admin once
powershell -ExecutionPolicy Bypass -File .\windows\uninstall.ps1   # reverts everything
```

`install.ps1` builds the executable with the C# compiler bundled with Windows
(`windows/build.ps1`), registers the task, opens DNS (TCP/UDP 53) to the local
subnet only and makes Docker Desktop start at sign-in. Activity is logged to
`windows/watchdog.log`.

## 3. Android app

```powershell
cd android
.\gradlew assembleRelease   # needs JDK 17 and the Android SDK
```

The APK is in `android/app/build/outputs/apk/release/`. Without
`android/keystore.properties` it is signed with the debug key (fine for
sideloading; Play Protect may warn). To use your own key, create a keystore and a
`keystore.properties` with `storeFile`, `storePassword`, `keyAlias` and
`keyPassword` (both files are git-ignored).

How it works:
- Creates a local VPN that captures **only** DNS (virtual server `10.111.222.1`);
  all other traffic goes out directly.
- Discovers Pi-hole on the Wi-Fi by sending CHAOS `version.bind`, which only
  Pi-hole answers with `dnsmasq-pi-hole-…`, and remembers the last IP. A manual IP
  can also be set.
- If Pi-hole stops answering (2 failed queries) it immediately forwards to the
  network's default DNS and keeps looking every 30 s (full scan every 5 min or on
  network change). On mobile data it always uses the default DNS.
- Turn on **Always-on VPN** for the app (without "Block connections without VPN")
  so it starts at boot.

## 4. iOS

### App (`ios/`)

Same logic as Android with a Packet Tunnel Network Extension. Building it needs a
Mac with Xcode and a **paid** Apple Developer Program membership (the Network
Extension capability is not available to free accounts, so sideloading tools that
use a free Apple ID cannot enable it).

```bash
brew install xcodegen
cd ios && xcodegen        # set DEVELOPMENT_TEAM in project.yml first
open PiholeDNS.xcodeproj
```

### Free configuration profile (`ios-profile/`)

See [ios-profile/README.md](ios-profile/README.md). It works without an app, but
iOS cannot detect that the PC is off, so the device loses DNS on the home Wi-Fi
while the PC is down.

## License

[MIT](LICENSE)
