# Building OVPNix (Windows)

Developer: **Yeasin Arafat Sadiq** — https://sadiqtbh.dev

OVPNix for Windows is a .NET 8 WinForms app hosting a WebView2 interface
(`www/index.html`, `www/app.js`, `www/styles.css`). The native host in
`Ovpnix/` drives the bundled OpenVPN / WireGuard engines, the proxy engine
and tester, the WFP kill switch, DPAPI credential storage, per-app launch
rules, Wi-Fi trust, tray behaviour and startup registration.

## Build

Requirements: .NET 8 SDK on Windows 10/11 (the project also cross-compiles
for a compile check with `-p:EnableWindowsTargeting=true`).

```powershell
dotnet build -c Release
```

## Runtime files not in this repository

This repository holds the app source. The release packages additionally
bundle third-party engine binaries and image assets, which are not source
and are not committed here:

- `bin/` — OpenVPN (`openvpn.exe` and its DLLs, Wintun `wintun.dll`) and
  WireGuard (`wireguard.exe`, `wg.exe`) from their official distributions.
  Place them next to the built `ovpnix.exe` in a `bin` folder, as in the
  portable release from https://ovpnix.xyz.
- `www/logo.png`, `www/flags/*.svg`, `app.ico` — image assets from the
  release package.

Without `bin/`, the app builds and opens, but connecting a tunnel reports
that the engine binary was not found.

## Source status

The Windows source was recovered from the published v1.0.0 portable
release (its checksum matches https://ovpnix.xyz) after the original
working copy was lost, cleaned up, and verified to build again. The
Android app source is not in this repository yet.

## License

No license has been chosen for this repository yet.
