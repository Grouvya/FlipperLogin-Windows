<p align="center">
  <img src="screenshots/snapcraft-banner.png" alt="Flipper Login Banner" width="100%" />
</p>

<h1 align="center">Flipper Login for Windows</h1>

<p align="center">
  Log in to <strong>Windows 10 &amp; Windows 11</strong> by pressing <strong>OK</strong> on your <strong>Flipper Zero</strong> instead of typing your password.<br />
  Powered by Flipper Zero's built-in <strong>Apps → USB → U2F</strong> app, real <strong>FIDO U2F ECDSA P-256</strong> cryptography, a native <strong>C++ Windows Credential Provider</strong>, and a <strong>WPF + System Tray</strong> desktop app.
</p>

<p align="center">
  <a href="https://github.com/Grouvya/FlipperLogin-Windows/releases"><img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20(x64)-0078D4.svg" alt="Windows 10/11 x64" /></a>
  <a href="https://github.com/Grouvya/FlipperLogin-Windows/releases"><img src="https://img.shields.io/badge/Version-1.2.3-FF8200.svg" alt="Version 1.2.3" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/UI-WPF%20%2B%20System%20Tray-512BD4.svg" alt="WPF + System Tray" />
  <img src="https://img.shields.io/badge/Native-C%2B%2B%20Credential%20Provider-00599C.svg" alt="C++ Credential Provider" />
</p>

---

## Screenshots

| Dark Mode (U2F Ready) | Light Mode (Normal USB Guidance) |
| :---: | :---: |
| ![Dark Mode](screenshots/01-main-dark.png) | ![Light Mode](screenshots/02-main-light.png) |

| Guided Registration Wizard | Live Cryptographic U2F Test |
| :---: | :---: |
| ![Register Dialog](screenshots/03-register-dialog.png) | ![Live U2F Test](screenshots/04-test-auth-dialog.png) |

---

## Features

### Native Windows Experience
- **No Custom Flipper Firmware Needed**: Works out of the box with stock Flipper Zero firmware using its built-in **Apps → USB → U2F** application.
- **Instant Event-Driven USB & HID Detection (`WM_DEVICECHANGE`)**: Automatically detects whether your Flipper Zero is disconnected, in Normal USB mode (`0483:5740`, with inline `Apps → USB → U2F` guidance and **Open via USB** CLI button), DFU mode (`0483:DF11`), or ready in FIDO U2F HID mode (`0483:5741`).
- **Quick Setup Checklist**: Guides new users through U2F mode, key registration, credential linking, and enabling Windows Login.
- **WPF Desktop App + System Tray Companion**: Live Green / Orange / Gray tray status icon, quick actions, unplug countdown notifications, **System / Light / Dark** themes, and **Start with Windows** (including MSIX `StartupTask`).

### Flexible & Cryptographically Secure Login
- **Real FIDO U2F Cryptography**: Uses ECDSA P-256 SHA-256 challenge-response signatures over Win32 HID (`CTAPHID` + `U2F v1.2`) with **U2F signature counter rollback detection**.
- **DPAPI LocalMachine Vault**: Windows Password or Windows Hello PIN is encrypted locally using **Windows DPAPI (`LocalMachine`)** under `C:\ProgramData\FlipperLogin\vault\` with `SYSTEM` + `Administrators`-only NTFS ACLs.
- **Three Authentication Modes + One-Step Unlock**:
  - **Passwordless (Fallback)**: Press OK on Flipper Zero to sign in; standard Windows Password/PIN remains available.
  - **Flipper Only (Standalone)**: Hides standard Password/PIN tiles on the Lock Screen (Safe Mode always bypasses the filter).
  - **Two-Factor (2FA)**: Enter your Windows password AND press OK on Flipper Zero (no stored password required).
  - **One-Step Unlock (Auto-Prompt U2F)**: Automatically starts U2F verification on the Lock Screen when Flipper Zero is already in U2F mode, with live `CredentialsChanged` refresh.
- **Smart Lock-on-Unplug & BLE Proximity**:
  - Configurable unplug grace period (`1.5s`–`10s` debounced), session-lock awareness, and optional **Pause in Presentation Mode**.
  - Optional **Bluetooth LE Proximity Keep-Unlocked** with device MAC binding and Near/Medium/Far RSSI sensitivity.
- **Key Management & Backups**: Rename keys, view usage counts and last-used timestamps, automatic pre-write backups in `C:\ProgramData\FlipperLogin\backups`, and Export/Import backup bundles.

### Lockout Protection & Recovery
- **Safe Mode Bypass**: `FlipperProviderFilter` automatically disables itself in Windows Safe Mode (`SM_CLEANBOOT != 0`).
- **Built-In Live Cryptographic Test & Rotating Audit Log**: Test U2F auth in-app and inspect or clear `provider.log` (auto-rotated at 512 KB).
- **One-Click & Emergency Recovery**: Restore default Windows login from the app menu or via:
  ```powershell
  powershell -ExecutionPolicy Bypass -File "C:\Program Files\Flipper Login\scripts\emergency_restore.ps1"
  ```

---

## Installation

### Option 1: Windows Installer or MSIX
Download `FlipperLogin-Setup-1.2.3-x64.exe` (self-contained `.NET` runtime included) from [GitHub Releases](https://github.com/Grouvya/FlipperLogin-Windows/releases) and run it as Administrator, or build the MSIX package with `.\windows\scripts\build_msix.ps1`.

### Option 2: Build from Source
Requires **.NET 11 SDK** and **Visual Studio 2022 C++ Build Tools** (plus optional **Inno Setup 6/7** for `.exe` or **Windows SDK** `makeappx.exe` for `.msix`):

```powershell
cd windows
.\build_windows.ps1
```
