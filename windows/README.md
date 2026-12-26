# Flipper Login for Windows

Log in to **Windows 10 & Windows 11** by pressing **OK** on your **Flipper Zero** — powered by Flipper Zero's built-in **Apps → USB → U2F** app, real **FIDO U2F ECDSA P-256** cryptography, a native **C++ Windows Credential Provider** (`FlipperCredentialProvider.dll`), and a **WPF + System Tray** desktop app.

## Architecture

- **`src/FlipperLogin.Core`**:
  - Pure Win32 SetupAPI + HID USB detector (`VID 0483`, `PID 5740` Normal USB / `5741` U2F / `DF11` DFU, FIDO Usage Page `0xF1D0`).
  - Pure Win32 HID **CTAPHID + FIDO U2F v1.2** protocol engine with ECDSA P-256 SHA-256 verification.
  - **DPAPI LocalMachine Vault** (`C:\ProgramData\FlipperLogin\vault\`) with `SYSTEM` + `Administrators`-only NTFS ACLs.
  - 2.5-second debounced **Lock Screen on Unplug** monitor (`LockWorkStation()`).
- **`src/FlipperCredentialProvider`**:
  - Native x64 C++ COM DLL implementing `ICredentialProvider`, `ICredentialProviderCredential2`, `ICredentialProviderSetUserArray`, and `ICredentialProviderFilter`.
  - Runs inside `LogonUI.exe` (`SYSTEM`), talks directly to your Flipper Zero over Win32 HID, verifies the ECDSA P-256 signature via Windows CNG (`bcrypt.dll`), and unlocks Windows.
  - **Safe Mode Lockout Protection**: Standalone filter automatically disables itself in Windows Safe Mode (`SM_CLEANBOOT != 0`).
- **`src/FlipperLogin.App`**:
  - Native WPF UI with **System / Light / Dark** themes matching Flipper Login's Flipper Orange (`#FF8200`) + U2F Green (`#2EC27E`) design.
  - Built-in **System Tray companion** (Green / Orange / Gray indicator icon, Lock Screen Now, Lock on Unplug toggle, notifications, Start with Windows).

## Build from Source

Requires **.NET 8+ SDK** and **Visual Studio 2022 C++ Build Tools** (plus optional **Inno Setup 7** for the `.exe` installer):

```powershell
cd windows
.\build_windows.ps1
```

Outputs are written to `windows\dist\app\FlipperLogin.exe`, `windows\dist\native\FlipperCredentialProvider.dll`, and `windows\dist\FlipperLogin-Setup-1.2.4-x64.exe`.

## Emergency Recovery

If you ever want to disable Flipper Login and restore default Windows Password/PIN login:

1. Boot into **Windows Safe Mode** (which automatically bypasses the Standalone filter), or open an elevated PowerShell window.
2. Run:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\Flipper Login\scripts\emergency_restore.ps1"
```
