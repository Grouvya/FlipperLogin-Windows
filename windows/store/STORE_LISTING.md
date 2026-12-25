# Microsoft Store Submission Info — Flipper Login for Windows

Use the values below when submitting in **Microsoft Partner Center → Apps and games → New product → Win32 / Traditional desktop app (EXE/MSI)**.

---

## 1. Product Identity & Setup
- **App Name:** `Flipper Login`
- **Publisher / Developer:** `Grouvya`
- **Category:** `Utilities & tools` (Secondary: `Security`)
- **Age Rating:** `3+` / `Everyone` (No user-generated content, no network/social, no ads, no purchases)
- **Pricing:** `Free`
- **Markets:** All markets

---

## 2. Package / Win32 Installer Details (Partner Center "Packages" step)
- **Installer Type:** `EXE` (Inno Setup 6, self-contained .NET Desktop Runtime + static-CRT native DLL)
- **Installer URL:**
  `https://github.com/Grouvya/FlipperLogin-Windows/releases/download/v1.2.3/FlipperLogin-Setup-1.2.3-x64.exe`
- **Architecture:** `x64`
- **Installer Languages:** `English (United States)`
- **Silent Install Parameters:**
  `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`
- **Uninstall Command (for reference):**
  `"C:\Program Files\Flipper Login\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`

---

## 3. Store Listing Fields
- **Short Description (max 100 chars):**
  `Log in to Windows 10/11 by pressing OK on your Flipper Zero via FIDO U2F.`
- **Full Description:**
  ```text
  Log in to Windows 10 & Windows 11 by pressing OK on your Flipper Zero instead of typing your password.

  Powered by Flipper Zero's built-in Apps → USB → U2F application, real FIDO U2F ECDSA P-256 cryptography, a native C++ Windows Credential Provider, and a WPF + System Tray companion.

  KEY FEATURES
  • No Custom Flipper Firmware Needed: Works out of the box with stock Flipper Zero firmware.
  • Real FIDO U2F Cryptography: Uses ECDSA P-256 challenge-response signatures over Win32 HID. Your private key never leaves your Flipper Zero.
  • Three Authentication Modes:
    - Passwordless (Fallback): Press OK on Flipper Zero to unlock; Windows Password/PIN remains available.
    - Flipper Only (Standalone): Hides Password/PIN tiles on the Lock Screen (Safe Mode always bypasses the filter).
    - Two-Factor (2FA): Enter your Windows password AND press OK on Flipper Zero (no stored password required).
  • System Tray & Lock-on-Unplug: Live Green / Orange / Gray indicator icon and optional 2.5s debounced Lock Screen on Unplug.
  • Self-Contained Installer: Bundles all required .NET runtime components—no separate downloads needed.
  • Lockout Protection: Built-in live U2F test, Windows Safe Mode bypass, and one-click/emergency restore.

  REQUIREMENTS
  • Windows 10 or Windows 11 (64-bit / x64)
  • Flipper Zero with built-in U2F app (Apps → USB → U2F)
  • Administrator privileges to register U2F keys and enable Windows Lock Screen integration
  ```
- **What's New in This Version (v1.2.3):**
  ```text
  • Improved Flipper Zero USB detection across Normal USB, DFU, and U2F modes on Windows 10/11.
  • Improved Lock Screen on Unplug reliability with session-lock awareness and transient failure retries.
  • Bundled self-contained .NET Desktop Runtime in the installer.
  ```
- **Search Keywords (up to 7):**
  1. `Flipper Zero`
  2. `FIDO U2F`
  3. `Windows Login`
  4. `Security Key`
  5. `Passwordless`
  6. `2FA`
  7. `Lock Screen`
- **Privacy Policy URL:**
  `https://github.com/Grouvya/FlipperLogin-Windows/blob/main/PRIVACY_POLICY.md`
- **Website URL:**
  `https://github.com/Grouvya/FlipperLogin-Windows`
- **Support Contact / URL:**
  `https://github.com/Grouvya/FlipperLogin-Windows/issues`

---

## 4. Store Assets (in `windows/store/assets/`)
- **App Icon / Store Logo (1:1):** `store-icon-300x300.png` (`300x300`) and `store-icon-512x512.png` (`512x512`)
- **Poster Art / Hero Image (16:9):** `store-poster-1920x1080.png` (`1920x1080`)
- **Box Art (1:1):** `store-box-1080x1080.png` (`1080x1080`)
- **Promotional Banner (2:1):** `store-banner-2400x1200.png` (`2400x1200`)
- **Screenshots (16:9, `1920x1080`):**
  1. `screenshot-01-dark-1920x1080.png` — Main window (Dark Mode, U2F Ready)
  2. `screenshot-02-light-1920x1080.png` — Main window (Light Mode, Normal USB guidance)
  3. `screenshot-03-register-1920x1080.png` — Guided U2F key registration dialog
  4. `screenshot-04-test-1920x1080.png` — Live cryptographic U2F test dialog

---

## 5. Notes for Microsoft Store Certification Testers
Paste this into **Submission → Notes for certification**:
```text
Flipper Login integrates with a physical Flipper Zero hardware device over USB/HID (VID 0483, PID 5740/5741) running the built-in Apps -> USB -> U2F application.

Without a Flipper Zero connected, the desktop application launches normally, displays "Disconnected" status, and allows inspecting settings, themes, and the Windows Login Inspector & Recovery dialog.

Administrator privileges (UAC) are requested when registering a FIDO U2F key or enabling the native Windows Credential Provider (FlipperCredentialProvider.dll). Safe Mode (SM_CLEANBOOT != 0) automatically disables the Standalone Credential Provider Filter for recovery.
```
