# Privacy Policy for Flipper Login for Windows

**Effective Date:** December 25, 2026  
**Developer:** Grouvya  
**Contact / Support:** https://github.com/Grouvya/FlipperLogin-Windows/issues

## 1. Overview

Flipper Login for Windows ("the App") is an open-source utility that lets you sign in to and unlock Windows 10/11 using a Flipper Zero over USB FIDO U2F. We respect your privacy and designed the App to operate **100% locally** on your device.

## 2. Data We Do Not Collect

- **No telemetry or analytics:** The App does not collect, track, or transmit usage analytics, crash telemetry, or diagnostics to any external server.
- **No network transmission:** The App does not send your credentials, cryptographic keys, USB device identifiers, or personal information over the internet.
- **No third-party advertising or tracking SDKs.**

## 3. Data Stored Locally on Your Device

All data used by Flipper Login is stored strictly on your local Windows machine:

- **FIDO U2F Public Keys (`C:\ProgramData\FlipperLogin\keys.json`):** Stores your registered Flipper Zero public key, key handle, label, and signature counter. Your private cryptographic key never leaves your Flipper Zero hardware.
- **System Configuration (`C:\ProgramData\FlipperLogin\config.json`):** Stores your selected authentication mode, enabled Windows logon/unlock/UAC surfaces, and primary device name.
- **Encrypted Windows Credential (`C:\ProgramData\FlipperLogin\vault\`):** If you choose Passwordless or Standalone mode and link your Windows Password or Windows Hello PIN, it is encrypted locally using **Windows DPAPI (`LocalMachine`)** inside a folder restricted by NTFS permissions to `SYSTEM` and `Administrators`. Two-Factor (2FA) mode stores no credential at all.
- **User Preferences (`%APPDATA%\FlipperLogin\settings.json`):** Stores theme, system tray, notification, and Lock-on-Unplug preferences.
- **Local Logs (`%LOCALAPPDATA%\FlipperLogin\crash.log` and `C:\ProgramData\FlipperLogin\provider.log`):** Stored locally only for troubleshooting and never uploaded automatically.

## 4. Hardware & System Permissions

- **USB / FIDO HID Access:** Used solely to detect your Flipper Zero and perform local FIDO U2F challenge-response authentication.
- **Administrator Privileges & Windows Credential Provider:** Used only when you register keys or enable/disable Windows Sign-in, Lock Screen, or UAC integration.

## 5. Data Deletion

You can remove registered keys, restore default Windows login, or wipe the DPAPI credential vault at any time from the App's menu, by uninstalling the App, or by running `emergency_restore.ps1 -WipeVault`.

## 6. Changes to This Policy

Updates to this Privacy Policy will be published in the project repository at:  
https://github.com/Grouvya/FlipperLogin-Windows/blob/main/PRIVACY_POLICY.md
