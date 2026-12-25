#pragma once

#include "ConfigReader.h"
#include <functional>

namespace FlipperCP {

struct U2fAuthOutcome {
    bool verified = false;
    std::wstring message;
    std::string matchedLabel;
};

/// Finds a connected Flipper Zero (or FIDO U2F HID) device path.
std::wstring FindFidoHidDevicePath();

/// Runs real cryptographic FIDO U2F v1.2 authentication over Win32 HID + CNG ECDSA P-256 verification.
U2fAuthOutcome AuthenticateWithFlipperU2f(
    const std::vector<RegisteredKey>& keys,
    const std::function<void(const std::wstring&)>& onStatus,
    HANDLE cancelEvent,
    DWORD timeoutMs = 45000);

} // namespace FlipperCP
