#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <cstdint>

namespace FlipperCP {

struct RegisteredKey {
    std::string id;
    std::string username;
    std::string label;
    std::vector<uint8_t> keyHandle;
    std::vector<uint8_t> publicKey; // 65 bytes: 0x04 || X(32) || Y(32)
    uint32_t counter = 0;
};

struct SystemConfig {
    std::string mode = "passwordless"; // "passwordless", "standalone", "two_factor"
    std::string credentialType = "password"; // "pin" or "password"
    bool enableLogon = true;
    bool enableUnlock = true;
    bool enableUac = false;
    bool autoPromptU2f = false;
    std::wstring primaryDeviceName = L"Flipper Zero";
    std::wstring targetUsername;
    std::wstring targetDomain = L".";
};

bool LoadSystemConfig(SystemConfig& outConfig);
bool LoadUserKeys(const std::wstring& username, std::vector<RegisteredKey>& outKeys);
bool HasStoredVaultCredential(const std::wstring& username);
bool ReadVaultCredential(
    const std::wstring& username,
    std::wstring& outDomain,
    std::wstring& outUsername,
    std::wstring& outSecret,
    bool& outIsPin);

std::vector<uint8_t> Base64Decode(const std::string& input);
std::wstring Utf8ToWide(const std::string& s);
std::string WideToUtf8(const std::wstring& s);

} // namespace FlipperCP
