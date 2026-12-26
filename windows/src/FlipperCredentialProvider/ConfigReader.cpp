#include "ConfigReader.h"

#include <wincrypt.h>
#include <shlobj.h>
#include <algorithm>
#include <fstream>
#include <sstream>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "shell32.lib")

namespace FlipperCP {

namespace {

std::wstring GetProgramDataDir() {
    PWSTR path = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &path))) {
        std::wstring result(path);
        CoTaskMemFree(path);
        return result + L"\\FlipperLogin";
    }
    return L"C:\\ProgramData\\FlipperLogin";
}

bool ReadFileToString(const std::wstring& path, std::string& outText) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    outText = oss.str();
    return true;
}

bool ReadFileToBytes(const std::wstring& path, std::vector<uint8_t>& outBytes) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) return false;
    auto size = ifs.tellg();
    if (size <= 0 || size > 1024 * 1024) return false;
    outBytes.resize(static_cast<size_t>(size));
    ifs.seekg(0, std::ios::beg);
    return static_cast<bool>(ifs.read(reinterpret_cast<char*>(outBytes.data()), size));
}

// Lightweight JSON string/bool/uint extractors (sufficient for our controlled schema)
bool ExtractJsonString(const std::string& json, const std::string& key, std::string& outVal, size_t startPos = 0) {
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle, startPos);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    pos = json.find('"', pos + 1);
    if (pos == std::string::npos) return false;
    pos++;
    std::string val;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\\' && pos < json.size()) {
            char next = json[pos++];
            switch (next) {
                case '"': val.push_back('"'); break;
                case '\\': val.push_back('\\'); break;
                case '/': val.push_back('/'); break;
                case 'n': val.push_back('\n'); break;
                case 'r': val.push_back('\r'); break;
                case 't': val.push_back('\t'); break;
                default: val.push_back(next); break;
            }
        } else if (c == '"') {
            outVal = val;
            return true;
        } else {
            val.push_back(c);
        }
    }
    return false;
}

bool ExtractJsonBool(const std::string& json, const std::string& key, bool& outVal) {
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    pos++;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n'))
        pos++;
    if (json.compare(pos, 4, "true") == 0) { outVal = true; return true; }
    if (json.compare(pos, 5, "false") == 0) { outVal = false; return true; }
    return false;
}

bool ExtractJsonUInt(const std::string& json, const std::string& key, uint32_t& outVal) {
    std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    pos++;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n'))
        pos++;
    if (pos >= json.size() || !isdigit(static_cast<unsigned char>(json[pos])))
        return false;
    uint64_t acc = 0;
    while (pos < json.size() && isdigit(static_cast<unsigned char>(json[pos]))) {
        acc = acc * 10 + static_cast<uint64_t>(json[pos] - '0');
        pos++;
    }
    outVal = static_cast<uint32_t>(acc);
    return true;
}

std::wstring SanitizeUsername(const std::wstring& username) {
    std::wstring res;
    for (wchar_t c : username) {
        wchar_t lc = towlower(c);
        if (iswalnum(lc) || lc == L'-' || lc == L'_' || lc == L'.')
            res.push_back(lc);
        else
            res.push_back(L'_');
    }
    return res.empty() ? L"user" : res;
}

bool EqualsIgnoreCase(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (tolower(static_cast<unsigned char>(a[i])) != tolower(static_cast<unsigned char>(b[i])))
            return false;
    }
    return true;
}

} // namespace

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return L"";
    std::wstring out(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), len);
    return out;
}

std::string WideToUtf8(const std::wstring& s) {
    if (s.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return "";
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::vector<uint8_t> Base64Decode(const std::string& input) {
    if (input.empty()) return {};
    DWORD outLen = 0;
    if (!CryptStringToBinaryA(input.c_str(), static_cast<DWORD>(input.size()), CRYPT_STRING_BASE64, nullptr, &outLen, nullptr, nullptr))
        return {};
    std::vector<uint8_t> out(outLen);
    if (!CryptStringToBinaryA(input.c_str(), static_cast<DWORD>(input.size()), CRYPT_STRING_BASE64, out.data(), &outLen, nullptr, nullptr))
        return {};
    out.resize(outLen);
    return out;
}

bool LoadSystemConfig(SystemConfig& outConfig) {
    std::string json;
    if (!ReadFileToString(GetProgramDataDir() + L"\\config.json", json))
        return false;

    std::string strVal;
    if (ExtractJsonString(json, "mode", strVal)) outConfig.mode = strVal;
    if (ExtractJsonString(json, "credential_type", strVal)) outConfig.credentialType = strVal;
    ExtractJsonBool(json, "enable_logon", outConfig.enableLogon);
    ExtractJsonBool(json, "enable_unlock", outConfig.enableUnlock);
    ExtractJsonBool(json, "enable_uac", outConfig.enableUac);
    ExtractJsonBool(json, "auto_prompt_u2f", outConfig.autoPromptU2f);
    if (ExtractJsonString(json, "primary_device_name", strVal)) outConfig.primaryDeviceName = Utf8ToWide(strVal);
    if (ExtractJsonString(json, "target_username", strVal)) outConfig.targetUsername = Utf8ToWide(strVal);
    if (ExtractJsonString(json, "target_domain", strVal)) outConfig.targetDomain = Utf8ToWide(strVal);
    return true;
}

bool LoadUserKeys(const std::wstring& username, std::vector<RegisteredKey>& outKeys) {
    outKeys.clear();
    std::string json;
    if (!ReadFileToString(GetProgramDataDir() + L"\\keys.json", json))
        return false;

    std::string targetUserUtf8 = WideToUtf8(username);
    size_t keysPos = json.find("\"keys\"");
    if (keysPos == std::string::npos) return false;
    size_t arrStart = json.find('[', keysPos);
    if (arrStart == std::string::npos) return false;

    size_t cursor = arrStart;
    while (true) {
        size_t objStart = json.find('{', cursor);
        if (objStart == std::string::npos) break;
        size_t objEnd = json.find('}', objStart);
        if (objEnd == std::string::npos) break;

        std::string obj = json.substr(objStart, objEnd - objStart + 1);
        cursor = objEnd + 1;

        RegisteredKey rec;
        std::string khB64, pkB64;
        ExtractJsonString(obj, "id", rec.id);
        ExtractJsonString(obj, "username", rec.username);
        ExtractJsonString(obj, "label", rec.label);
        ExtractJsonString(obj, "key_handle", khB64);
        ExtractJsonString(obj, "public_key", pkB64);
        ExtractJsonUInt(obj, "counter", rec.counter);

        if (!targetUserUtf8.empty() && !EqualsIgnoreCase(rec.username, targetUserUtf8))
            continue;

        rec.keyHandle = Base64Decode(khB64);
        rec.publicKey = Base64Decode(pkB64);
        if (!rec.keyHandle.empty() && rec.publicKey.size() == 65 && rec.publicKey[0] == 0x04) {
            outKeys.push_back(std::move(rec));
        }
    }

    return !outKeys.empty();
}

bool HasStoredVaultCredential(const std::wstring& username) {
    std::wstring path = GetProgramDataDir() + L"\\vault\\" + SanitizeUsername(username) + L".cred";
    DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

bool ReadVaultCredential(
    const std::wstring& username,
    std::wstring& outDomain,
    std::wstring& outUsername,
    std::wstring& outSecret,
    bool& outIsPin)
{
    outIsPin = false;
    std::wstring path = GetProgramDataDir() + L"\\vault\\" + SanitizeUsername(username) + L".cred";
    std::vector<uint8_t> encrypted;
    if (!ReadFileToBytes(path, encrypted))
        return false;

    const char* entropyStr = "FlipperLogin.Windows.CredentialVault.v1";
    DATA_BLOB inBlob{ static_cast<DWORD>(encrypted.size()), encrypted.data() };
    DATA_BLOB entropyBlob{ static_cast<DWORD>(strlen(entropyStr)), reinterpret_cast<BYTE*>(const_cast<char*>(entropyStr)) };
    DATA_BLOB outBlob{};

    if (!CryptUnprotectData(&inBlob, nullptr, &entropyBlob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob))
        return false;

    bool ok = false;
    if (outBlob.pbData && outBlob.cbData >= 6 && (outBlob.cbData % 2 == 0)) {
        const wchar_t* wbuf = reinterpret_cast<const wchar_t*>(outBlob.pbData);
        size_t wlen = outBlob.cbData / sizeof(wchar_t);

        // Format: PIN\0DOMAIN\0USERNAME\0SECRET or PASSWORD\0DOMAIN\0USERNAME\0SECRET
        // (or legacy 3-part: DOMAIN\0USERNAME\0PASSWORD)
        std::vector<std::wstring> parts;
        size_t start = 0;
        for (size_t i = 0; i < wlen; ++i) {
            if (wbuf[i] == L'\0') {
                parts.emplace_back(wbuf + start, i - start);
                start = i + 1;
            }
        }
        if (start <= wlen) {
            parts.emplace_back(wbuf + start, wlen - start);
        }

        if (parts.size() >= 4 && (parts[0] == L"PIN" || parts[0] == L"PASSWORD")) {
            outIsPin = (parts[0] == L"PIN");
            outDomain = parts[1];
            outUsername = parts[2];
            outSecret = parts[3];
            ok = true;
        } else if (parts.size() >= 3) {
            outIsPin = false;
            outDomain = parts[0];
            outUsername = parts[1];
            outSecret = parts[2];
            ok = true;
        }
    }

    if (outBlob.pbData) {
        SecureZeroMemory(outBlob.pbData, outBlob.cbData);
        LocalFree(outBlob.pbData);
    }
    return ok;
}

} // namespace FlipperCP
