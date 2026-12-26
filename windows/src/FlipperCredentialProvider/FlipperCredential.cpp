#include "FlipperCredential.h"
#include "FlipperProvider.h"
#include "CtapU2f.h"

#include <ntsecapi.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <fstream>
#include <vector>

#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "secur32.lib")

namespace FlipperCP {

namespace {

HRESULT AllocCoTaskString(const std::wstring& s, PWSTR* outStr) {
    if (!outStr) return E_POINTER;
    size_t bytes = (s.size() + 1) * sizeof(wchar_t);
    *outStr = static_cast<PWSTR>(CoTaskMemAlloc(bytes));
    if (!*outStr) return E_OUTOFMEMORY;
    memcpy(*outStr, s.c_str(), bytes);
    return S_OK;
}

void LogProviderEvent(const std::string& msg) {
    try {
        const wchar_t* logPath = L"C:\\ProgramData\\FlipperLogin\\provider.log";
        const wchar_t* oldLogPath = L"C:\\ProgramData\\FlipperLogin\\provider.log.old";
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (GetFileAttributesExW(logPath, GetFileExInfoStandard, &fad) &&
            (fad.nFileSizeHigh > 0 || fad.nFileSizeLow > 512 * 1024)) {
            MoveFileExW(logPath, oldLogPath, MOVEFILE_REPLACE_EXISTING);
        }

        SYSTEMTIME st{};
        GetLocalTime(&st);
        char ts[32]{};
        sprintf_s(ts, "%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        std::ofstream ofs(logPath, std::ios::app);
        if (ofs.is_open()) {
            ofs << "[" << ts << "] " << msg << "\n";
        }

        HANDLE hEvt = RegisterEventSourceW(nullptr, L"FlipperLogin");
        if (hEvt) {
            std::wstring wmsg = Utf8ToWide(msg);
            LPCWSTR strings[1] = { wmsg.c_str() };
            WORD evtType = (msg.find("failed") != std::string::npos || msg.find("warning") != std::string::npos)
                ? EVENTLOG_WARNING_TYPE
                : EVENTLOG_INFORMATION_TYPE;
            ReportEventW(hEvt, evtType, 0, 1001, nullptr, 1, 0, strings, nullptr);
            DeregisterEventSource(hEvt);
        }
    } catch (...) {}
}

HRESULT RetrieveNegotiateAuthPackage(ULONG* pulAuthPackage) {
    HANDLE hLsa = nullptr;
    NTSTATUS status = LsaConnectUntrusted(&hLsa);
    if (status != 0) return HRESULT_FROM_NT(status);

    LSA_STRING pkgName{};
    const char* name = "Negotiate";
    pkgName.Buffer = const_cast<PCHAR>(name);
    pkgName.Length = static_cast<USHORT>(strlen(name));
    pkgName.MaximumLength = pkgName.Length + 1;

    status = LsaLookupAuthenticationPackage(hLsa, &pkgName, pulAuthPackage);
    LsaDeregisterLogonProcess(hLsa);
    return HRESULT_FROM_NT(status);
}

void CopyUnicodeStringToBuffer(
    const std::wstring& src,
    BYTE* basePtr,
    size_t& offset,
    UNICODE_STRING& dest)
{
    USHORT byteLen = static_cast<USHORT>(src.size() * sizeof(wchar_t));
    dest.Length = byteLen;
    dest.MaximumLength = byteLen;
    if (byteLen > 0) {
        memcpy(basePtr + offset, src.c_str(), byteLen);
        // LogonUI expects Buffer pointer relative to start of serialized struct (packed format)
        dest.Buffer = reinterpret_cast<PWSTR>(offset);
        offset += byteLen;
    } else {
        dest.Buffer = nullptr;
    }
}

} // namespace

FlipperCredential::FlipperCredential() {
    _cancelEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
}

FlipperCredential::~FlipperCredential() {
    if (_events) {
        _events->Release();
        _events = nullptr;
    }
    if (_userArray) {
        _userArray->Release();
        _userArray = nullptr;
    }
    if (_cancelEvent) {
        CloseHandle(_cancelEvent);
        _cancelEvent = nullptr;
    }
    if (!_passwordInput.empty()) {
        SecureZeroMemory(_passwordInput.data(), _passwordInput.size() * sizeof(wchar_t));
    }
}

HRESULT FlipperCredential::Initialize(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    const SystemConfig& config,
    const std::wstring& userSid,
    const std::wstring& username,
    const std::wstring& domain,
    ICredentialProviderUserArray* userArray)
{
    _cpus = cpus;
    _config = config;
    _userSid = userSid;
    _username = username;
    _domain = domain.empty() ? L"." : domain;
    if (_userArray) _userArray->Release();
    _userArray = userArray;
    if (_userArray) _userArray->AddRef();

    if (_config.mode == "two_factor") {
        std::wstring secretName = (_config.credentialType == "pin") ? L"Windows PIN" : L"Windows password";
        _statusText = L"Enter your " + secretName + L", then click Unlock and press OK on " + _config.primaryDeviceName + L".";
    } else if (!FindFidoHidDevicePath().empty()) {
        _statusText = L"Flipper Zero detected — click Unlock and press OK on " + _config.primaryDeviceName + L".";
    } else {
        _statusText = L"Plug in " + _config.primaryDeviceName + L" (Apps → USB → U2F), click Unlock, and press OK.";
    }
    return S_OK;
}

IFACEMETHODIMP_(ULONG) FlipperCredential::AddRef() {
    return static_cast<ULONG>(++_refCount);
}

IFACEMETHODIMP_(ULONG) FlipperCredential::Release() {
    LONG count = --_refCount;
    if (count == 0) delete this;
    return static_cast<ULONG>(count);
}

IFACEMETHODIMP FlipperCredential::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential || riid == IID_ICredentialProviderCredential2) {
        *ppv = static_cast<ICredentialProviderCredential2*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP FlipperCredential::Advise(ICredentialProviderCredentialEvents* pcpce) {
    if (_events) _events->Release();
    _events = pcpce;
    if (_events) _events->AddRef();
    return S_OK;
}

IFACEMETHODIMP FlipperCredential::UnAdvise() {
    if (_events) {
        _events->Release();
        _events = nullptr;
    }
    if (_userArray) {
        _userArray->Release();
        _userArray = nullptr;
    }
    return S_OK;
}

IFACEMETHODIMP FlipperCredential::SetSelected(BOOL* pbAutoLogon) {
    if (_cancelEvent) ResetEvent(_cancelEvent);
    if (pbAutoLogon) {
        bool canAutoPrompt = _config.autoPromptU2f
            && _config.mode != "two_factor"
            && (_cpus == CPUS_LOGON || _cpus == CPUS_UNLOCK_WORKSTATION)
            && !FindFidoHidDevicePath().empty();
        *pbAutoLogon = canAutoPrompt ? TRUE : FALSE;
    }
    return S_OK;
}

IFACEMETHODIMP FlipperCredential::SetDeselected() {
    if (_cancelEvent) SetEvent(_cancelEvent);
    return S_OK;
}

IFACEMETHODIMP FlipperCredential::GetFieldState(
    DWORD dwFieldID,
    CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
{
    if (!pcpfs || !pcpfis) return E_POINTER;
    *pcpfis = CPFIS_NONE;

    switch (dwFieldID) {
        case FFI_TILEIMAGE:
            *pcpfs = CPFS_DISPLAY_IN_BOTH;
            return S_OK;
        case FFI_LABEL:
            *pcpfs = CPFS_DISPLAY_IN_BOTH;
            return S_OK;
        case FFI_STATUS_TEXT:
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
            return S_OK;
        case FFI_PASSWORD:
            if (_config.mode == "two_factor") {
                *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
                *pcpfis = CPFIS_FOCUSED;
            } else {
                *pcpfs = CPFS_HIDDEN;
            }
            return S_OK;
        case FFI_SUBMIT_BUTTON:
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
            if (_config.mode != "two_factor") {
                *pcpfis = CPFIS_FOCUSED;
            }
            return S_OK;
        default:
            return E_INVALIDARG;
    }
}

IFACEMETHODIMP FlipperCredential::GetStringValue(DWORD dwFieldID, PWSTR* ppwsz) {
    switch (dwFieldID) {
        case FFI_LABEL:
            return AllocCoTaskString(L"Flipper Login (" + _config.primaryDeviceName + L")", ppwsz);
        case FFI_STATUS_TEXT:
            return AllocCoTaskString(_statusText, ppwsz);
        case FFI_PASSWORD:
            return AllocCoTaskString(_passwordInput, ppwsz);
        case FFI_SUBMIT_BUTTON:
            return AllocCoTaskString(L"Unlock with Flipper Zero", ppwsz);
        default:
            return E_INVALIDARG;
    }
}

IFACEMETHODIMP FlipperCredential::GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) {
    if (!phbmp) return E_POINTER;
    *phbmp = nullptr;
    if (dwFieldID != FFI_TILEIMAGE) return E_INVALIDARG;

    // Create a clean 128x128 32-bpp Flipper Orange (#FF8200) tile bitmap
    const int size = 128;
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = size;
    bmi.bmiHeader.biHeight = -size;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HBITMAP hBmp = CreateDIBSection(nullptr, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!hBmp || !bits) return E_OUTOFMEMORY;

    auto* px = static_cast<uint32_t*>(bits);
    for (int y = 0; y < size; ++y) {
        for (int x = 0; x < size; ++x) {
            // Flipper Orange background (0xAARRGGBB)
            uint32_t color = 0xFFFF8200;
            // White centered rounded badge + keyhole accent
            int dx = x - 64;
            int dy = y - 64;
            if (x >= 26 && x <= 102 && y >= 36 && y <= 92) {
                if (x < 32 || x > 96 || y < 42 || y > 86) {
                    color = 0xFFFFFFFF;
                } else {
                    color = 0xFF1A1E26;
                }
            }
            if ((dx + 10) * (dx + 10) + (dy - 2) * (dy - 2) <= 64) {
                color = 0xFFFF8200;
            }
            if ((dx - 22) * (dx - 22) + (dy) * (dy) <= 49) {
                color = 0xFFFFFFFF;
            }
            px[y * size + x] = color;
        }
    }

    *phbmp = hBmp;
    return S_OK;
}

IFACEMETHODIMP FlipperCredential::GetCheckboxValue(DWORD, BOOL*, PWSTR*) { return E_NOTIMPL; }

IFACEMETHODIMP FlipperCredential::GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) {
    if (!pdwAdjacentTo) return E_POINTER;
    if (dwFieldID == FFI_SUBMIT_BUTTON) {
        *pdwAdjacentTo = (_config.mode == "two_factor") ? FFI_PASSWORD : FFI_STATUS_TEXT;
        return S_OK;
    }
    return E_INVALIDARG;
}

IFACEMETHODIMP FlipperCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*) { return E_NOTIMPL; }
IFACEMETHODIMP FlipperCredential::GetComboBoxValueAt(DWORD, DWORD, PWSTR*) { return E_NOTIMPL; }

IFACEMETHODIMP FlipperCredential::SetStringValue(DWORD dwFieldID, PCWSTR pwz) {
    if (dwFieldID == FFI_PASSWORD) {
        if (!_passwordInput.empty()) {
            SecureZeroMemory(_passwordInput.data(), _passwordInput.size() * sizeof(wchar_t));
        }
        _passwordInput = pwz ? pwz : L"";
        return S_OK;
    }
    return E_INVALIDARG;
}

IFACEMETHODIMP FlipperCredential::SetCheckboxValue(DWORD, BOOL) { return E_NOTIMPL; }
IFACEMETHODIMP FlipperCredential::SetComboBoxSelectedValue(DWORD, DWORD) { return E_NOTIMPL; }
IFACEMETHODIMP FlipperCredential::CommandLinkClicked(DWORD) { return E_NOTIMPL; }

void FlipperCredential::UpdateStatusText(const std::wstring& text) {
    _statusText = text;
    if (_events) {
        _events->SetFieldString(this, FFI_STATUS_TEXT, _statusText.c_str());
    }
}

HRESULT FlipperCredential::PackageKerberosLogon(
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& password,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs)
{
    ULONG authPkg = 0;
    HRESULT hr = RetrieveNegotiateAuthPackage(&authPkg);
    if (FAILED(hr)) return hr;

    bool isUnlock = (_cpus == CPUS_UNLOCK_WORKSTATION);
    size_t headerSize = isUnlock ? sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) : sizeof(KERB_INTERACTIVE_LOGON);
    size_t stringBytes = (domain.size() + username.size() + password.size()) * sizeof(wchar_t);
    size_t totalSize = headerSize + stringBytes;

    BYTE* buf = static_cast<BYTE*>(CoTaskMemAlloc(totalSize));
    if (!buf) return E_OUTOFMEMORY;
    memset(buf, 0, totalSize);

    KERB_INTERACTIVE_LOGON* logon = nullptr;
    if (isUnlock) {
        auto* unlock = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(buf);
        logon = &unlock->Logon;
        logon->MessageType = KerbWorkstationUnlockLogon;
    } else {
        logon = reinterpret_cast<KERB_INTERACTIVE_LOGON*>(buf);
        logon->MessageType = KerbInteractiveLogon;
    }

    size_t offset = headerSize;
    CopyUnicodeStringToBuffer(domain, buf, offset, logon->LogonDomainName);
    CopyUnicodeStringToBuffer(username, buf, offset, logon->UserName);
    CopyUnicodeStringToBuffer(password, buf, offset, logon->Password);

    pcpcs->ulAuthenticationPackage = authPkg;
    pcpcs->clsidCredentialProvider = CLSID_FlipperCredentialProvider;
    pcpcs->cbSerialization = static_cast<ULONG>(totalSize);
    pcpcs->rgbSerialization = buf;
    return S_OK;
}

HRESULT FlipperCredential::SerializeViaNgcPinProvider(
    const std::wstring& pin,
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    // Windows built-in NGC (Windows Hello PIN) Credential Provider CLSID
    static const CLSID CLSID_NgcCredProv =
        { 0xd6886603, 0x9d2f, 0x4eb2, { 0xb6, 0x67, 0x19, 0x71, 0x04, 0x1f, 0xa9, 0x6b } };

    ICredentialProvider* ngcProv = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_NgcCredProv, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&ngcProv));
    if (FAILED(hr) || !ngcProv)
        return FAILED(hr) ? hr : E_FAIL;

    hr = ngcProv->SetUsageScenario(_cpus, 0);
    if (SUCCEEDED(hr) && _userArray) {
        ICredentialProviderSetUserArray* setUsers = nullptr;
        if (SUCCEEDED(ngcProv->QueryInterface(IID_PPV_ARGS(&setUsers))) && setUsers) {
            setUsers->SetUserArray(_userArray);
            setUsers->Release();
        }
    }

    // Locate the PIN password field ID on the NGC provider
    DWORD pinFieldId = 0;
    bool foundPinField = false;
    DWORD fieldCount = 0;
    if (SUCCEEDED(hr) && SUCCEEDED(ngcProv->GetFieldDescriptorCount(&fieldCount))) {
        for (DWORD i = 0; i < fieldCount; ++i) {
            CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* desc = nullptr;
            if (SUCCEEDED(ngcProv->GetFieldDescriptorAt(i, &desc)) && desc) {
                if (desc->cpft == CPFT_PASSWORD_TEXT && !foundPinField) {
                    pinFieldId = desc->dwFieldID;
                    foundPinField = true;
                }
                if (desc->pszLabel) CoTaskMemFree(desc->pszLabel);
                CoTaskMemFree(desc);
            }
        }
    }

    DWORD credCount = 0, defIdx = 0;
    BOOL autoLogon = FALSE;
    ICredentialProviderCredential* matchedCred = nullptr;

    if (SUCCEEDED(hr) && foundPinField && SUCCEEDED(ngcProv->GetCredentialCount(&credCount, &defIdx, &autoLogon))) {
        for (DWORD i = 0; i < credCount; ++i) {
            ICredentialProviderCredential* c = nullptr;
            if (FAILED(ngcProv->GetCredentialAt(i, &c)) || !c) continue;

            if (!_userSid.empty()) {
                ICredentialProviderCredential2* c2 = nullptr;
                if (SUCCEEDED(c->QueryInterface(IID_PPV_ARGS(&c2))) && c2) {
                    PWSTR sid = nullptr;
                    if (SUCCEEDED(c2->GetUserSid(&sid)) && sid) {
                        bool same = (_wcsicmp(sid, _userSid.c_str()) == 0);
                        CoTaskMemFree(sid);
                        if (same) {
                            matchedCred = c;
                            c2->Release();
                            break;
                        }
                    }
                    c2->Release();
                }
            } else if (!matchedCred) {
                matchedCred = c;
                break;
            }
            c->Release();
        }
    }

    if (matchedCred) {
        BOOL ngcAuto = FALSE;
        matchedCred->SetSelected(&ngcAuto);
        hr = matchedCred->SetStringValue(pinFieldId, pin.c_str());
        if (SUCCEEDED(hr)) {
            hr = matchedCred->GetSerialization(pcpgsr, pcpcs, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);
        }
        matchedCred->Release();
    } else {
        hr = E_FAIL;
    }

    ngcProv->Release();
    return hr;
}

IFACEMETHODIMP FlipperCredential::GetSerialization(
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (!pcpgsr || !pcpcs) return E_POINTER;
    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    if (_cancelEvent) ResetEvent(_cancelEvent);

    // 1. Load registered U2F keys for this user
    std::wstring effectiveUser = !_username.empty() ? _username : _config.targetUsername;
    std::vector<RegisteredKey> keys;
    if (!LoadUserKeys(effectiveUser, keys)) {
        if (ppwszOptionalStatusText)
            AllocCoTaskString(L"No Flipper Zero keys registered for this account.", ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    // 2. If Two-Factor mode, require password input first
    if (_config.mode == "two_factor" && _passwordInput.empty()) {
        if (ppwszOptionalStatusText)
            AllocCoTaskString(L"Enter your Windows password first, then press OK on your Flipper Zero.", ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
        return S_OK;
    }

    // 3. Perform live cryptographic FIDO U2F authentication with Flipper Zero
    LogProviderEvent("GetSerialization: starting U2F auth (mode=" + _config.mode + ", keys=" + std::to_string(keys.size()) + ")");
    auto outcome = AuthenticateWithFlipperU2f(
        keys,
        [this](const std::wstring& msg) { UpdateStatusText(msg); },
        _cancelEvent,
        45000);

    if (!outcome.verified) {
        LogProviderEvent("U2F auth failed: " + WideToUtf8(outcome.message));
        UpdateStatusText(outcome.message);
        if (ppwszOptionalStatusText) AllocCoTaskString(outcome.message, ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
        return S_OK;
    }
    LogProviderEvent("U2F auth verified for label=" + outcome.matchedLabel);

    // 4. U2F ECDSA P-256 signature verified! Now obtain the Windows logon secret (PIN or Password).
    std::wstring logonDomain = _domain;
    std::wstring logonUser = effectiveUser;
    std::wstring logonSecret;
    bool isPin = (_config.credentialType == "pin");

    if (_config.mode == "two_factor") {
        logonSecret = _passwordInput;
    } else {
        if (!ReadVaultCredential(effectiveUser, logonDomain, logonUser, logonSecret, isPin)) {
            if (ppwszOptionalStatusText)
                AllocCoTaskString(L"Flipper verified, but Windows PIN/password is not linked in Flipper Login.", ppwszOptionalStatusText);
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }
    }

    // 5. Serialize using Windows Hello NGC PIN provider when PIN is configured, else Negotiate/Kerberos Password
    HRESULT hr = E_FAIL;
    if (isPin) {
        hr = SerializeViaNgcPinProvider(logonSecret, pcpgsr, pcpcs, ppwszOptionalStatusText, pcpsiOptionalStatusIcon);
        LogProviderEvent("SerializeViaNgcPinProvider hr=" + std::to_string(static_cast<long>(hr)));
        if (FAILED(hr)) {
            // Fallback to standard logon in case PIN is also the local password
            hr = PackageKerberosLogon(logonDomain, logonUser, logonSecret, pcpcs);
            LogProviderEvent("Fallback PackageKerberosLogon hr=" + std::to_string(static_cast<long>(hr)));
            if (SUCCEEDED(hr)) *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        }
    } else {
        hr = PackageKerberosLogon(logonDomain, logonUser, logonSecret, pcpcs);
        LogProviderEvent("PackageKerberosLogon hr=" + std::to_string(static_cast<long>(hr)));
        if (SUCCEEDED(hr)) *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    }

    if (!logonSecret.empty()) {
        SecureZeroMemory(logonSecret.data(), logonSecret.size() * sizeof(wchar_t));
    }

    if (FAILED(hr)) {
        if (ppwszOptionalStatusText && !*ppwszOptionalStatusText)
            AllocCoTaskString(L"Failed to package Windows logon credential.", ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
    }

    return S_OK;
}

IFACEMETHODIMP FlipperCredential::ReportResult(
    NTSTATUS ntsStatus,
    NTSTATUS,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    if (ntsStatus != 0) {
        if (ppwszOptionalStatusText) {
            AllocCoTaskString(
                L"Windows rejected the logon credential. Re-link your Windows password in Flipper Login.",
                ppwszOptionalStatusText);
        }
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
    }
    return S_OK;
}

IFACEMETHODIMP FlipperCredential::GetUserSid(PWSTR* ppszSid) {
    if (_userSid.empty()) return E_FAIL;
    return AllocCoTaskString(_userSid, ppszSid);
}

} // namespace FlipperCP
