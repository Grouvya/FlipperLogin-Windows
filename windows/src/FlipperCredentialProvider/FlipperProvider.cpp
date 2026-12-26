#include "FlipperProvider.h"
#include "CtapU2f.h"

#include <propkey.h>
#include <shlwapi.h>
#include <cstring>

namespace FlipperCP {

// {8E4C7A91-5F2B-4D83-9C1E-7A4F2B8D6E10}
const CLSID CLSID_FlipperCredentialProvider =
    { 0x8E4C7A91, 0x5F2B, 0x4D83, { 0x9C, 0x1E, 0x7A, 0x4F, 0x2B, 0x8D, 0x6E, 0x10 } };

// {8E4C7A92-5F2B-4D83-9C1E-7A4F2B8D6E10}
const CLSID CLSID_FlipperCredentialProviderFilter =
    { 0x8E4C7A92, 0x5F2B, 0x4D83, { 0x9C, 0x1E, 0x7A, 0x4F, 0x2B, 0x8D, 0x6E, 0x10 } };

// Built-in Microsoft Password & PIN Credential Provider GUIDs (filtered only in Standalone mode, never in Safe Mode)
static const GUID CLSID_PasswordCredentialProvider =
    { 0x60b78e88, 0xead8, 0x445c, { 0x9c, 0xfd, 0x0b, 0x87, 0xf7, 0x4e, 0xa6, 0xcd } };
static const GUID CLSID_PinCredentialProvider =
    { 0xd6886603, 0x9d2f, 0x4eb2, { 0xb6, 0x67, 0x19, 0x71, 0x04, 0x1f, 0xa9, 0x6b } };

namespace {

struct FieldDescriptorTemplate {
    DWORD fieldId;
    CREDENTIAL_PROVIDER_FIELD_TYPE type;
    const wchar_t* label;
    GUID guidType;
};

static const FieldDescriptorTemplate kFields[FFI_NUM_FIELDS] = {
    { FFI_TILEIMAGE,     CPFT_TILE_IMAGE,   L"Image",          {} },
    { FFI_LABEL,         CPFT_LARGE_TEXT,   L"Flipper Login",  {} },
    { FFI_STATUS_TEXT,   CPFT_SMALL_TEXT,   L"Status",         {} },
    { FFI_PASSWORD,      CPFT_PASSWORD_TEXT,L"Password",       {} },
    { FFI_SUBMIT_BUTTON, CPFT_SUBMIT_BUTTON,L"Unlock",         {} },
};

HRESULT CloneFieldDescriptor(const FieldDescriptorTemplate& src, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppOut) {
    if (!ppOut) return E_POINTER;
    auto* desc = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
    if (!desc) return E_OUTOFMEMORY;

    desc->dwFieldID = src.fieldId;
    desc->cpft = src.type;
    desc->guidFieldType = src.guidType;
    desc->pszLabel = nullptr;

    if (src.label) {
        size_t bytes = (wcslen(src.label) + 1) * sizeof(wchar_t);
        desc->pszLabel = static_cast<PWSTR>(CoTaskMemAlloc(bytes));
        if (!desc->pszLabel) {
            CoTaskMemFree(desc);
            return E_OUTOFMEMORY;
        }
        memcpy(desc->pszLabel, src.label, bytes);
    }

    *ppOut = desc;
    return S_OK;
}

} // namespace

FlipperProvider::FlipperProvider() = default;

FlipperProvider::~FlipperProvider() {
    StopDeviceWatcher();
    ClearCredentials();
    if (_providerEvents) {
        _providerEvents->Release();
        _providerEvents = nullptr;
    }
    if (_userArray) {
        _userArray->Release();
        _userArray = nullptr;
    }
}

void FlipperProvider::ClearCredentials() {
    for (auto* cred : _credentials) {
        if (cred) cred->Release();
    }
    _credentials.clear();
}

IFACEMETHODIMP_(ULONG) FlipperProvider::AddRef() { return static_cast<ULONG>(++_refCount); }

IFACEMETHODIMP_(ULONG) FlipperProvider::Release() {
    LONG count = --_refCount;
    if (count == 0) delete this;
    return static_cast<ULONG>(count);
}

IFACEMETHODIMP FlipperProvider::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
        *ppv = static_cast<ICredentialProvider*>(this);
        AddRef();
        return S_OK;
    }
    if (riid == IID_ICredentialProviderSetUserArray) {
        *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP FlipperProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) {
    _cpus = cpus;
    _scenarioEnabled = false;
    LoadSystemConfig(_config);

    switch (cpus) {
        case CPUS_LOGON:
            _scenarioEnabled = _config.enableLogon;
            return _scenarioEnabled ? S_OK : E_NOTIMPL;
        case CPUS_UNLOCK_WORKSTATION:
            _scenarioEnabled = _config.enableUnlock;
            return _scenarioEnabled ? S_OK : E_NOTIMPL;
        case CPUS_CREDUI:
            _scenarioEnabled = _config.enableUac;
            return _scenarioEnabled ? S_OK : E_NOTIMPL;
        default:
            return E_NOTIMPL;
    }
}

IFACEMETHODIMP FlipperProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) {
    return E_NOTIMPL;
}

IFACEMETHODIMP FlipperProvider::Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) {
    StopDeviceWatcher();
    if (_providerEvents) {
        _providerEvents->Release();
        _providerEvents = nullptr;
    }
    _providerEvents = pcpe;
    _adviseContext = upAdviseContext;
    if (_providerEvents) {
        _providerEvents->AddRef();
        StartDeviceWatcher();
    }
    return S_OK;
}

IFACEMETHODIMP FlipperProvider::UnAdvise() {
    StopDeviceWatcher();
    if (_providerEvents) {
        _providerEvents->Release();
        _providerEvents = nullptr;
    }
    _adviseContext = 0;
    return S_OK;
}

void FlipperProvider::StartDeviceWatcher() {
    if (_watcherThread || !_scenarioEnabled) return;
    _stopWatcherEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!_stopWatcherEvent) return;
    AddRef();
    _watcherThread = CreateThread(nullptr, 0, DeviceWatcherProc, this, 0, nullptr);
    if (!_watcherThread) {
        CloseHandle(_stopWatcherEvent);
        _stopWatcherEvent = nullptr;
        Release();
    }
}

void FlipperProvider::StopDeviceWatcher() {
    if (_stopWatcherEvent) {
        SetEvent(_stopWatcherEvent);
    }
    if (_watcherThread) {
        WaitForSingleObject(_watcherThread, 1500);
        CloseHandle(_watcherThread);
        _watcherThread = nullptr;
    }
    if (_stopWatcherEvent) {
        CloseHandle(_stopWatcherEvent);
        _stopWatcherEvent = nullptr;
    }
}

DWORD WINAPI FlipperProvider::DeviceWatcherProc(LPVOID param) {
    auto* self = static_cast<FlipperProvider*>(param);
    bool lastPresent = !FindFidoHidDevicePath().empty();
    while (self->_stopWatcherEvent && WaitForSingleObject(self->_stopWatcherEvent, 1000) == WAIT_TIMEOUT) {
        bool nowPresent = !FindFidoHidDevicePath().empty();
        if (nowPresent != lastPresent) {
            lastPresent = nowPresent;
            if (self->_providerEvents) {
                self->_providerEvents->CredentialsChanged(self->_adviseContext);
            }
        }
    }
    self->Release();
    return 0;
}

IFACEMETHODIMP FlipperProvider::GetFieldDescriptorCount(DWORD* pdwCount) {
    if (!pdwCount) return E_POINTER;
    *pdwCount = FFI_NUM_FIELDS;
    return S_OK;
}

IFACEMETHODIMP FlipperProvider::GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) {
    if (dwIndex >= FFI_NUM_FIELDS) return E_INVALIDARG;
    return CloneFieldDescriptor(kFields[dwIndex], ppcpfd);
}

IFACEMETHODIMP FlipperProvider::SetUserArray(ICredentialProviderUserArray* users) {
    if (_userArray) _userArray->Release();
    _userArray = users;
    if (_userArray) _userArray->AddRef();
    BuildCredentials();
    return S_OK;
}

void FlipperProvider::BuildCredentials() {
    ClearCredentials();
    if (!_scenarioEnabled) return;

    if (_userArray) {
        DWORD userCount = 0;
        if (SUCCEEDED(_userArray->GetCount(&userCount))) {
            for (DWORD i = 0; i < userCount; ++i) {
                ICredentialProviderUser* user = nullptr;
                if (FAILED(_userArray->GetAt(i, &user)) || !user) continue;

                PWSTR sid = nullptr;
                PWSTR qualifiedName = nullptr;
                user->GetSid(&sid);
                user->GetStringValue(PKEY_Identity_UserName, &qualifiedName);

                std::wstring sidStr = sid ? sid : L"";
                std::wstring userStr = qualifiedName ? qualifiedName : L"";
                std::wstring domainStr = L".";

                // Split DOMAIN\User if present
                size_t slash = userStr.find(L'\\');
                if (slash != std::wstring::npos) {
                    domainStr = userStr.substr(0, slash);
                    userStr = userStr.substr(slash + 1);
                }

                if (sid) CoTaskMemFree(sid);
                if (qualifiedName) CoTaskMemFree(qualifiedName);
                user->Release();

                if (userStr.empty()) continue;

                // Only attach Flipper Login tile to users who actually have registered Flipper keys (multi-user safe!)
                std::vector<RegisteredKey> keys;
                if (!LoadUserKeys(userStr, keys)) continue;

                auto* cred = new FlipperCredential();
                if (SUCCEEDED(cred->Initialize(_cpus, _config, sidStr, userStr, domainStr, _userArray))) {
                    _credentials.push_back(cred);
                } else {
                    cred->Release();
                }
            }
        }
    }

    // Fallback for CredUI or environments where SetUserArray wasn't called
    if (_credentials.empty() && !_config.targetUsername.empty()) {
        std::vector<RegisteredKey> keys;
        if (LoadUserKeys(_config.targetUsername, keys)) {
            auto* cred = new FlipperCredential();
            if (SUCCEEDED(cred->Initialize(_cpus, _config, L"", _config.targetUsername, _config.targetDomain, _userArray))) {
                _credentials.push_back(cred);
            } else {
                cred->Release();
            }
        }
    }
}

IFACEMETHODIMP FlipperProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) {
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;
    if (_credentials.empty()) BuildCredentials();

    *pdwCount = static_cast<DWORD>(_credentials.size());
    *pdwDefault = _credentials.empty() ? CREDENTIAL_PROVIDER_NO_DEFAULT : 0;
    *pbAutoLogonWithDefault = FALSE;
    return S_OK;
}

IFACEMETHODIMP FlipperProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) {
    if (!ppcpc) return E_POINTER;
    if (dwIndex >= _credentials.size()) return E_INVALIDARG;
    *ppcpc = _credentials[dwIndex];
    (*ppcpc)->AddRef();
    return S_OK;
}

// ============================================================================
// FlipperProviderFilter — active ONLY in Standalone mode and NEVER in Safe Mode
// ============================================================================

IFACEMETHODIMP_(ULONG) FlipperProviderFilter::AddRef() { return static_cast<ULONG>(++_refCount); }

IFACEMETHODIMP_(ULONG) FlipperProviderFilter::Release() {
    LONG count = --_refCount;
    if (count == 0) delete this;
    return static_cast<ULONG>(count);
}

IFACEMETHODIMP FlipperProviderFilter::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (riid == IID_IUnknown || riid == IID_ICredentialProviderFilter) {
        *ppv = static_cast<ICredentialProviderFilter*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP FlipperProviderFilter::Filter(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    DWORD,
    GUID* rgclsidProviders,
    BOOL* rgbAllow,
    DWORD cProviders)
{
    if (!rgclsidProviders || !rgbAllow) return E_POINTER;

    // Lockout protection: NEVER filter anything in Windows Safe Mode!
    if (GetSystemMetrics(SM_CLEANBOOT) != 0)
        return S_OK;

    if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION)
        return S_OK;

    SystemConfig cfg;
    if (!LoadSystemConfig(cfg) || cfg.mode != "standalone")
        return S_OK;

    // Only hide Password/PIN if target user has both registered U2F keys and a linked vault credential
    std::vector<RegisteredKey> keys;
    if (cfg.targetUsername.empty() || !LoadUserKeys(cfg.targetUsername, keys) || !HasStoredVaultCredential(cfg.targetUsername))
        return S_OK;

    for (DWORD i = 0; i < cProviders; ++i) {
        if (IsEqualGUID(rgclsidProviders[i], CLSID_PasswordCredentialProvider) ||
            IsEqualGUID(rgclsidProviders[i], CLSID_PinCredentialProvider)) {
            rgbAllow[i] = FALSE;
        }
    }

    return S_OK;
}

IFACEMETHODIMP FlipperProviderFilter::UpdateRemoteCredential(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
{
    return E_NOTIMPL;
}

} // namespace FlipperCP
