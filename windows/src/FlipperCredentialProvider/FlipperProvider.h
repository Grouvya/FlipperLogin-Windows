#pragma once

#include <windows.h>
#include <credentialprovider.h>
#include <atomic>
#include <vector>
#include "FlipperCredential.h"

namespace FlipperCP {

// {8E4C7A91-5F2B-4D83-9C1E-7A4F2B8D6E10}
extern const CLSID CLSID_FlipperCredentialProvider;
// {8E4C7A92-5F2B-4D83-9C1E-7A4F2B8D6E10}
extern const CLSID CLSID_FlipperCredentialProviderFilter;

class FlipperProvider : public ICredentialProvider, public ICredentialProviderSetUserArray {
public:
    FlipperProvider();
    virtual ~FlipperProvider();

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) override;
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) override;
    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override;
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override;
    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override;
    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override;

    // ICredentialProviderSetUserArray
    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override;

private:
    void ClearCredentials();
    void BuildCredentials();
    void StartDeviceWatcher();
    void StopDeviceWatcher();
    static DWORD WINAPI DeviceWatcherProc(LPVOID param);

    std::atomic<LONG> _refCount{ 1 };
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus = CPUS_INVALID;
    SystemConfig _config;
    bool _scenarioEnabled = false;
    ICredentialProviderUserArray* _userArray = nullptr;
    ICredentialProviderEvents* _providerEvents = nullptr;
    UINT_PTR _adviseContext = 0;
    HANDLE _stopWatcherEvent = nullptr;
    HANDLE _watcherThread = nullptr;
    std::vector<FlipperCredential*> _credentials;
};

class FlipperProviderFilter : public ICredentialProviderFilter {
public:
    FlipperProviderFilter() = default;
    virtual ~FlipperProviderFilter() = default;

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() override;
    IFACEMETHODIMP_(ULONG) Release() override;
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;

    // ICredentialProviderFilter
    IFACEMETHODIMP Filter(
        CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
        DWORD dwFlags,
        GUID* rgclsidProviders,
        BOOL* rgbAllow,
        DWORD cProviders) override;
    IFACEMETHODIMP UpdateRemoteCredential(
        const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcsIn,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcsOut) override;

private:
    std::atomic<LONG> _refCount{ 1 };
};

} // namespace FlipperCP
