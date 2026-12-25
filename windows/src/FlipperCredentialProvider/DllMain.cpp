#include <windows.h>
#include <unknwn.h>
#include <atomic>
#include "FlipperProvider.h"

namespace {

std::atomic<LONG> g_dllRefCount{ 0 };

class FlipperClassFactory : public IClassFactory {
public:
    explicit FlipperClassFactory(const CLSID& clsid) : _clsid(clsid) {
        ++g_dllRefCount;
    }
    virtual ~FlipperClassFactory() {
        --g_dllRefCount;
    }

    IFACEMETHODIMP_(ULONG) AddRef() override { return static_cast<ULONG>(++_refCount); }
    IFACEMETHODIMP_(ULONG) Release() override {
        LONG count = --_refCount;
        if (count == 0) delete this;
        return static_cast<ULONG>(count);
    }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        if (!ppv) return E_POINTER;
        *ppv = nullptr;

        if (IsEqualCLSID(_clsid, FlipperCP::CLSID_FlipperCredentialProvider)) {
            auto* provider = new FlipperCP::FlipperProvider();
            HRESULT hr = provider->QueryInterface(riid, ppv);
            provider->Release();
            return hr;
        }
        if (IsEqualCLSID(_clsid, FlipperCP::CLSID_FlipperCredentialProviderFilter)) {
            auto* filter = new FlipperCP::FlipperProviderFilter();
            HRESULT hr = filter->QueryInterface(riid, ppv);
            filter->Release();
            return hr;
        }
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    IFACEMETHODIMP LockServer(BOOL fLock) override {
        if (fLock) ++g_dllRefCount;
        else --g_dllRefCount;
        return S_OK;
    }

private:
    std::atomic<LONG> _refCount{ 1 };
    CLSID _clsid;
};

} // namespace

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}

STDAPI DllCanUnloadNow() {
    return g_dllRefCount.load() == 0 ? S_OK : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    if (!IsEqualCLSID(rclsid, FlipperCP::CLSID_FlipperCredentialProvider) &&
        !IsEqualCLSID(rclsid, FlipperCP::CLSID_FlipperCredentialProviderFilter)) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    auto* factory = new FlipperClassFactory(rclsid);
    HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}
