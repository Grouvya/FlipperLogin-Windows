#include "CtapU2f.h"

#include <hidsdi.h>
#include <setupapi.h>
#include <bcrypt.h>
#include <cstring>

#pragma comment(lib, "hid.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "bcrypt.lib")

namespace FlipperCP {

namespace {

constexpr uint16_t FLIPPER_VID = 0x0483;
constexpr uint16_t FLIPPER_U2F_PID = 0x5741;
constexpr uint16_t FIDO_USAGE_PAGE = 0xF1D0;

constexpr size_t PACKET_SIZE = 64;
constexpr uint32_t BROADCAST_CID = 0xFFFFFFFF;
constexpr uint8_t CMD_MSG = 0x83;
constexpr uint8_t CMD_INIT = 0x86;
constexpr uint8_t CMD_KEEPALIVE = 0xBB;
constexpr uint8_t CMD_ERROR = 0xBF;

constexpr const char* U2F_APP_ID = "windows://flipper-login";

bool Sha256(const uint8_t* data, size_t len, uint8_t outHash[32]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0 &&
                BCryptFinishHash(hHash, outHash, 32, 0) == 0) {
                ok = true;
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

// Convert ASN.1 DER ECDSA signature (30 len 02 rLen r 02 sLen s) into raw 64-byte R || S for BCryptVerifySignature.
bool DerSignatureToRawP256(const uint8_t* der, size_t derLen, uint8_t rawOut[64]) {
    memset(rawOut, 0, 64);
    if (derLen < 8 || der[0] != 0x30) return false;

    size_t idx = 2;
    if (der[1] & 0x80) {
        size_t lenBytes = der[1] & 0x7F;
        if (lenBytes == 0 || 2 + lenBytes >= derLen) return false;
        idx = 2 + lenBytes;
    }

    auto readInt = [&](uint8_t dest[32]) -> bool {
        if (idx + 2 > derLen || der[idx] != 0x02) return false;
        size_t intLen = der[idx + 1];
        idx += 2;
        if (idx + intLen > derLen) return false;
        const uint8_t* src = der + idx;
        idx += intLen;
        while (intLen > 0 && *src == 0x00) { src++; intLen--; }
        if (intLen > 32) return false;
        memcpy(dest + (32 - intLen), src, intLen);
        return true;
    };

    return readInt(rawOut) && readInt(rawOut + 32);
}

bool VerifyEcdsaP256(
    const std::vector<uint8_t>& pubKey65,
    const uint8_t appParam[32],
    const uint8_t challenge[32],
    const std::vector<uint8_t>& authData)
{
    if (pubKey65.size() != 65 || pubKey65[0] != 0x04) return false;
    if (authData.size() < 11) return false;
    if ((authData[0] & 0x01) == 0) return false; // User presence bit must be set

    // Signed message: appParam[32] || userPresence[1] || counter[4] || challenge[32]
    uint8_t signedMsg[69];
    memcpy(signedMsg, appParam, 32);
    signedMsg[32] = authData[0];
    memcpy(signedMsg + 33, authData.data() + 1, 4);
    memcpy(signedMsg + 37, challenge, 32);

    uint8_t digest[32];
    if (!Sha256(signedMsg, sizeof(signedMsg), digest)) return false;

    uint8_t rawSig[64];
    if (!DerSignatureToRawP256(authData.data() + 5, authData.size() - 5, rawSig)) return false;

    // Build BCRYPT_ECCKEY_BLOB + X[32] + Y[32]
    uint8_t keyBlob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    auto* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(keyBlob);
    hdr->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    hdr->cbKey = 32;
    memcpy(keyBlob + sizeof(BCRYPT_ECCKEY_BLOB), pubKey65.data() + 1, 64);

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    bool verified = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptImportKeyPair(hAlg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &hKey, keyBlob, sizeof(keyBlob), 0) == 0) {
            NTSTATUS status = BCryptVerifySignature(hKey, nullptr, digest, 32, rawSig, 64, 0);
            verified = (status == 0);
            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    return verified;
}

bool WriteHidPacket(HANDLE hDev, const uint8_t pkt[PACKET_SIZE]) {
    uint8_t report[PACKET_SIZE + 1];
    report[0] = 0x00;
    memcpy(report + 1, pkt, PACKET_SIZE);

    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return false;

    DWORD written = 0;
    BOOL ok = WriteFile(hDev, report, sizeof(report), &written, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0) {
            ok = GetOverlappedResult(hDev, &ov, &written, FALSE);
        } else {
            CancelIoEx(hDev, &ov);
            ok = FALSE;
        }
    }
    CloseHandle(ov.hEvent);
    return ok && written >= PACKET_SIZE;
}

bool ReadHidPacket(HANDLE hDev, uint8_t pktOut[PACKET_SIZE], HANDLE cancelEvent, DWORD timeoutMs) {
    uint8_t report[PACKET_SIZE + 1]{};
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) return false;

    DWORD bytesRead = 0;
    BOOL ok = ReadFile(hDev, report, sizeof(report), &bytesRead, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        HANDLE waits[2] = { ov.hEvent, cancelEvent };
        DWORD waitCount = cancelEvent ? 2 : 1;
        DWORD wr = WaitForMultipleObjects(waitCount, waits, FALSE, timeoutMs);
        if (wr == WAIT_OBJECT_0) {
            ok = GetOverlappedResult(hDev, &ov, &bytesRead, FALSE);
        } else {
            CancelIoEx(hDev, &ov);
            ok = FALSE;
        }
    }
    CloseHandle(ov.hEvent);
    if (!ok || bytesRead < PACKET_SIZE) return false;

    size_t start = (bytesRead == PACKET_SIZE + 1) ? 1 : 0;
    memcpy(pktOut, report + start, PACKET_SIZE);
    return true;
}

bool ExchangeCtapHid(
    HANDLE hDev,
    uint32_t cid,
    uint8_t cmd,
    const std::vector<uint8_t>& payload,
    uint8_t& respCmd,
    std::vector<uint8_t>& respPayload,
    HANDLE cancelEvent)
{
    // Send init packet
    uint8_t init[PACKET_SIZE]{};
    init[0] = static_cast<uint8_t>((cid >> 24) & 0xFF);
    init[1] = static_cast<uint8_t>((cid >> 16) & 0xFF);
    init[2] = static_cast<uint8_t>((cid >> 8) & 0xFF);
    init[3] = static_cast<uint8_t>(cid & 0xFF);
    init[4] = cmd;
    init[5] = static_cast<uint8_t>((payload.size() >> 8) & 0xFF);
    init[6] = static_cast<uint8_t>(payload.size() & 0xFF);

    size_t offset = (std::min)(payload.size(), PACKET_SIZE - 7);
    if (offset > 0) memcpy(init + 7, payload.data(), offset);
    if (!WriteHidPacket(hDev, init)) return false;

    uint8_t seq = 0;
    while (offset < payload.size()) {
        uint8_t cont[PACKET_SIZE]{};
        memcpy(cont, init, 4);
        cont[4] = seq++;
        size_t chunk = (std::min)(payload.size() - offset, PACKET_SIZE - 5);
        memcpy(cont + 5, payload.data() + offset, chunk);
        offset += chunk;
        if (!WriteHidPacket(hDev, cont)) return false;
    }

    // Read response init packet
    uint8_t rinit[PACKET_SIZE]{};
    uint16_t totalLen = 0;
    while (true) {
        if (!ReadHidPacket(hDev, rinit, cancelEvent, 5000)) return false;
        uint32_t rcid = (static_cast<uint32_t>(rinit[0]) << 24) |
                        (static_cast<uint32_t>(rinit[1]) << 16) |
                        (static_cast<uint32_t>(rinit[2]) << 8) |
                        static_cast<uint32_t>(rinit[3]);
        if (rcid != cid) continue;
        respCmd = rinit[4];
        if (respCmd == CMD_KEEPALIVE) continue;
        if ((respCmd & 0x80) == 0) continue;
        totalLen = static_cast<uint16_t>((static_cast<uint16_t>(rinit[5]) << 8) | rinit[6]);
        break;
    }

    respPayload.resize(totalLen);
    size_t copied = (std::min)(static_cast<size_t>(totalLen), PACKET_SIZE - 7);
    if (copied > 0) memcpy(respPayload.data(), rinit + 7, copied);

    uint8_t expectedSeq = 0;
    while (copied < totalLen) {
        uint8_t rcont[PACKET_SIZE]{};
        if (!ReadHidPacket(hDev, rcont, cancelEvent, 5000)) return false;
        uint32_t rcid = (static_cast<uint32_t>(rcont[0]) << 24) |
                        (static_cast<uint32_t>(rcont[1]) << 16) |
                        (static_cast<uint32_t>(rcont[2]) << 8) |
                        static_cast<uint32_t>(rcont[3]);
        if (rcid != cid) continue;
        if (rcont[4] == CMD_KEEPALIVE) continue;
        if (rcont[4] != expectedSeq++) return false;
        size_t chunk = (std::min)(static_cast<size_t>(totalLen) - copied, PACKET_SIZE - 5);
        memcpy(respPayload.data() + copied, rcont + 5, chunk);
        copied += chunk;
    }

    return true;
}

std::vector<uint8_t> BuildAuthenticateApdu(
    const uint8_t challenge[32],
    const uint8_t appParam[32],
    const std::vector<uint8_t>& keyHandle)
{
    size_t lc = 32 + 32 + 1 + keyHandle.size();
    std::vector<uint8_t> apdu(4 + 3 + lc + 2, 0);
    apdu[0] = 0x00;
    apdu[1] = 0x02; // U2F_AUTHENTICATE
    apdu[2] = 0x03; // enforce-user-presence-and-sign
    apdu[3] = 0x00;
    apdu[4] = 0x00;
    apdu[5] = static_cast<uint8_t>((lc >> 8) & 0xFF);
    apdu[6] = static_cast<uint8_t>(lc & 0xFF);
    memcpy(apdu.data() + 7, challenge, 32);
    memcpy(apdu.data() + 39, appParam, 32);
    apdu[71] = static_cast<uint8_t>(keyHandle.size());
    memcpy(apdu.data() + 72, keyHandle.data(), keyHandle.size());
    return apdu;
}

} // namespace

std::wstring FindFidoHidDevicePath() {
    GUID hidGuid{};
    HidD_GetHidGuid(&hidGuid);

    HDEVINFO devInfo = SetupDiGetClassDevsW(&hidGuid, nullptr, nullptr, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (devInfo == INVALID_HANDLE_VALUE) return L"";

    std::wstring fallbackFido;
    SP_DEVICE_INTERFACE_DATA ifData{};
    ifData.cbSize = sizeof(SP_DEVICE_INTERFACE_DATA);

    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(devInfo, nullptr, &hidGuid, i, &ifData); ++i) {
        DWORD reqSize = 0;
        SetupDiGetDeviceInterfaceDetailW(devInfo, &ifData, nullptr, 0, &reqSize, nullptr);
        if (reqSize == 0) continue;

        std::vector<uint8_t> buf(reqSize);
        auto* detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(buf.data());
        detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);

        if (!SetupDiGetDeviceInterfaceDetailW(devInfo, &ifData, detail, reqSize, nullptr, nullptr))
            continue;

        HANDLE hQuery = CreateFileW(detail->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hQuery == INVALID_HANDLE_VALUE) continue;

        HIDD_ATTRIBUTES attrs{};
        attrs.Size = sizeof(attrs);
        bool gotAttrs = HidD_GetAttributes(hQuery, &attrs) != FALSE;

        uint16_t usagePage = 0;
        PHIDP_PREPARSED_DATA preparsed = nullptr;
        if (HidD_GetPreparsedData(hQuery, &preparsed)) {
            HIDP_CAPS caps{};
            if (HidP_GetCaps(preparsed, &caps) == HIDP_STATUS_SUCCESS) {
                usagePage = caps.UsagePage;
            }
            HidD_FreePreparsedData(preparsed);
        }
        CloseHandle(hQuery);

        if (gotAttrs && attrs.VendorID == FLIPPER_VID && attrs.ProductID == FLIPPER_U2F_PID) {
            std::wstring path(detail->DevicePath);
            SetupDiDestroyDeviceInfoList(devInfo);
            return path;
        }
        if (usagePage == FIDO_USAGE_PAGE && fallbackFido.empty()) {
            fallbackFido = detail->DevicePath;
        }
    }

    SetupDiDestroyDeviceInfoList(devInfo);
    return fallbackFido;
}

U2fAuthOutcome AuthenticateWithFlipperU2f(
    const std::vector<RegisteredKey>& keys,
    const std::function<void(const std::wstring&)>& onStatus,
    HANDLE cancelEvent,
    DWORD timeoutMs)
{
    if (keys.empty()) {
        return { false, L"No Flipper Zero keys registered for this account.", "" };
    }

    std::wstring devPath = FindFidoHidDevicePath();
    if (devPath.empty()) {
        return { false, L"Plug in your Flipper Zero and open Apps → USB → U2F.", "" };
    }

    HANDLE hDev = CreateFileW(
        devPath.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED,
        nullptr);

    if (hDev == INVALID_HANDLE_VALUE) {
        return { false, L"Unable to open Flipper Zero U2F HID device.", "" };
    }

    // CTAPHID_INIT
    std::vector<uint8_t> nonce(8);
    BCryptGenRandom(nullptr, nonce.data(), 8, BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    uint8_t respCmd = 0;
    std::vector<uint8_t> respPayload;
    if (!ExchangeCtapHid(hDev, BROADCAST_CID, CMD_INIT, nonce, respCmd, respPayload, cancelEvent) ||
        respCmd != CMD_INIT || respPayload.size() < 12) {
        CloseHandle(hDev);
        return { false, L"Failed to initialize Flipper Zero U2F channel.", "" };
    }

    uint32_t cid = (static_cast<uint32_t>(respPayload[8]) << 24) |
                   (static_cast<uint32_t>(respPayload[9]) << 16) |
                   (static_cast<uint32_t>(respPayload[10]) << 8) |
                   static_cast<uint32_t>(respPayload[11]);

    uint8_t challenge[32]{};
    BCryptGenRandom(nullptr, challenge, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    uint8_t appParam[32]{};
    Sha256(reinterpret_cast<const uint8_t*>(U2F_APP_ID), strlen(U2F_APP_ID), appParam);

    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    bool prompted = false;

    while (GetTickCount64() < deadline) {
        if (cancelEvent && WaitForSingleObject(cancelEvent, 0) == WAIT_OBJECT_0) {
            CloseHandle(hDev);
            return { false, L"Authentication cancelled.", "" };
        }

        bool anyRecognized = false;
        for (const auto& key : keys) {
            auto apdu = BuildAuthenticateApdu(challenge, appParam, key.keyHandle);
            if (!ExchangeCtapHid(hDev, cid, CMD_MSG, apdu, respCmd, respPayload, cancelEvent)) {
                CloseHandle(hDev);
                return { false, L"Flipper Zero disconnected during authentication.", "" };
            }

            if (respCmd != CMD_MSG || respPayload.size() < 2) continue;

            uint16_t sw = static_cast<uint16_t>((static_cast<uint16_t>(respPayload[respPayload.size() - 2]) << 8) |
                                                 respPayload[respPayload.size() - 1]);
            if (sw == 0x9000) {
                std::vector<uint8_t> authData(respPayload.begin(), respPayload.end() - 2);
                CloseHandle(hDev);
                if (VerifyEcdsaP256(key.publicKey, appParam, challenge, authData)) {
                    uint32_t newCounter = (static_cast<uint32_t>(authData[1]) << 24) |
                                          (static_cast<uint32_t>(authData[2]) << 16) |
                                          (static_cast<uint32_t>(authData[3]) << 8) |
                                          static_cast<uint32_t>(authData[4]);
                    if (key.counter > 0 && newCounter <= key.counter) {
                        return { false, L"Security warning: U2F counter rollback detected.", key.label };
                    }
                    return { true, L"Flipper Zero verified!", key.label };
                }
                return { false, L"ECDSA signature verification failed.", key.label };
            }
            if (sw == 0x6985) {
                anyRecognized = true;
                if (!prompted) {
                    prompted = true;
                    if (onStatus) {
                        onStatus(L"Press OK on " + Utf8ToWide(key.label) + L"...");
                    }
                }
            }
        }

        if (!anyRecognized) {
            CloseHandle(hDev);
            return { false, L"Connected Flipper Zero is not registered for this account.", "" };
        }

        if (cancelEvent) {
            if (WaitForSingleObject(cancelEvent, 250) == WAIT_OBJECT_0) {
                CloseHandle(hDev);
                return { false, L"Authentication cancelled.", "" };
            }
        } else {
            Sleep(250);
        }
    }

    CloseHandle(hDev);
    return { false, L"Timed out waiting for OK press on Flipper Zero.", "" };
}

} // namespace FlipperCP
