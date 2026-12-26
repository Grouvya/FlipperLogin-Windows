#include "../../src/FlipperCredentialProvider/ConfigReader.h"
#include "../../src/FlipperCredentialProvider/CtapU2f.h"

#include <cassert>
#include <iostream>
#include <vector>

using namespace FlipperCP;

int main() {
    std::cout << "Running FlipperCredentialProvider native C++ tests...\n";

    // 1. UTF-8 <-> Wide roundtrip
    std::wstring wide = Utf8ToWide("Flipper Zero Login");
    assert(wide == L"Flipper Zero Login");
    assert(WideToUtf8(wide) == "Flipper Zero Login");
    std::cout << "  [PASS] Utf8ToWide / WideToUtf8 roundtrip\n";

    // 2. Base64Decode
    std::vector<uint8_t> decoded = Base64Decode("AQIDBA==");
    assert(decoded.size() == 4 && decoded[0] == 1 && decoded[1] == 2 && decoded[2] == 3 && decoded[3] == 4);
    assert(Base64Decode("").empty());
    std::cout << "  [PASS] Base64Decode handles valid & empty input\n";

    // 3. FindFidoHidDevicePath completes without crashing
    std::wstring hidPath = FindFidoHidDevicePath();
    std::wcout << L"  [PASS] FindFidoHidDevicePath completed (found=" << (hidPath.empty() ? L"none" : hidPath) << L")\n";

    // 4. LoadSystemConfig & LoadUserKeys handle missing/non-existent user safely
    SystemConfig cfg;
    LoadSystemConfig(cfg);
    assert(!cfg.mode.empty());
    std::vector<RegisteredKey> noKeys;
    bool hasMissing = LoadUserKeys(L"__nonexistent_flipper_user__", noKeys);
    assert(!hasMissing && noKeys.empty());
    std::cout << "  [PASS] LoadSystemConfig & LoadUserKeys handle missing user safely\n";

    std::cout << "Result: 4 passed, 0 failed.\n";
    return 0;
}
