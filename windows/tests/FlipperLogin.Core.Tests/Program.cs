using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using FlipperLogin.Core.Fido;
using FlipperLogin.Core.Models;
using FlipperLogin.Core.Security;
using FlipperLogin.Core.Services;
using FlipperLogin.Core.Usb;

int passed = 0;
int failed = 0;

void RunTest(string name, Action test)
{
    try
    {
        test();
        Console.WriteLine($"  [PASS] {name}");
        passed++;
    }
    catch (Exception ex)
    {
        Console.WriteLine($"  [FAIL] {name}: {ex.Message}");
        failed++;
    }
}

void Assert(bool condition, string message)
{
    if (!condition) throw new Exception(message);
}

Console.WriteLine("Running FlipperLogin.Core unit tests...");

RunTest("CTAPHID framing splits multi-packet payloads accurately", () =>
{
    byte[] payload = new byte[140];
    for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i & 0xFF);

    var packets = CtapHidClient.BuildRequestPackets(0x11223344, CtapHidClient.CmdMsg, payload);
    // Init carries 57 bytes, cont 0 carries 59 bytes, cont 1 carries 24 bytes => 3 packets
    Assert(packets.Count == 3, $"Expected 3 packets, got {packets.Count}");
    Assert(packets.All(p => p.Length == 64), "Every packet must be 64 bytes");
    Assert(BinaryPrimitives.ReadUInt32BigEndian(packets[0].AsSpan(0, 4)) == 0x11223344, "Init CID mismatch");
    Assert(packets[0][4] == CtapHidClient.CmdMsg, "Init CMD mismatch");
    Assert(BinaryPrimitives.ReadUInt16BigEndian(packets[0].AsSpan(5, 2)) == 140, "Init BCNT mismatch");
    Assert(packets[1][4] == 0, "First continuation seq must be 0");
    Assert(packets[2][4] == 1, "Second continuation seq must be 1");
});

RunTest("U2F Register APDU & response parsing", () =>
{
    byte[] challenge = RandomNumberGenerator.GetBytes(32);
    byte[] appParam = U2fProtocol.ComputeAppParam();
    byte[] apdu = U2fProtocol.BuildRegisterApdu(challenge, appParam);
    Assert(apdu.Length == 4 + 3 + 64 + 2, $"Unexpected register APDU length {apdu.Length}");
    Assert(apdu[1] == 0x01, "INS must be U2F_REGISTER (0x01)");

    // Build synthetic valid U2F register response
    byte[] pubKey = new byte[65];
    pubKey[0] = 0x04;
    RandomNumberGenerator.Fill(pubKey.AsSpan(1));
    byte[] kh = RandomNumberGenerator.GetBytes(64);

    byte[] raw = new byte[1 + 65 + 1 + kh.Length];
    raw[0] = 0x05;
    Buffer.BlockCopy(pubKey, 0, raw, 1, 65);
    raw[66] = (byte)kh.Length;
    Buffer.BlockCopy(kh, 0, raw, 67, kh.Length);

    var parsed = U2fProtocol.ParseRegisterResponse(raw);
    Assert(parsed.PublicKey.SequenceEqual(pubKey), "Parsed public key mismatch");
    Assert(parsed.KeyHandle.SequenceEqual(kh), "Parsed key handle mismatch");
    Assert(parsed.KeyId.Length == 12, "KeyId should be 12 hex chars");
});

RunTest("U2F ECDSA P-256 SHA-256 signature verification (valid & tampered)", () =>
{
    using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var pub = ecdsa.ExportParameters(includePrivateParameters: false);
    byte[] pubKey65 = new byte[65];
    pubKey65[0] = 0x04;
    Buffer.BlockCopy(pub.Q.X!, 0, pubKey65, 1, 32);
    Buffer.BlockCopy(pub.Q.Y!, 0, pubKey65, 33, 32);

    byte[] appParam = U2fProtocol.ComputeAppParam();
    byte[] challenge = RandomNumberGenerator.GetBytes(32);
    uint counter = 42;

    byte[] signedMsg = new byte[69];
    Buffer.BlockCopy(appParam, 0, signedMsg, 0, 32);
    signedMsg[32] = 0x01; // user presence
    BinaryPrimitives.WriteUInt32BigEndian(signedMsg.AsSpan(33, 4), counter);
    Buffer.BlockCopy(challenge, 0, signedMsg, 37, 32);

    byte[] derSig = ecdsa.SignData(signedMsg, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

    byte[] authResp = new byte[5 + derSig.Length];
    authResp[0] = 0x01;
    BinaryPrimitives.WriteUInt32BigEndian(authResp.AsSpan(1, 4), counter);
    Buffer.BlockCopy(derSig, 0, authResp, 5, derSig.Length);

    bool ok = U2fProtocol.VerifyAuthenticationResponse(pubKey65, appParam, challenge, authResp, out uint parsedCounter);
    Assert(ok, "Valid ECDSA P-256 U2F signature should verify");
    Assert(parsedCounter == 42, $"Expected counter 42, got {parsedCounter}");

    // Tamper challenge => must fail
    challenge[0] ^= 0xFF;
    bool tampered = U2fProtocol.VerifyAuthenticationResponse(pubKey65, appParam, challenge, authResp, out _);
    Assert(!tampered, "Tampered challenge must fail verification");
});

RunTest("ConfigStore atomic add/load/update/remove key lifecycle", () =>
{
    string tmpDir = Path.Combine(Path.GetTempPath(), "flipper_login_test_" + Guid.NewGuid().ToString("N")[..8]);
    Directory.CreateDirectory(tmpDir);
    try
    {
        string keysPath = Path.Combine(tmpDir, "keys.json");
        var added = ConfigStore.AddKey("alice", "Flipper Test", new byte[] { 1, 2, 3, 4 }, new byte[65], "abc123def456", keysPath);
        var loaded = ConfigStore.LoadUserKeys("alice", keysPath);
        Assert(loaded.Count == 1 && loaded[0].Id == added.Id, "Expected 1 loaded key");

        ConfigStore.UpdateKeyCounter("alice", added.Id, 7, keysPath);
        loaded = ConfigStore.LoadUserKeys("alice", keysPath);
        Assert(loaded[0].Counter == 7, "Counter should be updated to 7");
        Assert(!string.IsNullOrWhiteSpace(loaded[0].LastUsedAt), "LastUsedAt should be populated");

        bool renamed = ConfigStore.RenameKey("alice", added.Id, "Flipper Renamed", keysPath);
        loaded = ConfigStore.LoadUserKeys("alice", keysPath);
        Assert(renamed && loaded[0].Label == "Flipper Renamed", "Key label should be renamed");

        bool removed = ConfigStore.RemoveKey("alice", added.Id, keysPath);
        Assert(removed && ConfigStore.LoadUserKeys("alice", keysPath).Count == 0, "Key should be removed");
    }
    finally
    {
        Directory.Delete(tmpDir, recursive: true);
    }
});

RunTest("UnplugLockMonitor debounces 2.5s USB mode switch without false-locking", () =>
{
    DateTime now = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
    int lockCount = 0;
    var monitor = new UnplugLockMonitor(
        debounce: TimeSpan.FromMilliseconds(2500),
        clock: () => now,
        lockAction: () => lockCount++)
    {
        Enabled = true
    };

    var normalUsb = new FlipperStatus(DeviceMode.NormalUsb, "0483", "5740");
    var u2fReady = new FlipperStatus(DeviceMode.U2fReady, "0483", "5741");

    // Connected in Normal USB -> briefly disconnected for 1.5s while switching to U2F -> must NOT lock
    Assert(!monitor.Update(normalUsb), "Should not lock while connected");
    now = now.AddSeconds(1);
    Assert(!monitor.Update(FlipperStatus.Disconnected), "Should not lock immediately on disconnect");
    now = now.AddMilliseconds(1500);
    Assert(!monitor.Update(u2fReady), "Should cancel debounce when Flipper re-enumerates in U2F mode");
    Assert(lockCount == 0, "Lock count must remain 0 during USB->U2F switch");

    // Genuine unplug for >= 2.5s => must lock once
    now = now.AddSeconds(1);
    Assert(!monitor.Update(FlipperStatus.Disconnected), "Start disconnect timer");
    now = now.AddMilliseconds(2600);
    Assert(monitor.Update(FlipperStatus.Disconnected), "Should lock after 2.5s unplug");
    Assert(lockCount == 1, "Lock count should be 1");
});

RunTest("UnplugLockMonitor retries if LockWorkStation fails transiently", () =>
{
    DateTime now = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
    int attempts = 0;
    bool allowLock = false;
    var monitor = new UnplugLockMonitor(
        debounce: TimeSpan.FromMilliseconds(2500),
        clock: () => now,
        lockAction: () => { attempts++; return allowLock; })
    {
        Enabled = true
    };

    var u2fReady = new FlipperStatus(DeviceMode.U2fReady, "0483", "5741");
    Assert(!monitor.Update(u2fReady), "Connected");
    now = now.AddSeconds(1);
    Assert(!monitor.Update(FlipperStatus.Disconnected), "Start disconnect");
    now = now.AddSeconds(3);
    Assert(!monitor.Update(FlipperStatus.Disconnected), "Returns false when lockAction fails");
    Assert(attempts == 1, "Should have attempted lock once");

    allowLock = true;
    now = now.AddSeconds(1);
    Assert(monitor.Update(FlipperStatus.Disconnected), "Should retry and succeed when lockAction returns true");
    Assert(attempts == 2, "Should have attempted lock twice");
});

RunTest("ConfigStore ExportBackupBundle & ImportBackupBundle roundtrip", () =>
{
    string tmpDir = Path.Combine(Path.GetTempPath(), "flipper_backup_test_" + Guid.NewGuid().ToString("N")[..8]);
    Directory.CreateDirectory(tmpDir);
    try
    {
        string keys1 = Path.Combine(tmpDir, "keys1.json");
        string settings1 = Path.Combine(tmpDir, "settings1.json");
        string bundlePath = Path.Combine(tmpDir, "backup.json");
        string keys2 = Path.Combine(tmpDir, "keys2.json");
        string settings2 = Path.Combine(tmpDir, "settings2.json");

        ConfigStore.AddKey("alice", "Backup Key", new byte[] { 9, 8, 7, 6 }, new byte[65], "id1234567890", keys1);
        ConfigStore.SaveUserSettings(new UserSettings { Theme = "dark", UnplugDebounceMs = 4500, BleRssiThreshold = -65 }, settings1);
        ConfigStore.ExportBackupBundle(bundlePath, "alice", keys1, settings1);

        int imported = ConfigStore.ImportBackupBundle(bundlePath, "bob", keys2, settings2);
        Assert(imported == 1, $"Expected 1 imported key, got {imported}");
        var bobKeys = ConfigStore.LoadUserKeys("bob", keys2);
        Assert(bobKeys.Count == 1 && bobKeys[0].Label == "Backup Key", "Imported key mismatch");
        var loadedSettings = ConfigStore.LoadUserSettings(settings2);
        Assert(loadedSettings.Theme == "dark" && loadedSettings.UnplugDebounceMs == 4500 && loadedSettings.BleRssiThreshold == -65, "Imported settings mismatch");
    }
    finally
    {
        Directory.Delete(tmpDir, recursive: true);
    }
});

RunTest("UnplugLockMonitor IsCountingDown and configurable Debounce", () =>
{
    DateTime now = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
    int locks = 0;
    var monitor = new UnplugLockMonitor(
        debounce: TimeSpan.FromMilliseconds(4500),
        clock: () => now,
        lockAction: () => { locks++; return true; })
    {
        Enabled = true
    };
    monitor.Debounce = TimeSpan.FromMilliseconds(4500);

    Assert(!monitor.Update(new FlipperStatus(DeviceMode.U2fReady, "0483", "5741")), "Connected");
    Assert(!monitor.IsCountingDown, "Not counting down while connected");
    now = now.AddSeconds(1);
    Assert(!monitor.Update(FlipperStatus.Disconnected), "Start countdown");
    Assert(monitor.IsCountingDown, "Should be counting down after disconnect");
    now = now.AddSeconds(3);
    Assert(!monitor.Update(FlipperStatus.Disconnected), "Should not lock before 4.5s");
    now = now.AddSeconds(2);
    Assert(monitor.Update(FlipperStatus.Disconnected), "Should lock after 4.5s");
    Assert(!monitor.IsCountingDown && locks == 1, "Countdown clears after lock");
});

RunTest("FlipperUsbDetector live enumeration completes without errors", () =>
{
    var status = FlipperUsbDetector.DetectFlipper();
    Console.WriteLine($"    -> Live USB status: {status}");
    foreach (var d in FlipperUsbDetector.ScanHidFidoDevices())
        Console.WriteLine($"    -> FIDO HID: {d}");
    foreach (var d in FlipperUsbDetector.ScanUsbFlipperDevices())
        Console.WriteLine($"    -> USB Flipper: {d}");
    Assert(Enum.IsDefined(status.Mode), "Mode must be a valid DeviceMode");
});

RunTest("FlipperCredentialProvider.dll loads and exports DllGetClassObject for Provider & Filter", () =>
{
    string dllPath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "dist", "native", "FlipperCredentialProvider.dll"));
    if (!File.Exists(dllPath))
    {
        Console.WriteLine($"    -> Skipped (DLL not built yet at {dllPath})");
        return;
    }

    IntPtr hMod = NativeLibrary.Load(dllPath);
    try
    {
        IntPtr fnPtr = NativeLibrary.GetExport(hMod, "DllGetClassObject");
        Assert(fnPtr != IntPtr.Zero, "DllGetClassObject export missing");

        var getClassObj = Marshal.GetDelegateForFunctionPointer<DllGetClassObjectDelegate>(fnPtr);
        Guid iidClassFactory = new("00000001-0000-0000-C000-000000000046");

        Guid cpClsid = new(AppConstants.CredentialProviderClsid);
        int hr1 = getClassObj(ref cpClsid, ref iidClassFactory, out IntPtr cpFactory);
        Assert(hr1 == 0 && cpFactory != IntPtr.Zero, $"DllGetClassObject(Provider) failed: 0x{hr1:X8}");
        Marshal.Release(cpFactory);

        Guid filterClsid = new(AppConstants.CredentialProviderFilterClsid);
        int hr2 = getClassObj(ref filterClsid, ref iidClassFactory, out IntPtr filterFactory);
        Assert(hr2 == 0 && filterFactory != IntPtr.Zero, $"DllGetClassObject(Filter) failed: 0x{hr2:X8}");
        Marshal.Release(filterFactory);
    }
    finally
    {
        NativeLibrary.Free(hMod);
    }
});

Console.WriteLine($"\nResult: {passed} passed, {failed} failed.");
return failed == 0 ? 0 : 1;

delegate int DllGetClassObjectDelegate(ref Guid rclsid, ref Guid riid, out IntPtr ppv);
