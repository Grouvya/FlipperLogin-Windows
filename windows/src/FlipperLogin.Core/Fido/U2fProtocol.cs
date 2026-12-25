using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using FlipperLogin.Core.Models;

namespace FlipperLogin.Core.Fido;

public sealed record U2fRegistrationResult(
    byte[] PublicKey,
    byte[] KeyHandle,
    string KeyId);

public sealed record U2fAuthenticationResult(
    bool Success,
    KeyRecord? MatchedKey,
    uint NewCounter,
    string Message);

/// <summary>
/// Pure FIDO U2F v1.2 protocol engine (U2F_REGISTER, U2F_AUTHENTICATE, ECDSA P-256 SHA-256 verification).
/// </summary>
public static class U2fProtocol
{
    private const byte InsRegister = 0x01;
    private const byte InsAuthenticate = 0x02;
    private const byte AuthEnforceUserPresence = 0x03;

    private const ushort SwNoError = 0x9000;
    private const ushort SwConditionsNotSatisfied = 0x6985;
    private const ushort SwWrongData = 0x6A80;

    public static byte[] ComputeAppParam(string appId = AppConstants.U2fAppId) =>
        SHA256.HashData(Encoding.UTF8.GetBytes(appId));

    /// <summary>
    /// Build an extended-length ISO 7816-4 APDU for U2F_REGISTER.
    /// </summary>
    public static byte[] BuildRegisterApdu(byte[] challenge, byte[] appParam)
    {
        if (challenge.Length != 32) throw new ArgumentException("Challenge must be 32 bytes.", nameof(challenge));
        if (appParam.Length != 32) throw new ArgumentException("AppParam must be 32 bytes.", nameof(appParam));

        // Extended APDU: [CLA=0][INS=1][P1=0][P2=0][0x00][Lc_hi][Lc_lo][data:64][Le_hi=0][Le_lo=0]
        byte[] apdu = new byte[4 + 3 + 64 + 2];
        apdu[0] = 0x00;
        apdu[1] = InsRegister;
        apdu[2] = 0x00;
        apdu[3] = 0x00;
        apdu[4] = 0x00;
        apdu[5] = 0x00;
        apdu[6] = 64;
        Buffer.BlockCopy(challenge, 0, apdu, 7, 32);
        Buffer.BlockCopy(appParam, 0, apdu, 39, 32);
        return apdu;
    }

    /// <summary>
    /// Build an extended-length ISO 7816-4 APDU for U2F_AUTHENTICATE (enforce user presence &amp; sign).
    /// </summary>
    public static byte[] BuildAuthenticateApdu(byte[] challenge, byte[] appParam, byte[] keyHandle)
    {
        if (challenge.Length != 32) throw new ArgumentException("Challenge must be 32 bytes.", nameof(challenge));
        if (appParam.Length != 32) throw new ArgumentException("AppParam must be 32 bytes.", nameof(appParam));
        if (keyHandle.Length is 0 or > 255) throw new ArgumentException("KeyHandle must be 1..255 bytes.", nameof(keyHandle));

        int lc = 32 + 32 + 1 + keyHandle.Length;
        byte[] apdu = new byte[4 + 3 + lc + 2];
        apdu[0] = 0x00;
        apdu[1] = InsAuthenticate;
        apdu[2] = AuthEnforceUserPresence;
        apdu[3] = 0x00;
        apdu[4] = 0x00;
        apdu[5] = (byte)(lc >> 8);
        apdu[6] = (byte)(lc & 0xFF);
        Buffer.BlockCopy(challenge, 0, apdu, 7, 32);
        Buffer.BlockCopy(appParam, 0, apdu, 39, 32);
        apdu[71] = (byte)keyHandle.Length;
        Buffer.BlockCopy(keyHandle, 0, apdu, 72, keyHandle.Length);
        return apdu;
    }

    public static (byte[] Data, ushort StatusWord) ParseApduResponse(byte[] response)
    {
        if (response.Length < 2)
            throw new InvalidOperationException($"APDU response too short ({response.Length} bytes).");

        ushort sw = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(response.Length - 2, 2));
        byte[] data = response[..^2];
        return (data, sw);
    }

    /// <summary>
    /// Parse raw U2F_REGISTER response payload: [0x05][PubKey:65][KhLen:1][KeyHandle:L][AttCert...][Sig...].
    /// </summary>
    public static U2fRegistrationResult ParseRegisterResponse(byte[] data)
    {
        if (data.Length < 67 || data[0] != 0x05)
            throw new InvalidOperationException("Invalid U2F registration response header.");

        byte[] pubKey = data[1..66];
        if (pubKey[0] != 0x04)
            throw new InvalidOperationException("Expected uncompressed P-256 public key (0x04 prefix).");

        int khLen = data[66];
        if (khLen == 0 || data.Length < 67 + khLen)
            throw new InvalidOperationException("Invalid U2F key handle length.");

        byte[] keyHandle = data[67..(67 + khLen)];
        string keyId = Convert.ToHexString(SHA256.HashData(keyHandle)).ToLowerInvariant()[..12];

        return new U2fRegistrationResult(pubKey, keyHandle, keyId);
    }

    /// <summary>
    /// Cryptographically verify a U2F_AUTHENTICATE response using ECDSA P-256 SHA-256.
    /// Signed data: appParam[32] || userPresence[1] || counter[4] || challenge[32].
    /// </summary>
    public static bool VerifyAuthenticationResponse(
        byte[] publicKey65,
        byte[] appParam32,
        byte[] challenge32,
        byte[] authResponseData,
        out uint counter)
    {
        counter = 0;
        if (publicKey65.Length != 65 || publicKey65[0] != 0x04)
            return false;
        if (appParam32.Length != 32 || challenge32.Length != 32)
            return false;
        if (authResponseData.Length < 11) // 1 UP + 4 counter + min DER signature
            return false;

        byte userPresence = authResponseData[0];
        if ((userPresence & 0x01) == 0)
            return false;

        counter = BinaryPrimitives.ReadUInt32BigEndian(authResponseData.AsSpan(1, 4));
        byte[] derSignature = authResponseData[5..];

        // Construct the exact 69-byte message signed by the FIDO U2F authenticator
        byte[] signedPayload = new byte[32 + 1 + 4 + 32];
        Buffer.BlockCopy(appParam32, 0, signedPayload, 0, 32);
        signedPayload[32] = userPresence;
        Buffer.BlockCopy(authResponseData, 1, signedPayload, 33, 4);
        Buffer.BlockCopy(challenge32, 0, signedPayload, 37, 32);

        var ecParams = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = publicKey65[1..33],
                Y = publicKey65[33..65]
            }
        };

        using var ecdsa = ECDsa.Create(ecParams);
        return ecdsa.VerifyData(signedPayload, derSignature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
    }

    /// <summary>
    /// Register a Flipper Zero U2F key, polling until the user presses OK on the Flipper Zero.
    /// </summary>
    public static async Task<U2fRegistrationResult> RegisterAsync(
        string devicePath,
        string appId = AppConstants.U2fAppId,
        Action<string>? onPrompt = null,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(45));

        byte[] challenge = RandomNumberGenerator.GetBytes(32);
        byte[] appParam = ComputeAppParam(appId);
        byte[] apdu = BuildRegisterApdu(challenge, appParam);

        using var client = await CtapHidClient.OpenAsync(devicePath, cts.Token).ConfigureAwait(false);
        bool prompted = false;

        while (!cts.Token.IsCancellationRequested)
        {
            byte[] rawResp = await client.SendU2fApduAsync(apdu, cts.Token).ConfigureAwait(false);
            var (data, sw) = ParseApduResponse(rawResp);

            if (sw == SwNoError)
                return ParseRegisterResponse(data);

            if (sw == SwConditionsNotSatisfied)
            {
                if (!prompted)
                {
                    prompted = true;
                    onPrompt?.Invoke("Press OK on your Flipper Zero...");
                }
                await Task.Delay(250, cts.Token).ConfigureAwait(false);
                continue;
            }

            throw new InvalidOperationException($"Flipper Zero rejected U2F registration (SW=0x{sw:X4}).");
        }

        throw new TimeoutException("Timed out waiting for OK button press on Flipper Zero.");
    }

    /// <summary>
    /// Cryptographically authenticate against one or more registered keys on the connected Flipper Zero.
    /// </summary>
    public static async Task<U2fAuthenticationResult> AuthenticateAsync(
        string devicePath,
        IReadOnlyList<KeyRecord> registeredKeys,
        string appId = AppConstants.U2fAppId,
        Action<string>? onPrompt = null,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        if (registeredKeys.Count == 0)
            return new U2fAuthenticationResult(false, null, 0, "No Flipper Zero keys are registered for this account.");

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(45));

        byte[] challenge = RandomNumberGenerator.GetBytes(32);
        byte[] appParam = ComputeAppParam(appId);

        using var client = await CtapHidClient.OpenAsync(devicePath, cts.Token).ConfigureAwait(false);
        bool prompted = false;

        while (!cts.Token.IsCancellationRequested)
        {
            bool anyRecognized = false;

            foreach (var key in registeredKeys)
            {
                byte[] keyHandle = Convert.FromBase64String(key.KeyHandleBase64);
                byte[] pubKey = Convert.FromBase64String(key.PublicKeyBase64);
                byte[] apdu = BuildAuthenticateApdu(challenge, appParam, keyHandle);

                byte[] rawResp = await client.SendU2fApduAsync(apdu, cts.Token).ConfigureAwait(false);
                var (data, sw) = ParseApduResponse(rawResp);

                if (sw == SwNoError)
                {
                    if (VerifyAuthenticationResponse(pubKey, appParam, challenge, data, out uint newCounter))
                    {
                        return new U2fAuthenticationResult(
                            true,
                            key,
                            newCounter,
                            $"Cryptographic ECDSA P-256 signature verified for '{key.Label}' (counter #{newCounter}).");
                    }

                    return new U2fAuthenticationResult(false, key, 0, "ECDSA signature verification failed!");
                }

                if (sw == SwConditionsNotSatisfied)
                {
                    anyRecognized = true;
                    if (!prompted)
                    {
                        prompted = true;
                        onPrompt?.Invoke($"Press OK on {key.Label}...");
                    }
                }
                else if (sw == SwWrongData)
                {
                    // This key handle belongs to a different Flipper Zero; try next registered key.
                    continue;
                }
            }

            if (!anyRecognized)
                return new U2fAuthenticationResult(false, null, 0, "Connected Flipper Zero does not match any registered key for this account.");

            await Task.Delay(250, cts.Token).ConfigureAwait(false);
        }

        return new U2fAuthenticationResult(false, null, 0, "Timed out waiting for OK button press on Flipper Zero.");
    }
}
