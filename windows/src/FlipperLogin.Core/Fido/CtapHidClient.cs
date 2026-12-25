using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace FlipperLogin.Core.Fido;

/// <summary>
/// Pure Win32 HID implementation of the FIDO CTAPHID / U2FHID transport framing protocol.
/// Works directly with Flipper Zero's built-in Apps -> USB -> U2F application.
/// </summary>
public sealed class CtapHidClient : IDisposable
{
    public const int PacketSize = 64;
    public const uint BroadcastCid = 0xFFFFFFFF;

    public const byte CmdPing = 0x81;
    public const byte CmdMsg = 0x83;
    public const byte CmdInit = 0x86;
    public const byte CmdCancel = 0x91;
    public const byte CmdKeepAlive = 0xBB;
    public const byte CmdError = 0xBF;

    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_OVERLAPPED = 0x40000000;

    private readonly SafeFileHandle _handle;
    private readonly FileStream _stream;
    private uint _channelId = BroadcastCid;
    private bool _disposed;

    private CtapHidClient(SafeFileHandle handle)
    {
        _handle = handle;
        // bufferSize: 0 ensures every 65-byte HID output report is sent immediately without stream buffering
        _stream = new FileStream(handle, FileAccess.ReadWrite, bufferSize: 0, isAsync: true);
    }

    public uint ChannelId => _channelId;

    public static async Task<CtapHidClient> OpenAsync(string devicePath, CancellationToken ct = default)
    {
        var handle = CreateFile(
            devicePath,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            IntPtr.Zero);

        if (handle.IsInvalid)
        {
            int err = Marshal.GetLastWin32Error();
            handle.Dispose();
            if (err == 5) // ERROR_ACCESS_DENIED
            {
                throw new UnauthorizedAccessException(
                    "Windows requires Administrator privileges to communicate directly with FIDO U2F HID devices.");
            }
            throw new Win32Exception(err, $"Failed to open Flipper Zero U2F HID device (Win32 error {err}).");
        }

        var client = new CtapHidClient(handle);
        try
        {
            await client.InitChannelAsync(ct).ConfigureAwait(false);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private async Task InitChannelAsync(CancellationToken ct)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(8);
        var (respCmd, respPayload) = await ExchangeRawAsync(BroadcastCid, CmdInit, nonce, ct).ConfigureAwait(false);
        if (respCmd != CmdInit || respPayload.Length < 12)
            throw new InvalidOperationException($"Unexpected CTAPHID_INIT response (cmd=0x{respCmd:X2}, len={respPayload.Length}).");

        if (!respPayload.AsSpan(0, 8).SequenceEqual(nonce))
            throw new InvalidOperationException("CTAPHID_INIT nonce mismatch.");

        _channelId = BinaryPrimitives.ReadUInt32BigEndian(respPayload.AsSpan(8, 4));
        if (_channelId is 0 or BroadcastCid)
            throw new InvalidOperationException($"Invalid CTAPHID channel allocated: 0x{_channelId:X8}.");
    }

    public async Task<byte[]> SendU2fApduAsync(byte[] apdu, CancellationToken ct = default)
    {
        var (respCmd, respPayload) = await ExchangeRawAsync(_channelId, CmdMsg, apdu, ct).ConfigureAwait(false);
        if (respCmd == CmdError)
        {
            byte code = respPayload.Length > 0 ? respPayload[0] : (byte)0;
            throw new InvalidOperationException($"CTAPHID device returned error 0x{code:X2}.");
        }
        if (respCmd != CmdMsg)
            throw new InvalidOperationException($"Unexpected CTAPHID response command 0x{respCmd:X2}.");

        return respPayload;
    }

    public async Task<(byte Command, byte[] Payload)> ExchangeRawAsync(
        uint cid,
        byte command,
        byte[] payload,
        CancellationToken ct = default)
    {
        var packets = BuildRequestPackets(cid, command, payload);
        foreach (var pkt in packets)
        {
            // Windows HID WriteFile expects a 1-byte Report ID prefix (0x00) followed by 64-byte packet
            byte[] report = new byte[PacketSize + 1];
            report[0] = 0x00;
            Buffer.BlockCopy(pkt, 0, report, 1, PacketSize);
            await _stream.WriteAsync(report, ct).ConfigureAwait(false);
            await _stream.FlushAsync(ct).ConfigureAwait(false);
        }

        // Read response init packet (ignoring stray packets for other CIDs or KEEPALIVE)
        byte[] initPacket;
        byte respCmd;
        int totalLength;

        while (true)
        {
            initPacket = await ReadPacketAsync(ct).ConfigureAwait(false);
            uint respCid = BinaryPrimitives.ReadUInt32BigEndian(initPacket.AsSpan(0, 4));
            if (respCid != cid)
                continue;

            respCmd = initPacket[4];
            if (respCmd == CmdKeepAlive)
                continue;

            if ((respCmd & 0x80) == 0)
                continue;

            totalLength = BinaryPrimitives.ReadUInt16BigEndian(initPacket.AsSpan(5, 2));
            break;
        }

        byte[] result = new byte[totalLength];
        int copied = Math.Min(totalLength, PacketSize - 7);
        Buffer.BlockCopy(initPacket, 7, result, 0, copied);

        byte expectedSeq = 0;
        while (copied < totalLength)
        {
            byte[] contPacket = await ReadPacketAsync(ct).ConfigureAwait(false);
            uint respCid = BinaryPrimitives.ReadUInt32BigEndian(contPacket.AsSpan(0, 4));
            if (respCid != cid)
                continue;

            byte seq = contPacket[4];
            if (seq == CmdKeepAlive)
                continue;
            if (seq != expectedSeq)
                throw new InvalidOperationException($"CTAPHID sequence error: expected {expectedSeq}, got {seq}.");

            int chunk = Math.Min(totalLength - copied, PacketSize - 5);
            Buffer.BlockCopy(contPacket, 5, result, copied, chunk);
            copied += chunk;
            expectedSeq++;
        }

        return (respCmd, result);
    }

    /// <summary>
    /// Pure framing helper (unit-testable without hardware).
    /// Splits a CTAPHID command + payload into 64-byte init + continuation packets.
    /// </summary>
    public static List<byte[]> BuildRequestPackets(uint cid, byte command, byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        if ((command & 0x80) == 0)
            throw new ArgumentException("CTAPHID command must have MSB (0x80) set.", nameof(command));
        if (payload.Length > 7609)
            throw new ArgumentOutOfRangeException(nameof(payload), "CTAPHID payload exceeds maximum length.");

        var packets = new List<byte[]>();

        // Init packet: [CID:4][CMD:1][BCNT:2][DATA:<=57]
        byte[] init = new byte[PacketSize];
        BinaryPrimitives.WriteUInt32BigEndian(init.AsSpan(0, 4), cid);
        init[4] = command;
        BinaryPrimitives.WriteUInt16BigEndian(init.AsSpan(5, 2), (ushort)payload.Length);

        int offset = Math.Min(payload.Length, PacketSize - 7);
        if (offset > 0)
            Buffer.BlockCopy(payload, 0, init, 7, offset);
        packets.Add(init);

        // Continuation packets: [CID:4][SEQ:1][DATA:<=59]
        byte seq = 0;
        while (offset < payload.Length)
        {
            byte[] cont = new byte[PacketSize];
            BinaryPrimitives.WriteUInt32BigEndian(cont.AsSpan(0, 4), cid);
            cont[4] = seq++;
            int chunk = Math.Min(payload.Length - offset, PacketSize - 5);
            Buffer.BlockCopy(payload, offset, cont, 5, chunk);
            offset += chunk;
            packets.Add(cont);
        }

        return packets;
    }

    private async Task<byte[]> ReadPacketAsync(CancellationToken ct)
    {
        byte[] report = new byte[PacketSize + 1];
        int read = await _stream.ReadAsync(report.AsMemory(0, report.Length), ct).ConfigureAwait(false);
        if (read < PacketSize)
            throw new IOException($"Short HID read: {read} bytes.");

        byte[] packet = new byte[PacketSize];
        // Windows HID ReadFile prefixes 1-byte Report ID (0x00)
        int start = read == PacketSize + 1 ? 1 : 0;
        Buffer.BlockCopy(report, start, packet, 0, PacketSize);
        return packet;
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        _stream.Dispose();
        _handle.Dispose();
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);
}
