using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using FlipperLogin.Core.Models;
using Microsoft.Win32.SafeHandles;

namespace FlipperLogin.Core.Usb;

/// <summary>
/// Live Windows USB &amp; FIDO U2F HID detector for Flipper Zero using SetupAPI + hid.dll.
/// Zero external dependencies and zero subprocesses.
/// </summary>
public static partial class FlipperUsbDetector
{
    private const uint DIGCF_PRESENT = 0x00000002;
    private const uint DIGCF_ALLCLASSES = 0x00000004;
    private const uint DIGCF_DEVICEINTERFACE = 0x00000010;
    private const uint SPDRP_DEVICEDESC = 0x00000000;
    private const uint SPDRP_HARDWAREID = 0x00000001;
    private const uint SPDRP_MFG = 0x0000000B;
    private const uint SPDRP_FRIENDLYNAME = 0x0000000C;

    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;

    private static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);

    [GeneratedRegex(@"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex VidPidRegex();

    [GeneratedRegex(@"\((COM\d+)\)", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex ComPortRegex();

    public static FlipperStatus DetectFlipper()
    {
        var fidoDevices = ScanHidFidoDevices();
        foreach (var dev in fidoDevices)
        {
            if (dev.Mode == DeviceMode.U2fReady)
                return dev;
        }

        var usbDevices = ScanUsbFlipperDevices();
        foreach (var dev in usbDevices)
        {
            if (dev.Mode == DeviceMode.U2fReady)
                return dev;
        }
        foreach (var dev in usbDevices)
        {
            if (dev.Mode is DeviceMode.NormalUsb or DeviceMode.Dfu)
                return dev;
        }

        foreach (var dev in fidoDevices)
        {
            if (dev.Mode == DeviceMode.OtherFidoReady)
                return dev;
        }

        return FlipperStatus.Disconnected;
    }

    public static List<FlipperStatus> ScanHidFidoDevices()
    {
        var results = new List<FlipperStatus>();
        HidD_GetHidGuid(out var hidGuid);

        var devInfo = SetupDiGetClassDevs(ref hidGuid, null, IntPtr.Zero, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (devInfo == INVALID_HANDLE_VALUE || devInfo == IntPtr.Zero)
            return results;

        try
        {
            var interfaceData = new SP_DEVICE_INTERFACE_DATA
            {
                cbSize = Marshal.SizeOf<SP_DEVICE_INTERFACE_DATA>()
            };

            for (uint index = 0; SetupDiEnumDeviceInterfaces(devInfo, IntPtr.Zero, ref hidGuid, index, ref interfaceData); index++)
            {
                string? devicePath = GetDeviceInterfacePath(devInfo, ref interfaceData);
                if (string.IsNullOrEmpty(devicePath))
                    continue;

                // Open with 0 access first to query HID attributes & capabilities.
                // Note: On Windows 10/11 (1903+), non-elevated processes get ERROR_ACCESS_DENIED
                // even with access=0 on FIDO HID devices (UsagePage 0xF1D0). Fall back to VID/PID from devicePath!
                using var queryHandle = CreateFile(
                    devicePath,
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    0,
                    IntPtr.Zero);

                if (queryHandle.IsInvalid)
                {
                    if (TryCreateFlipperFromDevicePath(devicePath) is { } fallbackDev)
                        results.Add(fallbackDev);
                    continue;
                }

                var attrs = new HIDD_ATTRIBUTES { Size = Marshal.SizeOf<HIDD_ATTRIBUTES>() };
                if (!HidD_GetAttributes(queryHandle, ref attrs))
                {
                    if (TryCreateFlipperFromDevicePath(devicePath) is { } fallbackDev)
                        results.Add(fallbackDev);
                    continue;
                }

                ushort usagePage = 0;
                if (HidD_GetPreparsedData(queryHandle, out var preparsedData))
                {
                    try
                    {
                        if (HidP_GetCaps(preparsedData, out var caps) >= 0)
                            usagePage = caps.UsagePage;
                    }
                    finally
                    {
                        HidD_FreePreparsedData(preparsedData);
                    }
                }

                string mfr = GetHidString(queryHandle, HidD_GetManufacturerString);
                string prod = GetHidString(queryHandle, HidD_GetProductString);
                string serial = GetHidString(queryHandle, HidD_GetSerialNumberString);

                bool isFido = usagePage == AppConstants.FidoUsagePage;
                bool isFlipper = IsFlipperIdentity(attrs.VendorID, mfr, prod, serial)
                    || (attrs.VendorID == AppConstants.FlipperVid && attrs.ProductID == AppConstants.FlipperU2fPid);

                if (!isFido && !(attrs.VendorID == AppConstants.FlipperVid && attrs.ProductID == AppConstants.FlipperU2fPid))
                    continue;

                // Check whether current process can open for RW (elevated/SYSTEM required on Win10 1903+)
                bool accessible = CanOpenHidReadWrite(devicePath);

                results.Add(new FlipperStatus(
                    Mode: isFlipper ? DeviceMode.U2fReady : DeviceMode.OtherFidoReady,
                    VendorId: attrs.VendorID.ToString("x4"),
                    ProductId: attrs.ProductID.ToString("x4"),
                    Manufacturer: mfr,
                    Product: string.IsNullOrWhiteSpace(prod)
                        ? (isFlipper ? "Flipper Zero U2F" : "FIDO U2F Security Key")
                        : prod,
                    Serial: serial,
                    DevicePath: devicePath,
                    HidAccessible: accessible));
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(devInfo);
        }

        return results;
    }

    public static List<FlipperStatus> ScanUsbFlipperDevices()
    {
        var results = new List<FlipperStatus>();
        var emptyGuid = Guid.Empty;
        var devInfo = SetupDiGetClassDevs(ref emptyGuid, "USB", IntPtr.Zero, DIGCF_PRESENT | DIGCF_ALLCLASSES);
        if (devInfo == INVALID_HANDLE_VALUE || devInfo == IntPtr.Zero)
            return results;

        try
        {
            var devInfoData = new SP_DEVINFO_DATA
            {
                cbSize = Marshal.SizeOf<SP_DEVINFO_DATA>()
            };

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (uint index = 0; SetupDiEnumDeviceInfo(devInfo, index, ref devInfoData); index++)
            {
                string hwId = GetDeviceRegistryProperty(devInfo, ref devInfoData, SPDRP_HARDWAREID);
                if (string.IsNullOrEmpty(hwId))
                    continue;

                var match = VidPidRegex().Match(hwId);
                if (!match.Success)
                    continue;

                string vidHex = match.Groups[1].Value.ToLowerInvariant();
                string pidHex = match.Groups[2].Value.ToLowerInvariant();
                ushort vid = Convert.ToUInt16(vidHex, 16);
                ushort pid = Convert.ToUInt16(pidHex, 16);

                string mfr = GetDeviceRegistryProperty(devInfo, ref devInfoData, SPDRP_MFG);
                string busReported = GetBusReportedDeviceDesc(devInfo, ref devInfoData);
                string friendly = GetDeviceRegistryProperty(devInfo, ref devInfoData, SPDRP_FRIENDLYNAME);
                string desc = GetDeviceRegistryProperty(devInfo, ref devInfoData, SPDRP_DEVICEDESC);
                string product = !string.IsNullOrWhiteSpace(busReported)
                    ? busReported
                    : (!string.IsNullOrWhiteSpace(friendly) ? friendly : desc);

                string instanceId = GetDeviceInstanceId(devInfo, ref devInfoData);
                string serial = ExtractSerialFromInstanceId(instanceId);

                bool isFlipper = IsFlipperIdentity(vid, mfr, product, serial)
                    || IsFlipperIdentity(vid, mfr, friendly, serial)
                    || IsFlipperIdentity(vid, mfr, desc, serial)
                    || (vid == AppConstants.FlipperVid && pid is AppConstants.FlipperCdcPid or AppConstants.FlipperU2fPid or AppConstants.FlipperDfuPid
                        && (product.Contains("flipper", StringComparison.OrdinalIgnoreCase)
                            || busReported.Contains("flipper", StringComparison.OrdinalIgnoreCase)
                            || serial.StartsWith("flip_", StringComparison.OrdinalIgnoreCase)
                            || pid is AppConstants.FlipperU2fPid or AppConstants.FlipperDfuPid));

                if (!isFlipper)
                    continue;

                string dedupeKey = $"{vidHex}:{pidHex}:{serial}";
                if (!seen.Add(dedupeKey))
                    continue;

                var mode = pid switch
                {
                    AppConstants.FlipperU2fPid => DeviceMode.U2fReady,
                    AppConstants.FlipperDfuPid => DeviceMode.Dfu,
                    _ => DeviceMode.NormalUsb
                };

                // Clean up generic Windows driver descriptions ("USB Input Device", "USB Serial Device", etc.)
                string cleanProduct = product;
                if (string.IsNullOrWhiteSpace(cleanProduct)
                    || cleanProduct.StartsWith("USB Serial Device", StringComparison.OrdinalIgnoreCase)
                    || cleanProduct.StartsWith("USB Composite Device", StringComparison.OrdinalIgnoreCase)
                    || cleanProduct.StartsWith("USB Input Device", StringComparison.OrdinalIgnoreCase)
                    || cleanProduct.StartsWith("HID-compliant", StringComparison.OrdinalIgnoreCase))
                {
                    cleanProduct = "";
                }

                results.Add(new FlipperStatus(
                    Mode: mode,
                    VendorId: vidHex,
                    ProductId: pidHex,
                    Manufacturer: mfr,
                    Product: cleanProduct,
                    Serial: serial));
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(devInfo);
        }

        return results;
    }

    public static bool CanOpenHidReadWrite(string devicePath)
    {
        if (string.IsNullOrWhiteSpace(devicePath))
            return false;

        using var handle = CreateFile(
            devicePath,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            IntPtr.Zero,
            OPEN_EXISTING,
            0,
            IntPtr.Zero);

        return !handle.IsInvalid;
    }

    /// <summary>
    /// Attempts to open the Flipper Zero U2F app over its USB CDC serial CLI ("loader open U2F").
    /// </summary>
    public static bool TryOpenU2fViaSerialCli(out string message)
    {
        string? comPort = FindFlipperCdcComPort();
        if (string.IsNullOrEmpty(comPort))
        {
            message = "Flipper Zero serial COM port was not found. Open Apps → USB → U2F manually on your Flipper.";
            return false;
        }

        string portPath = $@"\\.\{comPort}";
        using var handle = CreateFile(
            portPath,
            GENERIC_READ | GENERIC_WRITE,
            0,
            IntPtr.Zero,
            OPEN_EXISTING,
            0,
            IntPtr.Zero);

        if (handle.IsInvalid)
        {
            int err = Marshal.GetLastWin32Error();
            message = $"Could not open {comPort} (Win32 error {err}; close qFlipper/serial monitors or open Apps → USB → U2F manually).";
            return false;
        }

        byte[] cmd = Encoding.ASCII.GetBytes("\r\nloader open U2F\r\n");
        if (!WriteFile(handle, cmd, (uint)cmd.Length, out uint written, IntPtr.Zero) || written == 0)
        {
            message = $"Failed sending CLI command to {comPort}. Open Apps → USB → U2F manually.";
            return false;
        }

        message = $"Sent 'loader open U2F' to {comPort}. Waiting for Flipper Zero to enter U2F mode...";
        return true;
    }

    private static string? FindFlipperCdcComPort()
    {
        var emptyGuid = Guid.Empty;
        var devInfo = SetupDiGetClassDevs(ref emptyGuid, "USB", IntPtr.Zero, DIGCF_PRESENT | DIGCF_ALLCLASSES);
        if (devInfo == INVALID_HANDLE_VALUE || devInfo == IntPtr.Zero)
            return null;

        try
        {
            var devInfoData = new SP_DEVINFO_DATA { cbSize = Marshal.SizeOf<SP_DEVINFO_DATA>() };
            for (uint index = 0; SetupDiEnumDeviceInfo(devInfo, index, ref devInfoData); index++)
            {
                string hwId = GetDeviceRegistryProperty(devInfo, ref devInfoData, SPDRP_HARDWAREID);
                if (string.IsNullOrEmpty(hwId)) continue;
                var match = VidPidRegex().Match(hwId);
                if (!match.Success) continue;

                ushort vid = Convert.ToUInt16(match.Groups[1].Value, 16);
                ushort pid = Convert.ToUInt16(match.Groups[2].Value, 16);
                if (vid != AppConstants.FlipperVid || pid != AppConstants.FlipperCdcPid) continue;

                string friendly = GetDeviceRegistryProperty(devInfo, ref devInfoData, SPDRP_FRIENDLYNAME);
                var comMatch = ComPortRegex().Match(friendly);
                if (comMatch.Success)
                    return comMatch.Groups[1].Value.ToUpperInvariant();
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(devInfo);
        }

        return null;
    }

    private static FlipperStatus? TryCreateFlipperFromDevicePath(string devicePath)
    {
        var pathMatch = VidPidRegex().Match(devicePath);
        if (!pathMatch.Success)
            return null;

        ushort pVid = Convert.ToUInt16(pathMatch.Groups[1].Value, 16);
        ushort pPid = Convert.ToUInt16(pathMatch.Groups[2].Value, 16);
        if (pVid != AppConstants.FlipperVid || pPid != AppConstants.FlipperU2fPid)
            return null;

        return new FlipperStatus(
            Mode: DeviceMode.U2fReady,
            VendorId: pathMatch.Groups[1].Value.ToLowerInvariant(),
            ProductId: pathMatch.Groups[2].Value.ToLowerInvariant(),
            Manufacturer: "Flipper Devices Inc.",
            Product: "Flipper Zero",
            Serial: "",
            DevicePath: devicePath,
            HidAccessible: false);
    }

    internal static bool IsFlipperIdentity(ushort vid, string manufacturer, string product, string serial)
    {
        if (manufacturer.Contains("flipper", StringComparison.OrdinalIgnoreCase))
            return true;
        if (product.Contains("flipper", StringComparison.OrdinalIgnoreCase))
            return true;
        if (serial.StartsWith("flip_", StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    internal static string ExtractSerialFromInstanceId(string instanceId)
    {
        // Typical USB instance ID: USB\VID_0483&PID_5740\FLIP_OFINILET
        if (string.IsNullOrWhiteSpace(instanceId))
            return string.Empty;

        int lastSlash = instanceId.LastIndexOf('\\');
        if (lastSlash < 0 || lastSlash + 1 >= instanceId.Length)
            return string.Empty;

        string tail = instanceId[(lastSlash + 1)..];
        // Ignore auto-generated Windows hub instance IDs containing '&'
        return tail.Contains('&') ? string.Empty : tail;
    }

    private delegate bool HidStringDelegate(SafeFileHandle handle, StringBuilder buffer, int bufferLength);

    private static string GetHidString(SafeFileHandle handle, HidStringDelegate getter)
    {
        var sb = new StringBuilder(256);
        try
        {
            return getter(handle, sb, sb.Capacity * 2) ? sb.ToString().Trim() : string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string? GetDeviceInterfacePath(IntPtr devInfo, ref SP_DEVICE_INTERFACE_DATA interfaceData)
    {
        SetupDiGetDeviceInterfaceDetail(devInfo, ref interfaceData, IntPtr.Zero, 0, out int requiredSize, IntPtr.Zero);
        if (requiredSize <= 0)
            return null;

        IntPtr detailBuffer = Marshal.AllocHGlobal(requiredSize);
        try
        {
            // On x64 Windows, cbSize of SP_DEVICE_INTERFACE_DETAIL_DATA_W is 8; on x86 it is 6.
            Marshal.WriteInt32(detailBuffer, IntPtr.Size == 8 ? 8 : 6);
            if (!SetupDiGetDeviceInterfaceDetail(devInfo, ref interfaceData, detailBuffer, requiredSize, out _, IntPtr.Zero))
                return null;

            return Marshal.PtrToStringUni(IntPtr.Add(detailBuffer, 4));
        }
        finally
        {
            Marshal.FreeHGlobal(detailBuffer);
        }
    }

    private static string GetDeviceRegistryProperty(IntPtr devInfo, ref SP_DEVINFO_DATA devInfoData, uint property)
    {
        byte[] buffer = new byte[1024];
        if (!SetupDiGetDeviceRegistryProperty(devInfo, ref devInfoData, property, out _, buffer, (uint)buffer.Length, out uint required))
            return string.Empty;

        int byteCount = (int)Math.Min(required, buffer.Length);
        return Encoding.Unicode.GetString(buffer, 0, byteCount).TrimEnd('\0');
    }

    private static string GetBusReportedDeviceDesc(IntPtr devInfo, ref SP_DEVINFO_DATA devInfoData)
    {
        var key = DEVPKEY_Device_BusReportedDeviceDesc;
        byte[] buffer = new byte[1024];
        if (!SetupDiGetDeviceProperty(devInfo, ref devInfoData, ref key, out _, buffer, (uint)buffer.Length, out uint required, 0))
            return string.Empty;

        int byteCount = (int)Math.Min(required, buffer.Length);
        return Encoding.Unicode.GetString(buffer, 0, byteCount).TrimEnd('\0');
    }

    private static string GetDeviceInstanceId(IntPtr devInfo, ref SP_DEVINFO_DATA devInfoData)
    {
        var sb = new StringBuilder(512);
        return SetupDiGetDeviceInstanceId(devInfo, ref devInfoData, sb, sb.Capacity, out _)
            ? sb.ToString().Trim()
            : string.Empty;
    }

    #region Win32 P/Invoke

    [StructLayout(LayoutKind.Sequential)]
    private struct DEVPROPKEY
    {
        public Guid fmtid;
        public uint pid;
    }

    private static readonly DEVPROPKEY DEVPKEY_Device_BusReportedDeviceDesc = new()
    {
        fmtid = new Guid("540b947e-8b40-45bc-a8a2-6a0b894cbda2"),
        pid = 4
    };

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVICE_INTERFACE_DATA
    {
        public int cbSize;
        public Guid InterfaceClassGuid;
        public int Flags;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVINFO_DATA
    {
        public int cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HIDD_ATTRIBUTES
    {
        public int Size;
        public ushort VendorID;
        public ushort ProductID;
        public ushort VersionNumber;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HIDP_CAPS
    {
        public ushort Usage;
        public ushort UsagePage;
        public ushort InputReportByteLength;
        public ushort OutputReportByteLength;
        public ushort FeatureReportByteLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 17)]
        public ushort[] Reserved;
        public ushort NumberLinkCollectionNodes;
        public ushort NumberInputButtonCaps;
        public ushort NumberInputValueCaps;
        public ushort NumberInputDataIndices;
        public ushort NumberOutputButtonCaps;
        public ushort NumberOutputValueCaps;
        public ushort NumberOutputDataIndices;
        public ushort NumberFeatureButtonCaps;
        public ushort NumberFeatureValueCaps;
        public ushort NumberFeatureDataIndices;
    }

    [DllImport("hid.dll", SetLastError = true)]
    private static extern void HidD_GetHidGuid(out Guid hidGuid);

    [DllImport("hid.dll", SetLastError = true)]
    private static extern bool HidD_GetAttributes(SafeFileHandle hidDeviceObject, ref HIDD_ATTRIBUTES attributes);

    [DllImport("hid.dll", SetLastError = true)]
    private static extern bool HidD_GetPreparsedData(SafeFileHandle hidDeviceObject, out IntPtr preparsedData);

    [DllImport("hid.dll", SetLastError = true)]
    private static extern bool HidD_FreePreparsedData(IntPtr preparsedData);

    [DllImport("hid.dll", SetLastError = true)]
    private static extern int HidP_GetCaps(IntPtr preparsedData, out HIDP_CAPS capabilities);

    [DllImport("hid.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool HidD_GetManufacturerString(SafeFileHandle hidDeviceObject, StringBuilder buffer, int bufferLength);

    [DllImport("hid.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool HidD_GetProductString(SafeFileHandle hidDeviceObject, StringBuilder buffer, int bufferLength);

    [DllImport("hid.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool HidD_GetSerialNumberString(SafeFileHandle hidDeviceObject, StringBuilder buffer, int bufferLength);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SetupDiGetClassDevs(ref Guid classGuid, string? enumerator, IntPtr hwndParent, uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInterfaces(
        IntPtr deviceInfoSet,
        IntPtr deviceInfoData,
        ref Guid interfaceClassGuid,
        uint memberIndex,
        ref SP_DEVICE_INTERFACE_DATA deviceInterfaceData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetupDiGetDeviceInterfaceDetail(
        IntPtr deviceInfoSet,
        ref SP_DEVICE_INTERFACE_DATA deviceInterfaceData,
        IntPtr deviceInterfaceDetailData,
        int deviceInterfaceDetailDataSize,
        out int requiredSize,
        IntPtr deviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInfo(IntPtr deviceInfoSet, uint memberIndex, ref SP_DEVINFO_DATA deviceInfoData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetupDiGetDeviceRegistryProperty(
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData,
        uint property,
        out uint propertyRegDataType,
        byte[] propertyBuffer,
        uint propertyBufferSize,
        out uint requiredSize);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetupDiGetDeviceProperty(
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData,
        ref DEVPROPKEY propertyKey,
        out uint propertyType,
        byte[]? propertyBuffer,
        uint propertyBufferSize,
        out uint requiredSize,
        uint flags);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetupDiGetDeviceInstanceId(
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData,
        StringBuilder deviceInstanceId,
        int deviceInstanceIdSize,
        out int requiredSize);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(
        SafeFileHandle hFile,
        byte[] lpBuffer,
        uint nNumberOfBytesToWrite,
        out uint lpNumberOfBytesWritten,
        IntPtr lpOverlapped);

    #endregion
}
