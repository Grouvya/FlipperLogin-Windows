namespace FlipperLogin.Core.Models;

public enum DeviceMode
{
    Disconnected,
    NormalUsb,
    U2fReady,
    OtherFidoReady,
    Dfu
}

public sealed record FlipperStatus(
    DeviceMode Mode,
    string VendorId = "",
    string ProductId = "",
    string Manufacturer = "",
    string Product = "",
    string Serial = "",
    string DevicePath = "",
    bool HidAccessible = false)
{
    public static FlipperStatus Disconnected { get; } = new(DeviceMode.Disconnected);

    public string DisplayName
    {
        get
        {
            string prod = Product.Trim();
            if (!string.IsNullOrWhiteSpace(prod) &&
                !(Mode == DeviceMode.U2fReady && prod.Equals("U2F Token", StringComparison.OrdinalIgnoreCase)))
            {
                return prod;
            }

            if (!string.IsNullOrWhiteSpace(Serial))
            {
                var clean = Serial.StartsWith("flip_", StringComparison.OrdinalIgnoreCase)
                    ? Serial[5..]
                    : Serial;
                return string.IsNullOrWhiteSpace(clean) ? "Flipper Zero" : $"Flipper {clean}";
            }

            return Mode == DeviceMode.OtherFidoReady ? "FIDO U2F Security Key" : "Flipper Zero";
        }
    }

    public bool IsU2fReady => Mode is DeviceMode.U2fReady or DeviceMode.OtherFidoReady;

    public bool IsFlipperConnected => Mode is DeviceMode.U2fReady or DeviceMode.NormalUsb or DeviceMode.Dfu;
}
