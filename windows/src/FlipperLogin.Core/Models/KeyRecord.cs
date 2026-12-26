using System.Text.Json.Serialization;

namespace FlipperLogin.Core.Models;

public sealed record KeyRecord
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = string.Empty;

    [JsonPropertyName("username")]
    public string Username { get; init; } = string.Empty;

    [JsonPropertyName("label")]
    public string Label { get; init; } = "Flipper Zero";

    [JsonPropertyName("key_handle")]
    public string KeyHandleBase64 { get; init; } = string.Empty;

    [JsonPropertyName("public_key")]
    public string PublicKeyBase64 { get; init; } = string.Empty;

    [JsonPropertyName("counter")]
    public uint Counter { get; init; }

    [JsonPropertyName("added_at")]
    public string AddedAt { get; init; } = string.Empty;

    [JsonPropertyName("last_used_at")]
    public string LastUsedAt { get; init; } = string.Empty;
}

public sealed class KeysStoreFile
{
    [JsonPropertyName("app_id")]
    public string AppId { get; set; } = AppConstants.U2fAppId;

    [JsonPropertyName("keys")]
    public List<KeyRecord> Keys { get; set; } = new();
}
