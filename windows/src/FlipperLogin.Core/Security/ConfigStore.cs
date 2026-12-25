using System.Text.Json;
using FlipperLogin.Core.Models;

namespace FlipperLogin.Core.Security;

/// <summary>
/// Atomic JSON configuration and key store for Flipper Login on Windows.
/// </summary>
public static class ConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private static string ReadAllTextShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var sr = new StreamReader(fs);
        return sr.ReadToEnd();
    }

    public static KeysStoreFile LoadKeysStore(string? path = null)
    {
        string target = path ?? AppConstants.KeysFilePath;
        if (!File.Exists(target))
            return new KeysStoreFile();

        try
        {
            string json = ReadAllTextShared(target);
            return JsonSerializer.Deserialize<KeysStoreFile>(json, JsonOptions) ?? new KeysStoreFile();
        }
        catch
        {
            return new KeysStoreFile();
        }
    }

    public static List<KeyRecord> LoadUserKeys(string username, string? path = null)
    {
        var store = LoadKeysStore(path);
        return store.Keys
            .Where(k => string.Equals(k.Username, username, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    public static void SaveKeysStore(KeysStoreFile store, string? path = null)
    {
        string target = path ?? AppConstants.KeysFilePath;
        WriteAtomicJson(target, store);
    }

    public static KeyRecord AddKey(string username, string label, byte[] keyHandle, byte[] publicKey, string keyId, string? path = null)
    {
        var store = LoadKeysStore(path);
        string khB64 = Convert.ToBase64String(keyHandle);
        string pkB64 = Convert.ToBase64String(publicKey);

        // Avoid duplicate key handle for the same user
        store.Keys.RemoveAll(k =>
            string.Equals(k.Username, username, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(k.KeyHandleBase64, khB64, StringComparison.Ordinal));

        var record = new KeyRecord
        {
            Id = keyId,
            Username = username,
            Label = string.IsNullOrWhiteSpace(label) ? "Flipper Zero" : label.Trim(),
            KeyHandleBase64 = khB64,
            PublicKeyBase64 = pkB64,
            Counter = 0,
            AddedAt = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm 'UTC'")
        };

        store.Keys.Add(record);
        SaveKeysStore(store, path);
        return record;
    }

    public static bool RemoveKey(string username, string keyId, string? path = null)
    {
        var store = LoadKeysStore(path);
        int removed = store.Keys.RemoveAll(k =>
            string.Equals(k.Username, username, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(k.Id, keyId, StringComparison.OrdinalIgnoreCase));

        if (removed > 0)
            SaveKeysStore(store, path);

        return removed > 0;
    }

    public static void UpdateKeyCounter(string username, string keyId, uint newCounter, string? path = null)
    {
        var store = LoadKeysStore(path);
        bool changed = false;
        for (int i = 0; i < store.Keys.Count; i++)
        {
            var k = store.Keys[i];
            if (string.Equals(k.Username, username, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(k.Id, keyId, StringComparison.OrdinalIgnoreCase) &&
                newCounter > k.Counter)
            {
                store.Keys[i] = k with { Counter = newCounter };
                changed = true;
            }
        }
        if (changed)
            SaveKeysStore(store, path);
    }

    public static SystemAuthConfig LoadSystemConfig(string? path = null)
    {
        string target = path ?? AppConstants.SystemConfigPath;
        if (!File.Exists(target))
            return new SystemAuthConfig();

        try
        {
            string json = ReadAllTextShared(target);
            return JsonSerializer.Deserialize<SystemAuthConfig>(json, JsonOptions) ?? new SystemAuthConfig();
        }
        catch
        {
            return new SystemAuthConfig();
        }
    }

    public static void SaveSystemConfig(SystemAuthConfig config, string? path = null)
    {
        string target = path ?? AppConstants.SystemConfigPath;
        WriteAtomicJson(target, config);
    }

    public static UserSettings LoadUserSettings(string? path = null)
    {
        string target = path ?? AppConstants.UserSettingsPath;
        if (!File.Exists(target))
            return new UserSettings();

        try
        {
            string json = ReadAllTextShared(target);
            var parsed = JsonSerializer.Deserialize<UserSettings>(json, JsonOptions);
            return parsed?.Normalized() ?? new UserSettings();
        }
        catch
        {
            return new UserSettings();
        }
    }

    public static UserSettings SaveUserSettings(UserSettings settings, string? path = null)
    {
        var norm = settings.Normalized();
        string target = path ?? AppConstants.UserSettingsPath;
        WriteAtomicJson(target, norm);
        return norm;
    }

    private static void WriteAtomicJson<T>(string path, T value)
    {
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        string json = JsonSerializer.Serialize(value, JsonOptions) + Environment.NewLine;
        string tmp = path + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        try
        {
            File.WriteAllText(tmp, json);
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch { /* ignore */ }
            }
        }
    }
}
