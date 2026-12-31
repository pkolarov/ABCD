// SPDX-License-Identifier: MIT OR Apache-2.0

namespace DDS.PolicyAgent.Enforcers;

/// <summary>
/// In-memory implementation of <see cref="IRegistryOperations"/>
/// for testing and non-Windows dev hosts. Stores values in a
/// dictionary keyed by hive, subkey and value name.
///
/// Thread-safe: all mutations go through a lock. Not persistent
/// across process restarts (by design — it's a test double).
/// </summary>
public sealed class InMemoryRegistryOperations : IRegistryOperations
{
    private readonly Dictionary<string, object> _store = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _keys = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();

    public object? GetValue(string hive, string subKey, string? valueName)
    {
        lock (_lock)
        {
            var path = MakePath(hive, subKey, valueName);
            return _store.TryGetValue(path, out var v) ? v : null;
        }
    }

    public void SetValue(string hive, string subKey, string? valueName, object value, RegValueKind kind)
    {
        lock (_lock)
        {
            _keys.Add(MakeKeyPath(hive, subKey));
            _store[MakePath(hive, subKey, valueName)] = value;
        }
    }

    public void DeleteValue(string hive, string subKey, string valueName)
    {
        lock (_lock)
        {
            _store.Remove(MakePath(hive, subKey, valueName));
        }
    }

    public void DeleteKey(string hive, string subKey)
    {
        lock (_lock)
        {
            // As the real registry: a key with subkeys is not deleted.
            if (GetSubKeyNames(hive, subKey).Count > 0)
                return;
            var keyPath = MakeKeyPath(hive, subKey);
            _keys.Remove(keyPath);
            // Remove all values under this key
            foreach (var name in GetValueNames(hive, subKey))
                _store.Remove(MakePath(hive, subKey, name));
        }
    }

    public bool KeyExists(string hive, string subKey)
    {
        lock (_lock)
        {
            return _keys.Contains(MakeKeyPath(hive, subKey));
        }
    }

    public IReadOnlyList<string> GetValueNames(string hive, string subKey)
    {
        lock (_lock)
        {
            var prefix = MakeKeyPath(hive, subKey) + Separator;
            return _store.Keys
                .Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .Select(k => k[prefix.Length..])
                .ToList();
        }
    }

    public IReadOnlyList<string> GetSubKeyNames(string hive, string subKey)
    {
        lock (_lock)
        {
            var keyPath = MakeKeyPath(hive, subKey);
            var prefix = keyPath + @"\";
            return _keys
                .Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                    && !k[prefix.Length..].Contains('\\'))
                .Select(k => k[prefix.Length..])
                .ToList();
        }
    }

    // --- test helpers ---

    /// <summary>Read back a value for test assertions.</summary>
    public object? Peek(string hive, string subKey, string? valueName)
        => GetValue(hive, subKey, valueName);

    /// <summary>How many values are stored.</summary>
    public int Count { get { lock (_lock) { return _store.Count; } } }

    private static string MakeKeyPath(string hive, string subKey)
        => $@"{hive}\{subKey}";

    // Not a backslash: a value name may contain one, a key name may not.
    private const char Separator = '\0';

    private static string MakePath(string hive, string subKey, string? valueName)
        => $"{MakeKeyPath(hive, subKey)}{Separator}{(string.IsNullOrEmpty(valueName) ? "(Default)" : valueName)}";
}
