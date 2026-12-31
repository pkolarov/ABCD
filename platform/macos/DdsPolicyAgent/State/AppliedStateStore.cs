// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using System.Text.Json.Serialization;

namespace DDS.PolicyAgent.MacOS.State;

public sealed class AppliedEntry
{
    [JsonPropertyName("version")]
    public string Version { get; set; } = string.Empty;

    [JsonPropertyName("content_hash")]
    public string ContentHash { get; set; } = string.Empty;

    [JsonPropertyName("applied_at")]
    public ulong AppliedAt { get; set; }

    /// <summary>One of <c>ok</c>, <c>failed</c>, <c>skipped</c>, <c>audit</c>.</summary>
    [JsonPropertyName("status")]
    public string Status { get; set; } = "ok";

    /// <summary>
    /// Why the last attempt failed or was skipped; null when there is
    /// nothing to explain. Read by <c>dds-status</c>.
    /// </summary>
    [JsonPropertyName("last_error")]
    public string? LastError { get; set; }
}

public sealed class AppliedState
{
    [JsonPropertyName("policies")]
    public Dictionary<string, AppliedEntry> Policies { get; set; } = new();

    [JsonPropertyName("software")]
    public Dictionary<string, AppliedEntry> Software { get; set; } = new();

    /// <summary>
    /// Items currently managed by DDS, keyed by enforcer category
    /// (e.g. "preferences", "accounts", "launchd", "profiles",
    /// "software"). Used for reconciliation: items in this set but
    /// absent from the current policy are cleaned up.
    /// </summary>
    [JsonPropertyName("managed_items")]
    public Dictionary<string, HashSet<string>> ManagedItems { get; set; } = new();
}

public interface IAppliedStateStore : IManagedInventory
{
    AppliedState Load();
    void Save(AppliedState state);
    bool HasChanged(string targetId, string contentHash);
    void RecordApplied(
        string targetId, string version, string contentHash, string status, bool isSoftware,
        string? lastError = null);

    /// <summary>
    /// Forget the documents that no longer apply to this device. When one
    /// of them comes back unchanged it must be applied again, because its
    /// settings were undone in the meantime.
    /// </summary>
    void ForgetMissing(IReadOnlySet<string> currentTargetIds, bool isSoftware);

    /// <summary>
    /// Get the set of items DDS currently manages for a given category.
    /// Returns an empty set if nothing is tracked yet.
    /// </summary>
    IReadOnlySet<string> GetManagedItems(string category);

    /// <summary>
    /// Replace the managed items for a category with a new set.
    /// </summary>
    void SetManagedItems(string category, IEnumerable<string> items);
}

public sealed class AppliedStateStore : IAppliedStateStore
{
    private const int MaxErrorLength = 500;

    private readonly string _path;
    private readonly string _backupPath;
    private readonly ILogger? _log;
    private readonly object _lock = new();
    private AppliedState _state;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
    };

    public AppliedStateStore(string stateDir, ILogger<AppliedStateStore>? log = null)
    {
        Directory.CreateDirectory(stateDir);
        _path = Path.Combine(stateDir, "applied-state.json");
        _backupPath = _path + ".bak";
        _log = log;
        _state = LoadFromDisk();
    }

    public AppliedState Load()
    {
        lock (_lock)
        {
            return _state;
        }
    }

    public void Save(AppliedState state)
    {
        lock (_lock)
        {
            _state = state;
            WriteToDisk(state);
        }
    }

    // B-3 (security review): a failed apply must not be cached as
    // "already done". `HasChanged` returns true (force re-apply) if the
    // last recorded status is anything other than a successful outcome,
    // even when the content hash matches.
    public bool HasChanged(string targetId, string contentHash)
    {
        lock (_lock)
        {
            if (_state.Policies.TryGetValue(targetId, out var p)
                && p.ContentHash == contentHash
                && IsSuccessfulStatus(p.Status))
                return false;
            if (_state.Software.TryGetValue(targetId, out var s)
                && s.ContentHash == contentHash
                && IsSuccessfulStatus(s.Status))
                return false;
            return true;
        }
    }

    // "skipped" means the document had nothing applicable on this
    // platform (e.g. a Windows-only directive bundle). Re-applying an
    // unchanged document will produce the same skip, so treat skipped
    // as a terminal non-retry state alongside "ok". The same holds for
    // "audit": switching to enforce changes the document, hence the hash.
    private static bool IsSuccessfulStatus(string status)
        => status is "ok" or "skipped" or "audit";

    public void RecordApplied(
        string targetId, string version, string contentHash, string status, bool isSoftware,
        string? lastError = null)
    {
        lock (_lock)
        {
            var entry = new AppliedEntry
            {
                Version = version,
                ContentHash = contentHash,
                AppliedAt = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                Status = status,
                LastError = OneLine(lastError),
            };
            if (isSoftware)
                _state.Software[targetId] = entry;
            else
                _state.Policies[targetId] = entry;
            WriteToDisk(_state);
        }
    }

    public void ForgetMissing(IReadOnlySet<string> currentTargetIds, bool isSoftware)
    {
        lock (_lock)
        {
            var entries = isSoftware ? _state.Software : _state.Policies;
            var gone = entries.Keys.Where(id => !currentTargetIds.Contains(id)).ToList();
            if (gone.Count == 0)
                return;
            foreach (var id in gone)
                entries.Remove(id);
            WriteToDisk(_state);
        }
    }

    public IReadOnlySet<string> GetManagedItems(string category)
    {
        lock (_lock)
        {
            // A copy: callers compare against it while items are added
            // and removed.
            return _state.ManagedItems.TryGetValue(category, out var items)
                ? new HashSet<string>(items, ManagedCategory.ComparerFor(category))
                : new HashSet<string>(ManagedCategory.ComparerFor(category));
        }
    }

    public void SetManagedItems(string category, IEnumerable<string> items)
    {
        lock (_lock)
        {
            var updated = new HashSet<string>(items);
            if (_state.ManagedItems.TryGetValue(category, out var current)
                && current.SetEquals(updated))
                return;
            _state.ManagedItems[category] = updated;
            WriteToDisk(_state);
        }
    }

    public bool IsManaged(string category, string key)
        => GetManagedItems(category).Contains(key);

    public void AddManagedItem(string category, string key)
    {
        lock (_lock)
        {
            if (IsManaged(category, key))
                return;
            if (!_state.ManagedItems.TryGetValue(category, out var items))
                _state.ManagedItems[category] = items = [];
            items.Add(key);
            WriteToDisk(_state);
        }
    }

    public void RemoveManagedItem(string category, string key)
    {
        lock (_lock)
        {
            if (!_state.ManagedItems.TryGetValue(category, out var items))
                return;
            var comparer = ManagedCategory.ComparerFor(category);
            if (items.RemoveWhere(item => comparer.Equals(item, key)) > 0)
                WriteToDisk(_state);
        }
    }

    // The error is shown as one line in a status table.
    private static string? OneLine(string? error)
    {
        if (string.IsNullOrWhiteSpace(error))
            return null;
        var line = string.Join(' ', error.Split(
            (char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        return line.Length <= MaxErrorLength ? line : line[..MaxErrorLength] + "...";
    }

    private AppliedState LoadFromDisk()
    {
        if (!File.Exists(_path))
            return new AppliedState();

        if (TryRead(_path) is { } state)
            return state;

        // The inventory says which accounts and settings DDS has to clean
        // up later. Starting empty without a word would lose that, so keep
        // the damaged file, use the previous copy and tell the admin.
        var damagedPath = SetAsideDamagedFile();
        if (TryRead(_backupPath) is { } backup)
        {
            _log?.LogError(
                "The policy agent's state file was damaged and has been set aside as {Damaged}. "
                + "The previous copy {Backup} is used instead. No action is needed.",
                damagedPath, _backupPath);
            try { WriteToDisk(backup, keepBackup: false); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Not fatal: the next recorded change writes it again.
                _log?.LogWarning("Could not write {Path}: {Reason}", _path, e.Message);
            }
            return backup;
        }

        _log?.LogError(
            "The policy agent's state file was damaged and has been set aside as {Damaged}. "
            + "All current policies will be applied again. DDS no longer knows which accounts and "
            + "settings it made on this machine, so it will not remove them when a policy is "
            + "withdrawn; check them by hand.",
            damagedPath);
        return new AppliedState();
    }

    private static AppliedState? TryRead(string path)
    {
        try
        {
            if (!File.Exists(path))
                return null;
            var state = JsonSerializer.Deserialize<AppliedState>(File.ReadAllText(path));
            if (state is null)
                return null;
            state.Policies ??= new();
            state.Software ??= new();
            state.ManagedItems ??= new();
            return state;
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private string SetAsideDamagedFile()
    {
        var damagedPath = $"{_path}.damaged-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}";
        try
        {
            File.Move(_path, damagedPath, overwrite: true);
            return damagedPath;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            _log?.LogWarning("Could not rename {Path}: {Reason}", _path, e.Message);
            return _path;
        }
    }

    private void WriteToDisk(AppliedState state, bool keepBackup = true)
    {
        var json = JsonSerializer.Serialize(state, JsonOpts);
        var tmp = _path + ".tmp";
        using (var stream = new FileStream(tmp, FileMode.Create, FileAccess.Write))
        {
            stream.Write(System.Text.Encoding.UTF8.GetBytes(json));
            // Reach the disk before the rename, otherwise a power cut can
            // leave an empty file under the final name.
            stream.Flush(flushToDisk: true);
        }
        // Copy, not move: the state file itself must never be missing.
        if (keepBackup && File.Exists(_path))
            File.Copy(_path, _backupPath, overwrite: true);
        File.Move(tmp, _path, overwrite: true);
    }
}
