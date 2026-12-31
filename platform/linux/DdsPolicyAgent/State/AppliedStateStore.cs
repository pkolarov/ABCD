// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DDS.PolicyAgent.Linux.Enforcers;
using Microsoft.Extensions.Logging.Abstractions;

namespace DDS.PolicyAgent.Linux.State;

public sealed class AppliedEntry
{
    [JsonPropertyName("version")]
    public string Version { get; set; } = string.Empty;

    [JsonPropertyName("content_hash")]
    public string ContentHash { get; set; } = string.Empty;

    [JsonPropertyName("applied_at")]
    public ulong AppliedAt { get; set; }

    /// ok | failed | skipped | audit. "audit" means the policy was only logged.
    [JsonPropertyName("status")]
    public string Status { get; set; } = "ok";

    /// Why the policy failed or was skipped, in plain words. Shown by dds-status.
    [JsonPropertyName("last_error")]
    public string? LastError { get; set; }

    /// Restart directives already carried out for this content hash (see RestartMemory).
    [JsonPropertyName("completed_restarts")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? CompletedRestarts { get; set; }

    /// Tags of the directives that failed in the last attempt.
    [JsonPropertyName("failed_directives")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? FailedDirectives { get; set; }

    /// Settings of this policy that are not used, each with the policy that sets them
    /// instead. When that changes, the policy is applied again.
    [JsonPropertyName("overruled_by")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, string>? OverruledBy { get; set; }

    /// Written by an agent version that recorded failed commands as "ok": apply it once
    /// more. See <see cref="AppliedState.CurrentFormat"/>.
    [JsonPropertyName("recheck")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool Recheck { get; set; }
}

public sealed class AppliedState
{
    /// 1 (absent): agent up to 1.8.4. It recorded a policy as "ok" even when its commands
    /// had failed, wrote an sshd file sshd rejects, and locked only the password of
    /// disabled accounts. Every policy is applied once more after the upgrade so those
    /// problems are repaired or at least reported.
    public const int CurrentFormat = 2;

    [JsonPropertyName("format")]
    public int Format { get; set; } = 1;

    [JsonPropertyName("policies")]
    public Dictionary<string, AppliedEntry> Policies { get; set; } = new();

    /// Policies an agent up to 1.8.4 applied, each with its version. That agent said "ok"
    /// also for SSH settings sshd never accepted and for package versions dnf never
    /// installed. The upgrade alone must not switch those on, because that could lock
    /// people out: they wait until the policy is published again.
    [JsonPropertyName("policies_from_184")]
    public Dictionary<string, string> PoliciesFrom184 { get; set; } = new();

    /// This agent wrote the SSH settings file itself, so what is in it is in use.
    [JsonPropertyName("ssh_settings_written")]
    public bool SshSettingsWritten { get; set; }

    /// Software assignments, by package id. Linux only records them as skipped.
    [JsonPropertyName("software")]
    public Dictionary<string, AppliedEntry> Software { get; set; } = new();

    /// Usernames that were created by the DDS agent. Delete is only allowed for these
    /// and for <see cref="DisabledUsernames"/>.
    [JsonPropertyName("managed_usernames")]
    public HashSet<string> ManagedUsernames { get; set; } = new(StringComparer.Ordinal);

    /// Usernames that were created by the DDS agent and that it disabled itself when no
    /// policy asked for them any more. A later Create enables them again.
    [JsonPropertyName("disabled_usernames")]
    public HashSet<string> DisabledUsernames { get; set; } = new(StringComparer.Ordinal);

    /// Absolute file paths that were written by the DDS agent.
    [JsonPropertyName("managed_paths")]
    public HashSet<string> ManagedPaths { get; set; } = new(StringComparer.Ordinal);

    /// Package names that were installed by the DDS agent.
    [JsonPropertyName("managed_packages")]
    public HashSet<string> ManagedPackages { get; set; } = new(StringComparer.Ordinal);

    /// Sudoers drop-in filenames (stems under /etc/sudoers.d/) written by the DDS agent.
    [JsonPropertyName("managed_sudoers_filenames")]
    public HashSet<string> ManagedSudoersFilenames { get; set; } = new(StringComparer.Ordinal);

    /// Systemd drop-in keys ("unit/stem") written by the DDS agent via ConfigureDropin.
    [JsonPropertyName("managed_systemd_dropins")]
    public HashSet<string> ManagedSystemdDropins { get; set; } = new(StringComparer.Ordinal);

    /// Group memberships ("username:group") added by the DDS agent via usermod -aG.
    /// Memberships that were already there are not listed.
    [JsonPropertyName("managed_groups")]
    public HashSet<string> ManagedGroups { get; set; } = new(StringComparer.Ordinal);
}

public interface IAppliedStateStore
{
    AppliedState Load();

    /// True when the policy must be applied (again): new or changed content, the last
    /// attempt failed, or it was only logged in audit mode and is now enforced (or the
    /// other way round).
    bool HasChanged(string targetId, string contentHash, bool auditMode = false);
    void RecordApplied(
        string targetId, string version, string contentHash, string status,
        string? lastError = null,
        IReadOnlyCollection<string>? completedRestarts = null,
        IReadOnlyCollection<string>? failedDirectives = null,
        Dictionary<string, string>? overruledBy = null);
    bool HasSoftwareChanged(string packageId, string contentHash);
    void RecordSoftware(
        string packageId, string version, string contentHash, string status, string? lastError);

    /// Forgets policies that no longer apply to this device, so they are applied from
    /// scratch when they come back and are not shown as active until then.
    void KeepOnlyPolicies(IReadOnlySet<string> policyIds);
    void KeepOnlySoftware(IReadOnlySet<string> packageIds);
    void RemovePolicy(string policyId);

    /// See <see cref="AppliedState.PoliciesFrom184"/>. False, for good, once the policy has
    /// another version than the one that agent applied.
    bool IsFrom184(string policyId, string version);
    void RecordSshSettingsWritten();

    void RecordManagedUsername(string username);

    /// The account was disabled by the reconciliation pass: it leaves the managed set but
    /// is remembered, see <see cref="AppliedState.DisabledUsernames"/>.
    void RecordDisabledUsername(string username);
    void RecordManagedPath(string path);
    void RecordManagedPackage(string packageName);
    void RecordManagedSudoersFilename(string filename);
    void RecordManagedSystemdDropin(string dropinKey);
    void RemoveManagedUsername(string username);
    void RemoveManagedPath(string path);
    void RemoveManagedPackage(string packageName);
    void RemoveManagedSudoersFilename(string filename);
    void RemoveManagedSystemdDropin(string dropinKey);
    void RecordManagedGroup(string groupKey);
    void RemoveManagedGroup(string groupKey);
}

public sealed class AppliedStateStore : IAppliedStateStore
{
    private readonly string _path;
    private readonly string _backupPath;
    private readonly ILogger _log;
    private readonly object _lock = new();
    private readonly AppliedState _state;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
    };

    public AppliedStateStore(string stateDir, ILogger? log = null)
    {
        _log = log ?? NullLogger.Instance;
        Directory.CreateDirectory(stateDir);
        _path = Path.Combine(stateDir, "applied-state.json");
        _backupPath = _path + ".bak";
        _state = Upgrade(LoadFromDisk());
    }

    public AppliedState Load()
    {
        lock (_lock)
        {
            return _state;
        }
    }

    public bool HasChanged(string targetId, string contentHash, bool auditMode = false)
    {
        lock (_lock)
        {
            return !_state.Policies.TryGetValue(targetId, out var p)
                || p.Recheck
                || p.ContentHash != contentHash
                || !IsTerminalStatus(p.Status)
                || (p.Status != "skipped" && (p.Status == "audit") != auditMode);
        }
    }

    public void RecordApplied(
        string targetId, string version, string contentHash, string status,
        string? lastError = null,
        IReadOnlyCollection<string>? completedRestarts = null,
        IReadOnlyCollection<string>? failedDirectives = null,
        Dictionary<string, string>? overruledBy = null)
        => Mutate(s =>
        {
            s.Policies[targetId] = new AppliedEntry
            {
                Version           = version,
                ContentHash       = contentHash,
                AppliedAt         = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                Status            = status,
                LastError         = lastError,
                CompletedRestarts = completedRestarts is { Count: > 0 } ? completedRestarts.ToList() : null,
                FailedDirectives  = failedDirectives is { Count: > 0 } ? failedDirectives.ToList() : null,
                OverruledBy       = overruledBy,
            };
            return true;
        });

    public bool HasSoftwareChanged(string packageId, string contentHash)
    {
        lock (_lock)
        {
            return !_state.Software.TryGetValue(packageId, out var p) || p.ContentHash != contentHash;
        }
    }

    public void RecordSoftware(
        string packageId, string version, string contentHash, string status, string? lastError)
        => Mutate(s =>
        {
            s.Software[packageId] = new AppliedEntry
            {
                Version     = version,
                ContentHash = contentHash,
                AppliedAt   = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                Status      = status,
                LastError   = lastError,
            };
            return true;
        });

    public void KeepOnlyPolicies(IReadOnlySet<string> policyIds)
        => Mutate(s => RemoveOthers(s.Policies, policyIds));

    public void KeepOnlySoftware(IReadOnlySet<string> packageIds)
        => Mutate(s => RemoveOthers(s.Software, packageIds));

    public void RemovePolicy(string policyId)
        => Mutate(s => s.Policies.Remove(policyId));

    public bool IsFrom184(string policyId, string version)
    {
        lock (_lock)
        {
            if (!_state.PoliciesFrom184.TryGetValue(policyId, out var applied)) return false;
            if (applied == version) return true;
            Mutate(s => s.PoliciesFrom184.Remove(policyId));
            return false;
        }
    }

    public void RecordSshSettingsWritten()
        => Mutate(s => !s.SshSettingsWritten && (s.SshSettingsWritten = true));

    private static bool RemoveOthers(Dictionary<string, AppliedEntry> entries, IReadOnlySet<string> keep)
    {
        var gone = entries.Keys.Where(k => !keep.Contains(k)).ToList();
        foreach (var k in gone) entries.Remove(k);
        return gone.Count > 0;
    }

    public void RecordManagedUsername(string username)
        => Mutate(s => s.ManagedUsernames.Add(username) | s.DisabledUsernames.Remove(username));

    public void RecordDisabledUsername(string username)
        => Mutate(s => s.ManagedUsernames.Remove(username) | s.DisabledUsernames.Add(username));

    /// The account is gone: DDS has nothing left to manage or to remember.
    public void RemoveManagedUsername(string username)
        => Mutate(s => s.ManagedUsernames.Remove(username) | s.DisabledUsernames.Remove(username));

    public void RecordManagedPath(string path)
        => Mutate(s => s.ManagedPaths.Add(path));

    public void RemoveManagedPath(string path)
        => Mutate(s => s.ManagedPaths.Remove(path));

    public void RecordManagedPackage(string packageName)
        => Mutate(s => s.ManagedPackages.Add(packageName));

    public void RemoveManagedPackage(string packageName)
        => Mutate(s => s.ManagedPackages.Remove(packageName));

    public void RecordManagedSudoersFilename(string filename)
        => Mutate(s => s.ManagedSudoersFilenames.Add(filename));

    public void RemoveManagedSudoersFilename(string filename)
        => Mutate(s => s.ManagedSudoersFilenames.Remove(filename));

    public void RecordManagedSystemdDropin(string dropinKey)
        => Mutate(s => s.ManagedSystemdDropins.Add(dropinKey));

    public void RemoveManagedSystemdDropin(string dropinKey)
        => Mutate(s => s.ManagedSystemdDropins.Remove(dropinKey));

    public void RecordManagedGroup(string groupKey)
        => Mutate(s => s.ManagedGroups.Add(groupKey));

    public void RemoveManagedGroup(string groupKey)
        => Mutate(s => s.ManagedGroups.Remove(groupKey));

    /// Applies a change and, when it changed anything, saves the state.
    private void Mutate(Func<AppliedState, bool> change)
    {
        lock (_lock)
        {
            if (change(_state))
                WriteToDisk(_state);
        }
    }

    private static bool IsTerminalStatus(string status)
        => status is "ok" or "skipped" or "audit";

    private static AppliedState Upgrade(AppliedState state)
    {
        if (state.Format < AppliedState.CurrentFormat)
            foreach (var (id, entry) in state.Policies)
            {
                entry.Recheck = true;
                state.PoliciesFrom184[id] = entry.Version;
            }
        state.Format = AppliedState.CurrentFormat;
        return state;
    }

    private AppliedState LoadFromDisk()
    {
        if (!File.Exists(_path))
            return new AppliedState();

        var state = TryRead(_path, out var error);
        if (state is not null)
            return state;

        // Never start with an empty inventory without a word: the first save would
        // overwrite the file and with it the record of what DDS created here.
        var damaged = $"{_path}.damaged-{DateTimeOffset.UtcNow:yyyyMMdd'T'HHmmss'Z'}";
        File.Move(_path, damaged, overwrite: true);
        _log.LogDebug(error, "Reading {Path} failed", _path);

        var backup = File.Exists(_backupPath) ? TryRead(_backupPath, out _) : null;
        if (backup is not null)
        {
            _log.LogError(
                "The policy agent's state file was damaged and has been set aside as {Damaged}. The backup copy {Backup} is used instead; nothing else is needed.",
                damaged, _backupPath);
            // Saved now: without the file, the next start would take this for a new machine.
            WriteToDisk(backup);
            return backup;
        }

        _log.LogError(
            "The policy agent's state file was damaged and has been set aside as {Damaged}. All current policies will be applied again. What DDS added earlier (accounts, group memberships, packages, files, sudo rules and service settings) now counts as already existing, so DDS will not remove it by itself; check it by hand when a policy is withdrawn.",
            damaged);
        return new AppliedState();
    }

    private static AppliedState? TryRead(string path, out Exception? error)
    {
        error = null;
        try
        {
            var state = JsonSerializer.Deserialize<AppliedState>(File.ReadAllText(path));
            // "null" for a collection or a policy is as unusable as broken JSON.
            return state is null || HasNull(state) ? null : state;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            error = ex;
            return null;
        }
    }

    private static bool HasNull(AppliedState s)
        => s.Policies is null || s.PoliciesFrom184 is null || s.Software is null || s.ManagedUsernames is null
           || s.DisabledUsernames is null || s.ManagedPaths is null || s.ManagedPackages is null
           || s.ManagedSudoersFilenames is null || s.ManagedSystemdDropins is null || s.ManagedGroups is null
           || s.Policies.ContainsValue(null!) || s.Software.ContainsValue(null!);

    private void WriteToDisk(AppliedState state)
    {
        var json = JsonSerializer.Serialize(state, JsonOpts);
        try
        {
            // Two copies, one after the other, each complete on disk before it replaces
            // the old one: whatever interrupts this, at least one of them is good.
            ReplaceFile(_path, json);
            ReplaceFile(_backupPath, json);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Policies must keep working on a full disk; the state stays in memory and is
            // saved with the next change.
            _log.LogError(
                "Could not save the policy agent's state to {Path}: {Reason} Free up space or correct the permissions; until then a restart of the agent forgets the latest changes.",
                _path, PlainText.Sentence(ex.Message));
        }
    }

    private static void ReplaceFile(string path, string content)
    {
        var tmp = path + ".tmp";
        using (var stream = new FileStream(tmp, FileMode.Create, FileAccess.Write))
        {
            stream.Write(Encoding.UTF8.GetBytes(content));
            stream.Flush(flushToDisk: true);
        }
        File.Move(tmp, path, overwrite: true);
    }
}
