// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using DDS.PolicyAgent.MacOS.Config;
using DDS.PolicyAgent.MacOS.Runtime;
using DDS.PolicyAgent.MacOS.State;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.MacOS.Enforcers;

public interface ILaunchdOperations
{
    /// <summary>True when launchd has the job loaded right now.</summary>
    bool HasJob(string label);

    /// <summary>
    /// True when the job was loaded from the plist file as it is now.
    /// False when the file changed since, or when that is not known.
    /// </summary>
    bool IsLoadedPlistCurrent(string label);
    void Configure(string label, string plistPath, bool? enabled);
    void Load(string label);
    void Unload(string label);
    void Kickstart(string label);
}

public sealed class InMemoryLaunchdOperations : ILaunchdOperations
{
    public sealed class JobState
    {
        public string Label { get; set; } = string.Empty;
        public string PlistPath { get; set; } = string.Empty;
        public bool? Enabled { get; set; }
        public bool Loaded { get; set; }

        /// <summary>Simulates editing the plist file after the job was loaded.</summary>
        public bool PlistChanged { get; set; }
        public int LoadCount { get; set; }
        public int KickstartCount { get; set; }
    }

    private readonly Dictionary<string, JobState> _jobs = new(StringComparer.OrdinalIgnoreCase);

    public bool HasJob(string label) => _jobs.TryGetValue(label, out var job) && job.Loaded;

    public bool IsLoadedPlistCurrent(string label)
        => _jobs.TryGetValue(label, out var job) && !job.PlistChanged;

    public void Configure(string label, string plistPath, bool? enabled)
    {
        _jobs[label] = new JobState
        {
            Label = label,
            PlistPath = plistPath,
            Enabled = enabled,
            Loaded = _jobs.TryGetValue(label, out var existing) && existing.Loaded,
            PlistChanged = existing is { PlistChanged: true },
            LoadCount = existing?.LoadCount ?? 0,
            KickstartCount = existing?.KickstartCount ?? 0,
        };
    }

    public void Load(string label)
    {
        if (!_jobs.TryGetValue(label, out var job))
            _jobs[label] = job = new JobState { Label = label };
        // As the real launchctl bootstrap does.
        if (job.Loaded)
            throw new InvalidOperationException($"{label} is already loaded");
        job.Loaded = true;
        job.PlistChanged = false;
        job.LoadCount++;
    }

    public void Unload(string label)
    {
        if (_jobs.TryGetValue(label, out var job))
            job.Loaded = false;
    }

    public void Kickstart(string label)
    {
        if (!_jobs.TryGetValue(label, out var job))
            _jobs[label] = job = new JobState { Label = label };
        job.Loaded = true;
        job.KickstartCount++;
    }

    public JobState? Peek(string label) => _jobs.TryGetValue(label, out var job) ? job : null;
}

public sealed class HostLaunchdOperations : ILaunchdOperations
{
    private readonly ICommandRunner _runner;
    private readonly AgentConfig _config;
    private readonly object _stateLock = new();

    // Set by tests so that waiting for launchd takes no time.
    internal Action<TimeSpan> Pause { get; init; } = Thread.Sleep;

    public HostLaunchdOperations(
        ICommandRunner runner,
        IOptions<AgentConfig> config)
    {
        _runner = runner;
        _config = config.Value;
    }

    public bool HasJob(string label)
        => _runner.Run("/bin/launchctl", ["print", ServiceTarget(label)]).Succeeded;

    public void Configure(string label, string plistPath, bool? enabled)
    {
        if (string.IsNullOrWhiteSpace(plistPath))
            throw new InvalidOperationException("launchd Configure requires plist_path");

        var fullPath = Path.GetFullPath(plistPath);
        if (!File.Exists(fullPath))
            throw new InvalidOperationException($"launchd plist '{fullPath}' does not exist");
        if (!IsManagedPath(fullPath))
            throw new InvalidOperationException(
                $"launchd plist '{fullPath}' is outside managed roots");

        var actualLabel = _runner.RunChecked(
            "/usr/bin/plutil",
            ["-extract", "Label", "raw", "-o", "-", fullPath]).StandardOutput.Trim();
        if (!string.Equals(actualLabel, label, StringComparison.Ordinal))
            throw new InvalidOperationException(
                $"launchd plist label mismatch: expected '{label}', found '{actualLabel}'");

        UpdateMap(_config.ResolveLaunchdStateFile(), map => map[label] = fullPath);

        if (enabled.HasValue)
        {
            _runner.RunChecked(
                "/bin/launchctl",
                [enabled.Value ? "enable" : "disable", ServiceTarget(label)]);
        }
    }

    public void Load(string label)
    {
        PrivilegeGuard.DemandRoot("launchd bootstrap");
        var plistPath = ResolvePlistPath(label, required: true)!;
        var hash = HashFile(plistPath);
        _runner.RunChecked("/bin/launchctl", ["bootstrap", _config.LaunchdDomain, plistPath]);
        UpdateMap(LoadedHashesFile, map => map[label] = hash);
    }

    public bool IsLoadedPlistCurrent(string label)
    {
        var plistPath = ResolvePlistPath(label, required: false);
        return plistPath is not null
            && LoadMap(LoadedHashesFile).TryGetValue(label, out var loadedHash)
            && string.Equals(loadedHash, HashFile(plistPath), StringComparison.Ordinal);
    }

    public void Unload(string label)
    {
        PrivilegeGuard.DemandRoot("launchd bootout");
        var serviceTarget = ServiceTarget(label);
        var result = _runner.Run("/bin/launchctl", ["bootout", serviceTarget]);
        if (result.Succeeded)
        {
            WaitUntilUnloaded(label);
            return;
        }

        var plistPath = ResolvePlistPath(label, required: false);
        if (plistPath is not null)
        {
            result = _runner.Run("/bin/launchctl", ["bootout", _config.LaunchdDomain, plistPath]);
            if (result.Succeeded)
            {
                WaitUntilUnloaded(label);
                return;
            }
        }

        throw new CommandExecutionException(
            CommandRunnerExtensions.BuildFailureMessage(
                "/bin/launchctl",
                ["bootout", serviceTarget],
                result));
    }

    // bootout returns before the job has stopped, and a bootstrap that
    // follows too soon fails.
    private void WaitUntilUnloaded(string label)
    {
        for (var i = 0; i < 25 && HasJob(label); i++)
            Pause(TimeSpan.FromMilliseconds(200));
    }

    public void Kickstart(string label)
    {
        PrivilegeGuard.DemandRoot("launchd kickstart");
        _runner.RunChecked("/bin/launchctl", ["kickstart", "-k", ServiceTarget(label)]);
    }

    private string? ResolvePlistPath(string label, bool required)
    {
        var bindings = LoadMap(_config.ResolveLaunchdStateFile());
        if (bindings.TryGetValue(label, out var bound) && File.Exists(bound))
            return bound;

        var candidates = new[]
        {
            Path.Combine(_config.ResolveLaunchDaemonPlistDir(), $"{label}.plist"),
            Path.Combine(_config.ResolveLaunchAgentPlistDir(), $"{label}.plist"),
        };

        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
                return candidate;
        }

        if (required)
            throw new InvalidOperationException($"no managed launchd plist registered for '{label}'");
        return null;
    }

    private bool IsManagedPath(string path)
    {
        var roots = new[]
        {
            _config.ResolveLaunchDaemonPlistDir(),
            _config.ResolveLaunchAgentPlistDir(),
            _config.ResolveStateDir(),
        };

        return roots.Any(root => IsUnderRoot(path, root));
    }

    // Kept next to the label-to-path file instead of inside it, so an
    // older agent can still read that file after a downgrade.
    private string LoadedHashesFile
        => Path.ChangeExtension(_config.ResolveLaunchdStateFile(), ".loaded.json");

    private static string HashFile(string path)
        => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();

    private void UpdateMap(string path, Action<Dictionary<string, string>> update)
    {
        lock (_stateLock)
        {
            var map = LoadMap(path);
            update(map);
            SaveMap(path, map);
        }
    }

    private static Dictionary<string, string> LoadMap(string path)
    {
        if (!File.Exists(path))
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        Dictionary<string, string>? raw = null;
        try
        {
            raw = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path));
        }
        catch (JsonException)
        {
            // Damaged, for example by a power cut. Starting empty is safe:
            // Configure and Load write it again. Failing here would stop
            // every launchd policy for good.
        }
        return new Dictionary<string, string>(raw ?? [], StringComparer.OrdinalIgnoreCase);
    }

    private static void SaveMap(string path, Dictionary<string, string> map)
    {
        var dir = Path.GetDirectoryName(path)
            ?? throw new InvalidOperationException($"invalid launchd state file path '{path}'");
        Directory.CreateDirectory(dir);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(map));
        File.Move(tmp, path, overwrite: true);
    }

    private string ServiceTarget(string label) => $"{_config.LaunchdDomain}/{label}";

    private static bool IsUnderRoot(string path, string root)
    {
        if (string.IsNullOrWhiteSpace(root))
            return false;

        var fullPath = Path.GetFullPath(path)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var fullRoot = Path.GetFullPath(root)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        return fullPath.Equals(fullRoot, StringComparison.Ordinal)
            || fullPath.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal);
    }
}

public sealed class LaunchdEnforcer : IEnforcer
{
    /// <summary>
    /// The agent's own job. Unloading it would stop the agent in the
    /// middle of its work, and nothing would start it again.
    /// </summary>
    internal const string OwnLabel = "com.dds.policyagent";

    private readonly ILaunchdOperations _ops;
    private readonly ILogger<LaunchdEnforcer> _log;

    public string Name => "Launchd";

    public LaunchdEnforcer(
        ILaunchdOperations ops,
        ILogger<LaunchdEnforcer> log)
    {
        _ops = ops;
        _log = log;
    }

    public Task<EnforcementOutcome> ApplyAsync(
        JsonElement directive,
        EnforcementMode mode,
        IManagedInventory inventory,
        CancellationToken ct = default)
        => ApplyAsync(directive, mode, inventory, new HashSet<string>());

    /// <param name="started">
    /// The jobs earlier attempts at the same policy already started with
    /// Kickstart. They are not started again; new ones are added.
    /// </param>
    internal Task<EnforcementOutcome> ApplyAsync(
        JsonElement directive,
        EnforcementMode mode,
        IManagedInventory inventory,
        ISet<string> started)
    {
        if (directive.ValueKind != JsonValueKind.Array)
            return Task.FromResult(new EnforcementOutcome(EnforcementStatus.Skipped));

        var section = new SectionResult();

        foreach (var item in directive.EnumerateArray())
        {
            try
            {
                section.Applied(ApplyOne(item, mode, inventory, started));
            }
            catch (DirectiveRefusedException ex)
            {
                var desc = DescribeDirective(item);
                _log.LogWarning("launchd: {Directive} not carried out: {Reason}", desc, ex.Message);
                section.Refused(desc, ex.Message);
            }
            catch (Exception ex)
            {
                var desc = DescribeDirective(item);
                _log.LogError(ex, "launchd enforcer failed on {Directive}", desc);
                section.Failed(desc, ex.Message);
            }
        }

        return Task.FromResult(section.ToOutcome());
    }

    private string ApplyOne(
        JsonElement item, EnforcementMode mode, IManagedInventory inventory, ISet<string> started)
    {
        var label = item.GetProperty("label").GetString() ?? throw new InvalidOperationException("missing label");
        var action = item.GetProperty("action").GetString() ?? throw new InvalidOperationException("missing action");
        var plistPath = item.TryGetProperty("plist_path", out var path) && path.ValueKind != JsonValueKind.Null
            ? path.GetString() ?? string.Empty
            : string.Empty;
        var enabled = item.TryGetProperty("enabled", out var e) && e.ValueKind != JsonValueKind.Null
            ? e.GetBoolean()
            : (bool?)null;

        var desc = $"{action} {label}";
        if (mode == EnforcementMode.Audit)
        {
            _log.LogInformation("[AUDIT] launchd: would {Action}", desc);
            return $"[AUDIT] {desc}";
        }

        switch (action)
        {
            case "Configure":
                // A job somebody else loaded is not DDS's to unload later.
                var managed = inventory.IsManaged(ManagedCategory.Launchd, label);
                var wasLoaded = !managed && _ops.HasJob(label);
                _ops.Configure(label, plistPath, enabled);
                _log.LogInformation("launchd: configured {Label}", label);
                if (wasLoaded)
                    return $"{desc}. The job was already loaded, so DDS will not unload it later";
                inventory.AddManagedItem(ManagedCategory.Launchd, label);
                return desc;
            case "Load":
                if (_ops.HasJob(label))
                {
                    if (label == OwnLabel || _ops.IsLoadedPlistCurrent(label))
                        return $"[NO-OP] {desc} (already loaded)";
                    _ops.Unload(label);
                    _ops.Load(label);
                    _log.LogInformation("launchd: reloaded {Label}", label);
                    return $"{desc} (reloaded to pick up the current plist)";
                }
                _ops.Load(label);
                _log.LogInformation("launchd: loaded {Label}", label);
                return desc;
            case "Unload":
                if (label == OwnLabel)
                    throw new DirectiveRefusedException("the policy agent cannot unload itself");
                if (!_ops.HasJob(label))
                    return $"[NO-OP] {desc} (not loaded)";
                _ops.Unload(label);
                _log.LogInformation("launchd: unloaded {Label}", label);
                return desc;
            case "Kickstart":
                if (started.Contains(label))
                    return $"[NO-OP] {desc} (already started for this version of the policy)";
                _ops.Kickstart(label);
                started.Add(label);
                _log.LogInformation("launchd: kickstarted {Label}", label);
                return desc;
            default:
                throw new InvalidOperationException($"unknown launchd action: {action}");
        }
    }

    /// <summary>
    /// The job label this directive still wants, or null. Load and
    /// Kickstart want the job as much as Configure does.
    /// </summary>
    public static string? ExtractDesiredKey(JsonElement item)
    {
        var action = item.TryGetProperty("action", out var a) ? a.GetString() : null;
        if (action is not ("Configure" or "Load" or "Kickstart")) return null;
        return item.TryGetProperty("label", out var l) ? l.GetString() : null;
    }

    /// <summary>
    /// Unload launchd jobs that were previously managed by DDS but are
    /// no longer present in the current policy.
    /// </summary>
    /// <param name="failedKeys">
    /// Receives the jobs that could not be unloaded; the caller keeps
    /// them in the inventory so the next poll tries again.
    /// </param>
    public List<string> ReconcileStaleItems(
        IReadOnlySet<string> staleKeys, EnforcementMode mode, ICollection<string>? failedKeys = null)
    {
        var changes = new List<string>();
        foreach (var label in staleKeys)
        {
            try
            {
                var desc = $"Reconcile-Unload {label}";

                if (mode == EnforcementMode.Audit)
                {
                    _log.LogInformation("[AUDIT] launchd reconcile: would unload {Label}", label);
                    changes.Add($"[AUDIT] {desc}");
                    continue;
                }

                if (label == OwnLabel || !_ops.HasJob(label))
                    continue;

                _ops.Unload(label);
                _log.LogInformation("launchd reconcile: unloaded stale job {Label}", label);
                changes.Add(desc);
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "launchd reconcile failed for {Label}", label);
                changes.Add($"FAILED: Reconcile-Unload {label} — {ex.Message}");
                failedKeys?.Add(label);
            }
        }
        return changes;
    }

    private static string DescribeDirective(JsonElement item)
    {
        var label = item.TryGetProperty("label", out var l) ? l.GetString() : "?";
        var action = item.TryGetProperty("action", out var a) ? a.GetString() : "?";
        return $"{action} {label}";
    }
}
