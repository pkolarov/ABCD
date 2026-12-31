// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using DDS.PolicyAgent.MacOS.Client;
using DDS.PolicyAgent.MacOS.Config;
using DDS.PolicyAgent.MacOS.Enforcers;
using DDS.PolicyAgent.MacOS.State;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.MacOS;

/// <summary>
/// Background worker that polls <c>dds-node</c> for macOS policy and
/// software assignments scoped to this device, dispatches them through
/// the local enforcers, and reports the applied outcome back to the
/// node.
/// </summary>
public sealed partial class Worker : BackgroundService
{
    private readonly IDdsNodeClient _client;
    private readonly IAppliedStateStore _stateStore;
    private readonly AgentConfig _config;
    private readonly ILogger<Worker> _log;
    private readonly PreferenceEnforcer _preferenceEnforcer;
    private readonly MacAccountEnforcer _accountEnforcer;
    private readonly LaunchdEnforcer _launchdEnforcer;
    private readonly ProfileEnforcer _profileEnforcer;
    private readonly SoftwareInstaller _softwareInstaller;
    private string? _lastPollError;

    // The last report of each target that the node accepted. The node keeps
    // every report for good in its audit log, so a policy that fails for a
    // week must not send one every minute.
    private readonly Dictionary<string, (string Content, DateTimeOffset At)> _reported = new(StringComparer.Ordinal);
    internal TimeSpan RepeatReportsAfter { get; init; } = TimeSpan.FromHours(1);

    // A policy with a failing directive is tried again on every poll. This
    // remembers which launchd jobs earlier attempts already started, so a
    // job is not stopped and started every minute until somebody corrects
    // the other directive.
    private readonly Dictionary<string, StartedJobs> _startedJobs = new(StringComparer.Ordinal);

    /// <param name="FailedBefore">
    /// What had failed by the time the jobs were started. When less fails
    /// now, the jobs have not seen the settings that work since then.
    /// </param>
    private sealed record StartedJobs(string ContentHash, int FailedBefore)
    {
        public HashSet<string> Labels { get; } = new(StringComparer.Ordinal);
    }

    // Accept concrete enforcer types so the DI container resolves them
    // directly and we can call reconciliation methods.
    public Worker(
        IDdsNodeClient client,
        IAppliedStateStore stateStore,
        IOptions<AgentConfig> config,
        ILogger<Worker> log,
        PreferenceEnforcer preferenceEnforcer,
        MacAccountEnforcer accountEnforcer,
        LaunchdEnforcer launchdEnforcer,
        ProfileEnforcer profileEnforcer,
        SoftwareInstaller softwareInstaller)
    {
        _client = client;
        _stateStore = stateStore;
        _config = config.Value;
        _log = log;
        _preferenceEnforcer = preferenceEnforcer;
        _accountEnforcer = accountEnforcer;
        _launchdEnforcer = launchdEnforcer;
        _profileEnforcer = profileEnforcer;
        _softwareInstaller = softwareInstaller;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(_config.DeviceUrn))
        {
            _log.LogError("DeviceUrn is not configured — cannot start macOS policy agent");
            return;
        }

        if (string.IsNullOrWhiteSpace(_config.PinnedNodePubkeyB64))
        {
            _log.LogError("PinnedNodePubkeyB64 is not configured — cannot start macOS policy agent");
            return;
        }

        _log.LogInformation(
            "DDS macOS Policy Agent started. device={DeviceUrn} poll={Interval}s node={NodeUrl}",
            _config.DeviceUrn, _config.PollIntervalSeconds, _config.NodeBaseUrl);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunPollCycleAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }

            await Task.Delay(
                TimeSpan.FromSeconds(_config.PollIntervalSeconds),
                stoppingToken).ConfigureAwait(false);
        }

        _log.LogInformation("DDS macOS Policy Agent stopping");
    }

    /// <summary>
    /// One poll. A failure is logged as one line that says what to do.
    /// The same failure is logged once, not every minute.
    /// </summary>
    internal async Task RunPollCycleAsync(CancellationToken ct)
    {
        try
        {
            await PollAndApplyAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            var text = PollErrorText.Describe(ex, _config);
            _log.LogDebug(ex, "Poll failed");
            if (text != _lastPollError)
                _log.LogWarning("{Problem}", text);
            _lastPollError = text;
            return;
        }

        if (_lastPollError is not null)
        {
            _log.LogInformation("Policies were read from dds-node again.");
            _lastPollError = null;
        }
    }

    internal async Task PollAndApplyAsync(CancellationToken ct)
    {
        // Collect desired managed items across all policies for reconciliation.
        var desired = new DesiredItems();
        var globalMode = EnforcementMode.Enforce;

        // --- policies ---
        var policies = await _client
            .GetPoliciesAsync(_config.DeviceUrn, ct)
            .ConfigureAwait(false);
        _log.LogDebug("Received {Count} applicable macOS policies", policies.Count);

        var policyIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in policies.Where(p => !IsSwitchedOff(p.Document)))
        {
            var hash = ContentHash(p.Document);
            var policyId = ReadText(p.Document, "policy_id") ?? p.Jti;
            var version = ReadText(p.Document, "version") ?? "0";
            policyIds.Add(policyId);

            var enforcement = ParseMode(ReadText(p.Document, "enforcement"));
            if (enforcement == EnforcementMode.Audit)
                globalMode = EnforcementMode.Audit;

            // Always extract desired items for reconciliation, even if unchanged.
            if (p.Document.TryGetProperty("macos", out var mac)
                && mac.ValueKind == JsonValueKind.Object)
            {
                foreach (var category in desired.AddFrom(mac))
                {
                    _log.LogWarning(
                        "Policy {Id} v{V}: the {Category} section cannot be read. Nothing in that "
                        + "category is cleaned up until the policy is corrected.",
                        policyId, version, category);
                }
            }

            if (!_stateStore.HasChanged(policyId, hash))
            {
                _log.LogDebug("Policy {Id} v{V} unchanged — skip", policyId, version);
                continue;
            }

            var apply = await DispatchMacOsBundle(p.Document, policyId, hash, enforcement, ct)
                .ConfigureAwait(false);
            if (apply.Status != "failed")
                _startedJobs.Remove(policyId);
            await ReportAsync(policyId, version, apply, AppliedKind.Policy, ct).ConfigureAwait(false);
            _stateStore.RecordApplied(
                policyId, version, hash, StateStatus(apply, enforcement), isSoftware: false, apply.Error);
        }

        foreach (var withdrawn in _startedJobs.Keys.Except(policyIds).ToList())
            _startedJobs.Remove(withdrawn);

        // --- software ---
        var software = await _client
            .GetSoftwareAsync(_config.DeviceUrn, ct)
            .ConfigureAwait(false);
        _log.LogDebug("Received {Count} applicable software assignments", software.Count);

        var packageIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var s in software.Where(s => !IsSwitchedOff(s.Document)))
        {
            var hash = ContentHash(s.Document);
            var pkgId = ReadText(s.Document, "package_id") ?? s.Jti;
            var version = ReadText(s.Document, "version") ?? "0";
            packageIds.Add(pkgId);

            // Track desired software for reconciliation.
            desired.For(ManagedCategory.Software).Add(pkgId);

            var swEnforcement = ParseMode(ReadText(s.Document, "enforcement"));
            if (swEnforcement == EnforcementMode.Audit)
                globalMode = EnforcementMode.Audit;

            if (!_stateStore.HasChanged(pkgId, hash))
            {
                _log.LogDebug("Software {Id} v{V} unchanged — skip", pkgId, version);
                continue;
            }

            var outcome = await RunSectionAsync("software", () => _softwareInstaller
                .ApplyAsync(s.Document, swEnforcement, _stateStore, ct))
                .ConfigureAwait(false);
            var apply = ApplyBundleResult.FromOutcome(outcome);

            await ReportAsync(pkgId, version, apply, AppliedKind.Software, ct).ConfigureAwait(false);
            _stateStore.RecordApplied(
                pkgId, version, hash, StateStatus(apply, swEnforcement), isSoftware: true, apply.Error);
        }

        // --- reconciliation pass ---
        await ReconcileAsync(desired, globalMode, ct).ConfigureAwait(false);

        _stateStore.ForgetMissing(policyIds, isSoftware: false);
        _stateStore.ForgetMissing(packageIds, isSoftware: true);
        ForgetReports(policyIds, packageIds);
    }

    /// <summary>
    /// Compare the current desired state with previously managed items.
    /// Remove stale items that are no longer in the policy.
    /// </summary>
    private async Task ReconcileAsync(DesiredItems desired, EnforcementMode mode, CancellationToken ct)
    {
        var changes = new List<string>();

        Reconcile(ManagedCategory.Preferences, desired, mode, changes,
            "stale preference values to clean up", _preferenceEnforcer.ReconcileStaleItems);
        Reconcile(ManagedCategory.Accounts, desired, mode, changes,
            "stale accounts to disable",
            (stale, m, failed) => _accountEnforcer.ReconcileStaleAccounts(stale, m, failed, _stateStore));
        Reconcile(ManagedCategory.AccountGroups, desired, mode, changes,
            "stale group memberships to remove", _accountEnforcer.ReconcileStaleGroups);
        Reconcile(ManagedCategory.Launchd, desired, mode, changes,
            "stale launchd jobs to unload", _launchdEnforcer.ReconcileStaleItems);
        Reconcile(ManagedCategory.Profiles, desired, mode, changes,
            "stale profiles to remove", _profileEnforcer.ReconcileStaleProfiles);
        Reconcile(ManagedCategory.Software, desired, mode, changes,
            "stale software packages (manual uninstall required)",
            (stale, m, _) => _softwareInstaller.ReconcileStalePackages(stale, m));

        if (changes.Count == 0)
        {
            _reported.Remove(ReportKey(AppliedKind.Reconciliation, "_reconciliation"));
            return;
        }

        var firstFailure = changes.FirstOrDefault(
            c => c.StartsWith("FAILED:", StringComparison.Ordinal));
        _log.LogInformation("Reconciliation finished: {Count} entries", changes.Count);
        await ReportAsync("_reconciliation", "1",
            new ApplyBundleResult(firstFailure is null ? "ok" : "failed", changes, firstFailure),
            AppliedKind.Reconciliation, ct).ConfigureAwait(false);
    }

    private void Reconcile(
        string category,
        DesiredItems desired,
        EnforcementMode mode,
        List<string> changes,
        string description,
        Func<IReadOnlySet<string>, EnforcementMode, ICollection<string>?, List<string>> cleanUp)
    {
        // A policy whose entries cannot be read may still want any of
        // these items, so nothing in this category counts as withdrawn.
        if (desired.IsIncomplete(category))
            return;

        var managed = new HashSet<string>(
            _stateStore.GetManagedItems(category), ManagedCategory.ComparerFor(category));
        var stale = new HashSet<string>(managed, managed.Comparer);
        stale.ExceptWith(desired.For(category));

        var failed = new HashSet<string>(managed.Comparer);
        if (stale.Count > 0)
        {
            _log.LogInformation("Reconciliation: {Count} {What}", stale.Count, description);
            changes.AddRange(cleanUp(stale, mode, failed));
        }

        // Audit-mode reconcile is a dry run: the enforcers already no-op
        // and emit [AUDIT] directives, but the managed-item inventory must
        // ALSO be left untouched. Dropping the stale items while nothing
        // was actually removed would orphan them (never cleaned up once
        // the mode flips back to Enforce) and corrupt the safe-delete gate.
        // The cost is that a standing [AUDIT] stale finding is reported once an
        // hour instead of once; that is the correct behavior for a dry run.
        if (mode == EnforcementMode.Audit)
            return;

        // An item leaves the inventory only after its cleanup succeeded.
        stale.ExceptWith(failed);
        managed.ExceptWith(stale);
        _stateStore.SetManagedItems(category, managed);
    }

    private async Task<ApplyBundleResult> DispatchMacOsBundle(
        JsonElement doc, string policyId, string hash, EnforcementMode mode, CancellationToken ct)
    {
        if (!doc.TryGetProperty("macos", out var mac)
            || mac.ValueKind != JsonValueKind.Object)
        {
            return new ApplyBundleResult(
                "skipped",
                ["[NO-OP] document has no macos bundle"],
                null);
        }

        var outcomes = new List<EnforcementOutcome>();

        if (mac.TryGetProperty("preferences", out var prefs)
            && prefs.ValueKind == JsonValueKind.Array)
        {
            outcomes.Add(await RunSectionAsync("preferences",
                () => _preferenceEnforcer.ApplyAsync(prefs, mode, _stateStore, ct)).ConfigureAwait(false));
        }

        if (mac.TryGetProperty("local_accounts", out var accounts)
            && accounts.ValueKind == JsonValueKind.Array)
        {
            outcomes.Add(await RunSectionAsync("local_accounts",
                () => _accountEnforcer.ApplyAsync(accounts, mode, _stateStore, ct)).ConfigureAwait(false));
        }

        if (mac.TryGetProperty("launchd", out var launchd)
            && launchd.ValueKind == JsonValueKind.Array)
        {
            var failedBefore = outcomes
                .SelectMany(o => o.Changes ?? [])
                .Count(c => c.StartsWith("FAILED:", StringComparison.Ordinal))
                + outcomes.Count(o => o.Status == EnforcementStatus.Failed);
            if (!_startedJobs.TryGetValue(policyId, out var started)
                || started.ContentHash != hash
                || failedBefore < started.FailedBefore)
            {
                _startedJobs[policyId] = started = new StartedJobs(hash, failedBefore);
            }
            outcomes.Add(await RunSectionAsync("launchd",
                () => _launchdEnforcer.ApplyAsync(launchd, mode, _stateStore, started.Labels)).ConfigureAwait(false));
        }

        if (mac.TryGetProperty("profiles", out var profiles)
            && profiles.ValueKind == JsonValueKind.Array)
        {
            outcomes.Add(await RunSectionAsync("profiles",
                () => _profileEnforcer.ApplyAsync(profiles, mode, _stateStore, ct)).ConfigureAwait(false));
        }

        return ApplyBundleResult.Aggregate(outcomes);
    }

    /// <summary>
    /// Run one section of a policy. An error in it is reported as that
    /// section's failure and does not stop the other sections or policies.
    /// </summary>
    private async Task<EnforcementOutcome> RunSectionAsync(
        string section, Func<Task<EnforcementOutcome>> apply)
    {
        try
        {
            return await apply().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogError(ex, "Policy section {Section} failed", section);
            return new EnforcementOutcome(
                EnforcementStatus.Failed, ex.Message, [$"FAILED: {section} — {ex.Message}"]);
        }
    }

    // The node only knows ok, failed and skipped. The local state file
    // also tells "tried out in audit mode" apart from "applied".
    private static string StateStatus(ApplyBundleResult apply, EnforcementMode mode)
        => mode == EnforcementMode.Audit && apply.Status == "ok" ? "audit" : apply.Status;

    private static string? ReadText(JsonElement doc, string name)
        => doc.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null
            ? value.ToString()
            : null;

    private static string ReportKey(string kind, string targetId) => $"{kind}:{targetId}";

    // A target that is gone and comes back is reported again.
    private void ForgetReports(IEnumerable<string> policyIds, IEnumerable<string> packageIds)
    {
        var current = policyIds.Select(id => ReportKey(AppliedKind.Policy, id))
            .Concat(packageIds.Select(id => ReportKey(AppliedKind.Software, id)))
            .Append(ReportKey(AppliedKind.Reconciliation, "_reconciliation"));
        foreach (var gone in _reported.Keys.Except(current).ToList())
            _reported.Remove(gone);
    }

    // The random part in the name of a temporary file. It is different each
    // time, but the problem is the same.
    [GeneratedRegex("(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")]
    private static partial Regex RandomFileName();

    /// <summary>
    /// Tell the node the result. A report that says the same as the last one
    /// is sent again only once an hour.
    /// </summary>
    private async Task ReportAsync(
        string targetId,
        string version,
        ApplyBundleResult apply,
        string kind,
        CancellationToken ct)
    {
        var key = ReportKey(kind, targetId);
        var content = RandomFileName().Replace(
            string.Join('\n', [version, apply.Status, apply.Error, .. apply.Directives]), string.Empty);
        if (_reported.TryGetValue(key, out var last) && last.Content == content
            && DateTimeOffset.UtcNow - last.At < RepeatReportsAfter)
        {
            return;
        }

        try
        {
            await _client.ReportAppliedAsync(new AppliedReport
            {
                DeviceUrn = _config.DeviceUrn,
                TargetId = targetId,
                Version = version,
                Status = apply.Status,
                Kind = kind,
                Directives = apply.Directives,
                Error = apply.Error,
                AppliedAt = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            }, ct).ConfigureAwait(false);
            _reported[key] = (content, DateTimeOffset.UtcNow);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Failed to report applied status for {Target}", targetId);
        }
    }

    /// <summary>
    /// The enforcement value "Disabled" switches a document off. It is
    /// treated as withdrawn: not applied, and what DDS set up because of it
    /// is cleaned up. Current nodes no longer send such documents, older
    /// ones do.
    /// </summary>
    private static bool IsSwitchedOff(JsonElement doc)
        => ReadText(doc, "enforcement") == "Disabled";

    private static EnforcementMode ParseMode(string? s) => s switch
    {
        "Audit" => EnforcementMode.Audit,
        "Enforce" => EnforcementMode.Enforce,
        _ => EnforcementMode.Enforce,
    };

    public static string ContentHash(JsonElement doc)
    {
        var raw = doc.GetRawText();
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return $"sha256:{Convert.ToHexString(bytes).ToLowerInvariant()}";
    }
}

internal sealed record ApplyBundleResult(
    string Status,
    List<string> Directives,
    string? Error)
{
    public static ApplyBundleResult FromOutcome(EnforcementOutcome outcome)
    {
        var status = outcome.Status switch
        {
            EnforcementStatus.Ok => "ok",
            EnforcementStatus.Failed => "failed",
            _ => "skipped",
        };

        return new ApplyBundleResult(
            status,
            outcome.Changes?.ToList() ?? [],
            outcome.Error);
    }

    public static ApplyBundleResult Aggregate(IEnumerable<EnforcementOutcome> outcomes)
    {
        var materialized = outcomes.ToList();
        if (materialized.Count == 0)
            return new ApplyBundleResult("skipped", [], null);

        var directives = materialized
            .Where(o => o.Changes is not null)
            .SelectMany(o => o.Changes!)
            .ToList();

        var firstError = materialized
            .Select(o => o.Error)
            .FirstOrDefault(e => !string.IsNullOrWhiteSpace(e));

        var status = "ok";
        if (materialized.Any(o => o.Status == EnforcementStatus.Failed))
            status = "failed";
        else if (materialized.All(o => o.Status == EnforcementStatus.Skipped))
            status = "skipped";

        return new ApplyBundleResult(status, directives, firstError);
    }
}
