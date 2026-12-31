// SPDX-License-Identifier: MIT OR Apache-2.0
// This worker runs only on Linux; suppress CA1416 for Linux-only enforcer calls.
#pragma warning disable CA1416

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Client;
using DDS.PolicyAgent.Linux.Config;
using DDS.PolicyAgent.Linux.Enforcers;
using DDS.PolicyAgent.Linux.Runtime;
using DDS.PolicyAgent.Linux.State;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.Linux;

public sealed class Worker : BackgroundService
{
    private readonly IDdsNodeClient _client;
    private readonly IAppliedStateStore _stateStore;
    private readonly AgentConfig _config;
    private readonly ICommandRunner _runner;
    private readonly ILogger<Worker> _log;
    private readonly string? _sshdDropinPath;
    private readonly string? _sysctlDropinPath;
    private readonly string? _sudoersDir;
    private readonly string? _systemdDropinBase;
    private readonly string[]? _allowedFilePrefixes;
    private readonly string? _sshdPrivsepDir;

    /// Id of the clean-up pass in reports and in the applied state.
    internal const string ReconciliationId = "_reconciliation";

    internal const string SoftwareNotSupported =
        "Software assignments are not supported on Linux. Use the packages section of a Linux policy instead.";

    // The last report of each target that the node accepted. The node keeps every report
    // for good in its audit log, so a policy that fails for a week must not send one
    // every minute.
    private readonly Dictionary<string, (string Content, DateTimeOffset At)> _reported = new(StringComparer.Ordinal);
    internal TimeSpan RepeatReportsAfter { get; init; } = TimeSpan.FromHours(1);

    // Problems already in the log, by subject. The agent looks every minute; the same
    // sentence once a minute hides everything else.
    private readonly Dictionary<string, string> _logged = new(StringComparer.Ordinal);

    public Worker(
        IDdsNodeClient client,
        IAppliedStateStore stateStore,
        IOptions<AgentConfig> config,
        ICommandRunner runner,
        ILogger<Worker> log,
        string? sshdDropinPath = null,
        string? sysctlDropinPath = null,
        string? sudoersDir = null,
        string? systemdDropinBase = null,
        string[]? allowedFilePrefixes = null,
        string? sshdPrivsepDir = null)
    {
        _client = client;
        _stateStore = stateStore;
        _config = config.Value;
        _runner = runner;
        _log = log;
        _sshdDropinPath = sshdDropinPath;
        _sysctlDropinPath = sysctlDropinPath;
        _sudoersDir = sudoersDir;
        _systemdDropinBase = systemdDropinBase;
        _allowedFilePrefixes = allowedFilePrefixes;
        _sshdPrivsepDir = sshdPrivsepDir;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Program.cs checks the same before starting; this covers other hosts.
        if (_config.Validate() is { } problem)
        {
            _log.LogError("{Problem}", problem);
            return;
        }

        _log.LogInformation(
            "DDS Linux Policy Agent started. device={DeviceUrn} poll={Interval}s node={NodeUrl} audit={Audit}",
            _config.DeviceUrn, _config.PollIntervalSeconds, _config.NodeBaseUrl, _config.AuditOnly);

        if (_config.AuditOnly)
            _log.LogWarning(
                "AuditOnly is on: this device only logs policy changes. Set {Section}.AuditOnly to false in {Path} and restart dds-policy-agent to apply them.",
                AgentConfig.SectionName, _config.ConfigPath);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await PollSafelyAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }

            await Task.Delay(
                TimeSpan.FromSeconds(_config.PollIntervalSeconds),
                stoppingToken).ConfigureAwait(false);
        }
    }

    /// One poll that never throws except on shutdown. A problem is logged as one plain
    /// line, and only when it is new.
    internal async Task PollSafelyAsync(CancellationToken ct)
    {
        const string subject = "poll";
        try
        {
            await PollOnceAsync(ct).ConfigureAwait(false);
            if (_logged.Remove(subject))
                _log.LogInformation("dds-node answers again. Policies are being checked as usual.");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogOnce(subject, PollProblem.Describe(ex, _config), ex);
        }
    }

    private void LogOnce(
        string subject, string text, Exception? ex = null, LogLevel level = LogLevel.Warning)
    {
        if (!_logged.TryGetValue(subject, out var last) || last != text)
            _log.Log(level, "{Text}", text);
        _logged[subject] = text;
        if (ex is not null)
            _log.LogDebug(ex, "Details for: {Problem}", text);
    }

    internal async Task PollOnceAsync(CancellationToken ct)
    {
        var policies = (await _client
            .GetPoliciesAsync(_config.DeviceUrn, ct)
            .ConfigureAwait(false))
            .Where(p => !IsSwitchedOff(p.Document))
            .ToList();
        _log.LogDebug("Received {Count} applicable Linux policies", policies.Count);

        // Desired sets: populated from ALL current policies (including unchanged ones)
        // so the reconciliation pass at the end can detect items no longer in any policy.
        var desiredUsernames          = new HashSet<string>(StringComparer.Ordinal);
        var desiredPaths              = new HashSet<string>(StringComparer.Ordinal);
        var desiredPackages           = new HashSet<string>(StringComparer.Ordinal);
        var desiredSysctlKeys         = new HashSet<string>(StringComparer.Ordinal);
        var desiredSudoersFilenames   = new HashSet<string>(StringComparer.Ordinal);
        var desiredSystemdDropinKeys  = new HashSet<string>(StringComparer.Ordinal);
        var desiredGroups             = new HashSet<string>(StringComparer.Ordinal);
        var hasSshPolicy              = false;

        // Each policy's enforcers are built per document (below) so a document
        // marked "Audit" is a dry run while the others are enforced. `sawAuditPolicy`
        // records whether any applicable policy resolved to audit so the
        // cross-policy reconciliation pass can freeze accordingly.
        var sawAuditPolicy = false;
        var policyIds = new HashSet<string>(StringComparer.Ordinal) { ReconciliationId };
        // Removals a policy asked for that did not work this time. The clean-up pass must
        // not try the same thing a second time.
        var failedRemovals = new HashSet<string>(StringComparer.Ordinal);

        var overruled = SharedSettings.Overruled(policies
            .Where(p => !ResolveDocAuditMode(p.Document)
                && p.Document.TryGetProperty("linux", out var l) && l.ValueKind == JsonValueKind.Object)
            .Select(p => (PolicyId(p), PublishedAt(p), p.Document.GetProperty("linux"))));

        foreach (var p in policies)
        {
            var hash = ContentHash(p.Document);
            var policyId = PolicyId(p);
            var version = p.Document.TryGetProperty("version", out var v)
                ? v.ToString()
                : "0";
            policyIds.Add(policyId);

            var hasLinuxObject = p.Document.TryGetProperty("linux", out var linux)
                && linux.ValueKind == JsonValueKind.Object;

            // Always collect desired items for reconciliation, even on unchanged policies.
            // NOTE: hasSshPolicy uses HasValidDirectives so an all-invalid ssh object is
            // treated the same as absent — the reconciliation pass will clean up the dropin.
            if (hasLinuxObject)
            {
                ExtractDesiredItems(linux, desiredUsernames, desiredPaths, desiredPackages,
                                    desiredSysctlKeys, desiredSudoersFilenames,
                                    desiredSystemdDropinKeys, desiredGroups);
                if (linux.TryGetProperty("ssh", out var sshProp)
                    && sshProp.ValueKind == JsonValueKind.Object
                    && SshdEnforcer.HasValidDirectives(sshProp))
                    hasSshPolicy = true;
            }

            // Resolve this document's enforcement mode: audit when the device is set to
            // AuditOnly or when the document itself says so.
            // Tracked for every applicable policy (even unchanged ones) so the
            // reconcile pass knows an audit policy is active on this device.
            var docAudit = ResolveDocAuditMode(p.Document);
            if (docAudit) sawAuditPolicy = true;

            var previous = _stateStore.Load().Policies.GetValueOrDefault(policyId);
            var overruledBefore = previous?.OverruledBy ?? [];
            var overruledNow = overruled.GetValueOrDefault(policyId) ?? [];
            var sameOverruled = overruledBefore.Count == overruledNow.Count && !overruledBefore.Except(overruledNow).Any();

            if (sameOverruled && !_stateStore.HasChanged(policyId, hash, docAudit))
            {
                _log.LogDebug("Policy {Id} v{Version} unchanged; skip", policyId, version);
                continue;
            }

            if (!hasLinuxObject)
            {
                const string noLinuxSection =
                    "This policy has no Linux settings, so there is nothing to apply on this device.";
                var skipReport = new AppliedReport
                {
                    DeviceUrn  = _config.DeviceUrn,
                    TargetId   = policyId,
                    Version    = version,
                    Status     = "skipped",
                    Kind       = AppliedKind.Policy,
                    Directives = [],
                    Error      = noLinuxSection,
                    AppliedAt  = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                };
                await SafeReportAsync(skipReport, ct).ConfigureAwait(false);
                _stateStore.RecordApplied(policyId, version, hash, "skipped", noLinuxSection);
                continue;
            }

            var enf = BuildEnforcers(docAudit);

            // Restarts done by an earlier attempt at this very version are not repeated,
            // unless settings of the policy come into force only now.
            var sameVersion = previous?.ContentHash == hash
                && overruledBefore.Keys.All(overruledNow.ContainsKey);
            var restarts = new RestartMemory(
                sameVersion ? previous!.CompletedRestarts : null,
                sameVersion ? previous!.FailedDirectives : null,
                assumeDone: sameVersion && previous!.Recheck && previous.Status == "ok");

            var from184 = _stateStore.IsFrom184(policyId, version) && !docAudit;
            var results = await ApplyLinuxSectionAsync(
                linux, enf, restarts, overruledNow, from184, ct).ConfigureAwait(false);
            var (status, errorMsg) = Summarize(results, docAudit);

            foreach (var r in results.Where(r => r.Note is not null && r.Status != DirectiveStatus.Failed))
                LogOnce($"policy:{policyId}:{r.Tag}", $"Policy {policyId}: {r.Note}",
                    level: r.Status == DirectiveStatus.Skipped ? LogLevel.Warning : LogLevel.Information);

            var failed = results.Where(r => r.Status == DirectiveStatus.Failed).ToList();
            failedRemovals.UnionWith(failed.Select(r => r.Tag));
            if (failed.Count > 0)
                LogOnce($"policy:{policyId}",
                    $"Policy {policyId} v{version} was not fully applied. {string.Join(" ", failed.Select(r => r.Note))} Trying again every {_config.PollIntervalSeconds} s.");
            else if (_logged.Remove($"policy:{policyId}"))
                _log.LogInformation("Policy {Id} v{Version} is fully applied now", policyId, version);

            var report = new AppliedReport
            {
                DeviceUrn  = _config.DeviceUrn,
                TargetId   = policyId,
                Version    = version,
                // Must be one of the node's AppliedStatus variants ("ok" /
                // "failed" / "skipped"); any other value fails serde
                // deserialization on the node and the report is rejected.
                // "audit" only exists in the local state file.
                Status     = status == "audit" ? "skipped" : status,
                Kind       = AppliedKind.Policy,
                Directives = results.ConvertAll(r => r.Line),
                Error      = status == "audit" ? AuditNote() : errorMsg,
                AppliedAt  = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            };
            await SafeReportAsync(report, ct).ConfigureAwait(false);
            _stateStore.RecordApplied(
                policyId, version, hash, status, errorMsg,
                restarts.Done, failed.ConvertAll(r => r.Tag),
                overruledNow.Count > 0 ? overruledNow : null);
        }

        _stateStore.KeepOnlyPolicies(policyIds);
        foreach (var gone in _reported.Keys.Where(k => !policyIds.Contains(k)).ToList())
            _reported.Remove(gone);

        // Reconciliation pass: disable stale users, delete stale files, remove stale packages,
        // remove stale sysctl keys, remove stale sudoers drop-ins, remove stale systemd drop-ins,
        // remove stale group memberships, and remove the sshd drop-in if no policy declares ssh.
        //
        // Reconciliation is a cross-policy cleanup, so it runs in audit (dry-run)
        // mode when the agent-global default is audit OR any applicable policy
        // this cycle is authored Audit — matching the macOS agent's conservative
        // "any audit ⇒ freeze reconcile" rule. In audit mode the enforcers dry-run
        // AND the managed inventory is left untouched (see ReconcileLinuxAsync).
        var reconcileAudit = _config.AuditOnly || sawAuditPolicy;
        var recEnf = BuildEnforcers(reconcileAudit);
        await ReconcileLinuxAsync(
            desiredUsernames, desiredPaths, desiredPackages, desiredSysctlKeys,
            desiredSudoersFilenames, desiredSystemdDropinKeys, desiredGroups, hasSshPolicy,
            failedRemovals, recEnf, reconcileAudit, ct).ConfigureAwait(false);

        await ReportSoftwareAsync(ct).ConfigureAwait(false);
    }

    /// Turns the outcome of every directive into one status plus one sentence.
    /// "ok" with a sentence means: applied, but one directive was deliberately left out.
    internal static (string Status, string? Error) Summarize(
        IReadOnlyList<DirectiveResult> results, bool auditMode)
    {
        var failed  = results.Where(r => r.Status == DirectiveStatus.Failed).ToList();
        var skipped = results.Where(r => r.Status == DirectiveStatus.Skipped).ToList();
        var done    = results.Any(r => r.Status is DirectiveStatus.Applied or DirectiveStatus.Audited);

        if (failed.Count > 0)
        {
            var text = failed[0].Note!;
            if (failed.Count > 1)
                text += $" Other parts that failed: {failed.Count - 1}; the policy agent's log lists them all.";
            else if (done && !auditMode)
                text += " The other parts of this policy were applied.";
            return ("failed", text);
        }

        if (skipped.Count > 0)
            return (done ? (auditMode ? "audit" : "ok") : "skipped",
                string.Join(" ", skipped.Select(r => r.Note)));

        return (auditMode ? "audit" : "ok", null);
    }

    private string AuditNote() => _config.AuditOnly
        ? $"Nothing was changed on this device: AuditOnly is on in {_config.ConfigPath}."
        : "Nothing was changed on this device: this policy is in audit mode.";

    /// Linux has no software installer. Say so once per assignment, instead of leaving
    /// the admin waiting for an install that never comes.
    private async Task ReportSoftwareAsync(CancellationToken ct)
    {
        List<ApplicableLinuxSoftware> items;
        try
        {
            items = await _client.GetSoftwareAsync(_config.DeviceUrn, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Policies were applied; this must not make the poll look failed.
            _log.LogDebug(ex, "Could not read the software assignments");
            return;
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in items.Where(i => !IsSwitchedOff(i.Document)))
        {
            var id = DirectiveJson.Str(item.Document, "package_id") ?? item.Jti;
            if (!ids.Add(id)) continue;
            var version = DirectiveJson.Str(item.Document, "version") ?? "0";
            var hash = ContentHash(item.Document);
            if (!_stateStore.HasSoftwareChanged(id, hash)) continue;

            _log.LogWarning("Software {Id} v{Version} was not installed. {Reason}", id, version, SoftwareNotSupported);
            await SafeReportAsync(new AppliedReport
            {
                DeviceUrn = _config.DeviceUrn,
                TargetId  = id,
                Version   = version,
                Status    = "skipped",
                Kind      = AppliedKind.Software,
                Error     = SoftwareNotSupported,
                AppliedAt = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            }, ct).ConfigureAwait(false);
            _stateStore.RecordSoftware(id, version, hash, "skipped", SoftwareNotSupported);
        }
        _stateStore.KeepOnlySoftware(ids);
    }

    /// Bundle of the seven Linux enforcers, all sharing one audit-mode setting.
    private readonly record struct EnforcerSet(
        UserEnforcer    User,
        SudoersEnforcer Sudoers,
        FileEnforcer    File,
        SystemdEnforcer Systemd,
        PackageEnforcer Package,
        SysctlEnforcer  Sysctl,
        SshdEnforcer    Sshd);

    /// Construct a fresh set of enforcers wired to <paramref name="auditOnly"/>.
    /// Cheap (no I/O in any constructor); built per policy because a single document
    /// can ask for a dry run, and once more for the reconciliation pass.
    private EnforcerSet BuildEnforcers(bool auditOnly) => new(
        new UserEnforcer   (_runner, auditOnly, _log),
        new SudoersEnforcer(_runner, auditOnly, _log, _sudoersDir),
        new FileEnforcer   (_runner, auditOnly, _log, _allowedFilePrefixes),
        new SystemdEnforcer(_runner, auditOnly, _log, _systemdDropinBase),
        new PackageEnforcer(_runner, auditOnly, _log),
        new SysctlEnforcer (_runner, auditOnly, _log, _sysctlDropinPath),
        new SshdEnforcer   (_runner, auditOnly, _log, _sshdDropinPath, _sshdPrivsepDir));

    private static string PolicyId(ApplicableLinuxPolicy p)
        => p.Document.TryGetProperty("policy_id", out var id) ? id.GetString() ?? p.Jti : p.Jti;

    private const string PublishedAtField = "published_at";

    /// When a policy was published. A renewal signs the same policy again and gives the token
    /// a new time, but keeps this one in the document. Documents of older nodes do not have it.
    private static ulong PublishedAt(ApplicableLinuxPolicy p)
        => p.Document.TryGetProperty(PublishedAtField, out var at)
            && at.ValueKind == JsonValueKind.Number && at.TryGetUInt64(out var seconds)
                ? seconds
                : p.Iat;

    /// The enforcement value "Disabled" switches a document off. It is treated as withdrawn:
    /// not applied, and what DDS set up because of it is cleaned up. Current nodes no longer
    /// send such documents, older ones do.
    private static bool IsSwitchedOff(JsonElement doc)
        => DirectiveJson.Str(doc, "enforcement") == "Disabled";

    /// Resolve a policy document's audit mode. `AuditOnly` is a device-wide veto: a
    /// document marked "Enforce" does not override it, or a machine an admin set to
    /// "only log" could still be changed. Without the veto the document decides, and an
    /// absent or unrecognized `enforcement` field means enforce.
    private bool ResolveDocAuditMode(JsonElement doc)
        => _config.AuditOnly
           || string.Equals(DirectiveJson.Str(doc, "enforcement"), "Audit", StringComparison.Ordinal);

    /// Extracts the set of DDS-managed resource keys declared in a linux policy section.
    /// Used to build the desired-state sets for reconciliation.
    private static void ExtractDesiredItems(
        JsonElement linux,
        HashSet<string> usernames,
        HashSet<string> paths,
        HashSet<string> packages,
        HashSet<string> sysctlKeys,
        HashSet<string> sudoersFilenames,
        HashSet<string> systemdDropinKeys,
        HashSet<string> groups)
    {
        if (linux.TryGetProperty("local_users", out var users) && users.ValueKind == JsonValueKind.Array)
        {
            foreach (var d in users.EnumerateArray())
            {
                var action = d.TryGetProperty("action", out var a) ? a.GetString() : null;
                if (action == "Create" || action == "Modify" || action == "Enable" || action == "Disable")
                {
                    var username = d.TryGetProperty("username", out var u) ? u.GetString() : null;
                    if (!string.IsNullOrWhiteSpace(username))
                        usernames.Add(username);

                    // Only count group memberships for directives that keep the user alive.
                    // Delete directives must not populate desiredGroups — otherwise the
                    // stale-group reconciliation pass would skip removing the membership even
                    // though the user is being deleted by the same cycle.
                    foreach (var groupKey in UserEnforcer.ExtractManagedGroups(d))
                        groups.Add(groupKey);
                }
            }
        }

        if (linux.TryGetProperty("files", out var files) && files.ValueKind == JsonValueKind.Array)
        {
            foreach (var d in files.EnumerateArray())
            {
                var action = d.TryGetProperty("action", out var a) ? a.GetString() : null;
                if (action == "Set" || action == "EnsureDir")
                {
                    var path = d.TryGetProperty("path", out var p) ? p.GetString() : null;
                    if (!string.IsNullOrWhiteSpace(path))
                        paths.Add(path);
                }
            }
        }

        if (linux.TryGetProperty("packages", out var pkgs) && pkgs.ValueKind == JsonValueKind.Array)
        {
            foreach (var d in pkgs.EnumerateArray())
            {
                var action = d.TryGetProperty("action", out var a) ? a.GetString() : null;
                if (action == "Install")
                {
                    var name = d.TryGetProperty("name", out var n) ? n.GetString() : null;
                    if (!string.IsNullOrWhiteSpace(name))
                        packages.Add(name);
                }
            }
        }

        if (linux.TryGetProperty("sysctl", out var sysctl) && sysctl.ValueKind == JsonValueKind.Array)
        {
            foreach (var d in sysctl.EnumerateArray())
            {
                var action = d.TryGetProperty("action", out var a) ? a.GetString() : null;
                if (action == "Set")
                {
                    var key = d.TryGetProperty("key", out var k) ? k.GetString() : null;
                    if (!string.IsNullOrWhiteSpace(key))
                        sysctlKeys.Add(key);
                }
            }
        }

        if (linux.TryGetProperty("sudoers", out var sudoers) && sudoers.ValueKind == JsonValueKind.Array)
        {
            foreach (var d in sudoers.EnumerateArray())
            {
                // A directive with non-empty content declares ownership of that drop-in filename.
                var filename = d.TryGetProperty("filename", out var fn) ? fn.GetString() : null;
                var content  = d.TryGetProperty("content",  out var co) ? co.GetString() : null;
                if (!string.IsNullOrWhiteSpace(filename) && !string.IsNullOrEmpty(content)
                    && SudoersEnforcer.IsSafeFilename(filename))
                    sudoersFilenames.Add(filename);
            }
        }

        if (linux.TryGetProperty("systemd", out var systemd) && systemd.ValueKind == JsonValueKind.Array)
        {
            foreach (var d in systemd.EnumerateArray())
            {
                var action = d.TryGetProperty("action", out var a) ? a.GetString() : null;
                if (action != "ConfigureDropin") continue;
                var unit = d.TryGetProperty("unit",        out var u)  ? u.GetString()  : null;
                var stem = d.TryGetProperty("dropin_name", out var sn) ? sn.GetString() : null;
                if (!string.IsNullOrWhiteSpace(unit) && !string.IsNullOrWhiteSpace(stem)
                    && SystemdEnforcer.IsSafeUnitName(unit) && SystemdEnforcer.IsSafeDropinStem(stem))
                    systemdDropinKeys.Add($"{unit}/{stem}");
            }
        }
    }

    /// Detects and handles items that were previously managed by DDS but are absent from
    /// the current policy set. Stale users are disabled (not deleted) to preserve home
    /// directories; stale files are deleted; stale packages are removed; stale sysctl
    /// keys are removed from the managed drop-in; stale sudoers drop-ins are deleted;
    /// stale systemd drop-in files are deleted; and the sshd drop-in is removed when
    /// no current policy declares an ssh field.
    private async Task ReconcileLinuxAsync(
        HashSet<string> desiredUsernames,
        HashSet<string> desiredPaths,
        HashSet<string> desiredPackages,
        HashSet<string> desiredSysctlKeys,
        HashSet<string> desiredSudoersFilenames,
        HashSet<string> desiredSystemdDropinKeys,
        HashSet<string> desiredGroups,
        bool hasSshPolicy,
        HashSet<string> failedRemovals,
        EnforcerSet enf,
        bool auditMode,
        CancellationToken ct)
    {
        var currentState = _stateStore.Load();
        var allChanges = new List<DirectiveResult>();

        // In audit mode the enforcers below dry-run (emitting [AUDIT] directives
        // for the report) and the managed inventory must be left untouched: the
        // stale items were not actually removed, so forgetting them would orphan
        // them (never reconciled once the agent returns to enforce) and corrupt
        // the safe-delete gate. The same holds for a clean-up that failed: the item
        // stays in the inventory and is tried again on the next poll. Only an
        // Applied result, or a Skipped one (stored under a name that is not valid),
        // takes an item out.
        async Task CleanUpAsync(
            string what, IEnumerable<string> managed, IReadOnlySet<string> desired, string removalTag,
            Func<IReadOnlySet<string>, Task<List<DirectiveResult>>> cleanUp,
            Action<DirectiveResult, string> forget)
        {
            var stale = managed
                .Where(i => !desired.Contains(i) && !failedRemovals.Contains(removalTag + i))
                .ToHashSet(StringComparer.Ordinal);
            if (stale.Count == 0) return;

            _log.LogDebug("Reconciliation: {Count} stale {What}(s) to clean up", stale.Count, what);
            var results = await IsolateAsync(
                $"{ReconciliationId}:{what}", $"Could not clean up the {what}s of withdrawn policies",
                () => cleanUp(stale)).ConfigureAwait(false);
            allChanges.AddRange(results);
            if (auditMode) return;
            foreach (var r in results.Where(r => r.Status is DirectiveStatus.Applied or DirectiveStatus.Skipped))
                if (r.Tag.Split(':', 3) is [_, _, var id])
                    forget(r, id);
        }

        await CleanUpAsync("user", currentState.ManagedUsernames, desiredUsernames, "user:delete:",
            stale => enf.User.ReconcileStaleUsersAsync(stale, ct),
            (r, id) =>
            {
                if (r.Status == DirectiveStatus.Applied && r.Tag.StartsWith("user:disable:", StringComparison.Ordinal))
                    _stateStore.RecordDisabledUsername(id);
                else
                    _stateStore.RemoveManagedUsername(id);
            }).ConfigureAwait(false);

        await CleanUpAsync("file", currentState.ManagedPaths, desiredPaths, "file:delete:",
            stale => Task.FromResult(enf.File.ReconcileStaleFiles(stale)),
            (_, id) => _stateStore.RemoveManagedPath(id)).ConfigureAwait(false);

        await CleanUpAsync("package", currentState.ManagedPackages, desiredPackages, "pkg:remove:",
            stale => enf.Package.ReconcileStalePackagesAsync(stale, ct),
            (_, id) => _stateStore.RemoveManagedPackage(id)).ConfigureAwait(false);

        // Sysctl: remove keys no longer declared in any current policy.
        allChanges.AddRange(await IsolateAsync(
            $"{ReconciliationId}:sysctl", "Could not clean up the kernel settings of withdrawn policies",
            () => enf.Sysctl.ReconcileStaleKeysAsync(desiredSysctlKeys, ct)).ConfigureAwait(false));

        await CleanUpAsync("sudo rule", currentState.ManagedSudoersFilenames, desiredSudoersFilenames, "sudoers:delete:",
            stale => enf.Sudoers.ReconcileStaleSudoersAsync(stale, ct),
            (_, id) => _stateStore.RemoveManagedSudoersFilename(id)).ConfigureAwait(false);

        await CleanUpAsync("service setting", currentState.ManagedSystemdDropins, desiredSystemdDropinKeys, "systemd:removedropin:",
            stale => enf.Systemd.ReconcileStaleDropinsAsync(stale, ct),
            (_, id) => _stateStore.RemoveManagedSystemdDropin(id)).ConfigureAwait(false);

        await CleanUpAsync("group membership", currentState.ManagedGroups, desiredGroups, "user:leave-group:",
            stale => enf.User.ReconcileStaleGroupsAsync(stale, ct),
            (_, id) => _stateStore.RemoveManagedGroup(id)).ConfigureAwait(false);

        // Sshd: remove the drop-in when no current policy declares an ssh field.
        if (!hasSshPolicy)
            allChanges.AddRange(await IsolateAsync(
                SshdEnforcer.RemoveTag, "Could not take the DDS SSH settings away again",
                () => enf.Sshd.ApplyAsync(null, ct)).ConfigureAwait(false));

        // The agent may be stopping: what was done is recorded above, the rest is
        // still in the inventory for the next start.
        ct.ThrowIfCancellationRequested();

        var failed = allChanges.Where(r => r.Status == DirectiveStatus.Failed).ToList();
        string? error = null;
        if (failed.Count > 0)
        {
            error = failed[0].Note!;
            if (failed.Count > 1)
                error += $" Other clean-ups that failed: {failed.Count - 1}; the policy agent's log lists them all.";
            LogOnce(ReconciliationId,
                $"Cleaning up after withdrawn policies is not finished. {string.Join(" ", failed.Select(r => r.Note))} Trying again every {_config.PollIntervalSeconds} s.");
            // Kept where dds-status looks, because the policy itself is gone by now.
            _stateStore.RecordApplied(ReconciliationId, "1", string.Empty, "failed", error);
        }
        else if (!auditMode)
        {
            _logged.Remove(ReconciliationId);
            _stateStore.RemovePolicy(ReconciliationId);
        }

        if (allChanges.Count == 0)
        {
            _reported.Remove(ReconciliationId);
            _logged.Remove($"{ReconciliationId}:results");
        }
        else
        {
            LogOnce($"{ReconciliationId}:results",
                $"Cleaning up after withdrawn policies: {string.Join("; ", allChanges.Select(r => r.Line))}",
                level: LogLevel.Information);
            var report = new AppliedReport
            {
                DeviceUrn  = _config.DeviceUrn,
                TargetId   = ReconciliationId,
                Version    = "1",
                Status     = failed.Count > 0 ? "failed" : "ok",
                Kind       = AppliedKind.Reconciliation,
                Directives = allChanges.ConvertAll(r => r.Line),
                Error      = error,
                AppliedAt  = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            };
            await SafeReportAsync(report, ct).ConfigureAwait(false);
        }
    }

    /// Runs one part of a poll so that an unexpected error in it becomes a failed result
    /// and never stops the other parts.
    private async Task<List<DirectiveResult>> IsolateAsync(
        string tag, string problem, Func<Task<List<DirectiveResult>>> run)
    {
        try
        {
            return await run().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "{Problem}", problem);
            return [DirectiveResult.Failed(tag, $"{problem}: {PlainText.Sentence(ex.Message)}")];
        }
    }

    /// Post an applied report without letting a transient node-side
    /// failure (network blip, HTTP non-2xx, rejected payload) abort the
    /// rest of the poll cycle. `IDdsNodeClient.ReportAppliedAsync`
    /// throws on any non-2xx; before
    /// this wrapper existed a single rejected report propagated out of
    /// `PollOnceAsync` and skipped every remaining policy plus the
    /// reconciliation pass. Mirrors the macOS agent's `ReportAsync`.
    /// Cancellation is allowed to propagate so shutdown stays prompt.
    /// A report that says the same as the last one is sent again only once an hour.
    private async Task SafeReportAsync(AppliedReport report, CancellationToken ct)
    {
        var content = string.Join('\n',
            report.Directives.Prepend(report.Error).Prepend(report.Status).Prepend(report.Version));
        if (_reported.TryGetValue(report.TargetId, out var last) && last.Content == content
            && DateTimeOffset.UtcNow - last.At < RepeatReportsAfter)
            return;

        try
        {
            await _client.ReportAppliedAsync(report, ct).ConfigureAwait(false);
            _reported[report.TargetId] = (content, DateTimeOffset.UtcNow);
            _logged.Remove($"report:{report.TargetId}");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogOnce($"report:{report.TargetId}",
                $"The result of {report.TargetId} could not be reported to dds-node, but it is recorded on this machine. {PollProblem.Describe(ex, _config)}", ex);
        }
    }

    /// Applies every section of the policy. A section that fails does not stop the next
    /// one, and what a section changed is recorded before the next one starts, so
    /// neither a failure nor a shutdown makes DDS forget something it created.
    private async Task<List<DirectiveResult>> ApplyLinuxSectionAsync(
        JsonElement linux, EnforcerSet enf, RestartMemory restarts,
        IReadOnlyDictionary<string, string> overruled, bool from184, CancellationToken ct)
    {
        var all = new List<DirectiveResult>();
        var state = _stateStore.Load();

        async Task SectionAsync(
            string property, Func<IReadOnlyList<JsonElement>, Task<List<DirectiveResult>>> apply,
            bool oneByOne = false)
        {
            var directives = new List<JsonElement>();
            foreach (var d in GetArray(linux, property))
            {
                if (SharedSettings.NameOf(property, d) is { } name && overruled.TryGetValue(name, out var winner))
                    all.Add(SharedSettings.NotUsed(name, winner));
                else
                    directives.Add(d);
            }

            // What is already there is never recorded as made by DDS. So where that matters,
            // each thing is recorded before the next one starts: after a power failure,
            // what DDS made must not look like something that was there before.
            foreach (var part in oneByOne ? directives.Chunk(1) : [directives.ToArray()])
            {
                var results = await IsolateAsync(
                    $"section:{property}", $"Could not apply the {property} section",
                    () => apply(part)).ConfigureAwait(false);
                RecordManagedResources(results);
                all.AddRange(results);
                ct.ThrowIfCancellationRequested();
            }
        }

        await SectionAsync("local_users", d => enf.User.ApplyAsync(
            d, state.ManagedUsernames, ct, state.DisabledUsernames), oneByOne: true).ConfigureAwait(false);

        await SectionAsync("sudoers", d => enf.Sudoers.ApplyAsync(
            d, ct, state.ManagedSudoersFilenames), oneByOne: true).ConfigureAwait(false);

        // Packages before files and services: a package brings the service and the
        // folders the later sections configure.
        await SectionAsync("packages", d => enf.Package.ApplyAsync(
            d, state.ManagedPackages, ct, from184), oneByOne: true).ConfigureAwait(false);

        // Also true for a unit file that was already there: systemd may not have read it yet.
        var unitFilesWritten = false;
        await SectionAsync("files", async d =>
        {
            var results = await enf.File.ApplyAsync(d, state.ManagedPaths, ct).ConfigureAwait(false);
            foreach (var r in results) restarts.Observe(r.Tag, r.Status);
            unitFilesWritten |= results.Any(r => r.Status == DirectiveStatus.Applied
                && r.Tag.Split(':', 3) is ["file", "set" or "exists", var path]
                && path.StartsWith($"{_systemdDropinBase ?? "/etc/systemd/system"}/", StringComparison.Ordinal));
            return results;
        }, oneByOne: true).ConfigureAwait(false);

        await SectionAsync("systemd", d => enf.Systemd.ApplyAsync(
            d, ct, restarts, unitFilesWritten, state.ManagedSystemdDropins)).ConfigureAwait(false);
        await SectionAsync("sysctl", d => enf.Sysctl.ApplyAsync(d, ct)).ConfigureAwait(false);

        // Without an ssh section there is nothing to do here: another policy may own the
        // SSH settings. The clean-up pass removes them once no policy does.
        await SectionAsync("ssh", async d =>
        {
            if (d is not [var ssh]) return [];
            if (!from184 || enf.Sshd.HoldBack(ssh) is not { } onHold)
                return await enf.Sshd.ApplyAsync(ssh, ct).ConfigureAwait(false);
            // Not used, so the settings of another policy that was withdrawn must go now.
            return state.SshSettingsWritten
                ? [onHold, .. await enf.Sshd.ApplyAsync(null, ct).ConfigureAwait(false)]
                : [onHold];
        }).ConfigureAwait(false);

        return all;
    }

    private static IReadOnlyList<JsonElement> GetArray(JsonElement parent, string property)
    {
        if (!parent.TryGetProperty(property, out var el)) return [];
        return el.ValueKind switch
        {
            JsonValueKind.Array  => el.EnumerateArray().ToList(),
            JsonValueKind.Object => [el], // ssh
            _                    => [],
        };
    }

    // Parse directive tags emitted by enforcers (e.g. "user:create:alice") and
    // register the affected resource in the applied state store so that future
    // Delete / Remove operations pass the DDS-managed safety check.
    //
    // Only results that are really applied count. A dry run did NOT touch the host, and
    // recording it would let DDS later delete something it never created; a failed
    // directive created nothing, and a failed removal is still there. The actions "exists"
    // and "dropinexists" are not listed: DDS did not make those.
    private void RecordManagedResources(IEnumerable<DirectiveResult> results)
    {
        foreach (var r in results)
        {
            // Nothing was done for an account that does not exist, but it must be forgotten.
            if (r.Status != DirectiveStatus.Applied
                && !(r.Status == DirectiveStatus.Skipped && r.Tag.StartsWith("user:absent:", StringComparison.Ordinal)))
                continue;
            var parts = r.Tag.Split(':', 3);
            if (parts.Length != 3) continue;
            var (category, action, id) = (parts[0], parts[1], parts[2]);

            switch (category)
            {
                case "user" when action == "create":
                    _stateStore.RecordManagedUsername(id);
                    break;
                case "user" when action == "delete" || action == "absent":
                    _stateStore.RemoveManagedUsername(id);
                    break;
                case "user" when action is "modify" or "enable" or "disable":
                    // Back under policy control after it had been withdrawn. Accounts DDS
                    // did not create are not in this set and stay unmanaged.
                    if (_stateStore.Load().DisabledUsernames.Contains(id))
                        _stateStore.RecordManagedUsername(id);
                    break;
                case "user" when action == "join-group":
                    _stateStore.RecordManagedGroup(id);
                    break;
                case "file" when action == "set" || action == "ensuredir":
                    _stateStore.RecordManagedPath(id);
                    break;
                case "file" when action == "delete":
                    _stateStore.RemoveManagedPath(id);
                    break;
                case "pkg" when action == "install":
                    _stateStore.RecordManagedPackage(id);
                    break;
                case "pkg" when action == "remove":
                    _stateStore.RemoveManagedPackage(id);
                    break;
                case "sudoers" when action == "set":
                    _stateStore.RecordManagedSudoersFilename(id);
                    break;
                case "sudoers" when action == "delete":
                    _stateStore.RemoveManagedSudoersFilename(id);
                    break;
                case "systemd" when action == "configuredropin":
                    _stateStore.RecordManagedSystemdDropin(id);
                    break;
                case "systemd" when action == "removedropin":
                    _stateStore.RemoveManagedSystemdDropin(id);
                    break;
                case "sshd" when action == "set":
                    _stateStore.RecordSshSettingsWritten();
                    break;
            }
        }
    }

    /// The hash of what a document says. When it was published is not part of it: a renewal
    /// may add that to an old document, and nothing has to be applied again for it.
    internal static string ContentHash(JsonElement doc)
    {
        var raw = doc.GetRawText();
        if (doc.ValueKind == JsonValueKind.Object && doc.TryGetProperty(PublishedAtField, out _))
            raw = "{" + string.Join(",", doc.EnumerateObject()
                .Where(p => p.Name != PublishedAtField)
                .Select(p => $"\"{p.Name}\":{p.Value.GetRawText()}")) + "}";
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return $"sha256:{Convert.ToHexString(bytes).ToLowerInvariant()}";
    }

}
