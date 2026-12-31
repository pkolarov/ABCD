// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using DDS.PolicyAgent.Client;
using DDS.PolicyAgent.Config;
using DDS.PolicyAgent.Enforcers;
using DDS.PolicyAgent.HostState;
using DDS.PolicyAgent.State;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent;

/// <summary>
/// Background worker that polls dds-node once a minute for
/// <c>WindowsPolicyDocument</c> and <c>SoftwareAssignment</c>
/// documents scoped to this device, then dispatches them through
/// the registered enforcers.
///
/// <para>
/// <b>AD-04 / AD-05 / AD-06 (AD coexistence Phase 2):</b> the
/// worker reads <see cref="IJoinStateProbe"/> at the top of each
/// poll cycle and routes every <see cref="EnforcementMode"/>
/// argument through <see cref="EffectiveMode"/>. On
/// <see cref="JoinState.AdJoined"/>, <see cref="JoinState.HybridJoined"/>,
/// or <see cref="JoinState.Unknown"/> the effective mode is forced
/// to <see cref="EnforcementMode.Audit"/> so DDS never mutates host
/// state on a directory-managed machine. On
/// <see cref="JoinState.EntraOnlyJoined"/> the worker short-circuits
/// to a heartbeat-only loop reporting <c>unsupported_entra</c>.
/// </para>
/// </summary>
public sealed partial class Worker : BackgroundService
{
    private readonly IDdsNodeClient _client;
    private readonly IAppliedStateStore _stateStore;
    private readonly IJoinStateProbe _joinState;
    private readonly AgentConfig _config;
    private readonly ILogger<Worker> _log;
    private readonly RegistryEnforcer _registryEnforcer;
    private readonly AccountEnforcer _accountEnforcer;
    private readonly PasswordPolicyEnforcer _passwordPolicyEnforcer;
    private readonly SoftwareInstaller _softwareInstaller;
    private readonly ServiceEnforcer _serviceEnforcer;

    /// <summary>
    /// JoinState observed at the previous poll cycle. Used to detect
    /// transitions and force a one-time audit re-pass for unchanged
    /// documents — otherwise a workgroup → AD transition would
    /// silently skip the audit pass that proves DDS stopped
    /// enforcing.
    /// </summary>
    private JoinState? _previousJoinState;

    private string? _lastPollError;

    // The last report of each target that the node accepted. The node keeps
    // every report for good in its audit log, so a policy that fails for a
    // week must not send one every minute.
    private readonly Dictionary<string, (string Content, DateTimeOffset At)> _reported = new(StringComparer.Ordinal);
    internal TimeSpan RepeatReportsAfter { get; init; } = TimeSpan.FromHours(1);

    // Accept concrete enforcer types so the DI container resolves them
    // directly and we can call reconciliation methods.
    public Worker(
        IDdsNodeClient client,
        IAppliedStateStore stateStore,
        IJoinStateProbe joinState,
        IOptions<AgentConfig> config,
        ILogger<Worker> log,
        RegistryEnforcer registryEnforcer,
        AccountEnforcer accountEnforcer,
        PasswordPolicyEnforcer passwordPolicyEnforcer,
        SoftwareInstaller softwareInstaller,
        ServiceEnforcer serviceEnforcer)
    {
        _client = client;
        _stateStore = stateStore;
        _joinState = joinState;
        _config = config.Value;
        _log = log;
        _registryEnforcer = registryEnforcer;
        _accountEnforcer = accountEnforcer;
        _passwordPolicyEnforcer = passwordPolicyEnforcer;
        _softwareInstaller = softwareInstaller;
        _serviceEnforcer = serviceEnforcer;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(_config.DeviceUrn))
        {
            _log.LogError("DeviceUrn is not configured — cannot start policy agent");
            return;
        }

        if (string.IsNullOrWhiteSpace(_config.PinnedNodePubkeyB64))
        {
            _log.LogError("PinnedNodePubkeyB64 is not configured — cannot start policy agent");
            return;
        }

        _log.LogInformation(
            "DDS Policy Agent started. device={DeviceUrn} poll={Interval}s node={NodeUrl}",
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

        _log.LogInformation("DDS Policy Agent stopping");
    }

    /// <summary>
    /// One poll. A failure is logged as one line that says what to do.
    /// The same failure is logged once, not every minute.
    /// </summary>
    internal async Task RunPollCycleAsync(CancellationToken ct)
    {
        try
        {
            // AD-04/AD-06: re-probe join state every cycle so
            // workgroup → AD or workgroup → Entra transitions take
            // effect on the next poll, not at the next service
            // restart. The probe is cheap (cached in
            // WindowsJoinStateProbe) so this is essentially free.
            _joinState.Refresh();
            var hostState = _joinState.Detect();

            if (hostState == JoinState.EntraOnlyJoined)
            {
                await EmitEntraHeartbeatAsync(ct).ConfigureAwait(false);
            }
            else
            {
                await PollAndApplyAsync(hostState, ct).ConfigureAwait(false);
            }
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

    /// <summary>
    /// AD-04 effective-mode wrapper. Force <see cref="EnforcementMode.Audit"/>
    /// on AD/Hybrid/Unknown hosts so no enforcer ever writes through to
    /// directory-managed state. <see cref="JoinState.EntraOnlyJoined"/>
    /// never reaches this helper because <see cref="ExecuteAsync"/>
    /// short-circuits before <see cref="PollAndApplyAsync"/> runs.
    /// </summary>
    internal static EnforcementMode EffectiveMode(EnforcementMode requested, JoinState host)
        => host switch
        {
            JoinState.AdJoined or JoinState.HybridJoined or JoinState.Unknown
                => EnforcementMode.Audit,
            _ => requested,
        };

    /// <summary>
    /// AD-04/AD-07 reason that explains why the effective mode differs
    /// from the requested mode. Returns null when no override applied.
    /// </summary>
    internal static string? EffectiveModeReason(JoinState host)
        => host switch
        {
            JoinState.AdJoined or JoinState.HybridJoined => AppliedReason.AuditDueToAdCoexistence,
            JoinState.Unknown => AppliedReason.AuditDueToUnknownHostState,
            _ => null,
        };

    private async Task EmitEntraHeartbeatAsync(CancellationToken ct)
    {
        // AD-06: a heartbeat report once an hour, no enforcer dispatch,
        // no reconciliation. Operators see clear evidence that the
        // agent is alive and refusing on Entra-only hosts. The node only
        // accepts ok, failed and skipped; it refuses a report with any
        // other status.
        var apply = new ApplyBundleResult(
            "skipped", [],
            "This PC is joined to Microsoft Entra ID only. DDS policies are not supported on "
            + "such PCs, so nothing was applied.");
        _previousJoinState = JoinState.EntraOnlyJoined;
        await ReportAsync(
            "_host_state", "1", apply, AppliedReason.UnsupportedEntra,
            AppliedKind.HostState, ct)
            .ConfigureAwait(false);
        _log.LogInformation(
            "Host is Entra-only joined — DDS policy enforcement is unsupported. Skipping poll.");
    }

    internal async Task PollAndApplyAsync(JoinState hostState, CancellationToken ct)
    {
        // Host-state-forced audit: AD/Hybrid/Unknown hosts always freeze. A
        // document authored enforcement:"Audit" must ALSO freeze the reconcile
        // pass even on a workgroup host — tracked in sawAuditDocument below and
        // combined into reconcileAudit before the reconciliation call.
        var hostForcedAudit = EffectiveMode(EnforcementMode.Enforce, hostState) == EnforcementMode.Audit;
        var modeReason = EffectiveModeReason(hostState);
        var sawAuditDocument = false;
        var transitionDetected = _previousJoinState is not null
                                 && _previousJoinState.Value != hostState;
        if (transitionDetected)
        {
            _log.LogInformation(
                "JoinState transition detected: {Previous} -> {Current}",
                _previousJoinState!.Value, hostState);
        }

        // Collect desired managed items across all policies for reconciliation
        var desired = new DesiredItems();
        var enforced = new DesiredItems(); // the same without audit documents

        // --- policies ---
        var policies = await _client
            .GetPoliciesAsync(_config.DeviceUrn, ct)
            .ConfigureAwait(false);
        _log.LogDebug("Received {Count} applicable policies", policies.Count);

        var policyIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in policies.Where(p => !IsSwitchedOff(p.Document)))
        {
            var hash = ContentHash(p.Document);
            var policyId = ReadText(p.Document, "policy_id") ?? p.Jti;
            var version = ReadText(p.Document, "version") ?? "0";
            policyIds.Add(policyId);

            var requestedEnforcement = ParseMode(ReadText(p.Document, "enforcement"));
            var effective = EffectiveMode(requestedEnforcement, hostState);
            if (effective == EnforcementMode.Audit) sawAuditDocument = true;

            // Always extract desired items for reconciliation, even if unchanged
            if (p.Document.TryGetProperty("windows", out var win)
                && win.ValueKind == JsonValueKind.Object)
            {
                foreach (var section in desired.AddFrom(win))
                {
                    _log.LogWarning(
                        "Policy {Id} v{V}: the {Section} section cannot be read. Nothing of that "
                        + "kind is cleaned up until the policy is corrected.",
                        policyId, version, section);
                }
                if (effective == EnforcementMode.Enforce)
                    enforced.AddFrom(win);
            }

            // AD-04: a transition since the last apply must force a one-shot
            // re-evaluation even when the content hash is unchanged, so the
            // audit log proves DDS reacted to the host-state change.
            var contentChanged = _stateStore.HasChanged(policyId, hash);
            var hostStateChanged = HostStateChangedSinceApply(policyId, isSoftware: false, hostState);
            if (!contentChanged && !hostStateChanged)
            {
                _log.LogDebug("Policy {Id} v{V} unchanged — skip", policyId, version);
                continue;
            }

            ApplyBundleResult apply;
            if (p.Document.TryGetProperty("windows", out var winApply)
                && winApply.ValueKind == JsonValueKind.Object)
            {
                apply = await DispatchWindowsBundle(winApply, effective, ct).ConfigureAwait(false);
            }
            else
            {
                apply = new ApplyBundleResult("skipped", [], null);
            }

            var reason = ResolveReason(modeReason, transitionDetected, hostStateChanged && !contentChanged);
            // B-3: report and record the actual outcome status, not a
            // hardcoded "ok". A failed enforcement must remain re-eligible
            // on the next poll so transient failures don't latch.
            await ReportAsync(policyId, version, apply, reason,
                AppliedKind.Policy, ct).ConfigureAwait(false);
            _stateStore.RecordApplied(
                policyId, version, hash, StateStatus(apply, effective), isSoftware: false, hostState,
                apply.Error);
        }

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

            // Track desired software for reconciliation
            desired.For(ManagedCategory.Software).Add(pkgId);

            // Read the per-document enforcement field (mirrors the macOS fix in pass 116).
            // Then layer host-state on top via EffectiveMode so AD/Hybrid/Unknown always
            // short-circuit to audit regardless of the document-level field. This comes
            // before the "unchanged" check: an unchanged audit assignment still freezes
            // the cleanup below.
            var requestedSoftware = ParseMode(ReadText(s.Document, "enforcement"));
            var effectiveSoftware = EffectiveMode(requestedSoftware, hostState);
            if (effectiveSoftware == EnforcementMode.Audit) sawAuditDocument = true;
            else enforced.For(ManagedCategory.Software).Add(pkgId);

            var contentChanged = _stateStore.HasChanged(pkgId, hash);
            var hostStateChanged = HostStateChangedSinceApply(pkgId, isSoftware: true, hostState);
            if (!contentChanged && !hostStateChanged)
            {
                _log.LogDebug("Software {Id} v{V} unchanged — skip", pkgId, version);
                continue;
            }

            var outcome = await RunSectionAsync("software", () => _softwareInstaller
                .ApplyAsync(s.Document, effectiveSoftware, _stateStore, ct))
                .ConfigureAwait(false);

            // B-3: capture the real status from the installer so a
            // failed install is reported and isn't suppressed by
            // HasChanged on the next poll.
            var apply = ApplyBundleResult.FromOutcome(outcome);
            var reason = ResolveReason(modeReason, transitionDetected, hostStateChanged && !contentChanged);
            await ReportAsync(pkgId, version, apply, reason,
                AppliedKind.Software, ct).ConfigureAwait(false);
            _stateStore.RecordApplied(
                pkgId, version, hash, StateStatus(apply, effectiveSoftware), isSoftware: true, hostState,
                apply.Error);
        }

        // On a domain-joined PC every document is audited, so the two sets
        // tell nothing apart there. Nothing is cleaned up on it either.
        if (!hostForcedAudit)
            CheckInventoryOfOlderAgent(desired, enforced);

        // --- reconciliation pass ---
        // Freeze the reconcile pass when the host forces audit OR any applicable
        // document this cycle was authored enforcement:"Audit". Without the
        // latter, a workgroup host would destructively reconcile items that an
        // audit document only ever dry-ran — deleting host state DDS never wrote.
        var reconcileAudit = hostForcedAudit || sawAuditDocument;
        var reconcileReason = modeReason
            ?? (sawAuditDocument ? AppliedReason.AuditDueToDocumentEnforcement : null);
        await ReconcileAsync(
            desired, hostState, reconcileAudit, reconcileReason, ct).ConfigureAwait(false);

        _stateStore.ForgetMissing(policyIds, isSoftware: false);
        _stateStore.ForgetMissing(packageIds, isSoftware: true);
        ForgetReports(policyIds, packageIds);
        _previousJoinState = hostState;
    }

    /// <summary>
    /// v1.8.4 and older recorded everything an audit policy asked for as if
    /// DDS had put it on the machine. When the trial ends, that would
    /// disable accounts and delete settings that were there before DDS.
    /// </summary>
    private void CheckInventoryOfOlderAgent(DesiredItems desired, DesiredItems enforced)
    {
        var state = _stateStore.Load();
        if (state.InventoryChecked)
            return;

        foreach (var (category, items) in state.ManagedItems)
        {
            if (desired.IsIncomplete(category))
                continue;
            var triedOut = items
                .Where(item => item.Value.LastOutcome == "audit"
                    && desired.For(category).Contains(item.Key)
                    && !enforced.For(category).Contains(item.Key))
                .Select(item => item.Key)
                .ToList();
            foreach (var key in triedOut)
            {
                items.Remove(key);
                _log.LogInformation(
                    "{Item} ({Category}) is only named by an audit policy, so DDS will not clean it up later",
                    key, category);
            }
        }
        state.InventoryChecked = true;
        _stateStore.Save(state);
    }

    private bool HostStateChangedSinceApply(string targetId, bool isSoftware, JoinState current)
    {
        var prior = _stateStore.GetHostStateAtApply(targetId, isSoftware);
        // Never-applied or pre-AD-04 entry without a stamped host state:
        // HasChanged already covers the "never seen" case so we don't
        // need to force a second pass for that.
        if (prior is null) return false;
        return prior.Value != current;
    }

    internal static string? ResolveReason(
        string? modeReason, bool transitionDetected, bool hostStateOnlyChange)
    {
        if (transitionDetected || hostStateOnlyChange)
        {
            if (modeReason is null)
                return AppliedReason.HostStateTransitionDetected;
            return AppliedReason.Combine(modeReason, AppliedReason.HostStateTransitionDetected);
        }
        return modeReason;
    }

    /// <summary>
    /// Compare the current desired state with previously managed items.
    /// In <paramref name="auditMode"/> the inventory is updated but
    /// stale items are kept and marked frozen rather than removed —
    /// AD/Hybrid/Unknown hosts may now own those keys/accounts/MSIs and
    /// silent unwind could damage the host.
    /// </summary>
    private async Task ReconcileAsync(
        DesiredItems desired,
        JoinState hostState,
        bool auditMode,
        string? modeReason,
        CancellationToken ct)
    {
        var changes = new List<string>();
        var mode = auditMode ? EnforcementMode.Audit : EnforcementMode.Enforce;

        void Reconcile(
            string category, string description,
            Func<IReadOnlySet<string>, ICollection<string>, List<string>> cleanUp,
            bool reportOnly = false)
            => changes.AddRange(ReconcileCategory(
                category, desired, hostState, auditMode, modeReason, description, cleanUp, reportOnly));

        Reconcile(ManagedCategory.Registry, "registry entries to clean up",
            (stale, failed) => _registryEnforcer.ReconcileStaleItems(stale, mode, failed));
        Reconcile(ManagedCategory.Accounts, "accounts to disable",
            (stale, failed) => _accountEnforcer.ReconcileStaleAccounts(stale, mode, failed, _stateStore));
        Reconcile(ManagedCategory.AccountGroups, "group memberships to remove",
            (stale, failed) => _accountEnforcer.ReconcileStaleGroups(stale, mode, failed));
        Reconcile(ManagedCategory.Software, "software packages to uninstall",
            (stale, failed) => _softwareInstaller.ReconcileStalePackages(stale, mode, failed, _stateStore));

        // Service configuration and password policy are only reported: DDS
        // does not record what was set before, so it cannot put it back.
        Reconcile(ManagedCategory.Services, "service settings to review by hand",
            (stale, _) => _serviceEnforcer.ReconcileStaleServices(stale, mode), reportOnly: true);
        Reconcile(ManagedCategory.PasswordPolicy, "password policy to review by hand",
            (_, _) => _passwordPolicyEnforcer.ReconcileStalePolicy(mode), reportOnly: true);

        if (changes.Count == 0)
        {
            _reported.Remove(ReportKey(AppliedKind.Reconciliation, "_reconciliation"));
            return;
        }

        var firstFailure = changes.FirstOrDefault(
            c => c.StartsWith("FAILED:", StringComparison.Ordinal));
        _log.LogInformation("Reconciliation finished: {Count} entries", changes.Count);
        await ReportAsync(
            "_reconciliation", "1",
            new ApplyBundleResult(firstFailure is null ? "ok" : "failed", changes, firstFailure),
            modeReason, AppliedKind.Reconciliation, ct).ConfigureAwait(false);
    }

    private List<string> ReconcileCategory(
        string category,
        DesiredItems desired,
        JoinState hostState,
        bool auditMode,
        string? modeReason,
        string description,
        Func<IReadOnlySet<string>, ICollection<string>, List<string>> cleanUp,
        bool reportOnly)
    {
        // A policy whose entries cannot be read may still want any of
        // these items, so nothing in this category counts as withdrawn.
        if (desired.IsIncomplete(category))
            return [];

        // **L-15 (pre-prod review 2026-07-24)**: diff on the prefix-free
        // body, not the raw string. Managed registry keys now carry an
        // explicit `K:` / `V:` discriminator; a raw set difference across
        // the upgrade boundary would see every legacy-encoded previous
        // entry as absent from the newly-prefixed desired set and delete
        // still-wanted registry state on the first poll after upgrade.
        // Comparing bodies makes the two encodings equal; the *original*
        // previous string is what gets handed to the reconciler, so
        // `ParseManagedKey` still applies precise semantics to prefixed
        // entries and the legacy heuristic to old ones.
        static string Identity(string category, string key)
            => category == ManagedCategory.Registry ? RegistryEnforcer.ManagedKeyBody(key) : key;

        var previous = _stateStore.GetManagedItems(category);
        var previousIds = new HashSet<string>(
            previous.Select(k => Identity(category, k)), StringComparer.OrdinalIgnoreCase);
        var desiredIds = new HashSet<string>(
            desired.For(category).Select(k => Identity(category, k)), StringComparer.OrdinalIgnoreCase);
        var stale = new HashSet<string>(
            previous.Where(k => !desiredIds.Contains(Identity(category, k))),
            StringComparer.OrdinalIgnoreCase);

        List<string> changes = [];
        var failed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (stale.Count > 0 && (!auditMode || reportOnly))
        {
            // AD-05: only invoke the destructive reconciler in workgroup
            // mode. Audit mode logs the would-be cleanup via the record
            // store's audit_frozen marker and skips the write.
            _log.LogInformation("Reconciliation: {Count} {What}", stale.Count, description);
            changes = cleanUp(stale, failed);
        }
        else if (stale.Count > 0)
        {
            _log.LogInformation(
                "Reconciliation (audit-frozen): {Count} {What}, left in place ({Reason})",
                stale.Count, description, modeReason);
        }

        // The enforcers added what they applied. What a policy wants but
        // DDS did not put there is not DDS's to clean up later. An item
        // leaves the inventory only after its cleanup succeeded.
        var managed = new HashSet<string>(
            desired.For(category).Where(k => previousIds.Contains(Identity(category, k))),
            StringComparer.OrdinalIgnoreCase);
        managed.UnionWith(failed);
        _stateStore.RecordManagedItems(category, managed, hostState, auditMode, modeReason);
        return changes;
    }

    private async Task<ApplyBundleResult> DispatchWindowsBundle(
        JsonElement win, EnforcementMode mode, CancellationToken ct)
    {
        var outcomes = new List<EnforcementOutcome>();

        if (win.TryGetProperty("registry", out var reg)
            && reg.ValueKind == JsonValueKind.Array)
        {
            outcomes.Add(await RunSectionAsync("registry",
                () => _registryEnforcer.ApplyAsync(reg, mode, _stateStore, ct)).ConfigureAwait(false));
        }

        if (win.TryGetProperty("local_accounts", out var acct)
            && acct.ValueKind == JsonValueKind.Array)
        {
            outcomes.Add(await RunSectionAsync("local_accounts",
                () => _accountEnforcer.ApplyAsync(acct, mode, _stateStore, ct)).ConfigureAwait(false));
        }

        if (win.TryGetProperty("password_policy", out var pp)
            && pp.ValueKind == JsonValueKind.Object)
        {
            outcomes.Add(await RunSectionAsync("password_policy",
                () => _passwordPolicyEnforcer.ApplyAsync(pp, mode, _stateStore, ct)).ConfigureAwait(false));
        }

        if (win.TryGetProperty("services", out var svc)
            && svc.ValueKind == JsonValueKind.Array)
        {
            outcomes.Add(await RunSectionAsync("services",
                () => _serviceEnforcer.ApplyAsync(svc, mode, _stateStore, ct)).ConfigureAwait(false));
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
        string targetId, string version, ApplyBundleResult apply,
        string? reason, string kind, CancellationToken ct)
    {
        var key = ReportKey(kind, targetId);
        var content = RandomFileName().Replace(
            string.Join('\n', [version, reason, apply.Status, apply.Error, .. apply.Directives]), string.Empty);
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
                Reason = reason,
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
