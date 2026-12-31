// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.State;

namespace DDS.PolicyAgent.Enforcers;

/// <summary>
/// Enforcement mode, mirroring the Rust <c>Enforcement</c> enum.
/// </summary>
public enum EnforcementMode
{
    /// <summary>Log what would change but don't apply.</summary>
    Audit,
    /// <summary>Apply the change.</summary>
    Enforce,
}

/// <summary>
/// Outcome of a single directive application.
/// </summary>
public sealed record EnforcementOutcome(
    EnforcementStatus Status,
    string? Error = null,
    IReadOnlyList<string>? Changes = null);

public enum EnforcementStatus
{
    Ok,
    Failed,
    Skipped,
}

/// <summary>
/// Thrown when DDS deliberately does not carry out a directive and
/// trying again would give the same answer, for example deleting an
/// account DDS did not create. The message is shown to the admin.
/// Reported as skipped, not failed, so it is not retried every minute.
/// </summary>
public sealed class DirectiveRefusedException : InvalidOperationException
{
    public DirectiveRefusedException(string message) : base(message) { }
}

/// <summary>
/// Collects the results of the directives in one section, so that one
/// directive that fails or is refused does not stop the others.
/// </summary>
internal sealed class SectionResult
{
    private readonly List<string> _changes = [];
    private string? _firstFailure;
    private string? _firstRefusal;
    private int _applied;
    private int _refused;

    public void Applied(string change)
    {
        _changes.Add(change);
        _applied++;
    }

    public void Failed(string directive, string reason)
    {
        _changes.Add($"FAILED: {directive} — {reason}");
        _firstFailure ??= reason;
    }

    public void Refused(string directive, string reason)
    {
        _changes.Add($"[SKIPPED] {directive} — {reason}");
        _firstRefusal ??= reason;
        _refused++;
    }

    public EnforcementOutcome ToOutcome()
    {
        if (_firstFailure is not null)
            return new EnforcementOutcome(EnforcementStatus.Failed, _firstFailure, _changes);
        // Something was applied and something refused: the section counts
        // as applied, but the reason still reaches the admin.
        var status = _refused > 0 && _applied == 0
            ? EnforcementStatus.Skipped
            : EnforcementStatus.Ok;
        return new EnforcementOutcome(status, _firstRefusal, _changes);
    }
}

/// <summary>
/// A pluggable enforcer that knows how to apply one category of
/// Windows policy directives (registry, accounts, password policy,
/// services, or software installation). Each enforcer is
/// <b>idempotent</b>: it reads current state first and only writes
/// deltas.
/// <para>
/// Phase C ships all enforcers as <b>log-only stubs</b> — they
/// report what they <em>would</em> do, regardless of
/// <paramref name="mode"/>. Real Win32 implementations land in
/// Phases D–F.
/// </para>
/// </summary>
public interface IEnforcer
{
    /// <summary>
    /// Human-readable name (e.g. "Registry", "Account").
    /// </summary>
    string Name { get; }

    /// <summary>
    /// Apply a JSON element representing the directive payload.
    /// The element is one member of the <c>WindowsSettings</c>
    /// bundle (e.g. the <c>registry</c> array or the
    /// <c>password_policy</c> object).
    /// </summary>
    /// <param name="inventory">
    /// What DDS manages on this machine. The enforcer records each item
    /// as soon as the change succeeded, and never in audit mode.
    /// </param>
    Task<EnforcementOutcome> ApplyAsync(
        JsonElement directive,
        EnforcementMode mode,
        IManagedInventory inventory,
        CancellationToken ct = default);
}

public static class EnforcerExtensions
{
    public static Task<EnforcementOutcome> ApplyAsync(
        this IEnforcer enforcer,
        JsonElement directive,
        EnforcementMode mode,
        CancellationToken ct = default)
        => enforcer.ApplyAsync(directive, mode, NoInventory.Instance, ct);
}
