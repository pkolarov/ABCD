// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.MacOS.State;

namespace DDS.PolicyAgent.MacOS.Enforcers;

public enum EnforcementMode
{
    Audit,
    Enforce,
}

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
/// trying again would give the same answer: a protected account, or
/// something macOS does not allow. The message is shown to the admin.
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

public interface IEnforcer
{
    string Name { get; }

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
