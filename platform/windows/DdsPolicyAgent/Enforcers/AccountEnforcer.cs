// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.HostState;
using DDS.PolicyAgent.State;
using Microsoft.Extensions.Logging;

namespace DDS.PolicyAgent.Enforcers;

/// <summary>
/// Enforces <c>WindowsSettings.local_accounts</c> directives by
/// dispatching through <see cref="IAccountOperations"/>.
///
/// <b>v1 scope decision:</b> refuses all operations on domain-joined
/// machines (classic AD or hybrid AD+Entra). The AD-coexistence
/// audit-only override for the other surfaces is Phase 2; account
/// mutation stays refused on AD/Hybrid even after that.
///
/// <para>
/// <b>Security:</b> <c>username</c> and group names are validated
/// against Windows SAM constraints before any Win32 call. Strings
/// outside the allowed character set are rejected with
/// <see cref="EnforcementStatus.Failed"/> to prevent a compromised
/// dds-node from injecting invalid user or group names into Win32 APIs.
/// </para>
/// </summary>
public sealed class AccountEnforcer : IEnforcer
{
    private readonly IAccountOperations _ops;
    private readonly IJoinStateProbe _joinState;
    private readonly ILogger<AccountEnforcer> _log;
    public string Name => "Account";

    public AccountEnforcer(
        IAccountOperations ops,
        IJoinStateProbe joinState,
        ILogger<AccountEnforcer> log)
    {
        _ops = ops;
        _joinState = joinState;
        _log = log;
    }

    /// <summary>
    /// Refusal reason when the host state forbids account mutation, or
    /// null when enforcement may proceed. Distinguishes "genuinely
    /// domain-joined" from "join state could not be determined" so the
    /// audit trail and event log do not report a workgroup machine with
    /// a failing probe as domain-joined.
    /// </summary>
    private string? HostStateRefusalReason() =>
        _joinState.Detect() switch
        {
            JoinState.AdJoined or JoinState.HybridJoined =>
                "domain-joined machines are out of scope for v1",
            JoinState.Unknown =>
                "host join state could not be determined; refusing account changes (fail-closed)",
            _ => null,
        };

    public Task<EnforcementOutcome> ApplyAsync(
        JsonElement directive, EnforcementMode mode, IManagedInventory inventory,
        CancellationToken ct = default)
    {
        if (directive.ValueKind != JsonValueKind.Array)
            return Task.FromResult(new EnforcementOutcome(EnforcementStatus.Skipped));

        // Domain-join guard (v1 scope decision)
        if (HostStateRefusalReason() is string refusal)
        {
            _log.LogWarning("Account enforcer refused: {Reason}", refusal);
            return Task.FromResult(new EnforcementOutcome(
                EnforcementStatus.Skipped, refusal));
        }

        var section = new SectionResult();
        var switched = AccountsSwitchedOnOrOff(directive);

        foreach (var item in directive.EnumerateArray())
        {
            try
            {
                section.Applied(ApplyOne(item, mode, inventory, switched));
            }
            catch (DirectiveRefusedException ex)
            {
                var desc = DescribeDirective(item);
                _log.LogWarning("Account: {Directive} not carried out: {Reason}", desc, ex.Message);
                section.Refused(desc, ex.Message);
            }
            catch (Exception ex)
            {
                var desc = DescribeDirective(item);
                _log.LogError(ex, "Account enforcer failed on {Directive}", desc);
                section.Failed(desc, ex.Message);
            }
        }

        return Task.FromResult(section.ToOutcome());
    }

    /// <summary>
    /// The accounts this policy enables or disables with an entry of their
    /// own, for example "Create, then Enable".
    /// </summary>
    private static HashSet<string> AccountsSwitchedOnOrOff(JsonElement directive)
        => directive.EnumerateArray()
            .Where(item => item.ValueKind == JsonValueKind.Object
                && item.TryGetProperty("action", out var action)
                && (action.ValueEquals("Enable") || action.ValueEquals("Disable"))
                && item.TryGetProperty("username", out var name)
                && name.ValueKind == JsonValueKind.String)
            .Select(item => item.GetProperty("username").GetString()!)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    private string ApplyOne(
        JsonElement item, EnforcementMode mode, IManagedInventory inventory, HashSet<string> switched)
    {
        var username = item.GetProperty("username").GetString()!;
        var action = item.GetProperty("action").GetString()!;

        if (!IsValidUsername(username))
            throw new InvalidOperationException(
                $"Refused: username '{username}' contains invalid characters");

        var desc = $"{action} '{username}'";

        if (mode == EnforcementMode.Audit)
        {
            _log.LogInformation("[AUDIT] Account: would {Action}", desc);
            return $"[AUDIT] {desc}";
        }

        switch (action)
        {
            case "Create":
                return ApplyCreate(item, username, inventory, switched);
            case "Delete":
                return ApplyDelete(username, inventory);
            case "Disable":
                return ApplyDisable(username, inventory);
            case "Enable":
                return ApplyEnable(username, inventory);
            default:
                throw new InvalidOperationException($"Unknown account action: {action}");
        }
    }

    private string ApplyCreate(
        JsonElement item, string username, IManagedInventory inventory, HashSet<string> switched)
    {
        var fullName = item.TryGetProperty("full_name", out var fn)
            && fn.ValueKind != JsonValueKind.Null
            ? fn.GetString() : null;
        var description = item.TryGetProperty("description", out var d)
            && d.ValueKind != JsonValueKind.Null
            ? d.GetString() : null;

        var note = string.Empty;
        if (_ops.UserExists(username))
        {
            _log.LogDebug("Account: '{User}' already exists — ensuring groups/flags", username);
            note = AdoptOrLeave(username, inventory, switched);
        }
        else
        {
            _ops.CreateUser(username, fullName, description);
            ForgetAccount(username, inventory);
            inventory.AddManagedItem(ManagedCategory.Accounts, username);
            _log.LogInformation("Account: created '{User}'", username);
        }

        ApplyGroups(item, username, inventory);

        // PASSWORD_NEVER_EXPIRES flag
        if (item.TryGetProperty("password_never_expires", out var pne)
            && pne.ValueKind != JsonValueKind.Null)
        {
            _ops.SetPasswordNeverExpires(username, pne.GetBoolean());
        }

        return $"Create '{username}'{note}";
    }

    /// <summary>
    /// A Create for an account that is already there. Returns what the
    /// admin should know about it, or an empty string.
    /// </summary>
    private string AdoptOrLeave(string username, IManagedInventory inventory, HashSet<string> switched)
    {
        var note = string.Empty;
        if (inventory.IsManaged(ManagedCategory.AccountsDisabled, username))
        {
            _ops.EnableUser(username);
            _log.LogInformation("Account: enabled '{User}' again", username);
            note = $". Enabled {username} again: the account was disabled when its policy was withdrawn";
        }

        if (!KeepManaged(username, inventory))
        {
            note += $". {username} already exists on this machine; DDS applied the settings "
                + "but will not disable or delete this account";
        }

        // The settings are in place, but the person still cannot sign in.
        if (!switched.Contains(username) && !_ops.IsEnabled(username))
            note += $". {username} exists but is disabled. Publish an Enable directive to turn it back on";
        return note;
    }

    // Ensure group memberships (additive — never removes existing)
    private void ApplyGroups(JsonElement item, string username, IManagedInventory inventory)
    {
        if (!item.TryGetProperty("groups", out var groups)
            || groups.ValueKind != JsonValueKind.Array)
            return;

        foreach (var g in groups.EnumerateArray())
        {
            var groupName = g.GetString();
            if (groupName is null)
                continue;
            if (!IsValidGroupName(groupName))
                throw new InvalidOperationException(
                    $"Refused: group name '{groupName}' contains invalid characters");

            var wasMember = _ops.GetGroups(username).Contains(groupName, StringComparer.OrdinalIgnoreCase);
            _ops.AddToGroup(username, groupName);
            // Only memberships DDS added are taken away again later.
            if (!wasMember)
                inventory.AddManagedItem(ManagedCategory.AccountGroups, $"{username}:{groupName}");
        }
    }

    private static bool WasCreatedByDds(string username, IManagedInventory inventory)
        => inventory.IsManaged(ManagedCategory.Accounts, username)
            || inventory.IsManaged(ManagedCategory.AccountsDisabled, username)
            || inventory.IsManaged(ManagedCategory.AccountsWithdrawn, username);

    /// <summary>
    /// Every directive except Delete wants the account to stay. When DDS
    /// created it, its policy no longer counts as withdrawn. Returns false
    /// for an account that was there before DDS.
    /// </summary>
    private static bool KeepManaged(string username, IManagedInventory inventory)
    {
        if (!WasCreatedByDds(username, inventory))
            return false;
        inventory.AddManagedItem(ManagedCategory.Accounts, username);
        inventory.RemoveManagedItem(ManagedCategory.AccountsDisabled, username);
        inventory.RemoveManagedItem(ManagedCategory.AccountsWithdrawn, username);
        return true;
    }

    private static void ForgetAccount(string username, IManagedInventory inventory)
    {
        inventory.RemoveManagedItem(ManagedCategory.Accounts, username);
        inventory.RemoveManagedItem(ManagedCategory.AccountsDisabled, username);
        inventory.RemoveManagedItem(ManagedCategory.AccountsWithdrawn, username);
    }

    private string ApplyDelete(string username, IManagedInventory inventory)
    {
        if (!_ops.UserExists(username))
        {
            ForgetAccount(username, inventory);
            _log.LogDebug("Account: '{User}' does not exist — nothing to delete", username);
            return $"[NO-OP] Delete '{username}' (not found)";
        }

        if (!WasCreatedByDds(username, inventory))
        {
            throw new DirectiveRefusedException(
                $"{username} was not created by DDS on this machine, so it was not deleted. "
                + "To block sign-in, publish a Disable directive; to remove the account, delete it by hand.");
        }

        _ops.DeleteUser(username);
        ForgetAccount(username, inventory);
        _log.LogInformation("Account: deleted '{User}'", username);
        return $"Delete '{username}'";
    }

    private string ApplyDisable(string username, IManagedInventory inventory)
    {
        if (!_ops.UserExists(username))
        {
            // Somebody deleted it. An account made by hand later under this
            // name is not one that DDS created.
            ForgetAccount(username, inventory);
            throw new DirectiveRefusedException(
                $"There is no account {username} on this machine, so there was nothing to disable.");
        }

        // From now on the account is disabled because the policy says so,
        // so a later Create does not turn it back on.
        KeepManaged(username, inventory);
        if (!_ops.IsEnabled(username))
            return $"[NO-OP] Disable '{username}' (already disabled)";
        _ops.DisableUser(username);
        _log.LogInformation("Account: disabled '{User}'", username);
        return $"Disable '{username}'";
    }

    // Not a success: the admin would believe the person can work now. It is
    // tried again until the account is there.
    private static InvalidOperationException NoSuchAccount(string verb, string username)
        => new($"Could not {verb} the account {username}: there is no such account on this machine. "
            + "Use the action Create if DDS should make it.");

    private string ApplyEnable(string username, IManagedInventory inventory)
    {
        if (!_ops.UserExists(username))
            throw NoSuchAccount("enable", username);

        var enabled = _ops.IsEnabled(username);
        if (!enabled)
            _ops.EnableUser(username);

        KeepManaged(username, inventory);

        if (enabled)
            return $"[NO-OP] Enable '{username}' (already enabled)";
        _log.LogInformation("Account: enabled '{User}'", username);
        return $"Enable '{username}'";
    }

    /// <summary>
    /// The username this directive still wants on the machine, or null.
    /// Every action except Delete wants the account to stay, so replacing
    /// Create by Enable must not make reconciliation disable it.
    /// </summary>
    public static string? ExtractDesiredKey(JsonElement item)
    {
        var action = item.TryGetProperty("action", out var a) ? a.GetString() : null;
        if (action is not ("Create" or "Modify" or "Enable" or "Disable")) return null;
        return item.TryGetProperty("username", out var u) ? u.GetString() : null;
    }

    /// <summary>
    /// Extract the desired group memberships for an account directive.
    /// Returns a set of "username:group" keys.
    /// </summary>
    public static IEnumerable<string> ExtractManagedGroups(JsonElement item)
    {
        var username = item.TryGetProperty("username", out var u) ? u.GetString() : null;
        if (username is null) yield break;

        if (item.TryGetProperty("groups", out var groups) && groups.ValueKind == JsonValueKind.Array)
        {
            foreach (var g in groups.EnumerateArray())
            {
                var groupName = g.GetString();
                if (groupName is not null)
                    yield return $"{username}:{groupName}";
            }
        }
    }

    /// <summary>
    /// Reconcile stale accounts — disable users that were previously
    /// managed by DDS but are no longer in the current policy.
    /// Stale accounts are disabled rather than deleted to avoid data loss.
    /// </summary>
    /// <param name="failedKeys">
    /// Receives the accounts that could not be disabled; the caller keeps
    /// them in the inventory so the next poll tries again.
    /// </param>
    /// <param name="inventory">Remembers which accounts were disabled here.</param>
    public List<string> ReconcileStaleAccounts(
        IReadOnlySet<string> staleUsernames, EnforcementMode mode,
        ICollection<string>? failedKeys = null, IManagedInventory? inventory = null)
    {
        if (HostStateRefusalReason() is not null)
        {
            KeepAll(staleUsernames, failedKeys);
            return [];
        }

        var changes = new List<string>();
        foreach (var username in staleUsernames)
        {
            if (!IsValidUsername(username))
            {
                _log.LogWarning("Reconcile: username '{User}' from stale key is invalid, skipping", username);
                continue;
            }

            try
            {
                if (!_ops.UserExists(username))
                    continue;

                var desc = $"Reconcile-Disable '{username}'";

                if (mode == EnforcementMode.Audit)
                {
                    _log.LogInformation("[AUDIT] Account reconcile: would disable stale user '{User}'", username);
                    changes.Add($"[AUDIT] {desc}");
                    continue;
                }

                if (!_ops.IsEnabled(username))
                {
                    if (inventory?.IsManaged(ManagedCategory.AccountsDisabled, username) == false)
                        inventory.AddManagedItem(ManagedCategory.AccountsWithdrawn, username);
                    continue;
                }

                _ops.DisableUser(username);
                inventory?.AddManagedItem(ManagedCategory.AccountsDisabled, username);
                _log.LogInformation("Account reconcile: disabled stale user '{User}'", username);
                changes.Add(desc);
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Account reconcile failed for '{User}'", username);
                changes.Add($"FAILED: Reconcile-Disable '{username}' — {ex.Message}");
                failedKeys?.Add(username);
            }
        }
        return changes;
    }

    // Nothing was cleaned up, so nothing may leave the inventory.
    private static void KeepAll(IEnumerable<string> staleKeys, ICollection<string>? failedKeys)
    {
        foreach (var key in staleKeys)
            failedKeys?.Add(key);
    }

    /// <summary>
    /// Reconcile stale group memberships — remove user from groups
    /// that DDS previously added but are no longer in the policy.
    /// </summary>
    public List<string> ReconcileStaleGroups(
        IReadOnlySet<string> staleGroupKeys, EnforcementMode mode, ICollection<string>? failedKeys = null)
    {
        if (HostStateRefusalReason() is not null)
        {
            KeepAll(staleGroupKeys, failedKeys);
            return [];
        }

        var changes = new List<string>();
        foreach (var key in staleGroupKeys)
        {
            var sep = key.IndexOf(':');
            if (sep < 0) continue;
            var username = key[..sep];
            var group = key[(sep + 1)..];

            if (!IsValidUsername(username))
            {
                _log.LogWarning("Reconcile: username '{User}' from key '{Key}' is invalid, skipping", username, key);
                continue;
            }

            if (!IsValidGroupName(group))
            {
                _log.LogWarning("Reconcile: group name '{Group}' from key '{Key}' is invalid, skipping", group, key);
                continue;
            }

            try
            {
                if (!_ops.UserExists(username))
                    continue;

                var desc = $"Reconcile-RemoveFromGroup '{username}' from '{group}'";

                if (mode == EnforcementMode.Audit)
                {
                    _log.LogInformation("[AUDIT] Account reconcile: would remove '{User}' from '{Group}'", username, group);
                    changes.Add($"[AUDIT] {desc}");
                    continue;
                }

                var currentGroups = _ops.GetGroups(username);
                if (currentGroups.Contains(group, StringComparer.OrdinalIgnoreCase))
                {
                    _ops.RemoveFromGroup(username, group);
                    _log.LogInformation("Account reconcile: removed '{User}' from '{Group}'", username, group);
                    changes.Add(desc);
                }
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Account reconcile: failed to remove '{User}' from '{Group}'", username, group);
                changes.Add($"FAILED: Reconcile-RemoveFromGroup {key} — {ex.Message}");
                failedKeys?.Add(key);
            }
        }
        return changes;
    }

    /// <summary>
    /// Validates a Windows SAM Account Name using an allowlist.
    /// Only ASCII letters, digits, dot, underscore, and hyphen are
    /// permitted. Names must be 1–20 characters and must not end with
    /// a dot (Windows API rejects trailing dots). This is intentionally
    /// stricter than the raw SAM spec to align with
    /// <see cref="WindowsAccountOperations.IsValidSamUsername"/> and
    /// prevent unexpected Win32 errors for unusual characters.
    /// </summary>
    internal static bool IsValidUsername(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 20) return false;
        if (name[^1] == '.') return false;
        foreach (var c in name)
            if (!char.IsAsciiLetterOrDigit(c) && c != '.' && c != '_' && c != '-') return false;
        return true;
    }

    /// <summary>
    /// Validates a Windows local group name. Group names may contain
    /// spaces (e.g. "Remote Desktop Users") but must not include control
    /// characters or the SAM-forbidden set
    /// <c>" / \ [ ] : ; | = , + * ? &lt; &gt; @</c>.
    /// Names must be 1–256 characters and must not end with a dot or space.
    /// </summary>
    internal static bool IsValidGroupName(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 256) return false;
        if (name[^1] is '.' or ' ') return false;
        foreach (var c in name)
        {
            if (c < 0x20) return false;  // reject control characters (incl. null, tab, newline)
            if (c is '"' or '/' or '\\' or '[' or ']' or ':' or ';'
                  or '|' or '=' or ',' or '+' or '*' or '?' or '<'
                  or '>' or '@')
                return false;
        }
        return true;
    }

    private static string DescribeDirective(JsonElement item)
    {
        var user = item.TryGetProperty("username", out var u) ? u.GetString() : "?";
        var action = item.TryGetProperty("action", out var a) ? a.GetString() : "?";
        return $"{action} '{user}'";
    }
}
