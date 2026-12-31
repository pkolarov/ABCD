// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Globalization;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Runtime;

namespace DDS.PolicyAgent.Linux.Enforcers;

/// Applies LinuxUserDirective entries (create / modify / delete / enable / disable).
///
/// Safety invariants:
///   - Refuses policies that name a user id below MinUid (1000). Disabling an account that
///     has such an id only locks its password: an expired root or service account would stop
///     cron jobs and lock the administrators out.
///   - Delete is refused for accounts DDS did not create (caller-supplied from applied state).
///     In audit mode, neither invariant is violated because no commands run.
///   - An account that already existed when a Create arrived is reported as `user:exists`,
///     never as `user:create`, so it is not recorded as created by DDS.
///   - Delete keeps the home directory (no `userdel -r`), as on macOS.
public sealed class UserEnforcer
{
    private const int MinUid = 1000;

    // The expiry date Disable sets, in days since 1970 (usermod(8) recommends it).
    private const string DisabledDay = "1";

    // Exit codes documented in userdel(8).
    private const int ExitNoSuchUser = 6;
    private const int ExitUserBusy   = 8;

    private static readonly IReadOnlySet<string> NoUsers = new HashSet<string>();

    private readonly ICommandRunner _runner;
    private readonly bool _auditOnly;
    private readonly ILogger _log;

    public UserEnforcer(ICommandRunner runner, bool auditOnly, ILogger log)
    {
        _runner = runner;
        _auditOnly = auditOnly;
        _log = log;
    }

    /// <param name="managedUsernames">Accounts DDS created and still manages.</param>
    /// <param name="disabledByReconcile">
    /// Accounts DDS created and disabled itself when their policy was withdrawn. They are
    /// enabled again when a policy asks for them, and may still be deleted.
    /// </param>
    public Task<List<DirectiveResult>> ApplyAsync(
        IReadOnlyList<JsonElement> directives,
        IReadOnlySet<string> managedUsernames,
        CancellationToken ct,
        IReadOnlySet<string>? disabledByReconcile = null)
        => DirectiveLoop.RunAsync(
            directives,
            Identify,
            (d, results) => ApplyOneAsync(
                d, managedUsernames, disabledByReconcile ?? NoUsers, results, ct),
            ct);

    private static (string Tag, string Problem) Identify(JsonElement d)
    {
        var username = PlainText.OneLine(DirectiveJson.Str(d, "username"));
        var action   = PlainText.OneLine(DirectiveJson.Str(d, "action")).ToLowerInvariant();
        return ($"user:{action}:{username}", $"Could not {action} the account {username}");
    }

    private async Task ApplyOneAsync(
        JsonElement d,
        IReadOnlySet<string> managed,
        IReadOnlySet<string> disabledByReconcile,
        List<DirectiveResult> results,
        CancellationToken ct)
    {
        var username = DirectiveJson.Str(d, "username");
        var action   = DirectiveJson.Str(d, "action");
        var (tag, problem) = Identify(d);

        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(action))
        {
            results.Add(DirectiveResult.Failed(tag,
                "An account entry in this policy has no username or no action. Correct the policy."));
            return;
        }

        if (!IsValidUsername(username))
        {
            results.Add(DirectiveResult.Failed(tag,
                $"{problem}: this is not a valid Linux account name. Correct the policy."));
            return;
        }

        var uid = d.TryGetProperty("uid", out var uidEl) && uidEl.ValueKind == JsonValueKind.Number
            ? uidEl.GetUInt32()
            : (uint?)null;

        if (uid.HasValue && uid.Value < MinUid)
        {
            results.Add(DirectiveResult.Failed(tag,
                $"{problem}: user id {uid.Value} belongs to a system account. DDS only manages ids from {MinUid} up. Correct the policy."));
            return;
        }

        switch (action)
        {
            case "Create":
                await ApplyCreateAsync(
                    username, d, uid, managed, disabledByReconcile, tag, results, ct).ConfigureAwait(false);
                break;

            case "Delete":
                await ApplyDeleteAsync(
                    username, managed.Contains(username) || disabledByReconcile.Contains(username),
                    tag, results, ct).ConfigureAwait(false);
                break;

            case "Disable":
                results.Add(await DisableAsync(username, tag, ct).ConfigureAwait(false));
                break;

            case "Enable":
            {
                var error = await EnableAsync(username, ct).ConfigureAwait(false);
                results.Add(error is null
                    ? Done(tag)
                    : DirectiveResult.Failed(tag, $"{problem}: {error}."));
                break;
            }

            case "Modify":
                await ApplyModifyAsync(
                    username, d, disabledByReconcile.Contains(username), tag, results, ct).ConfigureAwait(false);
                break;

            default:
                results.Add(DirectiveResult.Failed(tag,
                    $"{problem}: this agent does not know that action. Update the agent or correct the policy."));
                break;
        }
    }

    private DirectiveResult Done(string tag, string? note = null)
        => _auditOnly ? DirectiveResult.Audited(tag) : DirectiveResult.Applied(tag, note);

    private async Task ApplyCreateAsync(
        string username, JsonElement d, uint? uid,
        IReadOnlySet<string> managed, IReadOnlySet<string> disabledByReconcile,
        string tag, List<DirectiveResult> results, CancellationToken ct)
    {
        var args = BuildUseraddArgs(username, d, uid);
        if (args is null)
        {
            results.Add(DirectiveResult.Failed(tag,
                $"Could not create the account {username}: the shell must be a full path such as /bin/bash. Correct the policy."));
            return;
        }

        if (_auditOnly || await UserIdAsync(username, ct).ConfigureAwait(false) is null)
        {
            var created = await RunOrLogAsync("useradd", args, ct).ConfigureAwait(false);
            if (!created.Success)
            {
                results.Add(DirectiveResult.Failed(tag,
                    $"Could not create the account {username}: {PlainText.Describe("useradd", created)}."));
                return;
            }
            results.Add(Done(tag));
        }
        else if (disabledByReconcile.Contains(username))
        {
            var error = await EnableAsync(username, ct).ConfigureAwait(false);
            if (error is not null)
            {
                results.Add(DirectiveResult.Failed(tag, $"Could not enable the account {username} again: {error}."));
                return;
            }
            results.Add(Done(tag, EnabledAgainNote(username)));
        }
        else
        {
            // Disabled by somebody else, or by an explicit Disable directive: leave it
            // alone, but say so, or the report reads as if the person could sign in.
            var disabledNote = await BlockedNoteAsync(username, ct).ConfigureAwait(false);

            if (managed.Contains(username))
                results.Add(Done(tag, disabledNote));
            else
                results.Add(Done($"user:exists:{username}",
                    $"{username} already existed on this machine. DDS will never disable or delete this account by itself."
                    + (disabledNote is null ? "" : " " + disabledNote)));
        }

        await ApplyGroupsAsync(username, d, results, ct).ConfigureAwait(false);
    }

    private static string EnabledAgainNote(string username)
        => $"Enabled {username} again: the account was disabled when its policy was withdrawn.";

    private async Task ApplyDeleteAsync(
        string username, bool createdByDds, string tag,
        List<DirectiveResult> results, CancellationToken ct)
    {
        if (!createdByDds)
        {
            if (!_auditOnly && await UserIdAsync(username, ct).ConfigureAwait(false) is null)
            {
                results.Add(DirectiveResult.Applied($"user:absent:{username}",
                    $"There is no account {username} on this machine, so there was nothing to delete."));
                return;
            }
            results.Add(DirectiveResult.Skipped(tag,
                $"Did not delete the account {username}: DDS did not create it. If it should go, delete it by hand on this machine."));
            return;
        }

        // Read before deleting: afterwards nothing on the machine knows the path.
        var home = _auditOnly ? null : await HomeDirectoryAsync(username, ct).ConfigureAwait(false);

        // No -r: the person's files stay on the machine, as on macOS.
        var result = await RunOrLogAsync("userdel", [username], ct).ConfigureAwait(false);
        if (result.Success)
        {
            results.Add(Done(tag, home is null
                ? $"Deleted {username}; the home directory was kept."
                : $"Deleted {username}; the home directory {home} was kept."));
        }
        else if (result.ExitCode == ExitNoSuchUser)
        {
            results.Add(DirectiveResult.Applied(tag, $"The account {username} was already gone."));
        }
        else if (result.ExitCode == ExitUserBusy)
        {
            results.Add(DirectiveResult.Failed(tag,
                $"Could not delete the account {username}: it is in use. Sign the user out to finish; the agent tries again on the next poll. Details: {PlainText.Describe("userdel", result)}."));
        }
        else
        {
            results.Add(DirectiveResult.Failed(tag,
                $"Could not delete the account {username}: {PlainText.Describe("userdel", result)}."));
        }
    }

    /// Blocks every way to sign in. Locking the password alone (`passwd -l`) leaves
    /// SSH keys working, so the account is also expired.
    private async Task<DirectiveResult> DisableAsync(string username, string tag, CancellationToken ct)
    {
        var uid = _auditOnly ? MinUid : await UserIdAsync(username, ct).ConfigureAwait(false);
        if (uid is null)
            return DirectiveResult.Skipped($"user:absent:{username}",
                $"There is no account {username} on this machine, so there was nothing to disable.");

        var isSystem = uid < MinUid;
        var result = await RunOrLogAsync("usermod",
            isSystem ? ["-L", username] : ["-L", "-e", DisabledDay, username], ct).ConfigureAwait(false);
        if (!result.Success)
            return DirectiveResult.Failed(tag,
                $"Could not disable the account {username}: {PlainText.Describe("usermod", result)}.");
        return Done(tag, isSystem
            ? $"{username} is a system account (user id {uid}), so only its password was locked. Other ways to sign in, such as SSH keys, still work."
            : null);
    }

    /// Reverses DisableAsync. Returns null on success, otherwise the reason.
    private async Task<string?> EnableAsync(string username, CancellationToken ct)
    {
        if (!_auditOnly && await UserIdAsync(username, ct).ConfigureAwait(false) is null)
            return NoSuchAccount;

        var shadow = _auditOnly ? null : await ReadShadowAsync(username, ct).ConfigureAwait(false);
        // A real date was chosen by somebody on this machine, for example for a contractor.
        if (shadow is { HasEndDate: true, IsExpired: true })
            return $"it expired on {shadow.ExpiryDate}, a date that was set on this machine and not by DDS. To lift it, run: sudo usermod -e '' {username}";

        if (shadow is null or { HasEndDate: false, ExpireDay: not null })
        {
            var result = await RunOrLogAsync("usermod", ["-e", "", username], ct).ConfigureAwait(false);
            if (!result.Success)
                return PlainText.Describe("usermod", result);
        }

        // Each run takes one "!" away. `passwd -l` of Red Hat systems, which agents up to
        // 1.8.4 used, puts two. When the entry could not be read this is only an attempt.
        for (var i = 0; i < (shadow?.Locks ?? 1); i++)
        {
            var result = await RunOrLogAsync("usermod", ["-U", username], ct).ConfigureAwait(false);
            if (!result.Success && shadow is not null)
                return PlainText.Describe("usermod", result);
        }
        return null;
    }

    private const string NoSuchAccount =
        "there is no such account on this machine. Use the action Create if DDS should make it";

    private async Task ApplyModifyAsync(
        string username, JsonElement d, bool enableFirst, string tag,
        List<DirectiveResult> results, CancellationToken ct)
    {
        var args = new List<string>();
        var shellVal = DirectiveJson.Str(d, "shell");
        if (shellVal is not null)
        {
            if (!IsSafeShellPath(shellVal))
            {
                results.Add(DirectiveResult.Failed(tag,
                    $"Could not change the account {username}: the shell must be a full path such as /bin/bash. Correct the policy."));
                return;
            }
            args.Add("-s");
            args.Add(shellVal);
        }

        // Without a shell or a name to set, no command below would notice it.
        if (!_auditOnly && await UserIdAsync(username, ct).ConfigureAwait(false) is null)
        {
            results.Add(DirectiveResult.Failed(tag, $"Could not change the account {username}: {NoSuchAccount}."));
            return;
        }

        string? note = null;
        if (enableFirst)
        {
            var error = await EnableAsync(username, ct).ConfigureAwait(false);
            if (error is not null)
            {
                results.Add(DirectiveResult.Failed(tag, $"Could not enable the account {username} again: {error}."));
                return;
            }
            note = EnabledAgainNote(username);
        }

        // full_name (GECOS) is passed as its own argv element — no shell quoting.
        // ArgumentList delivers it verbatim, so spaces/dashes cannot inject flags.
        var fullName = DirectiveJson.Str(d, "full_name");
        if (fullName is not null)
        {
            args.Add("-c");
            args.Add(fullName);
        }

        if (args.Count > 0)
        {
            args.Add(username);
            var result = await RunOrLogAsync("usermod", args, ct).ConfigureAwait(false);
            if (!result.Success)
            {
                results.Add(DirectiveResult.Failed(tag,
                    $"Could not change the account {username}: {PlainText.Describe("usermod", result)}."));
                return;
            }
        }

        results.Add(Done(tag, note));
        await ApplyGroupsAsync(username, d, results, ct).ConfigureAwait(false);
    }

    /// Adds the account to each listed group and reports every membership that DDS
    /// itself added, so only those are taken away again later.
    private async Task ApplyGroupsAsync(
        string username, JsonElement d, List<DirectiveResult> results, CancellationToken ct)
    {
        if (!d.TryGetProperty("groups", out var groups) ||
            groups.ValueKind != JsonValueKind.Array)
            return;

        HashSet<string>? current = null;
        foreach (var g in groups.EnumerateArray())
        {
            var gname = g.GetString();
            if (string.IsNullOrWhiteSpace(gname)) continue;
            var tag = $"user:join-group:{username}:{PlainText.OneLine(gname)}";
            if (!IsValidGroupName(gname))
            {
                results.Add(DirectiveResult.Failed(tag,
                    $"Could not add {username} to the group {PlainText.OneLine(gname)}: this is not a valid group name. Correct the policy."));
                continue;
            }

            if (!_auditOnly)
            {
                current ??= await CurrentGroupsAsync(username, ct).ConfigureAwait(false) ?? [];
                if (current.Contains(gname)) continue;
            }

            var result = await RunOrLogAsync("usermod", ["-aG", gname, username], ct).ConfigureAwait(false);
            results.Add(result.Success
                ? Done(tag)
                : DirectiveResult.Failed(tag,
                    $"Could not add {username} to the group {gname}: {PlainText.Describe("usermod", result)}."));
        }
    }

    private List<string>? BuildUseraddArgs(string username, JsonElement d, uint? uid)
    {
        var args = new List<string> { "-m" };

        if (uid.HasValue)
        {
            args.Add("-u");
            args.Add(uid.Value.ToString(CultureInfo.InvariantCulture));
        }

        var shellVal = DirectiveJson.Str(d, "shell");
        if (shellVal is not null)
        {
            if (!IsSafeShellPath(shellVal))
                return null;
            args.Add("-s");
            args.Add(shellVal);
        }

        // full_name (GECOS) is passed as its own argv element — no shell quoting.
        // ArgumentList delivers it verbatim, so spaces/dashes cannot inject flags.
        var fullName = DirectiveJson.Str(d, "full_name");
        if (fullName is not null)
        {
            args.Add("-c");
            args.Add(fullName);
        }

        args.Add(username);
        return args;
    }

    /// The user id, or null when there is no such account.
    private async Task<long?> UserIdAsync(string username, CancellationToken ct)
    {
        var result = await _runner.RunAsync("id", ["-u", username], ct).ConfigureAwait(false);
        if (!result.Success) return null;
        return long.TryParse(result.Stdout.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var uid)
            ? uid
            : MinUid;
    }

    /// Groups the account is in, or null when the account does not exist.
    private async Task<HashSet<string>?> CurrentGroupsAsync(string username, CancellationToken ct)
    {
        var result = await _runner.RunAsync("id", ["-nG", username], ct).ConfigureAwait(false);
        return result.Success
            ? new HashSet<string>(
                result.Stdout.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries), StringComparer.Ordinal)
            : null;
    }

    private async Task<string?> HomeDirectoryAsync(string username, CancellationToken ct)
    {
        var result = await _runner.RunAsync("getent", ["passwd", username], ct).ConfigureAwait(false);
        var fields = result.Stdout.Split(':');
        return result.Success && fields.Length >= 7 && fields[5].StartsWith('/')
            ? PlainText.OneLine(fields[5])
            : null;
    }

    /// <param name="Locks">
    /// How many "!" stand in front of the password. 0 when there is no password behind them:
    /// `usermod -U` refuses to make such an account passwordless, and SSH keys work without.
    /// </param>
    private sealed record ShadowEntry(int Locks, long? ExpireDay)
    {
        /// Days 0 and 1 mean "disabled"; anything later is a date somebody chose.
        public bool HasEndDate => ExpireDay > 1;
        public bool IsExpired => ExpireDay <= DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 86400;
        public string ExpiryDate => DateTimeOffset.UnixEpoch.AddDays(ExpireDay ?? 0)
            .ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }

    /// The account's /etc/shadow entry, or null when it cannot be read.
    private async Task<ShadowEntry?> ReadShadowAsync(string username, CancellationToken ct)
    {
        var result = await _runner.RunAsync("getent", ["shadow", username], ct).ConfigureAwait(false);
        var fields = result.Stdout.Split(':');
        if (!result.Success || fields.Length < 8)
            return null;
        var password = fields[1].TrimStart('!');
        return new ShadowEntry(
            password.Length > 0 ? fields[1].Length - password.Length : 0,
            long.TryParse(fields[7], NumberStyles.None, CultureInfo.InvariantCulture, out var day) ? day : null);
    }

    /// Why an existing account cannot be used to sign in, or null.
    private async Task<string?> BlockedNoteAsync(string username, CancellationToken ct)
        => await ReadShadowAsync(username, ct).ConfigureAwait(false) switch
        {
            { IsExpired: true, HasEndDate: true } s =>
                $"{username} exists but expired on {s.ExpiryDate}. To lift that, run: sudo usermod -e '' {username}",
            { IsExpired: true } =>
                $"{username} exists but is disabled. Publish an Enable directive to turn it back on.",
            // What agents up to 1.8.4 did to the accounts of a withdrawn policy.
            { Locks: > 0 } =>
                $"{username} exists but its password is locked. Publish an Enable directive to unlock it.",
            _ => null,
        };

    /// Runs a command that changes the machine; in audit mode only logs it.
    private async Task<CommandResult> RunOrLogAsync(
        string cmd, IReadOnlyList<string> args, CancellationToken ct)
    {
        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would run: {Cmd} {Args}", cmd, string.Join(" ", args));
            return default;
        }
        return await _runner.RunAsync(cmd, args, ct).ConfigureAwait(false);
    }

    /// Disables (not deletes, to keep the home directory and files) each account DDS
    /// created that no policy asks for any more. `user:absent` means the account no
    /// longer exists, so there is nothing left to manage.
    public Task<List<DirectiveResult>> ReconcileStaleUsersAsync(
        IEnumerable<string> staleUsernames, CancellationToken ct)
        => DirectiveLoop.RunAsync(
            staleUsernames,
            u => ($"user:disable:{u}", $"Could not disable the account {u}"),
            async (username, results) =>
            {
                var tag = $"user:disable:{username}";
                if (!IsValidUsername(username))
                {
                    results.Add(DirectiveResult.Skipped(tag,
                        $"Ignored the stored account name {PlainText.OneLine(username)}: it is not valid."));
                    return;
                }
                if (!_auditOnly)
                    _log.LogDebug("Reconciliation: disabling stale DDS-managed user {U}", username);
                results.Add(await DisableAsync(username, tag, ct).ConfigureAwait(false));
            },
            ct);

    /// Returns "username:group" keys for every valid group listed in a directive's `groups`
    /// array. Used to build the desired-group set for reconciliation tracking.
    public static IEnumerable<string> ExtractManagedGroups(JsonElement directive)
    {
        var username = directive.TryGetProperty("username", out var u) ? u.GetString() : null;
        if (username is null) yield break;

        if (!directive.TryGetProperty("groups", out var groups) || groups.ValueKind != JsonValueKind.Array)
            yield break;

        foreach (var g in groups.EnumerateArray())
        {
            var group = g.GetString();
            if (!string.IsNullOrWhiteSpace(group))
                yield return $"{username}:{group}";
        }
    }

    /// Removes group memberships DDS added that no policy lists any more. Each key is
    /// "username:group". In audit mode, logs but does not run commands. `gpasswd -d` also
    /// fails when the user is not a member (any more), so after a failure the real
    /// membership decides whether the clean-up is still outstanding.
    public Task<List<DirectiveResult>> ReconcileStaleGroupsAsync(
        IReadOnlySet<string> staleKeys, CancellationToken ct)
        => DirectiveLoop.RunAsync(
            staleKeys,
            k => ($"user:leave-group:{k}", $"Could not remove the group membership {k}"),
            async (key, results) =>
            {
                var tag = $"user:leave-group:{key}";
                var sep = key.IndexOf(':');
                var username = sep < 0 ? string.Empty : key[..sep];
                var group    = sep < 0 ? string.Empty : key[(sep + 1)..];

                if (!IsValidUsername(username) || !IsValidGroupName(group))
                {
                    results.Add(DirectiveResult.Skipped(tag,
                        $"Ignored the stored group membership {PlainText.OneLine(key)}: it is not valid."));
                    return;
                }

                var result = await RunOrLogAsync("gpasswd", ["-d", username, group], ct).ConfigureAwait(false);
                if (result.Success)
                {
                    results.Add(Done(tag));
                    return;
                }

                var current = await CurrentGroupsAsync(username, ct).ConfigureAwait(false);
                results.Add(current?.Contains(group) == true
                    ? DirectiveResult.Failed(tag,
                        $"Could not remove {username} from the group {group}: {PlainText.Describe("gpasswd", result)}.")
                    : DirectiveResult.Applied(tag, $"{username} was no longer in the group {group}."));
            },
            ct);

    internal static bool IsValidUsername(string name)
    {
        if (name.Length == 0 || name.Length > 32) return false;
        foreach (var c in name)
            if (!char.IsAsciiLetterOrDigit(c) && c != '_' && c != '-' && c != '.')
                return false;
        if (name[0] == '-') return false;
        return true;
    }

    // Valid Linux group name: 1–32 chars, ASCII letters/digits/underscore/hyphen, must not
    // start with '-' (which would be parsed as a flag by usermod).
    internal static bool IsValidGroupName(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 32) return false;
        if (name[0] == '-') return false;
        foreach (var c in name)
            if (!char.IsAsciiLetterOrDigit(c) && c != '_' && c != '-')
                return false;
        return true;
    }

    // Valid shell: absolute path, no spaces, no shell metacharacters.
    // Spaces would allow injecting extra flags into useradd/usermod (e.g. "/bin/sh -g root").
    internal static bool IsSafeShellPath(string shell)
    {
        if (string.IsNullOrEmpty(shell) || shell.Length > 256) return false;
        if (!shell.StartsWith('/')) return false;
        foreach (var c in shell)
        {
            if (c <= 0x20 || c > 0x7E) return false;  // non-printable or non-ASCII
            if (c is ' ' or '\t' or ';' or '&' or '|' or '`' or '$' or '>' or '<' or '"' or '\'')
                return false;
        }
        return true;
    }
}
