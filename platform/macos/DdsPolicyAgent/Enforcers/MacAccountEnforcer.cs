// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using DDS.PolicyAgent.MacOS.Runtime;
using DDS.PolicyAgent.MacOS.State;
using Microsoft.Extensions.Logging;

namespace DDS.PolicyAgent.MacOS.Enforcers;

/// <summary>
/// Tri-state answer from the directory-binding probe. Port of the
/// Windows agent's S2.2 join-state contract (2c53707): a probe that
/// ERRORS is a different answer than a probe that cleanly reports "not
/// bound" — collapsing the two into a bool silently defeated the
/// fail-closed gate whenever the probe itself failed.
/// </summary>
public enum DirectoryBindingState
{
    NotBound,
    Bound,
    /// <summary>Probe failed — binding state could not be determined.
    /// The enforcer must refuse (fail-closed), never treat as NotBound.</summary>
    Unknown,
}

public interface IMacAccountOperations
{
    bool UserExists(string username);
    void CreateUser(string username, string? fullName, string? shell, bool admin, bool hidden);
    void DeleteUser(string username);
    void DisableUser(string username);
    void EnableUser(string username);
    bool IsEnabled(string username);
    bool IsAdmin(string username);
    bool IsHidden(string username);
    string? GetShell(string username);
    string? GetFullName(string username);
    void SetFullName(string username, string fullName);
    void SetAdmin(string username, bool isAdmin);
    void SetHidden(string username, bool hidden);
    void SetShell(string username, string? shell);
    bool IsInGroup(string username, string group);
    void AddToGroup(string username, string group);
    void RemoveFromGroup(string username, string group);
    DirectoryBindingState GetDirectoryBindingState();
}

public sealed class InMemoryMacAccountOperations : IMacAccountOperations
{
    public sealed class AccountState
    {
        public string Username { get; set; } = string.Empty;
        public string? FullName { get; set; }
        public string? Shell { get; set; }
        public bool Enabled { get; set; } = true;
        public bool Admin { get; set; }
        public bool Hidden { get; set; }
        public HashSet<string> Groups { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private readonly Dictionary<string, AccountState> _accounts = new(StringComparer.OrdinalIgnoreCase);
    public DirectoryBindingState SimulateDirectoryBinding { get; set; } = DirectoryBindingState.NotBound;

    public bool UserExists(string username) => _accounts.ContainsKey(username);

    public void CreateUser(string username, string? fullName, string? shell, bool admin, bool hidden)
    {
        if (_accounts.ContainsKey(username))
            throw new InvalidOperationException($"User '{username}' already exists");
        _accounts[username] = new AccountState
        {
            Username = username,
            FullName = fullName,
            Shell = shell,
            Admin = admin,
            Hidden = hidden,
        };
    }

    public void DeleteUser(string username) => _accounts.Remove(username);
    public void DisableUser(string username) { if (_accounts.TryGetValue(username, out var a)) a.Enabled = false; }
    public void EnableUser(string username) { if (_accounts.TryGetValue(username, out var a)) a.Enabled = true; }
    public bool IsEnabled(string username) => _accounts.TryGetValue(username, out var a) && a.Enabled;
    public bool IsAdmin(string username) => _accounts.TryGetValue(username, out var a) && a.Admin;
    public bool IsHidden(string username) => _accounts.TryGetValue(username, out var a) && a.Hidden;
    public string? GetShell(string username) => _accounts.TryGetValue(username, out var a) ? a.Shell : null;
    public string? GetFullName(string username) => _accounts.TryGetValue(username, out var a) ? a.FullName : null;
    public void SetFullName(string username, string fullName) { if (_accounts.TryGetValue(username, out var a)) a.FullName = fullName; }
    public void SetAdmin(string username, bool isAdmin) { if (_accounts.TryGetValue(username, out var a)) a.Admin = isAdmin; }
    public void SetHidden(string username, bool hidden) { if (_accounts.TryGetValue(username, out var a)) a.Hidden = hidden; }
    public void SetShell(string username, string? shell) { if (_accounts.TryGetValue(username, out var a)) a.Shell = shell; }
    public bool IsInGroup(string username, string group)
        => _accounts.TryGetValue(username, out var a) && a.Groups.Contains(group);
    public void AddToGroup(string username, string group)
    {
        if (_accounts.TryGetValue(username, out var a))
            a.Groups.Add(group);
    }
    public void RemoveFromGroup(string username, string group)
    {
        if (_accounts.TryGetValue(username, out var a))
            a.Groups.Remove(group);
    }
    public DirectoryBindingState GetDirectoryBindingState() => SimulateDirectoryBinding;

    public AccountState? Peek(string username)
        => _accounts.TryGetValue(username, out var a) ? a : null;
}

public sealed partial class HostMacAccountOperations : IMacAccountOperations
{
    // dscl: "DS Error: -14136 (eDSRecordNotFound)"
    private const int DsclRecordNotFoundExitCode = 56;

    private readonly ICommandRunner _runner;

    public HostMacAccountOperations(ICommandRunner runner) => _runner = runner;

    // Only a clear "record not found" means the user does not exist. Any
    // other error must stop the directive: creating an account over an
    // existing one would give it a new user ID, and the clean-up after a
    // failed create would then delete the existing account.
    public bool UserExists(string username)
        => ReadRecord([".", "-read", UserPath(username)]) is not null;

    public void CreateUser(string username, string? fullName, string? shell, bool admin, bool hidden)
    {
        PrivilegeGuard.DemandRoot("local macOS account creation");

        var uid = GetNextUid();
        var home = $"/Users/{username}";
        var effectiveShell = string.IsNullOrWhiteSpace(shell) ? "/bin/zsh" : shell;
        var displayName = string.IsNullOrWhiteSpace(fullName) ? username : fullName!;

        try
        {
            RunDscl("-create", UserPath(username));
            RunDscl("-create", UserPath(username), "RealName", displayName);
            RunDscl("-create", UserPath(username), "UserShell", effectiveShell);
            RunDscl("-create", UserPath(username), "UniqueID", uid.ToString());
            RunDscl("-create", UserPath(username), "PrimaryGroupID", "20");
            RunDscl("-create", UserPath(username), "NFSHomeDirectory", home);
            RunDscl("-create", UserPath(username), "GeneratedUID", Guid.NewGuid().ToString().ToUpperInvariant());

            SetBootstrapPassword(username);

            if (File.Exists("/usr/sbin/createhomedir"))
                _runner.RunChecked("/usr/sbin/createhomedir", ["-c", "-u", username]);

            // A new account is neither admin nor hidden.
            if (admin)
                SetAdmin(username, true);
            if (hidden)
                SetHidden(username, true);
        }
        catch (Exception ex)
        {
            // Without this the next poll would find the half-made account,
            // treat it as an existing one and report success.
            var rollback = _runner.Run("/usr/bin/dscl", [".", "-delete", UserPath(username)]);
            if (!rollback.Succeeded && UserExists(username))
            {
                throw new CommandExecutionException(
                    $"{ex.Message} The half-made account could not be removed. "
                    + $"Remove it by hand: sudo dscl . -delete {UserPath(username)}");
            }
            throw;
        }
    }

    private void SetBootstrapPassword(string username)
    {
        // The current policy model does not distribute a login password.
        // v1 therefore seeds a random local secret and expects a later
        // DDS login/bootstrap flow to rotate credentials as needed.
        //
        // AUDIT-2026-06-11 #13: the bootstrap password must NEVER appear in
        // argv (visible to any local user via `ps`) nor in any log/report.
        // Pass it on stdin via `sysadminctl -resetPasswordFor … -newPassword -`
        // and mark the command sensitive so the runner redacts args and stdin.
        var password = GenerateBootstrapPassword();
        var result = _runner.Run(
            "/usr/sbin/sysadminctl",
            ["-resetPasswordFor", username, "-newPassword", "-"],
            standardInput: password,
            sensitive: true);

        // sysadminctl prints its errors and still exits 0, so check the
        // account itself: this attribute appears once a password is set.
        if (!result.Succeeded
            || string.IsNullOrWhiteSpace(ReadSingleAttribute(username, "AuthenticationAuthority")))
        {
            throw new CommandExecutionException(
                $"Could not create {username}: macOS did not set a password and reported "
                + $"\"{SysadminctlText(result).Replace(password, "***", StringComparison.Ordinal)}\". "
                + "The agent will try again on the next poll.");
        }
    }

    public void DeleteUser(string username)
    {
        PrivilegeGuard.DemandRoot("local macOS account deletion");
        var result = _runner.Run("/usr/sbin/sysadminctl", ["-deleteUser", username, "-keepHome"]);

        // sysadminctl also exits 0 when it refused, for example for the
        // last administrator.
        if (!result.Succeeded || UserExists(username))
        {
            throw new CommandExecutionException(
                $"Could not delete {username}: macOS reported \"{SysadminctlText(result)}\". "
                + "The agent will try again on the next poll.");
        }
    }

    // "2026-12-30 17:11:00.123 sysadminctl[123:456] text" -> "text"
    private static string SysadminctlText(CommandResult result)
    {
        var output = string.IsNullOrWhiteSpace(result.StandardError)
            ? result.StandardOutput
            : result.StandardError;
        var lines = output
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(line => SysadminctlPrefix().Replace(line, string.Empty));
        var text = string.Join(' ', lines);
        return text.Length > 0 ? text : $"no message (exit code {result.ExitCode})";
    }

    [GeneratedRegex(@"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+ sysadminctl\[[^\]]*\]\s*")]
    private static partial Regex SysadminctlPrefix();

    public void DisableUser(string username)
    {
        PrivilegeGuard.DemandRoot("local macOS account disable");
        _runner.RunChecked("/usr/bin/pwpolicy", ["-u", username, "-disableuser"]);
    }

    public void EnableUser(string username)
    {
        PrivilegeGuard.DemandRoot("local macOS account enable");
        _runner.RunChecked("/usr/bin/pwpolicy", ["-u", username, "-enableuser"]);
    }

    public bool IsEnabled(string username)
    {
        string[] arguments = ["-u", username, "-authentication-allowed"];
        var result = _runner.Run("/usr/bin/pwpolicy", arguments);
        var output = $"{result.StandardOutput}\n{result.StandardError}";
        // Current macOS: "User <alice> is not allowed to authenticate: ..."
        if (output.Contains("does not allow", StringComparison.OrdinalIgnoreCase)
            || output.Contains("not allowed to authenticate", StringComparison.OrdinalIgnoreCase))
            return false;
        // "Cannot tell" is not "disabled": DDS would report an account as
        // disabled that can still sign in.
        if (!result.Succeeded)
        {
            throw new CommandExecutionException(
                CommandRunnerExtensions.BuildFailureMessage("/usr/bin/pwpolicy", arguments, result));
        }
        return true;
    }

    public bool IsAdmin(string username)
    {
        return _runner.RunChecked("/usr/bin/id", ["-Gn", username]).StandardOutput
            .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Contains("admin", StringComparer.OrdinalIgnoreCase);
    }

    public bool IsHidden(string username)
        => string.Equals(ReadSingleAttribute(username, "IsHidden"), "1", StringComparison.OrdinalIgnoreCase);

    public string? GetShell(string username)
        => ReadSingleAttribute(username, "UserShell");

    public string? GetFullName(string username)
        => ReadSingleAttribute(username, "RealName");

    public void SetFullName(string username, string fullName)
    {
        PrivilegeGuard.DemandRoot("local macOS full name mutation");
        RunDscl("-create", UserPath(username), "RealName", fullName);
    }

    public void SetAdmin(string username, bool isAdmin)
    {
        PrivilegeGuard.DemandRoot("local macOS admin group mutation");
        _runner.RunChecked(
            "/usr/sbin/dseditgroup",
            ["-o", "edit", "-n", ".", isAdmin ? "-a" : "-d", username, "-t", "user", "admin"]);
    }

    public void SetHidden(string username, bool hidden)
    {
        PrivilegeGuard.DemandRoot("local macOS hidden-user mutation");
        if (hidden)
        {
            RunDscl("-create", UserPath(username), "IsHidden", "1");
        }
        else
        {
            var result = _runner.Run("/usr/bin/dscl", [".", "-delete", UserPath(username), "IsHidden"]);
            if (!result.Succeeded &&
                !result.StandardError.Contains("No such key", StringComparison.OrdinalIgnoreCase))
            {
                throw new CommandExecutionException(
                    CommandRunnerExtensions.BuildFailureMessage(
                        "/usr/bin/dscl",
                        [".", "-delete", UserPath(username), "IsHidden"],
                        result));
            }
        }
    }

    public void SetShell(string username, string? shell)
    {
        if (string.IsNullOrWhiteSpace(shell))
            return;

        PrivilegeGuard.DemandRoot("local macOS shell mutation");
        RunDscl("-create", UserPath(username), "UserShell", shell);
    }

    public bool IsInGroup(string username, string group)
    {
        // A group that cannot be read is not "not a member": the clean-up
        // would then count a membership as removed that is still there.
        var members = ReadRecord([".", "-read", $"/Groups/{group}", "GroupMembership"]);
        return members is not null && members
            .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Contains(username, StringComparer.OrdinalIgnoreCase);
    }

    public void AddToGroup(string username, string group)
    {
        PrivilegeGuard.DemandRoot("local macOS group membership mutation");
        _runner.RunChecked(
            "/usr/sbin/dseditgroup",
            ["-o", "edit", "-n", ".", "-a", username, "-t", "user", group]);
    }

    public void RemoveFromGroup(string username, string group)
    {
        PrivilegeGuard.DemandRoot("local macOS group membership mutation");
        _runner.RunChecked(
            "/usr/sbin/dseditgroup",
            ["-o", "edit", "-n", ".", "-d", username, "-t", "user", group]);
    }

    public DirectoryBindingState GetDirectoryBindingState()
    {
        // Fast-path positive: an AD bind reported by dsconfigad is
        // conclusive. On a never-bound host `dsconfigad -show` exits 0
        // with empty output — a clean "no AD signal", not a probe
        // failure — so an error here is simply not conclusive either
        // way and falls through to the authoritative probe below.
        var ad = _runner.Run("/usr/sbin/dsconfigad", ["-show"]);
        if (ad.Succeeded && !string.IsNullOrWhiteSpace(ad.StandardOutput))
            return DirectoryBindingState.Bound;

        // Authoritative: the DS search path lists every external node
        // (Active Directory AND LDAPv3), so a successful read is
        // conclusive in both directions — including when dsconfigad
        // errored above.
        var search = _runner.Run("/usr/bin/dscl", ["/Search", "-read", "/", "CSPSearchPath"]);
        if (search.Succeeded)
        {
            var output = search.StandardOutput;
            return output.Contains("/Active Directory/", StringComparison.OrdinalIgnoreCase)
                || output.Contains("/LDAPv3/", StringComparison.OrdinalIgnoreCase)
                ? DirectoryBindingState.Bound
                : DirectoryBindingState.NotBound;
        }

        // S2.2 contract (macOS port of 2c53707): a probe that ERRORS is
        // not a "not bound" answer. The previous bool version mapped
        // this to false, silently defeating the fail-closed gate — the
        // enforcer would mutate local accounts on a host whose binding
        // state was simply unreadable (opendirectoryd hiccup, etc.).
        return DirectoryBindingState.Unknown;
    }

    /// <summary>
    /// Runs a dscl read. Null means the record does not exist; every
    /// other error is thrown.
    /// </summary>
    private string? ReadRecord(string[] arguments)
    {
        var result = _runner.Run("/usr/bin/dscl", arguments);
        if (result.Succeeded)
            return result.StandardOutput;
        if (result.ExitCode == DsclRecordNotFoundExitCode
            || result.StandardError.Contains("eDSRecordNotFound", StringComparison.Ordinal)
            || result.StandardOutput.Contains("eDSRecordNotFound", StringComparison.Ordinal))
            return null;
        throw new CommandExecutionException(
            CommandRunnerExtensions.BuildFailureMessage("/usr/bin/dscl", arguments, result));
    }

    private string? ReadSingleAttribute(string username, string attribute)
    {
        var result = _runner.Run("/usr/bin/dscl", [".", "-read", UserPath(username), attribute]);
        if (!result.Succeeded)
            return null;

        // dscl prints "UserShell: /bin/zsh" on one line, but a value with
        // spaces on the next line, indented by one space:
        //   RealName:
        //    Alice Example
        var lines = result.StandardOutput.Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            if (!lines[i].StartsWith($"{attribute}:", StringComparison.OrdinalIgnoreCase))
                continue;
            var value = lines[i][(attribute.Length + 1)..].Trim();
            if (value.Length > 0)
                return value;
            return string.Join('\n', lines.Skip(i + 1)
                .TakeWhile(line => line.StartsWith(' '))
                .Select(line => line.Trim()));
        }

        return null;
    }

    private int GetNextUid()
    {
        var result = _runner.RunChecked("/usr/bin/dscl", [".", "-list", "/Users", "UniqueID"]);
        var maxUid = 500;

        foreach (var rawLine in result.StandardOutput.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = rawLine.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parts.Length < 2 || !int.TryParse(parts[^1], out var uid))
                continue;
            if (uid > maxUid)
                maxUid = uid;
        }

        return maxUid + 1;
    }

    private void RunDscl(params string[] args)
        => _runner.RunChecked("/usr/bin/dscl", new[] { "." }.Concat(args));

    private static string UserPath(string username) => $"/Users/{username}";

    private static string GenerateBootstrapPassword()
        => Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
}

/// <summary>
/// Applies <c>MacOsSettings.local_accounts</c> directives against
/// local macOS account operations. Directory-bound hosts are refused
/// in v1 to avoid conflicting with external identity sources; a host
/// whose binding state cannot be determined (probe failure) is also
/// refused, fail-closed, with a distinct reason (S2.2 contract,
/// 2c53707 port).
///
/// Input safety: <c>username</c> is validated against the macOS short-name
/// allowlist before any operation is attempted (ASCII letters, digits, <c>.</c>,
/// <c>_</c>, <c>-</c>; max 255 chars; must not start with <c>-</c>). Shell paths are
/// validated for absolute paths free of whitespace and metacharacters.
/// Directives that fail either check are logged and skipped.
/// </summary>
public sealed class MacAccountEnforcer : IEnforcer
{
    private readonly IMacAccountOperations _ops;
    private readonly ILogger<MacAccountEnforcer> _log;

    public string Name => "Account";

    public MacAccountEnforcer(
        IMacAccountOperations ops,
        ILogger<MacAccountEnforcer> log)
    {
        _ops = ops;
        _log = log;
    }

    public Task<EnforcementOutcome> ApplyAsync(
        JsonElement directive,
        EnforcementMode mode,
        IManagedInventory inventory,
        CancellationToken ct = default)
    {
        if (directive.ValueKind != JsonValueKind.Array)
            return Task.FromResult(new EnforcementOutcome(EnforcementStatus.Skipped));

        switch (_ops.GetDirectoryBindingState())
        {
            case DirectoryBindingState.Bound:
                _log.LogWarning("Account enforcer refused: host is bound to an external directory source");
                return Task.FromResult(new EnforcementOutcome(
                    EnforcementStatus.Skipped,
                    "directory-bound hosts are out of scope for v1"));
            case DirectoryBindingState.Unknown:
                // S2.2 contract (2c53707 port): Unknown is refused
                // fail-closed with its own reason — never claim the
                // host is directory-bound when the truth is the probe
                // failed. `host_state_probe_failed` is the
                // runbook-documented log token shared with the Windows
                // agent.
                _log.LogError(
                    "host_state_probe_failed: directory-binding state could not be determined; refusing account changes (fail-closed)");
                // Failed, so that the next poll asks again.
                return Task.FromResult(new EnforcementOutcome(
                    EnforcementStatus.Failed,
                    "No account was changed: it could not be determined whether this Mac is bound to a directory "
                    + "service. The agent tries again on the next poll."));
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
    /// own. dds-account writes "Create, then Enable" for one account.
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
        var username = item.GetProperty("username").GetString() ?? throw new InvalidOperationException("missing username");
        var action = item.GetProperty("action").GetString() ?? throw new InvalidOperationException("missing action");

        if (RefusalReason(username) is { } reason)
            throw new DirectiveRefusedException(reason);

        var desc = $"{action} '{username}'";

        if (mode == EnforcementMode.Audit)
        {
            _log.LogInformation("[AUDIT] Account: would {Action}", desc);
            return $"[AUDIT] {desc}";
        }

        return action switch
        {
            "Create" => ApplyCreate(item, username, inventory, switched),
            "Delete" => ApplyDelete(username, inventory),
            "Disable" => ApplyDisable(username, inventory),
            "Enable" => ApplyEnable(username, inventory),
            "Modify" => ApplyModify(item, username, inventory, switched),
            _ => throw new InvalidOperationException($"unknown account action: {action}"),
        };
    }

    private string ApplyCreate(
        JsonElement item, string username, IManagedInventory inventory, HashSet<string> switched)
    {
        var fullName = GetOptionalString(item, "full_name");
        var shell = GetOptionalString(item, "shell");
        var admin = GetOptionalBool(item, "admin") ?? false;
        var hidden = GetOptionalBool(item, "hidden") ?? false;

        if (shell is not null && !IsSafeShellPath(shell))
        {
            throw new DirectiveRefusedException(
                "unsafe shell path: use a full path without spaces, for example /bin/zsh");
        }

        if (_ops.UserExists(username))
        {
            var change = ApplyModify(item, username, inventory, switched);
            if (!inventory.IsManaged(ManagedCategory.Accounts, username))
            {
                change += $". {username} already exists on this machine; DDS applied the settings "
                    + "but will not disable or delete this account";
            }
            return change;
        }

        _ops.CreateUser(username, fullName, shell, admin, hidden);
        ForgetAccount(username, inventory);
        inventory.AddManagedItem(ManagedCategory.Accounts, username);

        var changes = new List<string>();
        ApplyGroupsInternal(username, item, changes, inventory);
        _log.LogInformation("Account: created '{User}'", username);
        return changes.Count > 0
            ? $"Create '{username}' ({string.Join(", ", changes)})"
            : $"Create '{username}'";
    }

    private static bool WasCreatedByDds(string username, IManagedInventory inventory)
        => inventory.IsManaged(ManagedCategory.Accounts, username)
            || inventory.IsManaged(ManagedCategory.AccountsDisabled, username)
            || inventory.IsManaged(ManagedCategory.AccountsWithdrawn, username);

    /// <summary>
    /// Every directive except Delete wants the account to stay. When DDS
    /// created it, its policy no longer counts as withdrawn.
    /// </summary>
    private static void KeepManaged(string username, IManagedInventory inventory)
    {
        if (!WasCreatedByDds(username, inventory))
            return;
        inventory.AddManagedItem(ManagedCategory.Accounts, username);
        inventory.RemoveManagedItem(ManagedCategory.AccountsDisabled, username);
        inventory.RemoveManagedItem(ManagedCategory.AccountsWithdrawn, username);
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

    private string ApplyModify(
        JsonElement item, string username, IManagedInventory inventory, HashSet<string> switched)
    {
        if (!_ops.UserExists(username))
            throw NoSuchAccount("change", username);

        var disabledByReconcile = inventory.IsManaged(ManagedCategory.AccountsDisabled, username);
        if (disabledByReconcile)
        {
            _ops.EnableUser(username);
            _log.LogInformation("Account: enabled '{User}' again", username);
        }
        KeepManaged(username, inventory);

        var changes = new List<string>();

        var fullName = GetOptionalString(item, "full_name");
        if (!string.IsNullOrWhiteSpace(fullName)
            && !string.Equals(_ops.GetFullName(username), fullName, StringComparison.Ordinal))
        {
            _ops.SetFullName(username, fullName);
            changes.Add($"full_name={fullName}");
        }

        var shell = GetOptionalString(item, "shell");
        if (shell is not null)
        {
            if (!IsSafeShellPath(shell))
            {
                _log.LogWarning("Account enforcer: unsafe shell '{S}' for '{U}'; ignoring shell change", shell, username);
                changes.Add("shell not changed: use a full path without spaces, for example /bin/zsh");
            }
            else if (_ops.GetShell(username) != shell)
            {
                _ops.SetShell(username, shell);
                changes.Add($"shell={shell}");
            }
        }

        var admin = GetOptionalBool(item, "admin");
        if (admin.HasValue && _ops.IsAdmin(username) != admin.Value)
        {
            _ops.SetAdmin(username, admin.Value);
            changes.Add($"admin={admin.Value}");
        }

        var hidden = GetOptionalBool(item, "hidden");
        if (hidden.HasValue && _ops.IsHidden(username) != hidden.Value)
        {
            _ops.SetHidden(username, hidden.Value);
            changes.Add($"hidden={hidden.Value}");
        }

        ApplyGroupsInternal(username, item, changes, inventory);

        var note = string.Empty;
        if (disabledByReconcile)
        {
            note = $". Enabled {username} again: the account was disabled when its policy was withdrawn";
        }
        else if (!switched.Contains(username) && !_ops.IsEnabled(username))
        {
            // The settings are in place, but the person still cannot sign in.
            note = $". {username} exists but is disabled. Publish an Enable directive to turn it back on";
        }

        if (changes.Count == 0)
            return $"[NO-OP] Modify '{username}'{note}";

        _log.LogInformation("Account: modified '{User}' ({Changes})", username, string.Join(", ", changes));
        return $"Modify '{username}' ({string.Join(", ", changes)}){note}";
    }

    private void ApplyGroupsInternal(
        string username, JsonElement item, List<string> changes, IManagedInventory inventory)
    {
        if (!item.TryGetProperty("groups", out var groups) || groups.ValueKind != JsonValueKind.Array)
            return;

        foreach (var g in groups.EnumerateArray())
        {
            var group = g.GetString();
            if (string.IsNullOrWhiteSpace(group))
                continue;
            if (!IsValidGroupName(group))
            {
                _log.LogWarning("Account enforcer: unsafe group name '{G}' for '{U}'; skipping", group, username);
                changes.Add($"group not added: '{group}' is not a valid group name");
                continue;
            }
            if (!_ops.IsInGroup(username, group))
            {
                _ops.AddToGroup(username, group);
                // Only memberships DDS added are taken away again later.
                inventory.AddManagedItem(ManagedCategory.AccountGroups, $"{username}:{group}");
                changes.Add($"group+={group}");
            }
        }
    }

    private static string? GetOptionalString(JsonElement item, string name)
        => item.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null
            ? value.GetString()
            : null;

    private static bool? GetOptionalBool(JsonElement item, string name)
        => item.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null
            ? value.GetBoolean()
            : null;

    /// <summary>
    /// Why DDS does not touch this account at all, or null when it may.
    /// Disabling or deleting root or one of the macOS service accounts
    /// would break the machine.
    /// </summary>
    internal static string? RefusalReason(string username)
    {
        if (!IsValidUsername(username))
            return "invalid username: use letters, digits, '.', '_' or '-', for example jsmith";
        if (username.Equals("root", StringComparison.OrdinalIgnoreCase))
            return "The root account cannot be managed by DDS.";
        if (username.StartsWith('_'))
            return $"{username} is a macOS system account (its name starts with '_') and cannot be managed by DDS.";
        return null;
    }

    /// <summary>
    /// Validates a macOS local account short name (POSIX username).
    /// Allowed: ASCII letters, digits, <c>.</c>, <c>_</c>, <c>-</c>;
    /// max 255 characters; must not start with <c>-</c>.
    /// </summary>
    internal static bool IsValidUsername(string name)
    {
        if (name.Length == 0 || name.Length > 255) return false;
        foreach (var c in name)
            if (!char.IsAsciiLetterOrDigit(c) && c != '_' && c != '-' && c != '.')
                return false;
        if (name[0] == '-') return false;
        return true;
    }

    /// <summary>
    /// Validates a shell path to prevent argument injection into
    /// <c>dscl -create … UserShell</c> calls. Requires an absolute
    /// path with no whitespace or shell metacharacters.
    /// </summary>
    internal static bool IsSafeShellPath(string shell)
    {
        if (string.IsNullOrEmpty(shell) || shell.Length > 256) return false;
        if (!shell.StartsWith('/')) return false;
        foreach (var c in shell)
        {
            if (c <= 0x20 || c > 0x7E) return false;
            if (c is ' ' or '\t' or ';' or '&' or '|' or '`' or '$' or '>' or '<' or '"' or '\'')
                return false;
        }
        return true;
    }

    /// <summary>
    /// Validates a macOS local group name passed to <c>dseditgroup</c>.
    /// Rejects names that could be interpreted as flags (leading <c>-</c>),
    /// are empty, or contain control characters. Max 255 chars.
    /// </summary>
    internal static bool IsValidGroupName(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 255) return false;
        if (name[0] == '-') return false;
        foreach (var c in name)
            if (c < 0x20) return false;
        return true;
    }

    /// <summary>
    /// The username this directive still wants on the machine, or null.
    /// Every action except Delete wants the account to stay, so replacing
    /// Create by Modify must not make reconciliation disable it.
    /// </summary>
    public static string? ExtractDesiredKey(JsonElement item)
    {
        var action = item.TryGetProperty("action", out var a) ? a.GetString() : null;
        if (action is not ("Create" or "Modify" or "Enable" or "Disable")) return null;
        return item.TryGetProperty("username", out var u) ? u.GetString() : null;
    }

    /// <summary>
    /// Extract group membership keys (<c>username:group</c>) from a
    /// Create or Modify directive for reconciliation tracking.
    /// </summary>
    public static IEnumerable<string> ExtractManagedGroups(JsonElement item)
    {
        var username = item.TryGetProperty("username", out var u) ? u.GetString() : null;
        if (username is null) yield break;

        if (!item.TryGetProperty("groups", out var groups) || groups.ValueKind != JsonValueKind.Array)
            yield break;

        foreach (var g in groups.EnumerateArray())
        {
            var group = g.GetString();
            if (!string.IsNullOrWhiteSpace(group))
                yield return $"{username}:{group}";
        }
    }

    /// <summary>
    /// Disable accounts that were previously managed by DDS but are no
    /// longer present in the current policy. Disables rather than
    /// deletes to avoid data loss.
    /// </summary>
    /// <param name="failedKeys">
    /// Receives the accounts that could not be disabled; the caller keeps
    /// them in the inventory so the next poll tries again.
    /// </param>
    /// <param name="inventory">Remembers which accounts were disabled here.</param>
    public List<string> ReconcileStaleAccounts(
        IReadOnlySet<string> staleKeys, EnforcementMode mode,
        ICollection<string>? failedKeys = null, IManagedInventory? inventory = null)
    {
        var changes = new List<string>();
        foreach (var username in staleKeys)
        {
            if (RefusalReason(username) is { } reason)
            {
                _log.LogWarning("Reconcile: '{User}' is left alone: {Reason}", username, reason);
                continue;
            }

            try
            {
                var desc = $"Reconcile-Disable '{username}'";

                if (mode == EnforcementMode.Audit)
                {
                    _log.LogInformation("[AUDIT] Account reconcile: would disable {User}", username);
                    changes.Add($"[AUDIT] {desc}");
                    continue;
                }

                if (!_ops.UserExists(username))
                    continue;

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

    /// <summary>
    /// Remove group memberships that were previously managed by DDS
    /// but are no longer present in the current policy.
    /// </summary>
    public List<string> ReconcileStaleGroups(
        IReadOnlySet<string> staleKeys, EnforcementMode mode, ICollection<string>? failedKeys = null)
    {
        var changes = new List<string>();
        foreach (var managedKey in staleKeys)
        {
            try
            {
                var sep = managedKey.IndexOf(':');
                if (sep < 0)
                {
                    _log.LogWarning("Reconcile: could not parse group key '{Key}'", managedKey);
                    continue;
                }

                var username = managedKey[..sep];
                var group = managedKey[(sep + 1)..];

                if (!IsValidUsername(username))
                {
                    _log.LogWarning("Reconcile: username '{User}' from key '{Key}' is invalid, skipping", username, managedKey);
                    continue;
                }

                if (!IsValidGroupName(group))
                {
                    _log.LogWarning("Reconcile: group name '{Group}' from key '{Key}' is invalid, skipping", group, managedKey);
                    continue;
                }

                var desc = $"Reconcile-RemoveGroup '{username}' from '{group}'";

                if (mode == EnforcementMode.Audit)
                {
                    _log.LogInformation("[AUDIT] Account reconcile: would remove {User} from group {Group}", username, group);
                    changes.Add($"[AUDIT] {desc}");
                    continue;
                }

                // The membership went away together with the account.
                if (!_ops.UserExists(username) || !_ops.IsInGroup(username, group))
                    continue;

                _ops.RemoveFromGroup(username, group);
                _log.LogInformation("Account reconcile: removed '{User}' from group '{Group}'", username, group);
                changes.Add(desc);
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Account group reconcile failed for '{Key}'", managedKey);
                changes.Add($"FAILED: Reconcile-RemoveGroup {managedKey} — {ex.Message}");
                failedKeys?.Add(managedKey);
            }
        }
        return changes;
    }

    private static string DescribeDirective(JsonElement item)
    {
        var user = item.TryGetProperty("username", out var u) ? u.GetString() : "?";
        var action = item.TryGetProperty("action", out var a) ? a.GetString() : "?";
        return $"{action} '{user}'";
    }
}
