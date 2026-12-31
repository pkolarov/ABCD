// SPDX-License-Identifier: MIT OR Apache-2.0

using DDS.PolicyAgent.MacOS.Enforcers;
using DDS.PolicyAgent.MacOS.Runtime;
using DDS.PolicyAgent.MacOS.State;
using Microsoft.Extensions.Logging;
using static DDS.PolicyAgent.MacOS.Tests.AgentHarness;

namespace DDS.PolicyAgent.MacOS.Tests;

/// <summary>
/// What happens to accounts and settings over several polls while an
/// admin publishes, changes and withdraws policies. Uses the real state
/// file; only the machine itself is simulated.
/// </summary>
public sealed class PolicyLifecycleTests : IDisposable
{
    private const string CreateAlice = """{"username":"alice","action":"Create"}""";

    private readonly AgentHarness _agent = new();

    public void Dispose() => _agent.Dispose();

    private bool Enabled(string username) => _agent.Accounts.IsEnabled(username);

    // --- replacing one action by another ---

    [Theory]
    [InlineData("""{"username":"alice","action":"Modify","shell":"/bin/bash"}""")]
    [InlineData("""{"username":"alice","action":"Enable"}""")]
    public async Task Create_replaced_by_Modify_or_Enable_keeps_the_account_enabled(string v2)
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));

        var reports = await _agent.PollAsync(AccountPolicy("accounts/eng", 2, v2));

        Assert.True(Enabled("alice"));
        Assert.DoesNotContain(reports, r => r.TargetId == "_reconciliation");
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));
    }

    [Fact]
    public async Task Adding_an_account_to_a_policy_keeps_the_others_enabled()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));

        await _agent.PollAsync(AccountPolicy(
            "accounts/eng", 2, CreateAlice + """,{"username":"bob","action":"Create"}"""));

        Assert.True(Enabled("alice"));
        Assert.True(Enabled("bob"));
    }

    // --- the policies dds-account writes: it changes the entry that is there ---

    private const string AliceFields =
        "\"username\":\"alice\",\"full_name\":\"Alice Example\",\"shell\":\"/bin/zsh\",\"groups\":[\"staff\"]";
    private const string FullCreate = $$"""{{{AliceFields}},"action":"Create"}""";
    private const string FullDisable = $$"""{{{AliceFields}},"action":"Disable"}""";
    private const string EnableAlice = """{"username":"alice","action":"Enable"}""";
    private const string DisableAlice = """{"username":"alice","action":"Disable"}""";

    [Fact]
    public async Task Create_Disable_and_Create_plus_Enable_follow_each_other()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, FullCreate));

        var disabled = await _agent.PollAsync(AccountPolicy("accounts/eng", 2, FullDisable));
        Assert.Equal(["Disable 'alice'"], Assert.Single(disabled).Directives);
        Assert.False(Enabled("alice"));
        // Still wanted: neither the account nor its group is cleaned up.
        Assert.True(_agent.Accounts.IsInGroup("alice", "staff"));
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));

        var both = AccountPolicy("accounts/eng", 3, $"{FullCreate},{EnableAlice}");
        var enabled = await _agent.PollAsync(both);
        Assert.Equal(["[NO-OP] Modify 'alice'", "Enable 'alice'"], Assert.Single(enabled).Directives);
        Assert.True(Enabled("alice"));

        // Withdrawn and back: DDS may still clean the account up and turn it on again.
        await _agent.PollAsync();
        Assert.False(Enabled("alice"));
        Assert.False(_agent.Accounts.IsInGroup("alice", "staff"));
        await _agent.PollAsync(both);
        Assert.True(Enabled("alice"));
        Assert.True(_agent.Accounts.IsInGroup("alice", "staff"));
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));
    }

    [Fact]
    public async Task Create_plus_Enable_works_on_a_Mac_that_never_had_the_account()
    {
        var reports = await _agent.PollAsync(
            AccountPolicy("accounts/eng", 3, $"{FullCreate},{EnableAlice}"));

        Assert.Equal("ok", Assert.Single(reports).Status);
        Assert.Equal(
            ["Create 'alice' (group+=staff)", "[NO-OP] Enable 'alice' (already enabled)"],
            reports.Single().Directives);
        Assert.Equal("Alice Example", _agent.Accounts.GetFullName("alice"));
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));
    }

    [Fact]
    public async Task Create_plus_Enable_turns_on_an_account_that_was_there_before_DDS_but_does_not_claim_it()
    {
        _agent.Accounts.AddExisting("alice");
        _agent.Accounts.DisableUser("alice");

        var reports = await _agent.PollAsync(
            AccountPolicy("accounts/eng", 1, $"{CreateAlice},{EnableAlice}"));

        Assert.True(Enabled("alice"));
        // The same policy enables it, so do not ask for an Enable directive.
        Assert.DoesNotContain(reports.Single().Directives, d => d.Contains("Publish an Enable directive"));

        await _agent.PollAsync(); // withdrawn
        Assert.True(Enabled("alice"));
    }

    [Theory]
    [InlineData(DisableAlice, false)]
    [InlineData("""{"username":"alice","action":"Modify","shell":"/bin/bash"}""", true)]
    [InlineData(EnableAlice, true)]
    public async Task A_new_directive_replaces_the_clean_up_of_a_withdrawn_policy(string next, bool enabled)
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));
        await _agent.PollAsync(); // withdrawn, so DDS disabled alice
        Assert.False(Enabled("alice"));

        await _agent.PollAsync(AccountPolicy("accounts/eng", 2, next));
        Assert.Equal(enabled, Enabled("alice"));
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));

        // An admin who disabled the account must enable it, not Create.
        await _agent.PollAsync(AccountPolicy("accounts/eng", 3, CreateAlice));
        Assert.Equal(enabled, Enabled("alice"));
    }

    // --- accounts that were there before DDS ---

    [Fact]
    public async Task Existing_account_is_neither_disabled_nor_deleted_by_DDS()
    {
        _agent.Accounts.AddExisting("alice");

        var created = await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));
        Assert.Contains(
            "alice already exists on this machine; DDS applied the settings but will not disable or delete this account",
            Assert.Single(created.Single().Directives));
        Assert.Empty(_agent.Managed(ManagedCategory.Accounts));

        await _agent.PollAsync(); // withdrawn
        Assert.True(Enabled("alice"));

        var deleted = await _agent.PollAsync(
            AccountPolicy("accounts/eng", 2, """{"username":"alice","action":"Delete"}"""));
        Assert.True(_agent.Accounts.UserExists("alice"));
        Assert.Equal("skipped", deleted.Single().Status);
        Assert.StartsWith(
            "alice was not created by DDS on this machine, so it was not deleted.", deleted.Single().Error);
        Assert.Equal(deleted.Single().Error, _agent.State.Policies["accounts/eng"].LastError);
    }

    [Fact]
    public async Task Existing_group_membership_is_not_taken_away_when_the_policy_is_withdrawn()
    {
        _agent.Accounts.AddExisting("alice");
        _agent.Accounts.AddToGroup("alice", "staff");

        await _agent.PollAsync(AccountPolicy("accounts/eng", 1,
            """{"username":"alice","action":"Modify","groups":["staff","developers"]}"""));
        await _agent.PollAsync();

        Assert.True(_agent.Accounts.IsInGroup("alice", "staff"));
        Assert.False(_agent.Accounts.IsInGroup("alice", "developers"));
    }

    [Fact]
    public async Task Account_in_the_inventory_of_an_older_agent_stays_managed()
    {
        _agent.Accounts.AddExisting("alice");
        Directory.CreateDirectory(_agent.StateDir);
        File.WriteAllText(Path.Combine(_agent.StateDir, "applied-state.json"), """
        {"policies":{"accounts/eng":{"version":"1","content_hash":"sha256:old","applied_at":1,"status":"ok"}},
         "software":{},
         "managed_items":{"accounts":["alice"]},
         "added_by_a_newer_version":{"x":1}}
        """);

        await _agent.PollAsync(AccountPolicy("accounts/eng", 2, """{"username":"alice","action":"Delete"}"""));

        Assert.False(_agent.Accounts.UserExists("alice"));
    }

    // --- settings that were there before DDS ---

    private const string IdleTime = "com.apple.screensaver";

    private static string SetIdleTime(int version, int value) => Policy("prefs", version, $$"""
        {"preferences":[{"domain":"com.apple.screensaver","key":"idleTime","value":{{value}},"action":"Set"}]}
        """);

    private string? IdleTimeOnMac()
        => _agent.Preferences.GetValueJson(IdleTime, "idleTime", PreferenceScope.System);

    [Fact]
    public async Task Preference_that_already_had_the_value_stays_when_the_policy_is_withdrawn()
    {
        _agent.Preferences.SetValueJson(IdleTime, "idleTime", PreferenceScope.System, "600");

        var report = Assert.Single(await _agent.PollAsync(SetIdleTime(1, 600)));
        Assert.Equal(
            ["[NO-OP] Set System:com.apple.screensaver:idleTime (already set before; DDS will not remove it later)"],
            report.Directives);

        Assert.Empty(await _agent.PollAsync()); // withdrawn
        Assert.Equal("600", IdleTimeOnMac());
    }

    [Fact]
    public async Task Preference_DDS_set_is_still_removed_after_the_policy_was_edited()
    {
        await _agent.PollAsync(SetIdleTime(1, 600));

        // The value is there already, but DDS put it there.
        var report = Assert.Single(await _agent.PollAsync(SetIdleTime(2, 600)));
        Assert.Equal(["[NO-OP] Set System:com.apple.screensaver:idleTime (already set)"], report.Directives);

        await _agent.PollAsync();
        Assert.Null(IdleTimeOnMac());
    }

    [Fact]
    public async Task Preference_in_the_inventory_of_an_older_agent_is_still_removed()
    {
        _agent.Preferences.SetValueJson(IdleTime, "idleTime", PreferenceScope.System, "600");
        Directory.CreateDirectory(_agent.StateDir);
        File.WriteAllText(Path.Combine(_agent.StateDir, "applied-state.json"), """
        {"policies":{"prefs":{"version":"1","content_hash":"sha256:old","applied_at":1,"status":"ok"}},
         "software":{},"managed_items":{"preferences":["System:com.apple.screensaver:idleTime"]}}
        """);

        await _agent.PollAsync(SetIdleTime(1, 600));
        await _agent.PollAsync();

        Assert.Null(IdleTimeOnMac());
    }

    // --- withdrawn and published again ---

    [Fact]
    public async Task Withdrawn_account_is_enabled_again_when_the_same_policy_comes_back()
    {
        // The very same document: a device that lost its tag and got it back.
        var policy = AccountPolicy("accounts/eng", 1, CreateAlice);
        await _agent.PollAsync(policy);
        await _agent.PollAsync();
        Assert.False(Enabled("alice"));

        var reports = await _agent.PollAsync(policy);

        Assert.True(Enabled("alice"));
        Assert.Contains(
            "Enabled alice again: the account was disabled when its policy was withdrawn",
            Assert.Single(reports.Single().Directives));
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));
        Assert.Empty(_agent.Managed(ManagedCategory.AccountsDisabled));

        // And it is still an account DDS may clean up.
        await _agent.PollAsync();
        Assert.False(Enabled("alice"));
    }

    [Fact]
    public async Task Create_does_not_enable_an_account_somebody_else_disabled()
    {
        _agent.Accounts.AddExisting("alice");
        _agent.Accounts.DisableUser("alice");

        var reports = await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));

        Assert.False(Enabled("alice"));
        Assert.Contains(
            "alice exists but is disabled. Publish an Enable directive to turn it back on",
            Assert.Single(reports.Single().Directives));
    }

    [Fact]
    public async Task Account_disabled_by_policy_and_then_withdrawn_can_still_be_deleted()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));
        await _agent.PollAsync(AccountPolicy("accounts/eng", 2, """{"username":"alice","action":"Disable"}"""));
        await _agent.PollAsync();

        // Not disabled by the withdrawal, so Create alone leaves it off.
        await _agent.PollAsync(AccountPolicy("accounts/eng", 3, CreateAlice));
        Assert.False(Enabled("alice"));

        await _agent.PollAsync();
        await _agent.PollAsync(AccountPolicy("accounts/eng", 4, """{"username":"alice","action":"Delete"}"""));
        Assert.False(_agent.Accounts.UserExists("alice"));
        Assert.Empty(_agent.Managed(ManagedCategory.AccountsWithdrawn));
    }

    [Fact]
    public async Task Settings_are_applied_again_when_the_same_policy_comes_back()
    {
        var policy = Policy("p1", 1,
            """{"preferences":[{"domain":"com.apple.dock","key":"autohide","value":true,"scope":"System","action":"Set"}]}""");
        await _agent.PollAsync(policy);
        await _agent.PollAsync();
        Assert.Null(_agent.Preferences.GetValueJson("com.apple.dock", "autohide", PreferenceScope.System));
        Assert.Empty(_agent.State.Policies);

        await _agent.PollAsync(policy);

        Assert.Equal("true", _agent.Preferences.GetValueJson("com.apple.dock", "autohide", PreferenceScope.System));
    }

    // --- accounts that are not there ---

    [Theory]
    [InlineData("Modify", "change")]
    [InlineData("Enable", "enable")]
    public async Task Changing_a_missing_account_is_failed_until_it_exists(string action, string verb)
    {
        var policy = AccountPolicy("accounts/eng", 1, $$"""{"username":"alice","action":"{{action}}"}""");
        for (var i = 0; i < 2; i++)
        {
            var report = Assert.Single(await _agent.PollAsync(policy));
            Assert.Equal("failed", report.Status);
            Assert.Equal(
                $"Could not {verb} the account alice: there is no such account on this machine. Use the action Create if DDS should make it.",
                report.Error);
        }

        _agent.Accounts.AddExisting("alice");
        Assert.Equal("ok", Assert.Single(await _agent.PollAsync(policy)).Status);
        Assert.Empty(_agent.Managed(ManagedCategory.Accounts));
    }

    [Fact]
    public async Task Disabling_a_missing_account_is_skipped_and_the_name_is_forgotten()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));
        _agent.Accounts.DeleteUser("alice"); // by hand

        var policy = AccountPolicy("accounts/eng", 2, """{"username":"alice","action":"Disable"}""");
        var report = Assert.Single(await _agent.PollAsync(policy));
        Assert.Equal("skipped", report.Status);
        Assert.Equal("There is no account alice on this machine, so there was nothing to disable.", report.Error);
        Assert.Empty(_agent.Managed(ManagedCategory.Accounts));
        Assert.Empty(await _agent.PollAsync(policy));
    }

    // --- enforcement "Disabled" ---

    [Fact]
    public async Task Policy_that_is_switched_off_counts_as_withdrawn()
    {
        // Older nodes send such a policy to the machines.
        var off = AccountPolicy("accounts/eng", 2, CreateAlice, enforcement: "Disabled");
        Assert.Empty(await _agent.PollAsync(off));
        Assert.False(_agent.Accounts.UserExists("alice"));

        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));
        Assert.True(Enabled("alice"));

        Assert.Equal("_reconciliation", Assert.Single(await _agent.PollAsync(off)).TargetId);
        Assert.False(Enabled("alice"));
        Assert.Empty(_agent.Managed(ManagedCategory.Accounts));
        Assert.Empty(_agent.State.Policies);
        Assert.Empty(await _agent.PollAsync(off));

        // Switched on again.
        await _agent.PollAsync(AccountPolicy("accounts/eng", 3, CreateAlice));
        Assert.True(Enabled("alice"));
    }

    // --- the node keeps every report for good ---

    [Fact]
    public async Task Same_failure_is_reported_once_and_still_tried_every_minute()
    {
        _agent.Accounts.AddExisting("alice");
        _agent.Running = _agent.MakeWorker();
        var policy = AccountPolicy("leavers", 1, """{"username":"alice","action":"Disable"}""");

        // Not accepted by the node, so it does not count as reported.
        _agent.Accounts.DisableError = $"/tmp/{Guid.NewGuid():N}.tmp said no";
        _agent.Client.ReportError = new HttpRequestException("gone");
        Assert.Empty(await _agent.PollAsync(policy));
        _agent.Client.ReportError = null;
        Assert.Equal("failed", Assert.Single(await _agent.PollAsync(policy)).Status);

        // The same problem, only the temporary file has another name.
        _agent.Accounts.DisableError = $"/tmp/{Guid.NewGuid():N}.tmp said no";
        Assert.Empty(await _agent.PollAsync(policy));

        _agent.Accounts.DisableError = "another reason";
        Assert.Contains("another reason", Assert.Single(await _agent.PollAsync(policy)).Error);
        Assert.Empty(await _agent.PollAsync(policy));

        // Withdrawn and published again.
        await _agent.PollAsync();
        Assert.Single(await _agent.PollAsync(policy));

        _agent.Accounts.DisableError = null;
        Assert.Equal("ok", Assert.Single(await _agent.PollAsync(policy)).Status);
        Assert.False(Enabled("alice"));
    }

    [Fact]
    public async Task Same_failed_clean_up_is_reported_once_each_time_it_happens()
    {
        _agent.Running = _agent.MakeWorker();
        for (var i = 0; i < 2; i++)
        {
            _agent.Accounts.DisableError = null;
            await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));
            _agent.Accounts.DisableError = "said no";
            Assert.Equal("failed", Assert.Single(await _agent.PollAsync()).Status);
            Assert.Empty(await _agent.PollAsync());
        }
    }

    [Fact]
    public async Task Same_failure_is_reported_again_after_the_waiting_time()
    {
        _agent.Accounts.AddExisting("alice");
        _agent.Accounts.DisableError = "said no";
        _agent.Running = _agent.MakeWorker(repeatReportsAfter: TimeSpan.Zero);
        for (var i = 0; i < 2; i++)
            Assert.Single(await _agent.PollAsync(AccountPolicy("leavers", 1, """{"username":"alice","action":"Disable"}""")));
    }

    // --- failures are reported, kept and retried ---

    [Fact]
    public async Task Failed_disable_is_reported_kept_and_tried_again()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));
        _agent.Accounts.DisableError = "pwpolicy said no";

        var failed = await _agent.PollAsync();

        var report = Assert.Single(failed, r => r.TargetId == "_reconciliation");
        Assert.Equal("failed", report.Status);
        Assert.Contains("pwpolicy said no", report.Error);
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));

        _agent.Accounts.DisableError = null;
        var retried = await _agent.PollAsync();

        Assert.Equal("ok", Assert.Single(retried).Status);
        Assert.False(Enabled("alice"));
        Assert.Empty(_agent.Managed(ManagedCategory.Accounts));
    }

    [Fact]
    public async Task Failed_delete_is_reported_and_tried_again()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));
        _agent.Accounts.DeleteError = "alice is signed in";
        var delete = AccountPolicy("accounts/eng", 2, """{"username":"alice","action":"Delete"}""");

        var failed = await _agent.PollAsync(delete);

        Assert.Equal("failed", failed.First(r => r.TargetId == "accounts/eng").Status);
        Assert.Equal("failed", _agent.State.Policies["accounts/eng"].Status);
        Assert.Equal("alice is signed in", _agent.State.Policies["accounts/eng"].LastError);

        _agent.Accounts.DeleteError = null;
        var retried = await _agent.PollAsync(delete);

        Assert.Equal("ok", retried.Single(r => r.TargetId == "accounts/eng").Status);
        Assert.False(_agent.Accounts.UserExists("alice"));
        Assert.Null(_agent.State.Policies["accounts/eng"].LastError);
    }

    [Fact]
    public async Task Account_stays_managed_when_a_later_step_of_its_Create_fails()
    {
        _agent.Accounts.AddToGroupError = "Group not found.";
        var policy = AccountPolicy("accounts/eng", 1,
            """{"username":"alice","action":"Create","groups":["nosuchgroup"]}""");

        var reports = await _agent.PollAsync(policy);
        Assert.Equal("failed", reports.Single().Status);
        // Not recorded: DDS did not add this membership.
        Assert.Empty(_agent.Managed(ManagedCategory.AccountGroups));

        // DDS did create the account, so it is not an "existing" one.
        await _agent.PollAsync();
        Assert.False(Enabled("alice"));
    }

    [Fact]
    public async Task One_failing_directive_does_not_stop_the_others()
    {
        var reports = await _agent.PollAsync(
            Policy("broken", 1, """
            {"preferences":[
               {"domain":"bad domain","key":"k","value":1,"scope":"System","action":"Set"},
               {"domain":"com.apple.dock","key":"tilesize","value":48,"scope":"System","action":"Set"}],
             "local_accounts":[{"username":"alice","action":"Create"}]}
            """),
            AccountPolicy("other", 1, """{"username":"bob","action":"Create"}"""));

        Assert.Equal("failed", reports.Single(r => r.TargetId == "broken").Status);
        Assert.Equal("ok", reports.Single(r => r.TargetId == "other").Status);
        Assert.Equal("48", _agent.Preferences.GetValueJson("com.apple.dock", "tilesize", PreferenceScope.System));
        Assert.True(Enabled("alice"));
        Assert.True(Enabled("bob"));
        // Only what was really set is managed.
        Assert.Equal(["System:com.apple.dock:tilesize"], _agent.Managed(ManagedCategory.Preferences));
    }

    [Fact]
    public async Task Policy_that_cannot_be_read_does_not_undo_settings_it_may_still_want()
    {
        const string good = """{"domain":"com.apple.dock","key":"tilesize","value":48,"scope":"System","action":"Set"}""";
        await _agent.PollAsync(Policy("p1", 1, $$"""{"preferences":[{{good}}]}"""));

        var reports = await _agent.PollAsync(Policy("p1", 2,
            $$"""{"preferences":[{"domain":"d","key":"k","value":1,"scope":"Everyone","action":"Set"},{{good}}]}"""));

        Assert.Equal("failed", Assert.Single(reports).Status);
        Assert.Equal("48", _agent.Preferences.GetValueJson("com.apple.dock", "tilesize", PreferenceScope.System));
        Assert.Contains(_agent.Log.At(LogLevel.Warning), l => l.Contains("the preferences section cannot be read"));
    }

    [Fact]
    public async Task Accounts_are_tried_again_when_the_directory_binding_could_not_be_read()
    {
        var policy = AccountPolicy("accounts/eng", 1, CreateAlice);
        _agent.Accounts.Binding = DirectoryBindingState.Unknown;
        Assert.Equal("failed", Assert.Single(await _agent.PollAsync(policy)).Status);
        Assert.False(_agent.Accounts.UserExists("alice"));

        _agent.Accounts.Binding = DirectoryBindingState.NotBound;
        Assert.Equal("ok", Assert.Single(await _agent.PollAsync(policy)).Status);
        Assert.True(Enabled("alice"));
    }

    // --- audit mode ---

    [Fact]
    public async Task Audit_policy_changes_nothing_and_leaves_nothing_to_clean_up()
    {
        _agent.Accounts.AddExisting("alice");
        _agent.Preferences.SetValueJson("com.apple.dock", "autohide", PreferenceScope.System, "true");
        var trial = Policy("trial", 1, """
        {"preferences":[{"domain":"com.apple.dock","key":"autohide","value":true,"scope":"System","action":"Set"}],
         "local_accounts":[{"username":"alice","action":"Create"}]}
        """, "Audit");

        var reports = await _agent.PollAsync(trial);
        Assert.Equal("ok", Assert.Single(reports).Status); // the node knows no "audit"
        Assert.Equal("audit", _agent.State.Policies["trial"].Status);
        Assert.Empty(await _agent.PollAsync(trial)); // unchanged: not repeated every minute

        await _agent.PollAsync(); // withdrawn

        Assert.True(Enabled("alice"));
        Assert.Equal("true", _agent.Preferences.GetValueJson("com.apple.dock", "autohide", PreferenceScope.System));
        Assert.All(_agent.State.ManagedItems.Values, Assert.Empty);
    }

    [Fact]
    public async Task Item_applied_next_to_an_audit_policy_is_still_managed()
    {
        var audit = Policy("trial", 1, "{}", "Audit");
        var enforce = AccountPolicy("accounts/eng", 1, CreateAlice);

        await _agent.PollAsync(audit, enforce);
        await _agent.PollAsync(audit, enforce);
        await _agent.PollAsync(); // both withdrawn

        Assert.False(Enabled("alice"));
    }

    // --- protected accounts ---

    [Theory]
    [InlineData("root", "The root account cannot be managed by DDS.")]
    [InlineData("Root", "The root account cannot be managed by DDS.")]
    [InlineData("_www", "_www is a macOS system account (its name starts with '_') and cannot be managed by DDS.")]
    public async Task System_accounts_are_never_touched(string username, string reason)
    {
        _agent.Accounts.AddExisting(username);

        foreach (var action in new[] { "Create", "Modify", "Disable", "Delete" })
        {
            var reports = await _agent.PollAsync(AccountPolicy("accounts/eng", 1,
                $$"""{"username":"{{username}}","action":"{{action}}","shell":"/usr/bin/false"}"""));
            var report = Assert.Single(reports);
            Assert.Equal("skipped", report.Status);
            Assert.Equal(reason, report.Error);
        }

        Assert.True(Enabled(username));
        Assert.Null(_agent.Accounts.GetShell(username));
        Assert.Empty(_agent.Managed(ManagedCategory.Accounts));
    }

    [Fact]
    public async Task Root_in_the_inventory_of_an_older_agent_is_not_disabled()
    {
        _agent.Accounts.AddExisting("root");
        new AppliedStateStore(_agent.StateDir).SetManagedItems(ManagedCategory.Accounts, ["root"]);

        await _agent.PollAsync();

        Assert.True(Enabled("root"));
        Assert.Empty(_agent.Managed(ManagedCategory.Accounts));
    }

    // --- full name, launchd, profiles, software ---

    [Fact]
    public async Task Modify_changes_the_full_name()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1,
            """{"username":"alice","action":"Create","full_name":"Alice"}"""));
        var modify = """{"username":"alice","action":"Modify","full_name":"Alice Renamed"}""";

        var changed = await _agent.PollAsync(AccountPolicy("accounts/eng", 2, modify));
        var unchanged = await _agent.PollAsync(AccountPolicy("accounts/eng", 3, modify));

        Assert.Equal("Alice Renamed", _agent.Accounts.Peek("alice")!.FullName);
        Assert.Contains("full_name=Alice Renamed", Assert.Single(changed.Single().Directives));
        Assert.StartsWith("[NO-OP]", Assert.Single(unchanged.Single().Directives));
    }

    [Fact]
    public async Task Changed_policy_with_a_loaded_job_is_applied()
    {
        static string Job(int version) => Policy("jobs", version, """
        {"launchd":[
          {"label":"com.example.job","plist_path":"/Library/LaunchDaemons/com.example.job.plist","action":"Configure"},
          {"label":"com.example.job","action":"Load"}]}
        """);
        await _agent.PollAsync(Job(1));

        var same = await _agent.PollAsync(Job(2));
        Assert.Equal("ok", same.Single().Status);
        Assert.Contains("[NO-OP] Load com.example.job (already loaded)", same.Single().Directives);
        Assert.Equal(1, _agent.Launchd.Peek("com.example.job")!.LoadCount);

        _agent.Launchd.Peek("com.example.job")!.PlistChanged = true;
        var changed = await _agent.PollAsync(Job(3));
        Assert.Equal("ok", changed.Single().Status);
        Assert.Contains(changed.Single().Directives, d => d.Contains("reloaded"));
        Assert.Equal(2, _agent.Launchd.Peek("com.example.job")!.LoadCount);

        await _agent.PollAsync(); // withdrawn
        Assert.False(_agent.Launchd.Peek("com.example.job")!.Loaded);

        var unload = await _agent.PollAsync(
            Policy("jobs", 4, """{"launchd":[{"label":"com.example.job","action":"Unload"}]}"""));
        Assert.Equal(["[NO-OP] Unload com.example.job (not loaded)"], unload.Single().Directives);
    }

    [Fact]
    public async Task Job_that_was_loaded_before_DDS_stays_loaded_when_the_policy_is_withdrawn()
    {
        const string configure = """
        {"launchd":[{"label":"com.example.job","plist_path":"/Library/LaunchDaemons/com.example.job.plist","action":"Configure"}]}
        """;
        _agent.Launchd.Load("com.example.job");

        var report = Assert.Single(await _agent.PollAsync(Policy("jobs", 1, configure)));
        Assert.Equal(
            ["Configure com.example.job. The job was already loaded, so DDS will not unload it later"], report.Directives);
        Assert.Empty(_agent.Managed(ManagedCategory.Launchd));

        Assert.Empty(await _agent.PollAsync()); // withdrawn
        Assert.True(_agent.Launchd.HasJob("com.example.job"));
    }

    [Fact]
    public async Task Job_is_started_once_while_another_directive_of_the_policy_keeps_failing()
    {
        // Kickstart stops a running job and starts it again. Repeating that
        // on every poll would interrupt the job every minute.
        static string Jobs(int version, string preference) => Policy("jobs", version, $$"""
        {"preferences":[{{preference}}],
         "launchd":[{"label":"com.example.job","action":"Kickstart"},{"label":"x","action":"Unknown"}]}
        """);
        const string broken = """{"domain":"no good","key":"K","value":1,"action":"Set"}""";
        const string works = """{"domain":"com.example","key":"K","value":1,"action":"Set"}""";
        _agent.Running = _agent.MakeWorker();
        int Starts() => _agent.Launchd.Peek("com.example.job")!.KickstartCount;

        Assert.Equal("failed", Assert.Single(await _agent.PollAsync(Jobs(1, broken))).Status);
        var again = Assert.Single(await _agent.PollAsync(Jobs(1, broken)));
        Assert.Contains(
            "[NO-OP] Kickstart com.example.job (already started for this version of the policy)", again.Directives);
        Assert.Equal(1, Starts());

        await _agent.PollAsync(Jobs(2, works)); // a new version starts it again
        await _agent.PollAsync(Jobs(2, works));
        Assert.Equal(2, Starts());

        await _agent.PollAsync(); // withdrawn and back
        await _agent.PollAsync(Jobs(2, works));
        Assert.Equal(3, Starts());
    }

    [Fact]
    public async Task Job_is_started_again_when_a_setting_before_it_works_now()
    {
        // The job has not seen that setting yet.
        var policy = Policy("jobs", 1, $$"""
        {"local_accounts":[{{CreateAlice}}],"launchd":[{"label":"com.example.job","action":"Kickstart"}]}
        """);
        _agent.Running = _agent.MakeWorker();
        _agent.Accounts.Binding = DirectoryBindingState.Unknown;
        await _agent.PollAsync(policy);
        await _agent.PollAsync(policy);
        Assert.Equal(1, _agent.Launchd.Peek("com.example.job")!.KickstartCount);

        _agent.Accounts.Binding = DirectoryBindingState.NotBound;
        Assert.Equal("ok", Assert.Single(await _agent.PollAsync(policy)).Status);
        Assert.Equal(2, _agent.Launchd.Peek("com.example.job")!.KickstartCount);
    }

    [Fact]
    public async Task The_agent_does_not_unload_itself()
    {
        _agent.Launchd.Load(LaunchdEnforcer.OwnLabel);

        var reports = await _agent.PollAsync(
            Policy("jobs", 1, """{"launchd":[{"label":"com.dds.policyagent","action":"Unload"}]}"""));

        Assert.Equal("skipped", reports.Single().Status);
        Assert.True(_agent.Launchd.HasJob(LaunchdEnforcer.OwnLabel));
    }

    [Fact]
    public async Task Profile_install_says_that_macOS_does_not_allow_it_and_is_not_repeated()
    {
        _agent.Profiles = new HostProfileOperations(
            new RecordingCommandRunner((_, args, _) => args[0] == "-I"
                ? throw new InvalidOperationException("must not be called")
                : new CommandResult(0, string.Empty, string.Empty)),
            Microsoft.Extensions.Options.Options.Create(
                new Config.AgentConfig { StateDir = _agent.StateDir }),
            osVersion: new Version(26, 6));
        var policy = Policy("wifi", 1, """
        {"profiles":[{"identifier":"com.example.wifi","display_name":"Office Wi-Fi","payload_sha256":"185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969",
                      "mobileconfig_b64":"SGVsbG8=","action":"Install"}]}
        """);

        var report = Assert.Single(await _agent.PollAsync(policy));

        Assert.Equal("skipped", report.Status);
        Assert.Equal(
            "Profile Office Wi-Fi was not installed: macOS no longer allows configuration profiles to be "
            + "installed from the command line. Use an MDM, or set the same values with the preferences "
            + "section of this policy.", report.Error);
        Assert.Empty(_agent.Managed(ManagedCategory.Profiles));
        Assert.Empty(await _agent.PollAsync(policy));
    }

    [Fact]
    public async Task Update_of_a_managed_package_is_not_reported_as_left_over()
    {
        _agent.Runner = InstalledPackage();
        new AppliedStateStore(_agent.StateDir).AddManagedItem(ManagedCategory.Software, "com.example.editor");

        await _agent.PollWithSoftwareAsync([], [Package("Install")]);
        var reports = await _agent.PollWithSoftwareAsync([], [Package("Update")]);

        Assert.DoesNotContain(reports, r => r.TargetId == "_reconciliation");
        Assert.Contains("com.example.editor", _agent.Managed(ManagedCategory.Software));
    }

    private static RecordingCommandRunner InstalledPackage() => new((_, args, _) => args[0] == "--pkg-info"
        ? new CommandResult(0, "version: 1.0\n", string.Empty)
        : new CommandResult(1, string.Empty, "unexpected"));

    private static string Package(string action) =>
        $$"""{"package_id":"com.example.editor","version":"1.0","source":"/tmp/x.pkg","sha256":"aa","action":"{{action}}"}""";

    [Fact]
    public async Task Software_assignment_that_is_switched_off_counts_as_withdrawn()
    {
        var off = Package("Install").Replace("}", ",\"enforcement\":\"Disabled\"}");
        Assert.Empty(await _agent.PollWithSoftwareAsync([], [off]));
        Assert.Empty(_agent.State.Software);

        new AppliedStateStore(_agent.StateDir).AddManagedItem(ManagedCategory.Software, "com.example.editor");
        var reports = await _agent.PollWithSoftwareAsync([], [off]);
        Assert.Contains("Reconcile-Uninstall com.example.editor", Assert.Single(Assert.Single(reports).Directives));
        Assert.Empty(_agent.Managed(ManagedCategory.Software));
    }

    [Fact]
    public async Task Package_that_was_there_before_DDS_is_not_called_left_over()
    {
        _agent.Runner = InstalledPackage();

        var report = Assert.Single(await _agent.PollWithSoftwareAsync([], [Package("Install")]));
        Assert.Equal(["[NO-OP] Install com.example.editor v1.0 (already installed)"], report.Directives);
        Assert.Empty(_agent.Managed(ManagedCategory.Software));

        Assert.Empty(await _agent.PollAsync()); // withdrawn
    }
}
