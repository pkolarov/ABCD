// SPDX-License-Identifier: MIT OR Apache-2.0

using DDS.PolicyAgent.Client;
using DDS.PolicyAgent.Enforcers;
using DDS.PolicyAgent.HostState;
using DDS.PolicyAgent.State;
using Microsoft.Extensions.Logging;
using static DDS.PolicyAgent.Tests.AgentHarness;

namespace DDS.PolicyAgent.Tests;

/// <summary>
/// What happens to accounts, settings and packages over several polls
/// while an admin publishes, changes and withdraws policies. Uses the
/// real state file; only the machine itself is simulated.
/// </summary>
public sealed class PolicyLifecycleTests : IDisposable
{
    private const string CreateAlice = """{"username":"alice","action":"Create"}""";
    private const string Hive = "LocalMachine";
    private const string Key = @"SOFTWARE\Policies\Example";

    private readonly AgentHarness _agent = new();

    public void Dispose() => _agent.Dispose();

    private bool Enabled(string username) => _agent.Accounts.IsEnabled(username);

    private static string SetValue(string name, string value = """{"Dword":1}""")
        => $$"""{"hive":"LocalMachine","key":"SOFTWARE\\Policies\\Example","name":"{{name}}","value":{{value}},"action":"Set"}""";

    private object? RegistryValue(string name) => _agent.Registry.Peek(Hive, Key, name);

    // --- replacing one action by another ---

    [Fact]
    public async Task Create_replaced_by_Enable_keeps_the_account_enabled()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));

        var reports = await _agent.PollAsync(
            AccountPolicy("accounts/eng", 2, """{"username":"alice","action":"Enable"}"""));

        Assert.True(Enabled("alice"));
        Assert.DoesNotContain(reports, r => r.TargetId == "_reconciliation");
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));
    }

    [Fact]
    public async Task Create_replaced_by_Disable_is_not_cleaned_up_a_second_time()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));

        var reports = await _agent.PollAsync(
            AccountPolicy("accounts/eng", 2, """{"username":"alice","action":"Disable"}"""));

        Assert.False(Enabled("alice"));
        Assert.DoesNotContain(reports, r => r.TargetId == "_reconciliation");
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));
    }

    private const string EnableAlice = """{"username":"alice","action":"Enable"}""";
    private const string DisableAlice = """{"username":"alice","action":"Disable"}""";

    [Fact]
    public async Task One_policy_may_create_and_enable_the_same_account()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));
        await _agent.PollAsync(AccountPolicy("accounts/eng", 2, DisableAlice));

        var both = AccountPolicy("accounts/eng", 3, $"{CreateAlice},{EnableAlice}");
        // The same policy enables it, so do not ask for an Enable directive.
        Assert.Equal(["Create 'alice'", "Enable 'alice'"], Assert.Single(await _agent.PollAsync(both)).Directives);
        Assert.True(Enabled("alice"));

        await _agent.PollAsync(); // withdrawn and back
        Assert.False(Enabled("alice"));
        await _agent.PollAsync(both);
        Assert.True(Enabled("alice"));
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));
    }

    [Theory]
    [InlineData(DisableAlice, false)]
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
        Assert.Equal(
            "alice was not created by DDS on this machine, so it was not deleted. To block sign-in, "
            + "publish a Disable directive; to remove the account, delete it by hand.",
            deleted.Single().Error);
        Assert.Equal(deleted.Single().Error, _agent.State.Policies["accounts/eng"].LastError);
    }

    [Fact]
    public async Task Existing_group_membership_is_not_taken_away_when_the_policy_is_withdrawn()
    {
        _agent.Accounts.AddExisting("alice");
        _agent.Accounts.AddToGroup("alice", "Administrators");

        await _agent.PollAsync(AccountPolicy("accounts/eng", 1,
            """{"username":"alice","action":"Create","groups":["Administrators","Remote Desktop Users"]}"""));
        await _agent.PollAsync();

        Assert.Equal(["Administrators"], _agent.Accounts.GetGroups("alice"));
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

    [Fact]
    public async Task Registry_value_that_was_already_there_stays_when_the_policy_is_withdrawn()
    {
        _agent.Registry.SetValue(Hive, Key, "Auto", 1u, RegValueKind.Dword);

        var report = Assert.Single(await _agent.PollAsync(
            Policy("p1", 1, $$"""{"registry":[{{SetValue("Auto")}}]}""")));
        Assert.Equal(
            [$@"[NO-OP] Set {Hive}\{Key}\Auto (already set before; DDS will not remove it later)"], report.Directives);

        Assert.Empty(await _agent.PollAsync()); // withdrawn
        Assert.Equal(1u, RegistryValue("Auto"));
    }

    [Fact]
    public async Task Registry_value_DDS_set_is_still_removed_after_the_policy_was_edited()
    {
        await _agent.PollAsync(Policy("p1", 1, $$"""{"registry":[{{SetValue("Auto")}}]}"""));

        // The value is there already, but DDS put it there.
        var report = Assert.Single(await _agent.PollAsync(
            Policy("p1", 2, $$"""{"registry":[{{SetValue("Auto")}}]}""")));
        Assert.Equal([$@"[NO-OP] Set {Hive}\{Key}\Auto (already set)"], report.Directives);

        await _agent.PollAsync();
        Assert.Null(RegistryValue("Auto"));
    }

    [Fact]
    public async Task Registry_value_in_the_inventory_of_an_older_agent_is_still_removed()
    {
        _agent.Registry.SetValue(Hive, Key, "Auto", 1u, RegValueKind.Dword);
        Directory.CreateDirectory(_agent.StateDir);
        File.WriteAllText(Path.Combine(_agent.StateDir, "applied-state.json"), """
        {"policies":{"p1":{"version":"1","content_hash":"sha256:old","applied_at":1,"status":"ok"}},"software":{},
         "managed_items":{"registry":{"V:LocalMachine\\SOFTWARE\\Policies\\Example\\Auto":{"last_outcome":"applied"}}}}
        """);

        await _agent.PollAsync(Policy("p1", 1, $$"""{"registry":[{{SetValue("Auto")}}]}"""));
        await _agent.PollAsync();

        Assert.Null(RegistryValue("Auto"));
    }

    [Fact]
    public async Task Withdrawn_default_value_does_not_take_the_other_values_of_the_key_along()
    {
        const string setDefault = """
        {"registry":[{"hive":"LocalMachine","key":"SOFTWARE\\Policies\\Example","value":{"String":"dds"},"action":"Set"}]}
        """;
        _agent.Registry.SetValue(Hive, Key, "Other", 7u, RegValueKind.Dword);

        await _agent.PollAsync(Policy("p1", 1, setDefault));
        Assert.Equal("dds", _agent.Registry.Peek(Hive, Key, null));
        await _agent.PollAsync(); // withdrawn

        Assert.Null(_agent.Registry.Peek(Hive, Key, null));
        Assert.Equal(7u, RegistryValue("Other"));

        // A key that is empty afterwards is removed.
        _agent.Registry.DeleteValue(Hive, Key, "Other");
        await _agent.PollAsync(Policy("p1", 2, setDefault));
        await _agent.PollAsync();
        Assert.False(_agent.Registry.KeyExists(Hive, Key));
    }

    [Fact]
    public async Task Withdrawn_value_with_a_backslash_in_its_name_is_removed()
    {
        // As in the "Hardened UNC Paths" policy.
        await _agent.PollAsync(Policy("p1", 1,
            $$"""{"registry":[{{SetValue(@"\\\\*\\SYSVOL", """{"String":"RequireIntegrity=1"}""")}}]}"""));
        Assert.Equal("RequireIntegrity=1", RegistryValue(@"\\*\SYSVOL"));

        await _agent.PollAsync(); // withdrawn

        Assert.Null(RegistryValue(@"\\*\SYSVOL"));
    }

    [Fact]
    public async Task Key_with_subkeys_is_not_reported_as_deleted()
    {
        _agent.Registry.SetValue(Hive, Key + @"\Child", "x", 1u, RegValueKind.Dword);
        _agent.Registry.SetValue(Hive, Key, "y", 1u, RegValueKind.Dword);

        var report = Assert.Single(await _agent.PollAsync(Policy("p1", 1, """
        {"registry":[{"hive":"LocalMachine","key":"SOFTWARE\\Policies\\Example","action":"Delete"}]}
        """)));

        Assert.Equal("failed", report.Status);
        Assert.Equal(
            $@"{Hive}\{Key} was not deleted because it contains other keys. Delete those first.", report.Error);
        Assert.Equal(1u, RegistryValue("y"));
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
    public async Task Settings_are_applied_again_when_the_same_policy_comes_back()
    {
        var policy = Policy("p1", 1, $$"""{"registry":[{{SetValue("Auto")}}]}""");
        await _agent.PollAsync(policy);
        await _agent.PollAsync();
        Assert.Null(RegistryValue("Auto"));
        Assert.Empty(_agent.State.Policies);

        await _agent.PollAsync(policy);

        Assert.Equal(1u, RegistryValue("Auto"));
    }

    // --- accounts that are not there ---

    [Theory]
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
    public async Task Pc_joined_to_Entra_only_reports_that_once_and_not_every_minute()
    {
        _agent.Host.Current = JoinState.EntraOnlyJoined;
        var worker = _agent.MakeWorker();
        for (var i = 0; i < 3; i++)
            await worker.RunPollCycleAsync(CancellationToken.None);
        Assert.Equal("_host_state", Assert.Single(_agent.Client.ReceivedReports).TargetId);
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
        _agent.Accounts.DisableError = "NetUserSetInfo said no";

        var failed = await _agent.PollAsync();

        var report = Assert.Single(failed, r => r.TargetId == "_reconciliation");
        Assert.Equal("failed", report.Status);
        Assert.Contains("NetUserSetInfo said no", report.Error);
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

        var reports = await _agent.PollAsync(AccountPolicy("accounts/eng", 1,
            """{"username":"alice","action":"Create","groups":["NoSuchGroup"]}"""));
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
            Policy("broken", 1, $$"""
            {"registry":[
               {"hive":"LocalMachine","key":"SAM\\Secret","name":"x","value":{"Dword":1},"action":"Set"},
               {{SetValue("Good")}}],
             "password_policy":{"min_length":"twelve","history_size":10},
             "local_accounts":[{"username":"alice","action":"Create"}]}
            """),
            AccountPolicy("other", 1, """{"username":"bob","action":"Create"}"""));

        Assert.Equal("failed", reports.Single(r => r.TargetId == "broken").Status);
        Assert.Equal("ok", reports.Single(r => r.TargetId == "other").Status);
        Assert.Equal(1u, RegistryValue("Good"));
        Assert.Equal(10u, _agent.Passwords.GetCurrent().HistorySize);
        Assert.True(Enabled("alice"));
        Assert.True(Enabled("bob"));
        // Only what was really set is managed.
        Assert.Equal([$@"V:{Hive}\{Key}\Good"], _agent.Managed(ManagedCategory.Registry));
    }

    [Fact]
    public async Task Policy_that_cannot_be_read_does_not_undo_settings_it_may_still_want()
    {
        await _agent.PollAsync(Policy("p1", 1, $$"""{"registry":[{{SetValue("Good")}}]}"""));

        var reports = await _agent.PollAsync(Policy("p1", 2,
            $$"""{"registry":[{"hive":7,"key":"k","action":"Set"},{{SetValue("Good")}}]}"""));

        Assert.Equal("failed", Assert.Single(reports).Status);
        Assert.Equal(1u, RegistryValue("Good"));
        Assert.Contains(_agent.Log.At(LogLevel.Warning), l => l.Contains("the registry section cannot be read"));
    }

    [Fact]
    public async Task Service_that_cannot_be_stopped_is_not_reported_as_stopped()
    {
        _agent.Services.Seed("Protected", runState: "Running");
        _agent.Services.Peek("Protected")!.CanStop = false;

        var report = Assert.Single(await _agent.PollAsync(
            Policy("p1", 1, """{"services":[{"name":"Protected","action":"Stop","start_type":"Disabled"}]}""")));

        Assert.Equal("failed", report.Status);
        Assert.Equal(
            "Windows does not let Protected be stopped while it runs. Set start_type to Disabled and restart "
            + "the PC.", report.Error);
        Assert.Equal("Disabled", _agent.Services.GetStartType("Protected"));
    }

    // --- audit mode ---

    [Fact]
    public async Task Audit_policy_changes_nothing_and_leaves_nothing_to_clean_up()
    {
        // The machine already has what the trial policy asks for. When
        // the trial ends, all of it must still be there.
        _agent.Accounts.AddExisting("alice");
        _agent.Registry.SetValue(Hive, Key, "Auto", 1u, RegValueKind.Dword);
        _agent.Services.Seed("Spooler");
        _agent.Software.SeedInstalled("Example Editor");
        var trial = Policy("trial", 1, $$"""
        {"registry":[{{SetValue("Auto")}}],
         "local_accounts":[{"username":"alice","action":"Create","groups":["Users"]}],
         "services":[{"name":"Spooler","action":"Configure","start_type":"Manual"}],
         "password_policy":{"min_length":12} }
        """, "Audit");
        var software = Package("Install", enforcement: "Audit");

        var reports = await _agent.PollWithSoftwareAsync([trial], [software]);
        Assert.Equal(2, reports.Count);
        Assert.All(reports, r => Assert.Equal("ok", r.Status)); // the node knows no "audit"
        Assert.Equal("audit", _agent.State.Policies["trial"].Status);
        Assert.Equal("audit", _agent.State.Software["com.example.editor"].Status);
        Assert.Empty(await _agent.PollWithSoftwareAsync([trial], [software])); // not repeated every minute

        Assert.Empty(await _agent.PollAsync()); // withdrawn

        Assert.True(Enabled("alice"));
        Assert.Empty(_agent.Accounts.GetGroups("alice"));
        Assert.Equal(1u, RegistryValue("Auto"));
        Assert.Empty(_agent.Software.Calls);
        Assert.All(_agent.State.ManagedItems.Values, Assert.Empty);
    }

    [Fact]
    public async Task Items_an_older_agent_recorded_for_an_audit_policy_are_not_cleaned_up_when_the_trial_ends()
    {
        // v1.8.4 marked everything as "audit" and managed while any audit
        // policy applied: here a trial for alice and the editor, both there
        // before DDS, next to a policy that really created bob.
        _agent.Accounts.AddExisting("alice");
        _agent.Accounts.AddExisting("bob");
        _agent.Software.SeedInstalled("Example Editor", productCode: Editor.Id);
        Directory.CreateDirectory(_agent.StateDir);
        File.WriteAllText(Path.Combine(_agent.StateDir, "applied-state.json"), """
        {"policies":{},"software":{},"managed_items":{
          "accounts":{"alice":{"last_outcome":"audit","host_state_at_apply":"Workgroup","audit_frozen":false},
                      "bob":{"last_outcome":"audit","host_state_at_apply":"Workgroup","audit_frozen":false}},
          "software_managed":{"com.example.editor":{"last_outcome":"audit","host_state_at_apply":"Workgroup"}}}}
        """);
        string[] policies =
        [
            AccountPolicy("trial", 1, CreateAlice, "Audit"),
            AccountPolicy("accounts/eng", 1, """{"username":"bob","action":"Create"}"""),
        ];

        await _agent.PollWithSoftwareAsync(policies, [Package("Install", enforcement: "Audit")]);
        Assert.Equal(["bob"], _agent.Managed(ManagedCategory.Accounts));

        await _agent.PollAsync(); // everything withdrawn
        Assert.True(Enabled("alice"));
        Assert.False(Enabled("bob"));
        Assert.True(_agent.Software.IsInstalled("Example Editor"));
    }

    [Fact]
    public async Task Account_DDS_created_stays_managed_when_its_policy_becomes_a_trial()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));
        await _agent.PollAsync(AccountPolicy("accounts/eng", 2, CreateAlice, "Audit"));
        await _agent.PollAsync(AccountPolicy("accounts/eng", 2, CreateAlice, "Audit"));
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));

        await _agent.PollAsync();
        Assert.False(Enabled("alice"));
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

    [Fact]
    public async Task Unchanged_audit_assignment_still_stops_the_cleanup()
    {
        await _agent.PollAsync(Policy("p1", 1, $$"""{"registry":[{{SetValue("Auto")}}]}"""));
        var audit = Package("Install", enforcement: "Audit");

        await _agent.PollWithSoftwareAsync([], [audit]);
        Assert.Equal(1u, RegistryValue("Auto"));
        // The assignment is now unchanged, but it is still a trial.
        await _agent.PollWithSoftwareAsync([], [audit]);
        Assert.Equal(1u, RegistryValue("Auto"));

        await _agent.PollAsync();
        Assert.Null(RegistryValue("Auto"));
    }

    [Fact]
    public async Task Joining_a_domain_keeps_everything_and_leaving_it_resumes_the_cleanup()
    {
        await _agent.PollAsync(AccountPolicy("accounts/eng", 1, CreateAlice));

        _agent.Host.Current = JoinState.AdJoined;
        await _agent.PollAsync();
        Assert.True(Enabled("alice"));
        Assert.Contains("alice", _agent.Managed(ManagedCategory.Accounts));

        _agent.Host.Current = JoinState.Workgroup;
        await _agent.PollAsync();
        Assert.False(Enabled("alice"));
    }

    // --- software ---

    private static string Package(
        string action, string version = "1.0", string file = "editor.msi", string enforcement = "Enforce")
        => $$"""
        {"package_id":"com.example.editor","display_name":"Example Editor","version":"{{version}}",
         "source":"https://packages.example.com/{{file}}?token=secret","sha256":"sha256:aa","silent":true,
         "action":"{{action}}","enforcement":"{{enforcement}}"}
        """;

    private static readonly InstalledProduct Editor =
        new("{0F8FAD5B-D9CB-469F-A165-70867728950E}", "Example Editor 1.0 (x64)", IsMsi: true, Version: "1.0");

    private async Task<AppliedReport> PollSoftwareAsync(string package)
        => Assert.Single(await _agent.PollWithSoftwareAsync([], [package]), r => r.TargetId == "com.example.editor");

    [Fact]
    public async Task Package_is_uninstalled_by_its_product_code_when_the_assignment_is_withdrawn()
    {
        _agent.Software.InstallsAs = Editor;
        var installed = await PollSoftwareAsync(Package("Install"));
        Assert.Equal("ok", installed.Status);
        Assert.Equal(["Install com.example.editor v1.0"], installed.Directives);
        Assert.Equal(["https://packages.example.com/editor.msi?token=secret"], _agent.Software.Downloads);
        Assert.Equal(["aa"], _agent.Software.Hashes);

        var reports = await _agent.PollAsync();

        Assert.Equal(["Reconcile-Uninstall com.example.editor"], Assert.Single(reports).Directives);
        Assert.Equal(["msi", $"uninstall {Editor.Id}"], _agent.Software.Calls);
        Assert.False(_agent.Software.IsInstalled("Example Editor"));
        Assert.Empty(_agent.Managed(ManagedCategory.Software));
    }

    [Fact]
    public async Task Software_assignment_that_is_switched_off_counts_as_withdrawn()
    {
        _agent.Software.InstallsAs = Editor;
        var off = Package("Install", enforcement: "Disabled");
        Assert.Empty(await _agent.PollWithSoftwareAsync([], [off]));
        Assert.Empty(_agent.Software.Downloads);

        await PollSoftwareAsync(Package("Install"));
        var reports = await _agent.PollWithSoftwareAsync([], [off]);

        Assert.Equal(["Reconcile-Uninstall com.example.editor"], Assert.Single(reports).Directives);
        Assert.False(_agent.Software.IsInstalled("Example Editor"));
        Assert.Empty(_agent.State.Software);
    }

    [Fact]
    public async Task Update_installs_the_new_version_and_the_package_stays_managed()
    {
        _agent.Software.InstallsAs = Editor;
        await PollSoftwareAsync(Package("Install"));
        _agent.Software.InstallsAs = Editor with { DisplayName = "Example Editor 2.0 (x64)", Version = "2.0" };

        var reports = await _agent.PollWithSoftwareAsync([], [Package("Update", "2.0")]);

        Assert.Equal("ok", Assert.Single(reports).Status); // no clean-up report
        Assert.Equal(["msi", "msi"], _agent.Software.Calls);
        Assert.True(_agent.Software.IsInstalled("Example Editor 2.0 (x64)"));
        Assert.Contains("com.example.editor", _agent.Managed(ManagedCategory.Software));

        await _agent.PollAsync();
        Assert.False(_agent.Software.IsInstalled("Example Editor"));
    }

    [Theory]
    [InlineData("Install", "1.0", "[NO-OP] Install com.example.editor v1.0 (already installed)")]
    [InlineData("Update", "0.9", "Update com.example.editor v1.0 (upgrade from 0.9)")]
    public async Task Package_that_was_there_before_DDS_is_not_uninstalled(string action, string had, string change)
    {
        _agent.Software.SeedInstalled("Example Editor", had, Editor.Id);
        _agent.Software.InstallsAs = Editor;

        var report = await PollSoftwareAsync(Package(action));
        Assert.Equal(
            [change + ". It was on this machine before DDS, so DDS will not uninstall it"], report.Directives);

        await _agent.PollAsync();
        Assert.True(_agent.Software.IsInstalled("Example Editor"));
    }

    [Fact]
    public async Task Package_in_the_inventory_of_an_older_agent_is_not_uninstalled()
    {
        // v1.8.4 recorded every assigned package, but could not install any:
        // a package that is there now was there before DDS.
        _agent.Software.SeedInstalled("7-Zip 24.08 (x64)", productCode: Editor.Id);
        Directory.CreateDirectory(_agent.StateDir);
        File.WriteAllText(Path.Combine(_agent.StateDir, "applied-state.json"), """
        {"policies":{},"software":{},"managed_items":{
          "software_managed":{"7-Zip":{"last_outcome":"applied","host_state_at_apply":"Workgroup"}}}}
        """);

        Assert.Empty(await _agent.PollAsync()); // withdrawn

        Assert.Empty(_agent.Software.Calls);
        Assert.True(_agent.Software.IsInstalled("7-Zip"));
    }

    [Fact]
    public async Task Package_whose_installation_took_too_long_can_still_be_uninstalled()
    {
        _agent.Software.InstallsAs = Editor;
        _agent.Software.InstallTimesOut = true;
        Assert.Equal("failed", (await PollSoftwareAsync(Package("Install"))).Status);

        var done = await PollSoftwareAsync(Package("Install"));
        Assert.Equal(["[NO-OP] Install com.example.editor v1.0 (already installed)"], done.Directives);

        Assert.Equal(["Reconcile-Uninstall com.example.editor"], Assert.Single(await _agent.PollAsync()).Directives);
        Assert.False(_agent.Software.IsInstalled("Example Editor"));
    }

    [Fact]
    public async Task Uninstall_directive_removes_the_package()
    {
        _agent.Software.InstallsAs = Editor;
        await PollSoftwareAsync(Package("Install"));

        var reports = await _agent.PollWithSoftwareAsync([], [Package("Uninstall")]);

        Assert.Equal(["Uninstall com.example.editor v1.0"], Assert.Single(reports).Directives);
        Assert.False(_agent.Software.IsInstalled("Example Editor"));
        Assert.Empty(_agent.Managed(ManagedCategory.Software));
    }

    [Theory]
    [InlineData(3010)]
    [InlineData(1641)]
    public async Task Restart_needed_is_a_success(int exitCode)
    {
        _agent.Software.InstallsAs = Editor;
        _agent.Software.InstallExitCode = exitCode;
        _agent.Software.UninstallExitCode = exitCode;

        var installed = await PollSoftwareAsync(Package("Install"));
        Assert.Equal("ok", installed.Status);
        Assert.Equal(["Install com.example.editor v1.0 (restart needed to finish)"], installed.Directives);

        var removed = Assert.Single(await _agent.PollAsync());
        Assert.Equal("ok", removed.Status);
        Assert.Equal(["Reconcile-Uninstall com.example.editor (restart needed to finish)"], removed.Directives);
        Assert.Empty(_agent.Managed(ManagedCategory.Software));
    }

    [Fact]
    public async Task Failed_install_is_explained_not_managed_and_tried_again()
    {
        _agent.Software.InstallExitCode = 1618;

        var failed = await PollSoftwareAsync(Package("Install"));

        const string error =
            "The installer failed: another installation is running. The agent tries again on the next poll (exit code 1618)";
        Assert.Equal("failed", failed.Status);
        Assert.Equal(error, failed.Error);
        Assert.Equal(error, _agent.State.Software["com.example.editor"].LastError);
        Assert.Empty(_agent.Managed(ManagedCategory.Software));

        _agent.Software.InstallExitCode = 0;
        _agent.Software.InstallsAs = Editor;
        Assert.Equal("ok", (await PollSoftwareAsync(Package("Install"))).Status);
    }

    [Fact]
    public async Task Failed_uninstall_is_reported_kept_and_tried_again()
    {
        _agent.Software.InstallsAs = Editor;
        await PollSoftwareAsync(Package("Install"));
        _agent.Software.UninstallExitCode = 1603;

        var failed = Assert.Single(await _agent.PollAsync());

        Assert.Equal("failed", failed.Status);
        Assert.Equal(
            "FAILED: Reconcile-Uninstall com.example.editor — The uninstall failed: the package reported a fatal "
            + "error. See the Application event log, source MsiInstaller (exit code 1603)", failed.Error);
        Assert.Contains("com.example.editor", _agent.Managed(ManagedCategory.Software));

        _agent.Software.UninstallExitCode = 0;
        await _agent.PollAsync();
        Assert.False(_agent.Software.IsInstalled("Example Editor"));
        Assert.Empty(_agent.Managed(ManagedCategory.Software));
    }

    [Fact]
    public async Task Exe_package_is_installed_silently_and_must_be_removed_by_hand()
    {
        _agent.Software.InstallsAs = new InstalledProduct("ExampleEditor_is1", "Example Editor", IsMsi: false);
        var installed = await PollSoftwareAsync(Package("Install", file: "editor.exe"));
        Assert.Equal("ok", installed.Status);
        Assert.Equal(["exe /quiet /norestart"], _agent.Software.Calls);

        const string byHand = "Example Editor was not installed from an .msi file, and DDS can only uninstall those. "
            + "Uninstall it by hand.";
        var directive = await PollSoftwareAsync(Package("Uninstall", file: "editor.exe"));
        Assert.Equal("skipped", directive.Status);
        Assert.Equal(byHand, directive.Error);

        var withdrawn = Assert.Single(await _agent.PollAsync());
        Assert.Equal([$"[MANUAL] Reconcile-Uninstall com.example.editor — {byHand}"], withdrawn.Directives);
        Assert.Single(_agent.Software.Calls);
        Assert.Empty(await _agent.PollAsync()); // said once
    }

    [Fact]
    public async Task Exe_package_that_wants_a_person_is_refused()
    {
        var report = await PollSoftwareAsync(
            Package("Install", file: "editor.exe").Replace("\"silent\":true", "\"silent\":false"));

        Assert.Equal("skipped", report.Status);
        Assert.Equal(
            "Cannot install com.example.editor: \"silent\" is false, but the agent has no screen on which somebody "
            + "could answer the installer. Set \"silent\" to true.", report.Error);
        Assert.Empty(_agent.Software.Downloads);
    }

    [Theory]
    [InlineData("editor.pkg", "Cannot install com.example.editor: the source must be an .msi or .exe file, got editor.pkg")]
    [InlineData("", "Cannot install com.example.editor: the source must be an .msi or .exe file, got no file name")]
    public async Task Package_for_another_system_is_refused_before_the_download(string file, string error)
    {
        var report = await PollSoftwareAsync(Package("Install", file: file));
        Assert.Equal("failed", report.Status);
        Assert.Equal(error, report.Error);
        Assert.Empty(_agent.Software.Downloads);
    }

    [Fact]
    public async Task Field_names_of_earlier_agents_still_work()
    {
        var report = await PollSoftwareAsync("""
        {"package_id":"com.example.editor","version":"1","action":"Install","installer_type":"exe",
         "source_url":"https://packages.example.com/download","sha256":"aa","silent_args":"/S"}
        """);
        Assert.Equal("ok", report.Status);
        Assert.Equal(["exe /S"], _agent.Software.Calls);
    }

    [Fact]
    public async Task Package_with_an_unknown_name_says_what_to_correct()
    {
        _agent.Software.InstallsAs = Editor with { DisplayName = "Contoso Writer" };

        var report = await PollSoftwareAsync(Package("Install"));

        Assert.Equal("ok", report.Status);
        Assert.Equal(
            ["Install com.example.editor v1.0. Windows lists no app named \"Example Editor\", so DDS cannot "
            + "uninstall it later. Set display_name to the name shown under Installed apps"], report.Directives);

        var withdrawn = Assert.Single(await _agent.PollAsync());
        Assert.Equal(
            ["[MANUAL] Reconcile-Uninstall com.example.editor — Windows lists no app with this name. "
            + "If it is still installed, uninstall it by hand."], withdrawn.Directives);
    }

    [Fact]
    public async Task Download_problem_names_the_host_but_not_the_whole_address()
    {
        _agent.Software.DownloadError = new HttpRequestException("No such host is known.");

        var report = await PollSoftwareAsync(Package("Install"));

        Assert.Equal("failed", report.Status);
        Assert.Equal(
            "Could not download com.example.editor from packages.example.com: No such host is known. "
            + "The agent tries again on the next poll.", report.Error);
    }
}
