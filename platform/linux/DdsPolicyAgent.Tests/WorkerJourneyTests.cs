// SPDX-License-Identifier: MIT OR Apache-2.0
// Tests run on macOS/Linux; suppress CA1416 — this agent is Linux-only by design.
#pragma warning disable CA1416

using System.Text.Json;
using DDS.PolicyAgent.Linux.Client;
using DDS.PolicyAgent.Linux.Config;
using DDS.PolicyAgent.Linux.Enforcers;
using DDS.PolicyAgent.Linux.Runtime;
using DDS.PolicyAgent.Linux.State;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.Linux.Tests;

/// What an admin experiences over several polls: publish, change, withdraw, something
/// goes wrong, it is repaired. Uses the real state store and the real enforcers on temp
/// folders; only the commands are answered by <see cref="FakeLinuxHost"/>.
public sealed class WorkerJourneyTests : IDisposable
{
    private readonly TempDir _dir = new();
    private readonly FakeLinuxHost _host = new();
    private readonly TestDdsNodeClient _node = new();
    private readonly CapturingLogger<Worker> _log = new();
    private readonly Dictionary<string, ApplicableLinuxPolicy> _published = [];
    private bool _auditOnly;
    // Most tests look at the report of every single poll.
    private TimeSpan _repeatReportsAfter = TimeSpan.Zero;
    private Worker? _worker;

    public WorkerJourneyTests()
    {
        foreach (var d in new[] { "sudoers.d", "sshd_config.d", "sysctl.d", "systemd", "files" })
            Directory.CreateDirectory(_dir.File(d));
    }

    public void Dispose() => _dir.Dispose();

    private string SshdDropin => _dir.File("sshd_config.d/60-dds.conf");
    private string SysctlDropin => _dir.File("sysctl.d/60-dds-managed.conf");
    private AppliedState State => new AppliedStateStore(_dir.File("state")).Load();

    /// A new worker and a new state store, as after a restart of the service.
    private Worker NewWorker(ICommandRunner? runner = null) => new(
        _node,
        new AppliedStateStore(_dir.File("state")),
        Options.Create(new AgentConfig
        {
            DeviceUrn = "urn:dds:device:test",
            PinnedNodePubkeyB64 = Convert.ToBase64String(new byte[32]),
            AuditOnly = _auditOnly,
        }),
        runner ?? _host,
        _log,
        SshdDropin,
        SysctlDropin,
        _dir.File("sudoers.d"),
        _dir.File("systemd"),
        [_dir.File("files") + "/", _dir.File("systemd") + "/"],
        _dir.File("run-sshd")) { RepeatReportsAfter = _repeatReportsAfter };

    private void RestartAgent(ICommandRunner? runner = null) => _worker = NewWorker(runner);

    private ulong _publishedAt;

    private void Publish(string id, int version, string linuxJson, string enforcement = "Enforce")
        => _published[id] = new ApplicableLinuxPolicy
        {
            Jti = $"{id}-{version}",
            Iat = ++_publishedAt,
            Document = JsonDocument.Parse(
                $$"""{"policy_id":"{{id}}","version":{{version}},"enforcement":"{{enforcement}}","linux":{{linuxJson}}}""").RootElement,
        };

    private void PublishUser(string id, int version, string userJson)
        => Publish(id, version, $$"""{"local_users":[{{userJson}}]}""");

    private void Withdraw(string id) => _published.Remove(id);

    /// One poll. Returns the reports of that poll by target.
    private async Task<Dictionary<string, AppliedReport>> PollAsync()
    {
        _worker ??= NewWorker();
        _node.NextPolicies = [.. _published.Values];
        _node.ReceivedReports.Clear();
        await _worker.PollOnceAsync(CancellationToken.None);
        // The node rejects any other value.
        Assert.All(_node.ReceivedReports, r => Assert.Contains(r.Status, new[] { "ok", "failed", "skipped" }));
        return _node.ReceivedReports.ToDictionary(r => r.TargetId);
    }

    private const string CreateAlice = """{"username":"alice","action":"Create","shell":"/bin/bash"}""";

    // ---- SSH settings of one policy and changes to another ----

    [Fact]
    public async Task Ssh_settings_stay_when_another_policy_without_ssh_is_published()
    {
        Publish("ssh", 1, """{"ssh":{"password_authentication":false,"permit_root_login":"no"}}""");
        await PollAsync();
        var before = File.ReadAllBytes(SshdDropin);

        PublishUser("accounts", 1, CreateAlice);
        var reports = await PollAsync();

        Assert.Equal("ok", reports["accounts"].Status);
        Assert.Equal(["user:create:alice"], reports["accounts"].Directives);
        Assert.Equal(before, File.ReadAllBytes(SshdDropin));
    }

    [Fact]
    public async Task Ssh_settings_go_away_and_sshd_reloads_when_the_policy_is_withdrawn()
    {
        Publish("ssh", 1, """{"ssh":{"password_authentication":false}}""");
        await PollAsync();
        _host.Lines.Clear();

        Withdraw("ssh");
        var reports = await PollAsync();

        Assert.False(File.Exists(SshdDropin));
        Assert.Contains("systemctl reload sshd", _host.Lines);
        Assert.Equal(["sshd:remove"], reports[Worker.ReconciliationId].Directives);

        // Published again: applied again, although the document is the same as before.
        Publish("ssh", 1, """{"ssh":{"password_authentication":false}}""");
        await PollAsync();
        Assert.True(File.Exists(SshdDropin));
    }

    // ---- two policies that set the same thing differently ----

    public static TheoryData<string, string, string, string, string, string> SharedThings => new()
    {
        {
            "ssh section", "sshd_config.d/60-dds.conf",
            """ "ssh":{"permit_root_login":"no"} """, "PermitRootLogin no",
            """ "ssh":{"permit_root_login":"yes"} """, "PermitRootLogin yes"
        },
        {
            "sudo rule dds-ops", "sudoers.d/dds-ops",
            """ "sudoers":[{"filename":"dds-ops","content":"%ops ALL=/bin/true\n"}] """, "/bin/true",
            """ "sudoers":[{"filename":"dds-ops","content":"%ops ALL=(ALL) ALL\n"}] """, "(ALL) ALL"
        },
        {
            "sysctl setting net.ipv4.ip_forward", "sysctl.d/60-dds-managed.conf",
            """ "sysctl":[{"key":"net.ipv4.ip_forward","value":"0","action":"Set"}] """, "net.ipv4.ip_forward = 0",
            """ "sysctl":[{"key":"net.ipv4.ip_forward","value":"1","action":"Set"}] """, "net.ipv4.ip_forward = 1"
        },
        {
            "systemd drop-in web.service/50-dds", "systemd/web.service.d/50-dds.conf",
            """ "systemd":[{"unit":"web.service","action":"ConfigureDropin","dropin_name":"50-dds","dropin_content":"[Service]\nNice=1\n"}] """, "Nice=1",
            """ "systemd":[{"unit":"web.service","action":"ConfigureDropin","dropin_name":"50-dds","dropin_content":"[Service]\nNice=2\n"}] """, "Nice=2"
        },
    };

    [Theory]
    [MemberData(nameof(SharedThings))]
    public async Task The_policy_published_last_wins_until_it_is_withdrawn(
        string name, string file, string general, string generalText, string exception, string exceptionText)
    {
        // The general policy also has a part that keeps failing, so it is tried on every poll.
        Publish("a-general", 1, "{\"packages\":[{\"name\":\"nginx\",\"action\":\"Install\"}]," + general + "}");
        _host.Break("apt-get install", 100, "E: Unable to locate package nginx");
        await PollAsync();
        Assert.Contains(generalText, File.ReadAllText(_dir.File(file)));

        Publish("exception", 1, "{" + exception + "}");
        for (var i = 0; i < 3; i++)
        {
            var reports = await PollAsync();
            Assert.Contains(exceptionText, File.ReadAllText(_dir.File(file)));
            Assert.Contains(
                $"SKIPPED: The {name} of this policy is not used, because the policy exception also sets it and was published later. Set it in one policy only.",
                reports["a-general"].Directives);
        }

        // Unchanged since, but its setting must come back into force.
        _host.Failing.Clear();
        Assert.Equal("ok", (await PollAsync())["a-general"].Status);
        Withdraw("exception");
        Assert.DoesNotContain("SKIPPED", string.Join('\n', (await PollAsync())["a-general"].Directives));
        Assert.Contains(generalText, File.ReadAllText(_dir.File(file)));
        Assert.Empty(await PollAsync());
    }

    /// The same policy signed again before its end: a new token, and the document says when it
    /// was published. A document of an older node gets that field only now.
    private void Renew(string id, ulong publishedAt)
    {
        var old = _published[id];
        var text = old.Document.GetRawText();
        if (!old.Document.TryGetProperty("published_at", out _))
            text = text.Replace("\"enforcement\"", $"\"published_at\":{publishedAt},\"enforcement\"");
        _published[id] = new ApplicableLinuxPolicy
        {
            Jti = old.Jti + "-again",
            Iat = ++_publishedAt,
            Document = JsonDocument.Parse(text).RootElement,
        };
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Renewing_the_older_of_two_policies_leaves_the_newer_exception_in_force(bool restart)
    {
        Publish("a-general", 1, """{"ssh":{"permit_root_login":"yes"}}""");
        var published = _publishedAt;
        Publish("exception", 1, """{"ssh":{"permit_root_login":"no"}}""");
        await PollAsync();
        Assert.Contains("PermitRootLogin no", File.ReadAllText(SshdDropin));

        Renew("a-general", published);
        // A machine that joins only now has to decide the same.
        if (restart) { Directory.Delete(_dir.File("state"), true); RestartAgent(); }
        var reports = await PollAsync();
        Assert.Contains("PermitRootLogin no", File.ReadAllText(SshdDropin));
        // It says the same as before, so nothing is applied or reported again.
        if (!restart) Assert.Empty(reports);

        // Published once more for real, it is the newer one.
        Publish("a-general", 2, """{"ssh":{"permit_root_login":"yes"}}""");
        Renew("a-general", _publishedAt);
        await PollAsync();
        Assert.Contains("PermitRootLogin yes", File.ReadAllText(SshdDropin));
    }

    [Fact]
    public async Task Policy_that_is_only_logged_overrules_nothing_and_equal_settings_are_no_conflict()
    {
        const string no = """{"ssh":{"permit_root_login":"no"}}""";
        Publish("a", 1, no);
        Publish("b", 1, no);
        Publish("trial", 1, """{"ssh":{"permit_root_login":"yes"}}""", "Audit");
        var reports = await PollAsync();
        Assert.Equal(["sshd:set:PermitRootLogin=no"], reports["a"].Directives);
        Assert.Equal(["sshd:set:PermitRootLogin=no"], reports["b"].Directives);
        Assert.Contains("PermitRootLogin no", File.ReadAllText(SshdDropin));
        Assert.Empty(await PollAsync());
    }

    [Fact]
    public async Task Service_is_restarted_when_the_file_of_the_other_policy_is_in_place_again()
    {
        static string Conf(string text) => $$"""
            {"files":[{"path":"FILES/web.conf","action":"Set","content_b64":"{{Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(text))}}"}],
             "systemd":[{"unit":"web.service","action":"Restart"}]}
            """;
        Publish("a-general", 1, Conf("general").Replace("FILES", _dir.File("files")));
        await PollAsync();
        Publish("exception", 1, Conf("exception").Replace("FILES", _dir.File("files")));
        await PollAsync();
        _host.Lines.Clear();

        Withdraw("exception");
        await PollAsync();
        Assert.Equal("general", File.ReadAllText(_dir.File("files/web.conf")));
        Assert.Equal(1, _host.Count("systemctl restart web.service"));
    }

    // ---- AuditOnly ----

    [Fact]
    public async Task AuditOnly_stops_every_change_and_switching_it_off_applies_the_policy()
    {
        _auditOnly = true;
        Publish("accounts", 1, $$$"""
            {"local_users":[{{{CreateAlice}}}],
             "sudoers":[{"filename":"dds-ops","content":"%ops ALL=(ALL) ALL\n","content_sha256":""}],
             "sysctl":[{"key":"net.ipv4.ip_forward","value":"0","action":"Set"}],
             "ssh":{"permit_root_login":"no"}}
            """);
        var reports = await PollAsync();

        Assert.Empty(_host.Lines);
        Assert.Empty(_host.Accounts);
        Assert.Empty(Directory.GetFiles(_dir.File("sudoers.d")));
        Assert.False(File.Exists(SshdDropin));
        Assert.False(File.Exists(SysctlDropin));
        Assert.Equal("skipped", reports["accounts"].Status);
        Assert.Equal("audit", State.Policies["accounts"].Status);
        Assert.Null(State.Policies["accounts"].LastError);
        Assert.Empty(State.ManagedUsernames);
        Assert.Empty(await PollAsync()); // not reported again every minute

        _auditOnly = false;
        RestartAgent();
        reports = await PollAsync();

        Assert.Equal("ok", reports["accounts"].Status);
        Assert.Contains("alice", _host.Accounts);
        Assert.Contains("alice", State.ManagedUsernames);
        Assert.True(File.Exists(SshdDropin));
    }

    [Fact]
    public async Task AuditOnly_keeps_the_inventory_so_the_clean_up_happens_after_switching_it_off()
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();

        _auditOnly = true;
        RestartAgent();
        Withdraw("accounts");
        await PollAsync();
        Assert.False(_host.Accounts["alice"].Expired);
        Assert.Contains("alice", State.ManagedUsernames);

        _auditOnly = false;
        RestartAgent();
        await PollAsync();
        Assert.True(_host.Accounts["alice"].Expired);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Start_log_says_when_the_device_only_logs(bool auditOnly)
    {
        _auditOnly = auditOnly;
        RestartAgent();
        await _worker!.StartAsync(CancellationToken.None);
        await _worker.StopAsync(CancellationToken.None);

        const string text =
            "AuditOnly is on: this device only logs policy changes. Set DdsPolicyAgent.AuditOnly to false in /etc/dds/policy-agent.json and restart dds-policy-agent to apply them.";
        Assert.Equal(auditOnly, _log.Warnings.Contains(text));
    }

    // ---- failed commands ----

    [Fact]
    public async Task Account_that_could_not_be_created_is_failed_not_managed_and_tried_again()
    {
        _host.Break("useradd", 4, "useradd: UID 1000 is not unique");
        PublishUser("accounts", 1, """{"username":"alice","action":"Create","uid":1000,"groups":["adm"]}""");
        var report = (await PollAsync())["accounts"];

        const string reason = "Could not create the account alice: useradd: UID 1000 is not unique (useradd exit 4).";
        Assert.Equal("failed", report.Status);
        Assert.Equal(reason, report.Error);
        Assert.Equal([$"FAILED: {reason}"], report.Directives);
        Assert.Equal("failed", State.Policies["accounts"].Status);
        Assert.Equal(reason, State.Policies["accounts"].LastError);
        Assert.Empty(State.ManagedUsernames);
        Assert.Contains(
            $"Policy accounts v1 was not fully applied. {reason} Trying again every 60 s.", _log.Warnings);

        // Same problem on the next poll: tried and reported, but not logged again.
        await PollAsync();
        Assert.Equal(2, _host.Count("useradd"));
        Assert.Single(_log.Warnings);

        _host.Failing.Clear();
        report = (await PollAsync())["accounts"];
        Assert.Equal("ok", report.Status);
        Assert.Null(report.Error);
        Assert.Null(State.Policies["accounts"].LastError);
        Assert.Contains("alice", State.ManagedUsernames);
        Assert.Empty(await PollAsync());
    }

    public static TheoryData<string, string, string, string> FailingSections => new()
    {
        {
            """{"packages":[{"name":"nginx","action":"Install"}]}""",
            "apt-get install", "E: Unable to locate package nginx",
            "Could not install the package nginx: E: Unable to locate package nginx (apt-get exit 5)."
        },
        {
            """{"sudoers":[{"filename":"dds-ops","content":"%ops ALL=(ALL","content_sha256":""}]}""",
            "visudo", "dds-ops:1: syntax error",
            "Could not set the sudo rule dds-ops: the rule has a mistake and was not activated: dds-ops:1: syntax error (visudo exit 5)."
        },
        {
            """{"systemd":[{"unit":"nginx.service","action":"Enable"}]}""",
            "systemctl enable", "Failed to enable unit: Unit file nginx.service does not exist.",
            "Could not enable nginx.service: Failed to enable unit: Unit file nginx.service does not exist (systemctl exit 5)."
        },
        {
            """{"systemd":[{"unit":"nginx.service","action":"ConfigureDropin","dropin_name":"dds","dropin_content":"[Service]\n"}]}""",
            "systemctl daemon-reload", "Access denied",
            "The service settings were saved, but systemd could not load them: Access denied (systemctl exit 5)."
        },
        {
            """{"sysctl":[{"key":"net.ipv4.no_such_key","value":"1","action":"Set"}]}""",
            "sysctl", "sysctl: cannot stat /proc/sys/net/ipv4/no_such_key: No such file or directory",
            "Could not set the kernel setting net.ipv4.no_such_key: sysctl: cannot stat /proc/sys/net/ipv4/no_such_key: No such file or directory (sysctl exit 5)."
        },
        {
            """{"files":[{"path":"FILES/motd","action":"Set","content_b64":"aGVsbG8=","owner":"nobody:nosuchgroup"}]}""",
            "chown", "chown: invalid group: nobody:nosuchgroup",
            "Could not write FILES/motd: chown: invalid group: nobody:nosuchgroup (chown exit 5)."
        },
    };

    [Theory]
    [MemberData(nameof(FailingSections))]
    public async Task Failed_command_is_reported_and_tried_again_until_it_works(
        string linux, string command, string stderr, string expected)
    {
        linux = linux.Replace("FILES", _dir.File("files"));
        expected = expected.Replace("FILES", _dir.File("files"));
        _host.Break(command, 5, stderr);
        Publish("p", 1, linux);

        var report = (await PollAsync())["p"];
        Assert.Equal("failed", report.Status);
        Assert.StartsWith(expected, report.Error);
        Assert.StartsWith(expected, State.Policies["p"].LastError);
        Assert.Empty(State.ManagedPackages);
        Assert.Empty(State.ManagedSudoersFilenames);
        Assert.Empty(State.ManagedPaths);

        var tries = _host.Count(command);
        await PollAsync();
        Assert.True(_host.Count(command) > tries, $"{command} was not tried again");

        _host.Failing.Clear();
        Assert.Equal("ok", (await PollAsync())["p"].Status);
        Assert.Empty(await PollAsync());
    }

    // ---- deletes and clean-ups that fail ----

    [Fact]
    public async Task Account_in_use_stays_managed_until_the_delete_works()
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();

        _host.Break("userdel", 8, "userdel: user alice is currently used by process 4242");
        PublishUser("accounts", 2, """{"username":"alice","action":"Delete"}""");
        for (var i = 0; i < 2; i++)
        {
            var report = (await PollAsync())["accounts"];
            Assert.Equal("failed", report.Status);
            Assert.Equal(
                "Could not delete the account alice: it is in use. Sign the user out to finish; the agent tries again on the next poll. Details: userdel: user alice is currently used by process 4242 (userdel exit 8).",
                report.Error);
            Assert.Contains("alice", State.ManagedUsernames);
        }
        Assert.Equal(2, _host.Count("userdel alice"));

        _host.Failing.Clear();
        var done = (await PollAsync())["accounts"];
        Assert.Equal("ok", done.Status);
        Assert.Equal(
            ["user:delete:alice (Deleted alice; the home directory /home/alice was kept.)"], done.Directives);
        Assert.Contains(_log.Entries,
            e => e.Text == "Policy accounts: Deleted alice; the home directory /home/alice was kept.");
        Assert.Empty(_host.Accounts);
        Assert.Empty(State.ManagedUsernames);
        // The home directory must never be part of the command.
        Assert.DoesNotContain(_host.Lines, l => l.StartsWith("userdel -", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Failed_clean_up_stays_in_the_inventory_is_reported_failed_and_tried_again()
    {
        Publish("base", 1, $$"""
            {"local_users":[{{CreateAlice}}],"packages":[{"name":"nginx","action":"Install"}]}
            """);
        await PollAsync();

        _host.Break("usermod -L", 1, "usermod: cannot lock /etc/passwd; try again later.");
        _host.Break("apt-get remove", 100, "E: Could not get lock /var/lib/dpkg/lock-frontend");
        Withdraw("base");
        for (var i = 0; i < 2; i++)
        {
            var report = (await PollAsync())[Worker.ReconciliationId];
            Assert.Equal("failed", report.Status);
            Assert.StartsWith(
                "Could not disable the account alice: usermod: cannot lock /etc/passwd; try again later (usermod exit 1).",
                report.Error);
            Assert.All(report.Directives, d => Assert.StartsWith("FAILED: ", d));
            Assert.Contains("alice", State.ManagedUsernames);
            Assert.Contains("nginx", State.ManagedPackages);
            // dds-status reads this file; the policy itself is gone from it.
            Assert.Equal(report.Error, State.Policies[Worker.ReconciliationId].LastError);
            Assert.DoesNotContain("base", State.Policies);
        }
        Assert.Equal(2, _host.Count("usermod -L"));

        _host.Failing.Clear();
        var done = (await PollAsync())[Worker.ReconciliationId];
        Assert.Equal("ok", done.Status);
        Assert.Equal(["user:disable:alice", "pkg:remove:nginx"], done.Directives);
        Assert.Empty(State.ManagedUsernames);
        Assert.Empty(State.ManagedPackages);
        Assert.Empty(State.Policies);
        Assert.Empty(await PollAsync());
    }

    // ---- accounts, groups and packages that were there before DDS ----

    [Fact]
    public async Task Account_that_existed_before_is_never_disabled_or_deleted()
    {
        _host.Accounts["alice"] = new FakeLinuxHost.Account();
        PublishUser("accounts", 1, CreateAlice);
        var report = (await PollAsync())["accounts"];

        Assert.Equal("ok", report.Status);
        Assert.Equal(
            ["user:exists:alice (alice already existed on this machine. DDS will never disable or delete this account by itself.)"],
            report.Directives);
        Assert.Empty(State.ManagedUsernames);

        Withdraw("accounts");
        Assert.Empty(await PollAsync());
        Assert.False(_host.Accounts["alice"].Expired);

        PublishUser("accounts", 2, """{"username":"alice","action":"Delete"}""");
        report = (await PollAsync())["accounts"];
        Assert.Equal("skipped", report.Status);
        Assert.Equal(
            "Did not delete the account alice: DDS did not create it. If it should go, delete it by hand on this machine.",
            report.Error);
        Assert.Contains("alice", _host.Accounts);
        Assert.Equal(0, _host.Count("userdel"));
    }

    [Fact]
    public async Task Account_created_by_DDS_stays_managed_when_its_policy_changes()
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();
        // The account exists now, because DDS made it. That is not "existed before".
        PublishUser("accounts", 2, """{"username":"alice","action":"Create","groups":["adm"]}""");
        var report = (await PollAsync())["accounts"];

        Assert.Equal(["user:create:alice", "user:join-group:alice:adm"], report.Directives);
        Assert.Contains("alice", State.ManagedUsernames);
    }

    [Fact]
    public async Task Group_membership_and_package_that_were_there_before_are_left_alone()
    {
        _host.Accounts["alice"] = new FakeLinuxHost.Account { Groups = { "sudo" } };
        _host.Packages.Add("openssh-server");
        Publish("base", 1, """
            {"local_users":[{"username":"alice","action":"Create","groups":["sudo","adm"]}],
             "packages":[{"name":"openssh-server","action":"Install"}]}
            """);
        var report = (await PollAsync())["base"];
        Assert.Contains(
            "pkg:exists:openssh-server (The package openssh-server was already installed on this machine. DDS will not remove it.)",
            report.Directives);
        Assert.Equal(["alice:adm"], State.ManagedGroups);

        Withdraw("base");
        await PollAsync();
        Assert.Equal(["sudo"], _host.Accounts["alice"].Groups);
        Assert.Contains("openssh-server", _host.Packages);
        Assert.Equal(0, _host.Count("apt-get"));
    }

    public static TheoryData<string, string, string> FilesThatWereThere => new()
    {
        {
            "files/motd", "file:exists:FILES/motd (FILES/motd was already on this machine with this content. DDS will not delete it.)",
            """ "files":[{"path":"FILES/motd","action":"Set","content_b64":"aGVsbG8=","owner":"root:0","mode":"0644"}] """
        },
        {
            "sudoers.d/ops", "sudoers:exists:ops (The sudo rule ops was already on this machine. DDS will not remove it.)",
            """ "sudoers":[{"filename":"ops","content":"hello"}] """
        },
        {
            "systemd/web.service.d/limits.conf", "systemd:dropinexists:web.service/limits (The settings limits for web.service were already on this machine. DDS will not remove them.)",
            """ "systemd":[{"unit":"web.service","action":"ConfigureDropin","dropin_name":"limits","dropin_content":"hello"}] """
        },
    };

    [Theory]
    [MemberData(nameof(FilesThatWereThere))]
    public async Task File_that_was_there_before_with_the_same_content_is_never_removed(
        string file, string line, string section)
    {
        file = _dir.File(file);
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "hello");
        File.SetUnixFileMode(file, (UnixFileMode)0b110_100_100);
        Publish("base", 1, "{" + section.Replace("FILES", _dir.File("files")) + "}");

        var report = (await PollAsync())["base"];
        Assert.Equal("ok", report.Status);
        Assert.Equal([line.Replace("FILES", _dir.File("files"))], report.Directives);
        Assert.Empty(State.ManagedPaths);
        Assert.Empty(State.ManagedSudoersFilenames);
        Assert.Empty(State.ManagedSystemdDropins);

        Withdraw("base");
        Assert.Empty(await PollAsync());
        Assert.Equal("hello", File.ReadAllText(file));
    }

    [Fact]
    public async Task File_that_DDS_wrote_itself_is_still_removed_after_another_version_of_the_policy()
    {
        foreach (var version in new[] { 1, 2 })
        {
            Publish("base", version, $$"""
                {"files":[{"path":"{{_dir.File("files/motd")}}","action":"Set","content_b64":"aGVsbG8="}],
                 "sudoers":[{"filename":"ops","content":"hello"}],
                 "systemd":[{"unit":"web.service","action":"ConfigureDropin","dropin_name":"limits","dropin_content":"hello"}]}
                """);
            Assert.DoesNotContain("exists", string.Join('\n', (await PollAsync())["base"].Directives));
        }
        Withdraw("base");
        await PollAsync();
        Assert.False(File.Exists(_dir.File("files/motd")));
        Assert.False(File.Exists(_dir.File("sudoers.d/ops")));
        Assert.False(File.Exists(_dir.File("systemd/web.service.d/limits.conf")));
    }

    [Theory]
    [InlineData("deploy deploy 1001 1001", "0644")] // another owner
    [InlineData("root root 0 0", "0600")]           // another mode
    [InlineData("", "0644")]                         // stat gave no answer
    public async Task File_with_the_same_content_but_another_owner_or_mode_is_written(string owner, string mode)
    {
        var file = _dir.File("files/motd");
        File.WriteAllText(file, "hello");
        File.SetUnixFileMode(file, (UnixFileMode)0b110_100_100);
        _host.FileOwner = owner;
        Publish("base", 1, $$"""
            {"files":[{"path":"{{file}}","action":"Set","content_b64":"aGVsbG8=","owner":"root","mode":"{{mode}}"}]}
            """);
        Assert.Equal([$"file:set:{file}"], (await PollAsync())["base"].Directives);
        Assert.Equal(1, _host.Count("chown root"));
        Assert.Equal([file], State.ManagedPaths);
    }

    [Theory]
    [InlineData("deploy deploy 1001 1001", 0b110_100_100)]
    [InlineData("root root 0 0", 0b110_110_110)]
    public async Task File_that_somebody_else_can_change_is_written_although_the_content_is_the_same(string owner, int mode)
    {
        var file = _dir.File("files/motd");
        File.WriteAllText(file, "hello");
        File.SetUnixFileMode(file, (UnixFileMode)mode);
        _host.FileOwner = owner;
        Publish("base", 1, $$"""{"files":[{"path":"{{file}}","action":"Set","content_b64":"aGVsbG8="}]}""");
        Assert.Equal([$"file:set:{file}"], (await PollAsync())["base"].Directives);
        Assert.NotEqual((UnixFileMode)0b110_110_110, File.GetUnixFileMode(file));
    }

    [Fact]
    public async Task Sudo_rule_that_sudo_does_not_read_is_written_although_the_content_is_the_same()
    {
        File.WriteAllText(_dir.File("sudoers.d/ops"), "hello");
        _host.FileOwner = "deploy deploy 1001 1001";
        Publish("base", 1, """{"sudoers":[{"filename":"ops","content":"hello"}]}""");
        Assert.Equal(["sudoers:set:ops"], (await PollAsync())["base"].Directives);
        Assert.Equal(["ops"], State.ManagedSudoersFilenames);
    }

    [Fact]
    public async Task Service_is_restarted_when_somebody_else_wrote_the_file_that_DDS_could_not_write()
    {
        var file = _dir.File("files/web.conf");
        _host.Break("chown", 1, "chown: read-only file system");
        Publish("web", 1, $$"""
            {"files":[{"path":"{{file}}","action":"Set","content_b64":"aGVsbG8=","owner":"root"}],
             "systemd":[{"unit":"web.service","action":"Restart"}]}
            """);
        for (var i = 0; i < 2; i++)
            Assert.Equal("failed", (await PollAsync())["web"].Status);
        Assert.Equal(1, _host.Count("systemctl restart"));

        File.WriteAllText(file, "hello");
        Assert.Equal("ok", (await PollAsync())["web"].Status);
        Assert.Equal(2, _host.Count("systemctl restart"));
    }

    [Fact]
    public async Task Kernel_setting_that_somebody_else_made_too_stays_when_the_policy_is_withdrawn()
    {
        var own = _dir.File("sysctl.d/10-admin.conf");
        File.WriteAllText(own, "net.ipv4.ip_forward = 0\n");
        Publish("base", 1, """{"sysctl":[{"key":"net.ipv4.ip_forward","value":"0","action":"Set"}]}""");
        await PollAsync();
        Withdraw("base");
        await PollAsync();
        Assert.Equal("net.ipv4.ip_forward = 0\n", File.ReadAllText(own));
        Assert.DoesNotContain("ip_forward", File.Exists(SysctlDropin) ? File.ReadAllText(SysctlDropin) : "");
    }

    /// Calls <paramref name="look"/> just before every command that starts with the prefix.
    private sealed class LooksBefore(string prefix, Action look, ICommandRunner inner) : ICommandRunner
    {
        public Task<CommandResult> RunAsync(string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default)
        {
            if (string.Join(' ', arguments.Prepend(fileName)).StartsWith(prefix, StringComparison.Ordinal))
                look();
            return inner.RunAsync(fileName, arguments, ct);
        }
    }

    [Theory]
    [InlineData("chown", """ "files":[{"path":"FILES/a","action":"Set","content_b64":"YQ==","owner":"root"},{"path":"FILES/b","action":"Set","content_b64":"Yg==","owner":"root"}] """)]
    [InlineData("visudo -cf", """ "sudoers":[{"filename":"a","content":"x"},{"filename":"b","content":"x"}] """)]
    [InlineData("apt-get install", """ "packages":[{"name":"a","action":"Install"},{"name":"b","action":"Install"}] """)]
    [InlineData("useradd", """ "local_users":[{"username":"a","action":"Create"},{"username":"b","action":"Create"}] """)]
    public async Task Each_thing_is_recorded_before_the_next_one_starts(string command, string section)
    {
        // Without that, a power failure in between leaves something that DDS made but that
        // looks like it was there before, and nobody ever cleans it up.
        var recorded = new List<int>();
        RestartAgent(new LooksBefore(command, () =>
        {
            var s = State;
            recorded.Add(s.ManagedPaths.Count + s.ManagedSudoersFilenames.Count + s.ManagedPackages.Count + s.ManagedUsernames.Count);
        }, _host));
        Publish("base", 1, "{" + section.Replace("FILES", _dir.File("files")) + "}");
        Assert.Equal("ok", (await PollAsync())["base"].Status);
        Assert.Equal([0, 1], recorded);
    }

    [Fact]
    public async Task Accounts_from_an_older_inventory_stay_managed()
    {
        Directory.CreateDirectory(_dir.File("state"));
        File.WriteAllText(_dir.File("state/applied-state.json"),
            """{"policies":{},"managed_usernames":["alice"],"managed_paths":[]}""");
        _host.Accounts["alice"] = new FakeLinuxHost.Account();
        PublishUser("accounts", 1, CreateAlice);
        Assert.Equal(["user:create:alice"], (await PollAsync())["accounts"].Directives);

        PublishUser("accounts", 2, """{"username":"alice","action":"Delete"}""");
        Assert.Equal("ok", (await PollAsync())["accounts"].Status);
        Assert.Empty(_host.Accounts);
    }

    // ---- enforcement "Disabled" ----

    [Fact]
    public async Task Policy_that_is_switched_off_counts_as_withdrawn()
    {
        // Older nodes send such a policy to the machines.
        var policy = $$"""
            {"local_users":[{{CreateAlice}}],"packages":[{"name":"nginx","action":"Install"}],
             "files":[{"path":"{{_dir.File("files/motd")}}","action":"Set","content_b64":"aGVsbG8="}],
             "ssh":{"permit_root_login":"no"} }
            """;
        Publish("base", 1, policy, "Disabled");
        Assert.Empty(await PollAsync());
        Assert.Empty(_host.Accounts);

        Publish("base", 2, policy);
        await PollAsync();
        Assert.False(_host.Accounts["alice"].Expired);

        Publish("base", 3, policy, "Disabled");
        Assert.Equal([Worker.ReconciliationId], (await PollAsync()).Keys);
        Assert.True(_host.Accounts["alice"].Expired);
        Assert.Empty(_host.Packages);
        Assert.False(File.Exists(_dir.File("files/motd")));
        Assert.False(File.Exists(SshdDropin));
        Assert.Empty(State.Policies);
        Assert.Empty(await PollAsync());

        Publish("base", 4, policy);
        await PollAsync();
        Assert.False(_host.Accounts["alice"].Expired);
    }

    [Fact]
    public async Task Policy_that_is_switched_off_overrules_nothing()
    {
        Publish("general", 1, """{"ssh":{"permit_root_login":"no"}}""");
        Publish("exception", 1, """{"ssh":{"permit_root_login":"yes"}}""", "Disabled");
        Assert.Equal(["sshd:set:PermitRootLogin=no"], (await PollAsync())["general"].Directives);
        Assert.Contains("PermitRootLogin no", File.ReadAllText(SshdDropin));
    }

    // ---- withdrawn and published again ----

    [Fact]
    public async Task Account_disabled_by_a_withdrawn_policy_is_enabled_when_the_policy_comes_back()
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();
        _host.Accounts["alice"].Password = "$y$hash";

        Withdraw("accounts");
        await PollAsync();
        Assert.True(_host.Accounts["alice"].Expired);
        Assert.Equal("!$y$hash", _host.Accounts["alice"].Password);
        Assert.Equal(["alice"], State.DisabledUsernames);
        Assert.Empty(State.ManagedUsernames);

        // The very same document, and after a restart of the agent.
        RestartAgent();
        PublishUser("accounts", 1, CreateAlice);
        var report = (await PollAsync())["accounts"];

        Assert.Equal("ok", report.Status);
        Assert.Equal(
            ["user:create:alice (Enabled alice again: the account was disabled when its policy was withdrawn.)"],
            report.Directives);
        Assert.False(_host.Accounts["alice"].Expired);
        Assert.Equal("$y$hash", _host.Accounts["alice"].Password);
        Assert.Equal(["alice"], State.ManagedUsernames);
        Assert.Empty(State.DisabledUsernames);

        // Managed again in full: withdrawing disables it once more.
        Withdraw("accounts");
        await PollAsync();
        Assert.True(_host.Accounts["alice"].Expired);
    }

    [Fact]
    public async Task Account_that_cannot_be_enabled_again_is_failed_and_tried_again()
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();
        Withdraw("accounts");
        await PollAsync();

        _host.Break("usermod -e", 1, "usermod: cannot lock /etc/shadow");
        PublishUser("accounts", 1, CreateAlice);
        var report = (await PollAsync())["accounts"];
        Assert.Equal("failed", report.Status);
        Assert.Equal(
            "Could not enable the account alice again: usermod: cannot lock /etc/shadow (usermod exit 1).",
            report.Error);
        Assert.Equal(["alice"], State.DisabledUsernames);

        _host.Failing.Clear();
        Assert.Equal("ok", (await PollAsync())["accounts"].Status);
        Assert.False(_host.Accounts["alice"].Expired);
    }

    [Fact]
    public async Task Account_disabled_by_somebody_else_is_left_alone_but_mentioned()
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();
        _host.Accounts["alice"].Expired = true;

        PublishUser("accounts", 2, CreateAlice);
        Assert.Equal(
            ["user:create:alice (alice exists but is disabled. Publish an Enable directive to turn it back on.)"],
            (await PollAsync())["accounts"].Directives);
        Assert.True(_host.Accounts["alice"].Expired);
    }

    [Theory]
    [InlineData("Modify", false)]
    [InlineData("Enable", false)]
    [InlineData("Disable", true)]
    public async Task Replacing_Create_by_another_action_keeps_the_account_under_the_policy(string action, bool disabled)
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();
        PublishUser("accounts", 2, $$"""{"username":"alice","action":"{{action}}"}""");
        var reports = await PollAsync();

        Assert.Equal(["accounts"], reports.Keys); // no clean-up
        Assert.Equal(disabled, _host.Accounts["alice"].Expired);
        Assert.Equal(["alice"], State.ManagedUsernames);
    }

    [Theory]
    [InlineData("Modify", false)]
    [InlineData("Enable", false)]
    [InlineData("Disable", true)]
    public async Task Withdrawn_account_is_managed_again_after_any_action_that_wants_it(string action, bool disabled)
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();
        Withdraw("accounts");
        await PollAsync();

        PublishUser("accounts", 2, $$"""{"username":"alice","action":"{{action}}"}""");
        Assert.Equal("ok", (await PollAsync())["accounts"].Status);
        Assert.Equal(disabled, _host.Accounts["alice"].Expired);
        Assert.Equal(["alice"], State.ManagedUsernames);
        Assert.Empty(State.DisabledUsernames);
    }

    [Fact]
    public async Task Withdrawn_account_can_still_be_deleted()
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();
        Withdraw("accounts");
        await PollAsync();

        PublishUser("accounts", 2, """{"username":"alice","action":"Delete"}""");
        Assert.Equal("ok", (await PollAsync())["accounts"].Status);
        Assert.Empty(_host.Accounts);
        Assert.Empty(State.DisabledUsernames);
    }

    [Fact]
    public async Task Account_deleted_by_hand_leaves_the_inventory()
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();
        _host.Accounts.Clear();
        Withdraw("accounts");

        var report = (await PollAsync())[Worker.ReconciliationId];
        Assert.Equal("ok", report.Status);
        Assert.Equal(
            ["SKIPPED: There is no account alice on this machine, so there was nothing to disable."],
            report.Directives);
        Assert.Empty(State.ManagedUsernames);
        Assert.Empty(State.DisabledUsernames);
        Assert.Empty(await PollAsync());
    }

    // ---- accounts that are not there ----

    [Theory]
    [InlineData("""{"username":"alice","action":"Modify"}""", "change")]
    [InlineData("""{"username":"alice","action":"Modify","shell":"/bin/bash","groups":["adm"]}""", "change")]
    [InlineData("""{"username":"alice","action":"Enable"}""", "enable")]
    public async Task Changing_a_missing_account_is_failed_until_it_exists(string directive, string verb)
    {
        PublishUser("accounts", 1, directive);
        var report = (await PollAsync())["accounts"];
        Assert.Equal("failed", report.Status);
        Assert.Equal(
            $"Could not {verb} the account alice: there is no such account on this machine. Use the action Create if DDS should make it.",
            report.Error);
        Assert.Equal(0, _host.Count("usermod"));

        _host.Accounts["alice"] = new FakeLinuxHost.Account();
        Assert.Equal("ok", (await PollAsync())["accounts"].Status);
        Assert.Empty(State.ManagedUsernames);
    }

    [Fact]
    public async Task Disabling_a_missing_account_is_skipped_and_the_name_is_forgotten()
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();
        _host.Accounts.Clear(); // deleted by hand

        PublishUser("accounts", 2, """{"username":"alice","action":"Disable"}""");
        var report = (await PollAsync())["accounts"];
        Assert.Equal("skipped", report.Status);
        Assert.Equal("There is no account alice on this machine, so there was nothing to disable.", report.Error);
        // An alice made by hand later is not one that DDS created.
        Assert.Empty(State.ManagedUsernames);
        Assert.Empty(await PollAsync());
    }

    // ---- expiry dates set by somebody else ----

    [Fact]
    public async Task Enable_keeps_an_end_date_that_somebody_set_on_this_machine()
    {
        var nextYear = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 86400 + 365;
        _host.Accounts["alice"] = new FakeLinuxHost.Account { Password = "!$y$hash", ExpireDay = nextYear };
        PublishUser("accounts", 1, """{"username":"alice","action":"Enable"}""");
        Assert.Equal("ok", (await PollAsync())["accounts"].Status);
        Assert.Equal("$y$hash", _host.Accounts["alice"].Password);
        Assert.Equal(nextYear, _host.Accounts["alice"].ExpireDay);
    }

    [Fact]
    public async Task Enable_does_not_revive_an_account_whose_end_date_has_passed()
    {
        // 20000 days after 1970. 1.8.4 only unlocked the password, so applying its
        // policies once more must not bring back an account that ended on a date.
        _host.Accounts["alice"] = new FakeLinuxHost.Account { Password = "$y$hash", ExpireDay = 20000 };
        PublishUser("accounts", 1, """{"username":"alice","action":"Enable"}""");
        WriteStateOf184("accounts", "accounts");

        var report = (await PollAsync())["accounts"];
        Assert.Equal("failed", report.Status);
        Assert.Equal(
            "Could not enable the account alice: it expired on 2024-10-04, a date that was set on this machine and not by DDS. To lift it, run: sudo usermod -e '' alice.",
            report.Error);
        Assert.Equal(20000, _host.Accounts["alice"].ExpireDay);
    }

    [Theory]
    [InlineData(20000L, "$y$hash", "alice exists but expired on 2024-10-04. To lift that, run: sudo usermod -e '' alice")]
    [InlineData(1L, "!$y$hash", "alice exists but is disabled. Publish an Enable directive to turn it back on.")]
    // 1.8.4 locked only the password when the policy was withdrawn, and forgot the account.
    [InlineData(null, "!$y$hash", "alice exists but its password is locked. Publish an Enable directive to unlock it.")]
    public async Task Create_says_why_an_existing_account_cannot_be_used(long? expireDay, string password, string note)
    {
        _host.Accounts["alice"] = new FakeLinuxHost.Account { Password = password, ExpireDay = expireDay };
        PublishUser("accounts", 1, CreateAlice);
        Assert.EndsWith(note + ")", Assert.Single((await PollAsync())["accounts"].Directives));
        Assert.Equal(expireDay, _host.Accounts["alice"].ExpireDay);
    }

    // ---- one failing part ----

    /// Fails with an exception, as an unexpected error in an enforcer would.
    private sealed class ThrowsOn(string prefix, ICommandRunner inner) : ICommandRunner
    {
        public Task<CommandResult> RunAsync(string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default)
            => string.Join(' ', arguments.Prepend(fileName)).StartsWith(prefix, StringComparison.Ordinal)
                ? throw new IOException("No such file or directory")
                : inner.RunAsync(fileName, arguments, ct);
    }

    private const string BaselineWithoutSsh = """
         "local_users":[{"username":"alice","action":"Create"}],
         "sudoers":[{"filename":"dds-ops","content":"%ops ALL=(ALL) ALL\n","content_sha256":""}],
         "systemd":[{"unit":"nginx.service","action":"Restart"}],
         "sysctl":[{"key":"net.ipv4.ip_forward","value":"0","action":"Set"}]
        """;
    private const string BaselinePolicy = "{" + BaselineWithoutSsh + ""","ssh":{"permit_root_login":"no"}}""";

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Failing_section_does_not_stop_the_others_or_repeat_a_restart(bool throws)
    {
        // Missing visudo: first as the ordinary "not installed" answer, then as a crash.
        _host.Break("visudo", CommandResult.NotInstalledExitCode, "");
        RestartAgent(throws ? new ThrowsOn("visudo", _host) : null);
        Publish("base", 1, BaselinePolicy);

        for (var i = 0; i < 2; i++)
        {
            var report = (await PollAsync())["base"];
            Assert.Equal("failed", report.Status);
            Assert.Equal(
                throws
                    ? "Could not set the sudo rule dds-ops: No such file or directory. The other parts of this policy were applied."
                    : "Could not set the sudo rule dds-ops: visudo is not installed on this machine. Install the sudo package. The other parts of this policy were applied.",
                report.Error);
            Assert.Contains("alice", State.ManagedUsernames);
            Assert.True(File.Exists(SshdDropin));
            Assert.Contains("net.ipv4.ip_forward = 0", File.ReadAllText(SysctlDropin));
        }

        // Tried twice, but the service was restarted only once.
        Assert.Equal(1, _host.Count("systemctl restart nginx.service"));

        // A new version of the policy restarts it again.
        _host.Failing.Clear();
        RestartAgent();
        Publish("base", 2, BaselinePolicy);
        Assert.Equal("ok", (await PollAsync())["base"].Status);
        Assert.Equal(2, _host.Count("systemctl restart nginx.service"));
    }

    [Fact]
    public async Task Restart_is_repeated_when_the_service_settings_could_only_be_loaded_later()
    {
        _host.Break("systemctl daemon-reload", 1, "Access denied");
        Publish("web", 1, """
            {"systemd":[
              {"unit":"nginx.service","action":"ConfigureDropin","dropin_name":"dds","dropin_content":"[Service]\nLimitNOFILE=1024\n"},
              {"unit":"nginx.service","action":"Restart"}]}
            """);
        Assert.Equal("failed", (await PollAsync())["web"].Status);

        _host.Failing.Clear();
        Assert.Equal("ok", (await PollAsync())["web"].Status);
        Assert.Equal(2, _host.Count("systemctl restart nginx.service"));
        // systemd reads the new settings before the service starts with them.
        var reload = _host.Lines.LastIndexOf("systemctl daemon-reload");
        var restart = _host.Lines.LastIndexOf("systemctl restart nginx.service");
        Assert.True(reload < restart);
        Assert.Empty(await PollAsync());
    }

    [Fact]
    public async Task Unit_file_from_the_files_section_is_loaded_before_the_service_restarts()
    {
        Publish("web", 1, $$"""
            {"files":[{"path":"{{_dir.File("systemd/web.service")}}","action":"Set","content_b64":"W1VuaXRdCg=="}],
             "systemd":[{"unit":"web.service","action":"Restart"}]}
            """);
        Assert.Equal("ok", (await PollAsync())["web"].Status);
        Assert.Equal(["systemctl daemon-reload", "systemctl restart web.service"], _host.Lines);
    }

    [Fact]
    public async Task Policy_that_keeps_failing_floods_neither_the_log_nor_the_reports()
    {
        // The node keeps every report for good in its audit log.
        _repeatReportsAfter = TimeSpan.FromHours(1);
        _host.Break("apt-get install", 100, "E: Unable to locate package nginx");
        Publish("web", 1, $$"""
            {"files":[{"path":"{{_dir.File("files/a/web.conf")}}","action":"Set","content_b64":"YQ=="},
                      {"path":"{{_dir.File("files/dir")}}","action":"EnsureDir"}],
             "sudoers":[{"filename":"dds-ops","content":"%ops ALL=(ALL) ALL\n"}],
             "systemd":[{"unit":"web.service","action":"ConfigureDropin","dropin_name":"dds","dropin_content":"[Service]\nNice=1\n"}],
             "packages":[{"name":"nginx","action":"Install"}]}
            """);
        Assert.Equal("failed", (await PollAsync())["web"].Status);
        _log.Entries.Clear();
        for (var i = 0; i < 3; i++) Assert.Empty(await PollAsync());
        Assert.Empty(_log.Entries);

        // Any news is reported at once, and so is a policy that comes back.
        _host.Break("apt-get install", 100, "E: Could not get lock");
        Assert.Equal("failed", (await PollAsync())["web"].Status);
        _host.Failing.Clear();
        Assert.Equal("ok", (await PollAsync())["web"].Status);
        var policy = _published["web"];
        Withdraw("web");
        await PollAsync();
        _published["web"] = policy;
        Assert.Equal("ok", (await PollAsync())["web"].Status);
    }

    [Fact]
    public async Task Report_the_node_did_not_accept_is_sent_again_with_the_next_attempt()
    {
        _repeatReportsAfter = TimeSpan.FromHours(1);
        _host.Break("useradd", 1, "useradd: cannot lock /etc/passwd");
        PublishUser("accounts", 1, CreateAlice);
        _node.ReportError = new HttpRequestException("gone");
        await PollAsync();
        _node.ReportError = null;
        Assert.Equal("failed", (await PollAsync())["accounts"].Status);
    }

    [Fact]
    public async Task File_with_an_unusual_name_is_kept_and_later_deleted_under_that_very_name()
    {
        // Two spaces, and longer than what fits into one log line.
        var path = _dir.File("files/" + string.Join('/', Enumerable.Repeat("a  long folder name for this test", 12)) + "/x  y");
        var similar = _dir.File("files/x y");
        File.WriteAllText(similar, "not from DDS");
        Publish("f", 1, JsonSerializer.Serialize(new { files = new[] { new { path, action = "Set", content_b64 = "YQ==" } } }));
        for (var i = 0; i < 2; i++) await PollAsync();
        Assert.True(File.Exists(path));
        Assert.Equal([path], State.ManagedPaths);

        Withdraw("f");
        await PollAsync();
        Assert.False(File.Exists(path));
        Assert.True(File.Exists(similar));
        Assert.Empty(State.ManagedPaths);
    }

    [Fact]
    public async Task Policies_are_neither_changed_nor_cleaned_up_while_the_node_is_unreachable()
    {
        PublishUser("accounts", 1, CreateAlice);
        await PollAsync();
        var before = File.ReadAllText(_dir.File("state/applied-state.json"));
        _host.Lines.Clear();
        _node.NextPoliciesError = new HttpRequestException("Connection refused");
        await _worker!.PollSafelyAsync(CancellationToken.None);
        Assert.Empty(_host.Lines);
        Assert.Equal(before, File.ReadAllText(_dir.File("state/applied-state.json")));
    }

    [Fact]
    public async Task Report_counts_further_failures_and_the_log_names_them_all()
    {
        _host.Break("useradd", 1, "useradd: cannot lock /etc/passwd");
        PublishUser("accounts", 1, """{"username":"alice","action":"Create"},{"username":"bob","action":"Create"}""");
        var report = (await PollAsync())["accounts"];
        Assert.Equal(
            "Could not create the account alice: useradd: cannot lock /etc/passwd (useradd exit 1). Other parts that failed: 1; the policy agent's log lists them all.",
            report.Error);
        Assert.Contains(_log.Warnings, w => w.Contains("alice") && w.Contains("Could not create the account bob"));
    }

    // ---- upgrade from 1.8.4 ----

    /// What 1.8.4 wrote: a file sshd refuses to read.
    private void WriteSshdDropinOf184(string settings)
        => File.WriteAllBytes(SshdDropin,
            [0xEF, 0xBB, 0xBF, .. System.Text.Encoding.UTF8.GetBytes($"# Managed by DDS\n{settings}\n")]);

    private const string AllowAlice = """{"ssh":{"password_authentication":false,"allow_users":["alice"]}}""";

    private const string SshOnHold =
        "The SSH settings of this policy (PasswordAuthentication no, AllowUsers alice) were never active on this machine, because agents up to version 1.8.4 saved them in a form that sshd does not accept. The upgrade does not switch them on, because that could lock people out. Check that you can still sign in with them, then publish the policy again with --auto-version.";

    [Fact]
    public async Task Upgrade_does_not_switch_on_ssh_settings_that_never_worked()
    {
        Publish("ssh", 1, AllowAlice);
        WriteStateOf184("ssh", "ssh");
        WriteSshdDropinOf184("PasswordAuthentication no\nAllowUsers alice");

        for (var i = 0; i < 3; i++)
        {
            var report = (await PollAsync())["ssh"];
            Assert.Equal("failed", report.Status);
            Assert.Equal(SshOnHold, report.Error);
            Assert.Equal(SshOnHold, State.Policies["ssh"].LastError);
            // With that file sshd could not even start again.
            Assert.False(File.Exists(SshdDropin));
            Assert.Equal(0, _host.Count("systemctl"));
            RestartAgent();
        }
        Assert.Contains(_log.Warnings, w => w.Contains(SshOnHold));

        Publish("ssh", 2, AllowAlice);
        Assert.Equal("ok", (await PollAsync())["ssh"].Status);
        Assert.Contains("AllowUsers alice", File.ReadAllText(SshdDropin));
        Assert.Empty(await PollAsync());
    }

    [Fact]
    public async Task Ssh_settings_that_never_worked_wait_also_after_AuditOnly_or_a_missing_policy()
    {
        Publish("ssh", 1, AllowAlice);
        WriteStateOf184("ssh", "ssh");
        WriteSshdDropinOf184("PasswordAuthentication no\nAllowUsers alice");
        _auditOnly = true;
        Assert.Equal("skipped", (await PollAsync())["ssh"].Status);

        _auditOnly = false;
        RestartAgent();
        Assert.Equal(SshOnHold, (await PollAsync())["ssh"].Error);

        // For example a node that has not received all documents yet.
        var policy = _published["ssh"];
        Withdraw("ssh");
        await PollAsync();
        _published["ssh"] = policy;
        Assert.Equal(SshOnHold, (await PollAsync())["ssh"].Error);
        Assert.False(File.Exists(SshdDropin));
    }

    [Fact]
    public async Task Ssh_settings_that_wait_do_not_keep_those_of_another_policy_in_force()
    {
        Publish("ssh", 1, AllowAlice);
        WriteStateOf184("ssh", "ssh");
        Publish("exception", 1, """{"ssh":{"allow_users":["bob"]}}""");
        Assert.Equal("ok", (await PollAsync())["exception"].Status);
        Assert.Contains("AllowUsers bob", File.ReadAllText(SshdDropin));

        Withdraw("exception");
        for (var i = 0; i < 2; i++)
        {
            Assert.StartsWith(SshOnHold, (await PollAsync())["ssh"].Error);
            Assert.False(File.Exists(SshdDropin));
        }
    }

    [Fact]
    public async Task Ssh_settings_that_somebody_repaired_by_hand_stay_in_force_after_the_upgrade()
    {
        Publish("ssh", 1, AllowAlice);
        WriteStateOf184("ssh", "ssh");
        File.WriteAllText(SshdDropin, "PasswordAuthentication no\nAllowUsers alice\n");
        Assert.Equal("ok", (await PollAsync())["ssh"].Status);
        Assert.Contains("AllowUsers alice", File.ReadAllText(SshdDropin));

        // Repaired and changed: neither removed nor replaced.
        const string own = "PasswordAuthentication no\nAllowUsers alice bob\n";
        Directory.Delete(_dir.File("state"), recursive: true);
        WriteStateOf184("ssh", "ssh");
        File.WriteAllText(SshdDropin, own);
        RestartAgent();
        Assert.Equal(SshOnHold, (await PollAsync())["ssh"].Error);
        Assert.Equal(own, File.ReadAllText(SshdDropin));
    }

    [Fact]
    public async Task Upgrade_does_not_replace_a_newer_package_by_the_version_dnf_never_installed()
    {
        Publish("base", 1, """
            {"packages":[{"name":"nginx","action":"Install","version":"1.20"},{"name":"vim","action":"Install","version":"9.0"}]}
            """);
        WriteStateOf184("base", "base");
        _host.Break("which apt-get", 1, "");
        _host.Failing["rpm -q --qf %{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE}\n nginx"] =
            new CommandResult(0, "nginx 0 1.26 1.el9", string.Empty);

        for (var i = 0; i < 2; i++)
        {
            var report = (await PollAsync())["base"];
            Assert.Equal("failed", report.Status);
            Assert.StartsWith(
                "The package nginx was not changed. This policy asks for version 1.20, which agents up to version 1.8.4 could not install with dnf, and another version is installed. The upgrade does not change it, because that could replace a newer package by an older one. If version 1.20 is still what you want, publish the policy again with --auto-version.",
                report.Error);
        }
        Assert.Equal(0, _host.Count("dnf install -y nginx"));
        // Nothing to lose here: this package is simply missing.
        Assert.Contains("dnf install -y vim-9.0", _host.Lines);

        Publish("base", 2, """{"packages":[{"name":"nginx","action":"Install","version":"1.20"}]}""");
        Assert.Equal("ok", (await PollAsync())["base"].Status);
        Assert.Contains("dnf install -y nginx-1.20", _host.Lines);
    }

    private void WriteStateOf184(string id, string linuxPolicyId)
    {
        var hash = Worker.ContentHash(_published[linuxPolicyId].Document);
        Directory.CreateDirectory(_dir.File("state"));
        File.WriteAllText(_dir.File("state/applied-state.json"), $$$"""
            {"policies":{"{{{id}}}":{"version":"1","content_hash":"{{{hash}}}","applied_at":1,"status":"ok"}},
             "managed_usernames":[],"managed_paths":[],"managed_packages":[]}
            """);
    }

    [Fact]
    public async Task Upgrade_never_restarts_a_service_even_when_the_policy_turns_out_to_fail()
    {
        // 1.8.4 saved this policy as "ok" although visudo is missing.
        _host.Break("visudo", CommandResult.NotInstalledExitCode, "");
        Publish("base", 1, "{" + BaselineWithoutSsh + "}");
        WriteStateOf184("base", "base");

        for (var i = 0; i < 3; i++)
            Assert.Equal("failed", (await PollAsync())["base"].Status);
        _host.Failing.Clear();
        Assert.Equal("ok", (await PollAsync())["base"].Status);
        Assert.Equal(0, _host.Count("systemctl restart"));
    }

    [Fact]
    public async Task Upgrade_with_AuditOnly_still_on_restarts_nothing_when_it_is_switched_off()
    {
        // 1.8.4 applied policies marked Enforce even with AuditOnly on.
        Publish("base", 1, "{" + BaselineWithoutSsh + "}");
        WriteStateOf184("base", "base");
        _auditOnly = true;
        Assert.Equal("skipped", (await PollAsync())["base"].Status);

        _auditOnly = false;
        RestartAgent();
        Assert.Equal("ok", (await PollAsync())["base"].Status);
        Assert.Equal(0, _host.Count("systemctl restart"));
    }

    [Fact]
    public async Task Disabling_a_system_account_locks_its_password_and_nothing_else()
    {
        // 1.8.4 ran "passwd -l root". An expired root account would stop its cron jobs
        // and every way for an administrator to become root.
        _host.Accounts["root"] = new FakeLinuxHost.Account { Uid = 0, Password = "$y$hash" };
        PublishUser("harden", 1, """{"username":"root","action":"Disable"}""");
        WriteStateOf184("harden", "harden");

        var report = (await PollAsync())["harden"];
        Assert.Equal("ok", report.Status);
        Assert.Equal("!$y$hash", _host.Accounts["root"].Password);
        Assert.Null(_host.Accounts["root"].ExpireDay);
        Assert.Contains("root is a system account", Assert.Single(report.Directives));
    }

    // ---- software assignments ----

    [Fact]
    public async Task Software_assignment_is_reported_once_as_not_supported()
    {
        _node.NextSoftware =
        [
            new ApplicableLinuxSoftware
            {
                Jti = "sw-1",
                Document = JsonDocument.Parse("""{"package_id":"com.example.editor","version":"2.1.0"}""").RootElement,
            },
        ];
        var report = (await PollAsync())["com.example.editor"];

        const string text =
            "Software assignments are not supported on Linux. Use the packages section of a Linux policy instead.";
        Assert.Equal("skipped", report.Status);
        Assert.Equal("software", report.Kind);
        Assert.Equal("2.1.0", report.Version);
        Assert.Equal(text, report.Error);
        Assert.Equal("skipped", State.Software["com.example.editor"].Status);
        Assert.Equal(text, State.Software["com.example.editor"].LastError);
        Assert.Contains($"Software com.example.editor v2.1.0 was not installed. {text}", _log.Warnings);
        Assert.Empty(await PollAsync());

        _node.NextSoftware =
        [
            new ApplicableLinuxSoftware
            {
                Jti = "sw-2",
                Document = JsonDocument.Parse("""{"package_id":"com.example.editor","version":"2.2.0","enforcement":"Disabled"}""").RootElement,
            },
        ];
        Assert.Empty(await PollAsync());
        Assert.Empty(State.Software);
    }

    [Fact]
    public async Task Unreadable_software_list_does_not_disturb_the_policies()
    {
        _node.NextSoftwareError = new HttpRequestException("boom");
        PublishUser("accounts", 1, CreateAlice);
        Assert.Equal("ok", (await PollAsync())["accounts"].Status);
        Assert.Empty(_log.Warnings);
    }

    // ---- state and reports ----

    [Fact]
    public async Task Policy_without_linux_settings_is_skipped_with_a_reason()
    {
        _published["other"] = new ApplicableLinuxPolicy
        {
            Document = JsonDocument.Parse("""{"policy_id":"other","version":1,"enforcement":"Enforce"}""").RootElement,
        };
        var report = (await PollAsync())["other"];
        const string text = "This policy has no Linux settings, so there is nothing to apply on this device.";
        Assert.Equal("skipped", report.Status);
        Assert.Equal(text, report.Error);
        Assert.Equal(text, State.Policies["other"].LastError);
    }

    [Fact]
    public async Task Stopping_the_agent_keeps_a_record_of_what_was_already_done()
    {
        using var stop = new CancellationTokenSource();
        var runner = new ScriptedCommandRunner(line =>
        {
            // The service manager stops the agent while alice is being created.
            if (line.StartsWith("useradd", StringComparison.Ordinal)) stop.Cancel();
            return line.StartsWith("id ", StringComparison.Ordinal) ? ScriptedCommandRunner.Fail(1, "") : null;
        });
        Publish("base", 1, """{"local_users":[{"username":"alice","action":"Create"},{"username":"bob","action":"Create"}]}""");
        _node.NextPolicies = [.. _published.Values];

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => NewWorker(runner).PollOnceAsync(stop.Token));

        Assert.Equal(["alice"], State.ManagedUsernames);
        Assert.Empty(State.Policies); // not finished: applied from the start next time
    }
}
