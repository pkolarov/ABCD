// SPDX-License-Identifier: MIT OR Apache-2.0
// Tests run on macOS/Linux; suppress CA1416 — this agent is Linux-only by design.
#pragma warning disable CA1416

using System.Text;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Enforcers;
using DDS.PolicyAgent.Linux.Runtime;
using Microsoft.Extensions.Logging.Abstractions;

namespace DDS.PolicyAgent.Linux.Tests;

/// What each enforcer reports, and leaves behind, when a command answers something else
/// than plain success.
public sealed class EnforcerOutcomeTests : IDisposable
{
    private readonly TempDir _dir = new();
    public void Dispose() => _dir.Dispose();

    private static readonly HashSet<string> None = [];
    private static JsonElement Json(string json) => JsonDocument.Parse(json).RootElement;
    private static CommandResult Fail(int code, string stderr) => ScriptedCommandRunner.Fail(code, stderr);

    // ---- accounts ----

    [Theory]
    // An account made by useradd has no password: "!", or "!!" on Red Hat systems. For
    // these usermod -U only prints a warning.
    [InlineData("alice:!:20000:0:99999:7::1:", 0)]
    [InlineData("alice:!!:20000:0:99999:7::1:", 0)]
    [InlineData("alice:*:20000:0:99999:7::1:", 0)]
    // "*" allows SSH keys where "!" does not (sshd without PAM, as on Alpine), so what
    // Disable put in front of it must go away again.
    [InlineData("alice:!*:20000:0:99999:7::1:", 1)]
    [InlineData("alice:!$y$j9T$hash:20000:0:99999:7::1:", 1)]
    // Locked by 1.8.4 with `passwd -l` on a Red Hat system.
    [InlineData("alice:!!$6$hash:20000:0:99999:7::1:", 2)]
    public async Task Enable_takes_every_lock_away_but_only_from_a_password(string shadow, int unlocks)
    {
        var runner = new ScriptedCommandRunner(line => line switch
        {
            "getent shadow alice" => ScriptedCommandRunner.Print(shadow + "\n"),
            _ => null,
        });
        var results = await new UserEnforcer(runner, false, NullLogger.Instance)
            .ApplyAsync([Json("""{"username":"alice","action":"Enable"}""")], None, default);

        Assert.Equal(["user:enable:alice"], results.ConvertAll(r => r.Line));
        Assert.Contains("usermod -e  alice", runner.Lines); // -e "" clears the expiry date
        Assert.Equal(unlocks, runner.Lines.Count(l => l == "usermod -U alice"));
    }

    [Fact]
    public async Task Failed_group_does_not_stop_the_next_group()
    {
        var runner = new ScriptedCommandRunner(line => line switch
        {
            "id -nG alice" => ScriptedCommandRunner.Print("alice adm\n"),
            "usermod -aG nosuch alice" => Fail(6, "usermod: group 'nosuch' does not exist"),
            _ => null,
        });
        var results = await new UserEnforcer(runner, false, NullLogger.Instance).ApplyAsync(
            [Json("""{"username":"alice","action":"Modify","groups":["adm","nosuch","docker"]}""")], None, default);

        Assert.Equal(
            [
                "user:modify:alice",
                "FAILED: Could not add alice to the group nosuch: usermod: group 'nosuch' does not exist (usermod exit 6).",
                "user:join-group:alice:docker",
            ],
            results.ConvertAll(r => r.Line));
        Assert.DoesNotContain("usermod -aG adm alice", runner.Lines);
    }

    [Fact]
    public async Task Missing_tool_is_named_with_the_package_that_brings_it()
    {
        var runner = new ScriptedCommandRunner(line =>
            line.StartsWith("id", StringComparison.Ordinal) ? Fail(1, "") : Fail(CommandResult.NotInstalledExitCode, ""));
        ResultAssert.Failed(
            await new UserEnforcer(runner, false, NullLogger.Instance)
                .ApplyAsync([Json("""{"username":"alice","action":"Create"}""")], None, default),
            "Could not create the account alice: useradd is not installed on this machine. Install the shadow (named passwd on Debian and Ubuntu) package.");
    }

    [Fact]
    public async Task Missing_command_is_an_answer_and_not_a_crash()
    {
        var result = await new ProcessCommandRunner().RunAsync("dds-no-such-command", []);
        Assert.True(result.NotInstalled);
        Assert.False(result.Success);
    }

    [Fact]
    public async Task Command_that_leaves_a_program_running_does_not_block_the_agent()
    {
        // The program keeps the output of the command open and writes more than fits into it.
        using var dir = new TempDir();
        var done = dir.File("done");
        var runner = new ProcessCommandRunner { OutputGrace = TimeSpan.FromMilliseconds(500) };
        var time = System.Diagnostics.Stopwatch.StartNew();

        var result = await runner.RunAsync("sh",
            ["-c", "(sleep 4; head -c 300000 /dev/zero; touch \"$0\") & echo started; echo problem >&2", done]);

        Assert.True(time.Elapsed < TimeSpan.FromSeconds(3), $"took {time.Elapsed}");
        Assert.Equal(new CommandResult(0, "started", "problem"), result);
        for (var i = 0; i < 200 && !File.Exists(done); i++)
            await Task.Delay(100);
        Assert.True(File.Exists(done), "the program that was left running is blocked");
    }

    [Fact]
    public async Task Group_removal_that_fails_while_still_a_member_is_failed()
    {
        var runner = new ScriptedCommandRunner(line => line switch
        {
            "gpasswd -d alice sudo" => Fail(5, "gpasswd: cannot lock /etc/group; try again later."),
            "id -nG alice" => ScriptedCommandRunner.Print("alice sudo\n"),
            _ => null,
        });
        ResultAssert.Failed(
            await new UserEnforcer(runner, false, NullLogger.Instance)
                .ReconcileStaleGroupsAsync(new HashSet<string> { "alice:sudo" }, default),
            "Could not remove alice from the group sudo: gpasswd: cannot lock /etc/group; try again later (gpasswd exit 5).");
    }

    // ---- packages ----

    [Theory]
    [InlineData(1, DirectiveStatus.Applied)]  // dpkg-query: no such package
    [InlineData(2, DirectiveStatus.Failed)]   // the package database could not be read
    public async Task Failed_removal_counts_as_done_only_when_the_package_is_known_to_be_gone(
        int queryExit, DirectiveStatus expected)
    {
        var runner = new ScriptedCommandRunner(line => line switch
        {
            _ when line.StartsWith("apt-get", StringComparison.Ordinal) => Fail(100, "E: failed"),
            _ when line.StartsWith("dpkg-query", StringComparison.Ordinal) => Fail(queryExit, ""),
            _ => null,
        });
        var results = await new PackageEnforcer(runner, false, NullLogger.Instance)
            .ReconcileStalePackagesAsync(["nginx"], default);
        Assert.Equal(expected, Assert.Single(results).Status);
    }

    [Fact]
    public async Task Private_file_is_never_readable_by_others_not_even_while_it_is_written()
    {
        using var dir = new TempDir();
        UnixFileMode? seen = null;
        var runner = new ScriptedCommandRunner(line =>
        {
            seen ??= File.GetUnixFileMode(dir.File("key.dds-tmp"));
            return null;
        });
        await new FileEnforcer(runner, false, NullLogger.Instance, [dir.Path + "/"]).ApplyAsync(
            [Json($$"""{"path":"{{dir.File("key")}}","action":"Set","content_b64":"YQ==","owner":"root","mode":"0600"}""")],
            new HashSet<string>(), default);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, seen);
    }

    [Theory]
    [InlineData("/etc/dds/../passwd")]
    [InlineData("/etc/dds/conf.d/")]
    [InlineData("/etc/dds/a\\nb")]
    public async Task Refused_path_is_explained(string path)
        => ResultAssert.Failed(
            await new FileEnforcer(new ScriptedCommandRunner(_ => null), false, NullLogger.Instance).ApplyAsync(
                [Json($$"""{"path":"{{path}}","action":"EnsureDir"}""")], new HashSet<string>(), default),
            "and the path may not contain \"..\" or end with /. Correct the policy.");

    [Theory]
    [InlineData(null)]
    [InlineData("%ops ALL=(ALL) ALL\n")]
    [InlineData("User_Alias OPS = bob\n")] // put there by a run that was interrupted
    public async Task Sudo_rule_that_breaks_the_other_rules_is_taken_back(string? before)
    {
        // What visudo 1.9.17 does when two files define the same alias: each file alone is fine.
        const string rule = "User_Alias OPS = bob\n";
        using var dir = new TempDir();
        var file = dir.File("dds-ops");
        if (before is not null) File.WriteAllText(file, before);
        var runner = new ScriptedCommandRunner(line =>
            line == "visudo -c" && File.Exists(file) && File.ReadAllText(file) == rule
                ? Fail(1, "/etc/sudoers.d/dds-ops:1:16: duplicate User_Alias \"OPS\", previously defined at /etc/sudoers.d/admins:1:16") : null);

        var results = await new SudoersEnforcer(runner, false, NullLogger.Instance, dir.Path).ApplyAsync(
            [Json(JsonSerializer.Serialize(new { filename = "dds-ops", content = rule }))], default);

        ResultAssert.Failed(results,
            "Could not set the sudo rule dds-ops: together with the other sudo rules of this machine it has a mistake, so it was not activated: /etc/sudoers.d/dds-ops:1:16: duplicate User_Alias");
        Assert.Equal(before == rule ? null : before, File.Exists(file) ? File.ReadAllText(file) : null);
        Assert.Empty(Directory.GetFiles(dir.Path, "*.dds-tmp"));
    }

    [Fact]
    public async Task Sudo_rule_is_kept_when_the_mistake_is_somewhere_else()
    {
        using var dir = new TempDir();
        var runner = new ScriptedCommandRunner(line =>
            line == "visudo -c" ? Fail(1, "/etc/sudoers.d/README: bad permissions, should be mode 0440") : null);
        var results = await new SudoersEnforcer(runner, false, NullLogger.Instance, dir.Path).ApplyAsync(
            [Json("""{"filename":"dds-ops","content":"%ops ALL=(ALL) ALL\n"}""")], default);
        Assert.Equal(["sudoers:set:dds-ops"], results.ConvertAll(r => r.Line));
        Assert.Equal("%ops ALL=(ALL) ALL\n", File.ReadAllText(dir.File("dds-ops")));
    }

    /// A machine with only the named package manager.
    private static ScriptedCommandRunner Machine(string manager, Func<string, CommandResult?> answer)
        => new(line => line.StartsWith("which ", StringComparison.Ordinal)
            ? line == $"which {manager}" ? null : Fail(1, "")
            : answer(line));

    private static async Task<DirectiveResult> InstallAsync(ICommandRunner runner, string? version, params string[] managed)
        => Assert.Single(await new PackageEnforcer(runner, false, NullLogger.Instance).ApplyAsync(
            [Json(JsonSerializer.Serialize(new { name = "nginx", action = "Install", version }))],
            new HashSet<string>(managed), default));

    [Theory]
    [InlineData("apt-get", "dpkg-query", "installed 1:1.24.0-2", "1:1.24.0-2", true)]
    [InlineData("apt-get", "dpkg-query", "installed 1:1.24.0-2", "1:1.24.0-3", false)]
    [InlineData("dnf", "rpm -q", "nginx 1 1.24.0 2.fc40", "1.24.0", true)]
    [InlineData("dnf", "rpm -q", "nginx 1 1.24.0 2.fc40", "1.24.0-2.fc40", true)]
    [InlineData("dnf", "rpm -q", "nginx 1 1.24.0 2.fc40", "1:1.24.0-2.fc40", true)]
    [InlineData("dnf", "rpm -q", "nginx 1 1.24.0 2.fc40", "1.25.0", false)]
    [InlineData("zypper", "rpm -q", "nginx 0 1.24.0 2.1", "1.24.0", true)]
    public async Task Installed_version_is_not_installed_again_on_every_attempt(
        string manager, string query, string installed, string wanted, bool isThere)
    {
        var runner = Machine(manager, line => line.StartsWith(query, StringComparison.Ordinal)
            ? ScriptedCommandRunner.Print(installed + "\n") : null);
        Assert.Equal("pkg:install:nginx", (await InstallAsync(runner, wanted, "nginx")).Line);
        Assert.Equal(!isThere, runner.Lines.Any(l => l.StartsWith($"{manager} install", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Package_that_arrived_although_the_manager_complained_belongs_to_DDS()
    {
        var installed = false;
        var runner = Machine("zypper", line =>
        {
            if (line.StartsWith("rpm -q", StringComparison.Ordinal))
                return installed ? ScriptedCommandRunner.Print("nginx 0 1.24.0 2.1") : Fail(1, "package nginx is not installed");
            installed = true;
            return Fail(107, "warning: %post(nginx) scriptlet failed");
        });
        Assert.Equal(
            "pkg:install:nginx (The package nginx was installed, but the package manager reported a problem: warning: %post(nginx) scriptlet failed (zypper exit 107).)",
            (await InstallAsync(runner, null)).Line);
    }

    [Fact]
    public async Task Machine_with_nothing_but_rpm_is_told_what_is_missing()
    {
        var runner = Machine("rpm", _ => Fail(1, "package nginx is not installed"));
        ResultAssert.Failed([await InstallAsync(runner, null)],
            "Could not install the package nginx: this machine only has the tool rpm, which cannot fetch packages. Install dnf or zypper first, or install the package by hand.");
        Assert.DoesNotContain(runner.Lines, l => l.StartsWith("rpm -i", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Machine_without_a_supported_package_manager_says_so()
    {
        var runner = new ScriptedCommandRunner(line => line.StartsWith("which", StringComparison.Ordinal) ? Fail(1, "") : null);
        ResultAssert.Failed(
            await new PackageEnforcer(runner, false, NullLogger.Instance)
                .ApplyAsync([Json("""{"name":"nginx","action":"Install"}""")], None, default),
            "Could not install the package nginx: no supported package manager (apt, dnf, zypper or rpm) was found on this machine.");
    }

    // ---- files the enforcers write ----

    [Fact]
    public async Task Written_configuration_has_no_byte_order_mark()
    {
        var runner = new ScriptedCommandRunner(_ => null);
        var sysctl = _dir.File("60-dds-managed.conf");
        await new SysctlEnforcer(runner, false, NullLogger.Instance, sysctl)
            .ApplyAsync([Json("""{"key":"net.ipv4.ip_forward","value":"0","action":"Set"}""")], default);
        Assert.Equal((byte)'#', File.ReadAllBytes(sysctl)[0]);

        await new SystemdEnforcer(runner, false, NullLogger.Instance, _dir.File("systemd"))
            .ApplyAsync([Json("""{"unit":"nginx.service","action":"ConfigureDropin","dropin_name":"dds","dropin_content":"[Service]\n"}""")], default);
        Assert.Equal((byte)'[', File.ReadAllBytes(_dir.File("systemd/nginx.service.d/dds.conf"))[0]);
    }

    [Fact]
    public async Task Sudo_rule_keeps_every_character()
    {
        // Written as ASCII the two bytes of the letter became "??": two wildcards.
        const string rule = "# Zuständig: IT\n%ops ALL=(root) /usr/bin/ls\n";
        var results = await new SudoersEnforcer(new ScriptedCommandRunner(_ => null), false, NullLogger.Instance, _dir.Path)
            .ApplyAsync([Json(JsonSerializer.Serialize(new { filename = "dds-ops", content = rule }))], default);
        Assert.Equal(["sudoers:set:dds-ops"], results.ConvertAll(r => r.Line));
        Assert.Equal(Encoding.UTF8.GetBytes(rule), File.ReadAllBytes(_dir.File("dds-ops")));
    }

    [Fact]
    public async Task Machine_without_sudo_says_so()
        => ResultAssert.Failed(
            await new SudoersEnforcer(new ScriptedCommandRunner(_ => null), false, NullLogger.Instance, _dir.File("missing"))
                .ApplyAsync([Json("""{"filename":"dds-ops","content":"x"}""")], default),
            "Could not set the sudo rule dds-ops: sudo is not installed on this machine (");

    [Theory]
    [InlineData("chown")]
    [InlineData("chmod")]
    public async Task File_with_the_wrong_owner_or_mode_never_replaces_the_old_one(string command)
    {
        var path = _dir.File("secret");
        File.WriteAllText(path, "old");
        var runner = new ScriptedCommandRunner(line =>
            line.StartsWith(command, StringComparison.Ordinal) ? Fail(1, $"{command}: not permitted") : null);
        ResultAssert.Failed(
            await new FileEnforcer(runner, false, NullLogger.Instance, [_dir.Path + "/"]).ApplyAsync(
                [Json($$"""{"path":"{{path}}","action":"Set","content_b64":"bmV3","owner":"root","mode":"0600"}""")], None, default),
            $"Could not write {path}: {command}: not permitted ({command} exit 1).");
        Assert.Equal("old", File.ReadAllText(path));
        Assert.Equal([path], Directory.GetFiles(_dir.Path));
    }

    [Fact]
    public async Task Delete_leaves_files_DDS_did_not_write_and_says_so()
    {
        var path = _dir.File("theirs");
        File.WriteAllText(path, "x");
        var enforcer = new FileEnforcer(new ScriptedCommandRunner(_ => null), false, NullLogger.Instance, [_dir.Path + "/"]);
        ResultAssert.Skipped(
            await enforcer.ApplyAsync([Json($$"""{"path":"{{path}}","action":"Delete"}""")], None, default),
            $"Did not delete {path}: DDS did not create it. If it should go, delete it by hand on this machine.");
        Assert.True(File.Exists(path));

        File.Delete(path);
        Assert.Equal([$"file:absent:{path} ({path} does not exist, so there was nothing to delete.)"],
            (await enforcer.ApplyAsync([Json($$"""{"path":"{{path}}","action":"Delete"}""")], None, default)).ConvertAll(r => r.Line));
    }

    // ---- kernel settings ----

    [Fact]
    public async Task Only_the_refused_kernel_setting_fails_and_is_tried_again()
    {
        var dropin = _dir.File("sysctl.conf");
        var runner = new ScriptedCommandRunner(line =>
            line.StartsWith("sysctl", StringComparison.Ordinal) && File.ReadAllText(dropin).Contains("no_such")
                ? Fail(255, "sysctl: cannot stat /proc/sys/net/no_such: No such file or directory")
                : null);
        var enforcer = new SysctlEnforcer(runner, false, NullLogger.Instance, dropin);
        JsonElement[] directives =
        [
            Json("""{"key":"net.no_such","value":"1","action":"Set"}"""),
            Json("""{"key":"net.ipv4.ip_forward","value":"0","action":"Set"}"""),
        ];

        for (var i = 0; i < 2; i++)
        {
            var results = await enforcer.ApplyAsync(directives, default);
            Assert.Equal([DirectiveStatus.Failed, DirectiveStatus.Applied], results.ConvertAll(r => r.Status));
            Assert.StartsWith("Could not set the kernel setting net.no_such: ", results[0].Note);
            Assert.DoesNotContain("no_such", File.ReadAllText(dropin));
            Assert.Contains("net.ipv4.ip_forward = 0", File.ReadAllText(dropin));
        }
    }

    [Fact]
    public async Task Mistake_in_another_sysctl_file_does_not_fail_the_DDS_settings()
    {
        var dropin = _dir.File("sysctl.conf");
        var runner = new ScriptedCommandRunner(line => line == "sysctl --system" ? Fail(1, "vendor.conf: bad") : null);
        var results = await new SysctlEnforcer(runner, false, NullLogger.Instance, dropin)
            .ApplyAsync([Json("""{"key":"net.ipv4.ip_forward","value":"0","action":"Set"}""")], default);
        Assert.Equal(["sysctl:set:net.ipv4.ip_forward"], results.ConvertAll(r => r.Line));
        Assert.Contains($"sysctl -p {dropin}", runner.Lines);
    }

    [Fact]
    public async Task Kernel_settings_file_of_older_agents_is_written_and_loaded_again()
    {
        var dropin = _dir.File("sysctl.conf");
        File.WriteAllBytes(dropin, [0xEF, 0xBB, 0xBF, .. "# DDS\nnet.ipv4.ip_forward = 0\n"u8]);
        var runner = new ScriptedCommandRunner(_ => null);
        await new SysctlEnforcer(runner, false, NullLogger.Instance, dropin)
            .ApplyAsync([Json("""{"key":"net.ipv4.ip_forward","value":"0","action":"Set"}""")], default);
        Assert.Equal((byte)'#', File.ReadAllBytes(dropin)[0]);
        Assert.Contains("sysctl --system", runner.Lines);
    }

    // ---- text ----

    [Fact]
    public void Command_output_is_shortened_to_one_clean_line()
    {
        Assert.Equal("a b (cmd exit 2)", PlainText.Describe("/usr/bin/cmd", Fail(2, "a\n\t\u001b b.\n")));
        Assert.Equal("cmd failed (exit 2)", PlainText.Describe("cmd", Fail(2, " \n")));
        Assert.Equal("on stdout (cmd exit 2)", PlainText.Describe("cmd", new CommandResult(2, "on stdout", "")));
        Assert.EndsWith("...", PlainText.OneLine(new string('x', 5000)));
        Assert.True(PlainText.OneLine(new string('x', 5000)).Length < 310);
    }
}
