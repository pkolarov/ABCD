// SPDX-License-Identifier: MIT OR Apache-2.0
// Tests run on macOS/Linux; suppress CA1416 — this agent is Linux-only by design.
#pragma warning disable CA1416

using System.Text.Json;
using DDS.PolicyAgent.Linux.Enforcers;
using DDS.PolicyAgent.Linux.Runtime;
using Microsoft.Extensions.Logging.Abstractions;

namespace DDS.PolicyAgent.Linux.Tests;

/// A wrong SSH drop-in locks everybody out at the next restart of sshd. These tests pin
/// the order: write, check with `sshd -t`, only then reload, and put the old file back
/// when anything goes wrong.
public sealed class SshdSafetyTests : IDisposable
{
    private readonly TempDir _dir = new();
    public void Dispose() => _dir.Dispose();

    private string Dropin => _dir.File("60-dds.conf");
    private const string OldContent = "# Managed by DDS\nPermitRootLogin no\n";
    private const string Reloaded = "systemctl reload sshd";
    private const string Check = "/usr/sbin/sshd -t";
    private const string ShowActive = "/usr/sbin/sshd -T";

    private async Task<List<DirectiveResult>> ApplyAsync(ICommandRunner runner, string? json = """{"password_authentication":false}""")
        => await new SshdEnforcer(runner, auditOnly: false, NullLogger.Instance, Dropin, _dir.File("run-sshd"))
            .ApplyAsync(json is null ? null : JsonDocument.Parse(json).RootElement, CancellationToken.None);

    private static CommandResult Fail(int code, string stderr) => ScriptedCommandRunner.Fail(code, stderr);

    [Fact]
    public async Task File_has_no_byte_order_mark_and_is_checked_before_the_reload()
    {
        var runner = new ScriptedCommandRunner(_ => null);
        var results = await ApplyAsync(runner);

        Assert.All(results, r => Assert.Equal(DirectiveStatus.Applied, r.Status));
        Assert.Equal((byte)'#', File.ReadAllBytes(Dropin)[0]);
        Assert.Contains("\nPasswordAuthentication no\n", File.ReadAllText(Dropin));
        Assert.Equal([Check, Reloaded, ShowActive], runner.Lines);

        // Unchanged content: nothing to check or reload.
        await ApplyAsync(runner);
        Assert.Equal([Check, Reloaded, ShowActive, ShowActive], runner.Lines);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Rejected_settings_are_taken_back_and_sshd_is_not_reloaded(bool hadDropin)
    {
        if (hadDropin) File.WriteAllText(Dropin, OldContent);
        // sshd accepts everything except the new setting.
        var runner = new ScriptedCommandRunner(line =>
            line == Check && File.Exists(Dropin) && File.ReadAllText(Dropin).Contains("PasswordAuthentication")
                ? Fail(255, "60-dds.conf line 2: Unsupported option PasswordAuthentication\n")
                : null);

        var results = await ApplyAsync(runner);

        ResultAssert.Failed(results,
            "sshd rejected the DDS SSH settings, so they were not applied: 60-dds.conf line 2: Unsupported option PasswordAuthentication (sshd exit 255). The previous SSH configuration is still active.");
        Assert.DoesNotContain(runner.Lines, l => l.StartsWith("systemctl", StringComparison.Ordinal));
        if (hadDropin) Assert.Equal(OldContent, File.ReadAllText(Dropin));
        else Assert.False(File.Exists(Dropin));
        Assert.Empty(Directory.GetFiles(_dir.Path, "*.dds-tmp"));
    }

    [Fact]
    public async Task Mistake_in_somebody_elses_ssh_file_is_named_as_such()
    {
        var runner = new ScriptedCommandRunner(line =>
            line == Check ? Fail(255, "/etc/ssh/sshd_config line 7: Bad configuration option: Prot") : null);
        ResultAssert.Failed(await ApplyAsync(runner),
            "already has a mistake that does not come from DDS, so the DDS SSH settings were not changed: /etc/ssh/sshd_config line 7: Bad configuration option: Prot (sshd exit 255). Correct it soon: sshd cannot restart until then.");
        Assert.False(File.Exists(Dropin));
    }

    [Fact]
    public async Task Byte_order_mark_file_of_older_agents_is_replaced_and_never_put_back()
    {
        byte[] broken = [0xEF, 0xBB, 0xBF, .. "# Managed by DDS\nPermitRootLogin no\n"u8];
        File.WriteAllBytes(Dropin, broken);
        await ApplyAsync(new ScriptedCommandRunner(_ => null));
        Assert.Equal((byte)'#', File.ReadAllBytes(Dropin)[0]);

        File.WriteAllBytes(Dropin, broken);
        await ApplyAsync(new ScriptedCommandRunner(line => line == Check ? Fail(255, "no") : null));
        Assert.False(File.Exists(Dropin));
    }

    [Fact]
    public async Task Reload_that_fails_while_sshd_runs_takes_the_settings_back()
    {
        File.WriteAllText(Dropin, OldContent);
        var runner = new ScriptedCommandRunner(line =>
            line.StartsWith("systemctl reload", StringComparison.Ordinal) ? Fail(1, "Job for ssh.service failed.") : null);
        ResultAssert.Failed(await ApplyAsync(runner),
            "The running SSH service could not be told to use the DDS SSH settings, so they were not applied: Job for ssh.service failed (systemctl exit 1). The previous SSH configuration is still active.");
        Assert.Equal(OldContent, File.ReadAllText(Dropin));
    }

    [Fact]
    public async Task Stopped_or_socket_activated_sshd_needs_no_reload()
    {
        var runner = new ScriptedCommandRunner(line =>
            line.StartsWith("systemctl", StringComparison.Ordinal) ? Fail(3, "Unit is not active") : null);
        var results = await ApplyAsync(runner);
        Assert.All(results, r => Assert.Equal(DirectiveStatus.Applied, r.Status));
        Assert.True(File.Exists(Dropin));
        Assert.Contains("systemctl is-active --quiet ssh", runner.Lines);
    }

    [Fact]
    public async Task Missing_privilege_separation_folder_is_created_and_the_check_repeated()
    {
        var folder = _dir.File("run-sshd");
        var runner = new ScriptedCommandRunner(line =>
            line == Check && !Directory.Exists(folder)
                ? Fail(255, "Missing privilege separation directory: /run/sshd")
                : null);
        var results = await ApplyAsync(runner);
        Assert.All(results, r => Assert.Equal(DirectiveStatus.Applied, r.Status));
        Assert.Equal([Check, Check, Reloaded, ShowActive], runner.Lines);
    }

    [Fact]
    public async Task Server_that_never_started_and_has_no_host_keys_yet_is_not_a_mistake()
    {
        var runner = new ScriptedCommandRunner(line => line switch
        {
            Check => Fail(1, "sshd: no hostkeys available -- exiting."),
            _ => Fail(3, "Unit is not active"),
        });
        var results = await ApplyAsync(runner);
        Assert.All(results, r => Assert.Equal(DirectiveStatus.Applied, r.Status));
        Assert.True(File.Exists(Dropin));
    }

    [Fact]
    public async Task Machine_without_an_ssh_server_keeps_the_settings_for_later()
    {
        var runner = new ScriptedCommandRunner(_ => Fail(CommandResult.NotInstalledExitCode, ""));
        var results = await ApplyAsync(runner);
        Assert.All(results, r => Assert.Equal(DirectiveStatus.Applied, r.Status));
        Assert.True(File.Exists(Dropin));
        Assert.Equal([Check, ShowActive], runner.Lines);
    }

    [Theory]
    [InlineData(0, true)]   // running, and the reload failed
    [InlineData(3, false)]  // not running
    public async Task Without_systemd_the_reload_goes_through_openrc(int statusExit, bool fails)
    {
        var runner = new ScriptedCommandRunner(line => line switch
        {
            _ when line.StartsWith("systemctl", StringComparison.Ordinal) => Fail(CommandResult.NotInstalledExitCode, ""),
            "rc-service sshd reload" => Fail(1, "sshd: cannot reload"),
            "rc-service sshd status" => Fail(statusExit, ""),
            _ => null,
        });
        var results = await ApplyAsync(runner);
        Assert.Equal(fails, results.Any(r => r.Status == DirectiveStatus.Failed));
        Assert.Equal(!fails, File.Exists(Dropin));
    }

    [Fact]
    public async Task Removal_that_sshd_cannot_load_is_failed_and_keeps_the_file()
    {
        File.WriteAllText(Dropin, OldContent);
        var runner = new ScriptedCommandRunner(line =>
            line.StartsWith("systemctl reload", StringComparison.Ordinal) ? Fail(1, "Access denied") : null);
        ResultAssert.Failed(await ApplyAsync(runner, null), "Could not take the DDS SSH settings away again: ");
        Assert.True(File.Exists(Dropin));
    }

    [Fact]
    public async Task One_wrong_setting_is_reported_and_the_valid_ones_are_applied()
    {
        var results = await ApplyAsync(
            new ScriptedCommandRunner(_ => null),
            """{"password_authentication":false,"permit_root_login":"maybe","allow_users":["alice"]}""");

        Assert.Equal(
            [
                "sshd:set:PasswordAuthentication=False",
                "FAILED: The SSH setting permit_root_login cannot be maybe. Use yes, no, prohibit-password or forced-commands-only.",
                "sshd:set:AllowUsers=alice",
            ],
            results.ConvertAll(r => r.Line));
        Assert.Contains("AllowUsers alice\n", File.ReadAllText(Dropin));
    }

    [Theory]
    [InlineData("""{"password_authentication":false,"allow_users":["alice","bob smith"]}""", true)]
    [InlineData("""{"allow_users":["alice","bob smith"]}""", false)]
    public async Task List_with_a_wrong_name_locks_nobody_out(string policy, bool hasOther)
    {
        const string failed = "FAILED: The SSH setting allow_users contains bob smith, which is not a valid name, so this list was not changed. Correct the policy.";

        // First policy: there is no list yet, and "AllowUsers alice" would shut out the others.
        var results = await ApplyAsync(new ScriptedCommandRunner(_ => null), policy);
        Assert.Contains(failed, results.Select(r => r.Line));
        Assert.Equal(hasOther, File.Exists(Dropin));
        if (hasOther) Assert.DoesNotContain("AllowUsers", File.ReadAllText(Dropin));

        // Later version of a policy whose list is active: that list stays as it is.
        File.WriteAllText(Dropin, "# Managed by DDS\nPermitRootLogin no\nAllowUsers alice carol\n");
        results = await ApplyAsync(new ScriptedCommandRunner(_ => null), policy);
        Assert.Contains(failed, results.Select(r => r.Line));
        Assert.Contains("\nAllowUsers alice carol\n", File.ReadAllText(Dropin));
        Assert.Equal(hasOther, !File.ReadAllText(Dropin).Contains("PermitRootLogin"));
        Assert.Equal(hasOther, File.ReadAllText(Dropin).Contains("PasswordAuthentication no"));
        // Otherwise the clean-up takes the file away and everybody may sign in.
        Assert.True(SshdEnforcer.HasValidDirectives(JsonDocument.Parse(policy).RootElement));
    }

    [Fact]
    public async Task Unreadable_file_of_older_agents_goes_away_even_when_the_only_list_is_wrong()
    {
        File.WriteAllBytes(Dropin, [0xEF, 0xBB, 0xBF, .. "# Managed by DDS\nAllowUsers alice\n"u8]);
        await ApplyAsync(new ScriptedCommandRunner(_ => null), """{"allow_users":["alice","bob smith"]}""");
        Assert.False(File.Exists(Dropin));
    }

    [Fact]
    public async Task Setting_that_another_file_overrules_is_not_reported_as_done()
    {
        // Printed by OpenSSH 10.3 with 50-cloud-init.conf next to 60-dds.conf.
        var runner = new ScriptedCommandRunner(line => line == ShowActive
            ? ScriptedCommandRunner.Print("port 22\npermitrootlogin without-password\npubkeyauthentication yes\npasswordauthentication yes\nallowusers alice\nallowusers bob\n")
            : null);
        var results = await ApplyAsync(runner,
            """{"password_authentication":false,"pubkey_authentication":true,"permit_root_login":"prohibit-password","allow_users":["bob","alice"]}""");
        Assert.Equal(
            [
                $"FAILED: The SSH setting \"PasswordAuthentication no\" has no effect on this machine, sshd still uses yes. Another file sets it first, or sshd does not read {_dir.Path}. Check the lines PasswordAuthentication and Include in /etc/ssh/sshd_config and in the files of that folder.",
                "sshd:set:PubkeyAuthentication=True",
                "sshd:set:PermitRootLogin=prohibit-password",
                "sshd:set:AllowUsers=bob,alice",
            ],
            results.ConvertAll(r => r.Line));
    }

    [Fact]
    public async Task Active_settings_that_cannot_be_read_are_not_held_against_the_policy()
    {
        var results = await ApplyAsync(new ScriptedCommandRunner(line => line == ShowActive
            ? Fail(255, "'Match User' in configuration but 'user' not in connection test specification.") : null));
        Assert.Equal(["sshd:set:PasswordAuthentication=False"], results.ConvertAll(r => r.Line));
    }
}
