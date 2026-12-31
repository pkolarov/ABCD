// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DDS.PolicyAgent.MacOS.Config;
using DDS.PolicyAgent.MacOS.Enforcers;
using DDS.PolicyAgent.MacOS.Runtime;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.MacOS.Tests;

// Pin tests that mutate the process-wide `DDS_POLICYAGENT_ASSUME_ROOT`
// env var into a single non-parallel collection. Without this, xUnit
// can interleave another class's `Dispose` (which clears the var) with
// a still-running test in this class, causing `PrivilegeGuard.DemandRoot`
// to throw spuriously.
[CollectionDefinition("PolicyAgentEnvSerial", DisableParallelization = true)]
public sealed class PolicyAgentEnvSerialCollection { }

[Collection("PolicyAgentEnvSerial")]
public sealed class BackendOperationTests : IDisposable
{
    private readonly string _tmpDir;
    private readonly string? _previousAssumeRoot;

    public BackendOperationTests()
    {
        _tmpDir = Path.Combine(Path.GetTempPath(), $"dds-macos-backend-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tmpDir);
        _previousAssumeRoot = Environment.GetEnvironmentVariable("DDS_POLICYAGENT_ASSUME_ROOT");
        Environment.SetEnvironmentVariable("DDS_POLICYAGENT_ASSUME_ROOT", "1");
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("DDS_POLICYAGENT_ASSUME_ROOT", _previousAssumeRoot);
        try { Directory.Delete(_tmpDir, recursive: true); }
        catch { }
    }

    [Fact]
    public void HostMacPreferenceOperations_round_trips_managed_plist_values()
    {
        if (!OperatingSystem.IsMacOS()) return; // requires /usr/bin/plutil
        var cfg = Options.Create(new AgentConfig
        {
            ManagedPreferencesDir = Path.Combine(_tmpDir, "prefs"),
            UserTemplatePreferencesDir = Path.Combine(_tmpDir, "prefs-user-template"),
        });
        var ops = new HostMacPreferenceOperations(
            new ProcessCommandRunner(NullLogger<ProcessCommandRunner>.Instance),
            cfg);

        ops.SetValueJson("com.dds.test", "IdleTime", PreferenceScope.System, "600");
        var current = ops.GetValueJson("com.dds.test", "IdleTime", PreferenceScope.System);
        ops.DeleteValue("com.dds.test", "IdleTime", PreferenceScope.System);

        Assert.Equal("600", current);
        Assert.Null(ops.GetValueJson("com.dds.test", "IdleTime", PreferenceScope.System));
    }

    [Fact]
    public void HostLaunchdOperations_issues_launchctl_commands_and_persists_binding()
    {
        if (!OperatingSystem.IsMacOS()) return; // RecordingCommandRunner delegates plutil to real runner
        var launchdDir = Path.Combine(_tmpDir, "LaunchDaemons");
        Directory.CreateDirectory(launchdDir);
        var plistPath = Path.Combine(launchdDir, "com.dds.test.plist");
        File.WriteAllText(plistPath, """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
          <key>Label</key>
          <string>com.dds.test</string>
          <key>ProgramArguments</key>
          <array>
            <string>/usr/bin/true</string>
          </array>
        </dict>
        </plist>
        """);

        var realRunner = new ProcessCommandRunner(NullLogger<ProcessCommandRunner>.Instance);
        var runner = new RecordingCommandRunner((file, args, stdin) =>
        {
            if (file == "/usr/bin/plutil")
                return realRunner.Run(file, args, stdin);
            if (file == "/bin/launchctl")
                return new CommandResult(0, string.Empty, string.Empty);
            return new CommandResult(1, string.Empty, "unexpected command");
        });

        var ops = new HostLaunchdOperations(
            runner,
            Options.Create(new AgentConfig
            {
                StateDir = _tmpDir,
                LaunchDaemonPlistDir = launchdDir,
                LaunchdStateFile = Path.Combine(_tmpDir, "launchd-state.json"),
            }))
        {
            Pause = _ => { },
        };

        ops.Configure("com.dds.test", plistPath, enabled: true);
        ops.Load("com.dds.test");
        ops.Kickstart("com.dds.test");
        ops.Unload("com.dds.test");

        Assert.Contains(runner.Invocations, x => x.FileName == "/bin/launchctl" && x.Arguments.SequenceEqual(["enable", "system/com.dds.test"]));
        Assert.Contains(runner.Invocations, x => x.FileName == "/bin/launchctl" && x.Arguments.SequenceEqual(["bootstrap", "system", plistPath]));
        Assert.Contains(runner.Invocations, x => x.FileName == "/bin/launchctl" && x.Arguments.SequenceEqual(["kickstart", "-k", "system/com.dds.test"]));
        Assert.Contains(runner.Invocations, x => x.FileName == "/bin/launchctl" && x.Arguments.SequenceEqual(["bootout", "system/com.dds.test"]));
        Assert.True(File.Exists(Path.Combine(_tmpDir, "launchd-state.json")));
    }

    [Fact]
    public void HostProfileOperations_installs_and_removes_profile_with_stamp_state()
    {
        if (!OperatingSystem.IsMacOS()) return; // RecordingCommandRunner delegates plutil to real runner
        var installed = new HashSet<string>(StringComparer.Ordinal);
        var realRunner = new ProcessCommandRunner(NullLogger<ProcessCommandRunner>.Instance);
        var runner = new RecordingCommandRunner((file, args, stdin) =>
        {
            if (file == "/usr/bin/profiles")
            {
                if (args.SequenceEqual(["-I", "-F", args[2], "-f"]))
                {
                    installed.Add("com.dds.test");
                    return new CommandResult(0, string.Empty, string.Empty);
                }

                if (args.Count >= 3 && args[0] == "-R" && args[1] == "-p")
                {
                    installed.Remove(args[2]);
                    return new CommandResult(0, string.Empty, string.Empty);
                }

                if (args.Count >= 3 && args[0] == "-C" && args[1] == "-o")
                {
                    var outputPath = args[2];
                    File.WriteAllText(outputPath, installed.Contains("com.dds.test")
                        ? """
                        <?xml version="1.0" encoding="UTF-8"?>
                        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                        <plist version="1.0">
                        <dict>
                          <key>_computerLevel</key>
                          <array>
                            <dict>
                              <key>ProfileIdentifier</key>
                              <string>com.dds.test</string>
                            </dict>
                          </array>
                        </dict>
                        </plist>
                        """
                        : """
                        <?xml version="1.0" encoding="UTF-8"?>
                        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                        <plist version="1.0"><dict/></plist>
                        """);
                    return new CommandResult(0, string.Empty, string.Empty);
                }
            }

            if (file == "/usr/bin/plutil")
                return realRunner.Run(file, args, stdin);

            return new CommandResult(1, string.Empty, "unexpected command");
        });

        var ops = new HostProfileOperations(
            runner,
            Options.Create(new AgentConfig
            {
                StateDir = _tmpDir,
                ProfileStateDir = Path.Combine(_tmpDir, "profiles"),
            }),
            osVersion: new Version(10, 15));

        ops.Install("com.dds.test", "DDS Test", "sha256:test", Encoding.UTF8.GetBytes("payload"));

        Assert.True(ops.IsInstalled("com.dds.test", "sha256:test"));

        ops.Remove("com.dds.test");
        Assert.False(ops.IsInstalled("com.dds.test", "sha256:test"));
    }

    [Fact]
    public void HostProfileOperations_explains_when_macOS_answers_that_installs_are_gone()
    {
        // Captured from /usr/bin/profiles on macOS 26.
        var runner = new RecordingCommandRunner((_, _, _) => new CommandResult(1,
            "profiles tool no longer supports installs.  Use System Settings Profiles to add configuration profiles.\n",
            string.Empty));
        var ops = new HostProfileOperations(
            runner, Options.Create(new AgentConfig { StateDir = _tmpDir }), osVersion: new Version(10, 15));

        var ex = Assert.Throws<DirectiveRefusedException>(
            () => ops.Install("com.dds.test", "DDS Test", "sha256:test", [1]));

        Assert.Contains("Profile DDS Test was not installed: macOS no longer allows", ex.Message);
    }

    [Fact]
    public void HostProfileOperations_does_not_call_the_command_on_macOS_11_and_later()
    {
        foreach (var version in new[] { new Version(10, 16), new Version(11, 0), new Version(26, 6, 2) })
        {
            var runner = new RecordingCommandRunner((_, _, _) => new CommandResult(0, string.Empty, string.Empty));
            var ops = new HostProfileOperations(
                runner, Options.Create(new AgentConfig { StateDir = _tmpDir }), version);

            Assert.Throws<DirectiveRefusedException>(
                () => ops.Install("com.dds.test", "DDS Test", "sha256:test", [1]));
            Assert.Empty(runner.Invocations);
        }
    }

    [Fact]
    public void HostProfileOperations_remove_fails_when_the_profile_list_cannot_be_read()
    {
        var runner = new RecordingCommandRunner((_, _, _) => new CommandResult(1, string.Empty, "not now"));
        var ops = new HostProfileOperations(runner, Options.Create(new AgentConfig { StateDir = _tmpDir }));

        Assert.Throws<CommandExecutionException>(() => ops.Remove("com.dds.test"));
    }

    // --- launchctl ---

    private (LaunchdEnforcer Enforcer, HashSet<string> Loaded, RecordingCommandRunner Runner, string Plist)
        MakeLaunchd()
    {
        var plist = Path.Combine(_tmpDir, "com.dds.test.plist");
        File.WriteAllText(plist, "v1");
        var loaded = new HashSet<string>();
        var teardownPolls = 0;
        // Like the real launchctl: bootstrap of a loaded job and bootout of
        // a missing one fail, and bootout returns before the job is gone.
        var runner = new RecordingCommandRunner((_, args, _) =>
        {
            const string target = "system/com.dds.test";
            switch (args[0])
            {
                case "print":
                    if (teardownPolls > 0 && --teardownPolls == 0)
                        loaded.Remove(target);
                    return loaded.Contains(target)
                        ? new CommandResult(0, "state = running", string.Empty)
                        : new CommandResult(113, string.Empty, "Could not find service");
                case "bootstrap":
                    return loaded.Add(target)
                        ? new CommandResult(0, string.Empty, string.Empty)
                        : new CommandResult(5, string.Empty, "Bootstrap failed: 5: Input/output error");
                case "bootout":
                    if (!loaded.Contains(target))
                        return new CommandResult(3, string.Empty, "Boot-out failed: 3: No such process");
                    teardownPolls = 3;
                    return new CommandResult(0, string.Empty, string.Empty);
                default:
                    return new CommandResult(1, string.Empty, "unexpected command");
            }
        });
        var ops = new HostLaunchdOperations(runner, Options.Create(new AgentConfig
        {
            StateDir = Path.Combine(_tmpDir, "state"),
            LaunchDaemonPlistDir = _tmpDir,
        }))
        {
            Pause = _ => { },
        };
        return (new LaunchdEnforcer(ops, NullLogger<LaunchdEnforcer>.Instance), loaded, runner, plist);
    }

    private static async Task<EnforcementOutcome> Launchd(LaunchdEnforcer enforcer, string action)
        => await enforcer.ApplyAsync(
            AgentHarness.Parse($$"""[{"label":"com.dds.test","action":"{{action}}"}]"""),
            EnforcementMode.Enforce);

    [Fact]
    public async Task Launchd_Load_of_a_loaded_job_reloads_only_when_the_plist_changed()
    {
        var (enforcer, loaded, runner, plist) = MakeLaunchd();

        Assert.Equal(EnforcementStatus.Ok, (await Launchd(enforcer, "Load")).Status);
        var again = await Launchd(enforcer, "Load");
        Assert.Equal(["[NO-OP] Load com.dds.test (already loaded)"], again.Changes);
        Assert.DoesNotContain(runner.Invocations, x => x.Arguments[0] == "bootout");

        File.WriteAllText(plist, "v2");
        var changed = await Launchd(enforcer, "Load");
        Assert.Equal(EnforcementStatus.Ok, changed.Status);
        Assert.Contains("reloaded", Assert.Single(changed.Changes!));
        Assert.Equal(2, runner.Invocations.Count(x => x.Arguments[0] == "bootstrap"));
        Assert.NotEmpty(loaded);
        Assert.StartsWith("[NO-OP]", Assert.Single((await Launchd(enforcer, "Load")).Changes!));
    }

    [Fact]
    public async Task Launchd_Unload_of_a_job_that_is_not_loaded_is_no_error()
    {
        var (enforcer, loaded, _, _) = MakeLaunchd();

        var outcome = await Launchd(enforcer, "Unload");
        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Equal(["[NO-OP] Unload com.dds.test (not loaded)"], outcome.Changes);

        await Launchd(enforcer, "Load");
        Assert.Equal(EnforcementStatus.Ok, (await Launchd(enforcer, "Unload")).Status);
        Assert.Empty(loaded);
    }

    [Theory]
    [InlineData("launchd-state.json")]
    [InlineData("launchd-state.loaded.json")]
    public async Task A_damaged_launchd_state_file_does_not_stop_launchd_policies(string file)
    {
        var (enforcer, loaded, _, _) = MakeLaunchd();
        var stateDir = Path.Combine(_tmpDir, "state");
        Directory.CreateDirectory(stateDir);
        File.WriteAllText(Path.Combine(stateDir, file), """{"com.dds.te""");

        Assert.Equal(EnforcementStatus.Ok, (await Launchd(enforcer, "Load")).Status);
        Assert.NotEmpty(loaded);
        Assert.StartsWith("[NO-OP]", Assert.Single((await Launchd(enforcer, "Load")).Changes!));
        Assert.DoesNotContain(Directory.GetFiles(stateDir), f => f.EndsWith(".tmp"));
    }

    // --- sysadminctl: prints its errors and exits 0 ---

    /// <summary>A small directory with one optional failing command.</summary>
    private sealed class FakeDirectory
    {
        public Dictionary<string, Dictionary<string, string>> Users { get; } = [];
        public bool PasswordWorks { get; set; } = true;
        public bool DeleteWorks { get; set; } = true;
        public Func<string, IReadOnlyList<string>, CommandResult?>? Override { get; set; }
        public string? Password { get; private set; }
        public RecordingCommandRunner Runner { get; }

        public FakeDirectory() => Runner = new RecordingCommandRunner(Run);

        private static CommandResult Ok(string text = "") => new(0, text, string.Empty);

        private CommandResult Run(string file, IReadOnlyList<string> args, string? stdin)
        {
            if (Override?.Invoke(file, args) is { } result)
                return result;

            switch (Path.GetFileName(file))
            {
                case "dscl" when args[0] == "/Search":
                    return Ok("CSPSearchPath: /Local/Default\n");
                case "dscl" when args[1] == "-list":
                    return Ok("root 0\nowner 501\n");
                case "dscl" when args[1] == "-read":
                {
                    if (!Users.TryGetValue(args[2], out var user))
                        return new(56, string.Empty, "<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)\n");
                    if (args.Count < 4)
                        return Ok("RecordName: x\n");
                    if (!user.TryGetValue(args[3], out var value))
                        return Ok($"No such key: {args[3]}\n");
                    return Ok(value.Contains(' ') ? $"{args[3]}:\n {value}\n" : $"{args[3]}: {value}\n");
                }
                case "dscl" when args[1] == "-create":
                    if (!Users.TryGetValue(args[2], out var target))
                        Users[args[2]] = target = [];
                    if (args.Count > 3)
                        target[args[3]] = args[4];
                    return Ok();
                case "dscl" when args[1] == "-delete":
                    Users.Remove(args[2]);
                    return Ok();
                case "sysadminctl" when args[0] == "-resetPasswordFor":
                    Password = stdin;
                    if (!PasswordWorks)
                        return new(0, string.Empty,
                            "2026-12-30 17:11:00.123 sysadminctl[12:34] Failed. Your password is too short.\n");
                    Users[$"/Users/{args[1]}"]["AuthenticationAuthority"] = ";ShadowHash;";
                    return Ok();
                case "sysadminctl" when args[0] == "-deleteUser":
                    if (!DeleteWorks)
                        return new(0, string.Empty,
                            "2026-12-30 17:11:00.123 sysadminctl[12:34] User alice can not be deleted.\n");
                    Users.Remove($"/Users/{args[1]}");
                    return Ok();
                default:
                    return Ok();
            }
        }
    }

    [Fact]
    public void CreateUser_makes_a_complete_account()
    {
        var directory = new FakeDirectory();
        var ops = new HostMacAccountOperations(directory.Runner);

        ops.CreateUser("alice", "Alice Example", "/bin/bash", admin: true, hidden: false);

        Assert.True(ops.UserExists("alice"));
        Assert.Equal("Alice Example", ops.GetFullName("alice"));
        Assert.Equal("/bin/bash", ops.GetShell("alice"));
        Assert.Contains(directory.Runner.Invocations, x => x.FileName.EndsWith("dseditgroup"));
    }

    [Fact]
    public void CreateUser_fails_and_leaves_no_half_made_account_when_the_password_is_refused()
    {
        var directory = new FakeDirectory { PasswordWorks = false };
        var ops = new HostMacAccountOperations(directory.Runner);

        var ex = Assert.Throws<CommandExecutionException>(
            () => ops.CreateUser("alice", null, null, admin: false, hidden: false));

        Assert.Equal(
            "Could not create alice: macOS did not set a password and reported "
            + "\"Failed. Your password is too short.\". The agent will try again on the next poll.", ex.Message);
        Assert.DoesNotContain(directory.Password!, ex.Message);
        Assert.Empty(directory.Users);
    }

    [Fact]
    public void CreateUser_rolls_back_when_a_later_step_fails()
    {
        var directory = new FakeDirectory
        {
            Override = (file, _) => file.EndsWith("dseditgroup")
                ? new CommandResult(1, string.Empty, "no")
                : null,
        };
        var ops = new HostMacAccountOperations(directory.Runner);

        Assert.Throws<CommandExecutionException>(
            () => ops.CreateUser("alice", null, null, admin: true, hidden: false));

        Assert.Empty(directory.Users);
    }

    [Fact]
    public async Task An_unreadable_directory_never_leads_to_creating_or_deleting_an_account()
    {
        var directory = new FakeDirectory
        {
            Override = (file, args) => file.EndsWith("dscl") && args[1] == "-read" && args[2] == "/Users/alice"
                ? new CommandResult(1, string.Empty, "Operation failed with error: eServerError")
                : null,
        };
        directory.Users["/Users/alice"] = [];
        var enforcer = new MacAccountEnforcer(
            new HostMacAccountOperations(directory.Runner), NullLogger<MacAccountEnforcer>.Instance);

        var outcome = await enforcer.ApplyAsync(
            AgentHarness.Parse("""[{"username":"alice","action":"Create"}]"""), EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.DoesNotContain(directory.Runner.Invocations, x => x.Arguments.Contains("-create"));
        Assert.DoesNotContain(directory.Runner.Invocations, x => x.Arguments.Contains("-delete"));
    }

    [Fact]
    public void DeleteUser_fails_when_the_account_is_still_there()
    {
        var directory = new FakeDirectory { DeleteWorks = false };
        directory.Users["/Users/alice"] = [];
        var ops = new HostMacAccountOperations(directory.Runner);

        var ex = Assert.Throws<CommandExecutionException>(() => ops.DeleteUser("alice"));

        Assert.Equal(
            "Could not delete alice: macOS reported \"User alice can not be deleted.\". "
            + "The agent will try again on the next poll.", ex.Message);

        directory.DeleteWorks = true;
        ops.DeleteUser("alice");
        Assert.False(ops.UserExists("alice"));
    }

    [Theory]
    [InlineData("Policy allows user <alice> to authenticate", true)]
    [InlineData("User <alice> is not allowed to authenticate: account is disabled", false)]
    public void IsEnabled_understands_what_pwpolicy_prints(string output, bool enabled)
    {
        var ops = new HostMacAccountOperations(
            new RecordingCommandRunner((_, _, _) => new CommandResult(0, output, string.Empty)));

        Assert.Equal(enabled, ops.IsEnabled("alice"));
    }

    [Theory]
    [InlineData("pwpolicy", """{"username":"alice","action":"Disable"}""")]
    [InlineData("id", """{"username":"alice","action":"Modify","admin":false}""")]
    public async Task An_account_whose_state_cannot_be_read_is_a_failure(string tool, string directive)
    {
        // "Cannot tell" must not be reported as "already disabled" or
        // "is no administrator".
        var directory = new FakeDirectory
        {
            Override = (file, _) => file.EndsWith("/" + tool)
                ? new CommandResult(1, string.Empty, "Error: connection failed")
                : null,
        };
        directory.Users["/Users/alice"] = [];
        var enforcer = new MacAccountEnforcer(
            new HostMacAccountOperations(directory.Runner), NullLogger<MacAccountEnforcer>.Instance);

        var outcome = await enforcer.ApplyAsync(
            AgentHarness.Parse($"[{directive}]"), EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.Contains("connection failed", outcome.Error);
    }

    [Fact]
    public void Script_that_leaves_a_program_running_does_not_block_the_agent()
    {
        // The program keeps the output of the script open.
        var runner = new ProcessCommandRunner(NullLogger<ProcessCommandRunner>.Instance);
        var time = System.Diagnostics.Stopwatch.StartNew();

        var result = runner.Run("/bin/sh", ["-c", "sleep 40 & echo started"]);

        Assert.True(time.Elapsed < TimeSpan.FromSeconds(30), $"took {time.Elapsed}");
        Assert.Equal(0, result.ExitCode);
        Assert.Equal("started\n", result.StandardOutput);
    }

    // --- software ---

    private const string PkgBytes = "pkg-bytes";

    private static string Sha(string text)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();

    /// <summary>pkgutil, installer and zsh of a Mac on which the package is not installed yet.</summary>
    private sealed class FakePackages
    {
        public bool Installed { get; set; }
        public string? InstalledBytes { get; private set; }
        public int ScriptExitCode { get; set; }
        public Action? OnSignatureCheck { get; set; }
        public RecordingCommandRunner Runner { get; }

        public FakePackages() => Runner = new RecordingCommandRunner((file, args, _) =>
        {
            switch (file, args[0])
            {
                case ("/usr/sbin/pkgutil", "--pkg-info"):
                    return Installed
                        ? new CommandResult(0, "package-id: com.example.editor\nversion: 1.0\n", string.Empty)
                        : new CommandResult(1, string.Empty, "No receipt");
                case ("/usr/sbin/pkgutil", "--check-signature"):
                    OnSignatureCheck?.Invoke();
                    return new CommandResult(0, "signed", string.Empty);
                case ("/usr/sbin/installer", "-pkg"):
                    Installed = true;
                    InstalledBytes = File.ReadAllText(args[1]);
                    return new CommandResult(0, string.Empty, string.Empty);
                case ("/bin/zsh", _):
                    return new CommandResult(ScriptExitCode, string.Empty, string.Empty);
                default:
                    return new CommandResult(1, string.Empty, "unexpected command");
            }
        });
    }

    private string PackageDir => Path.Combine(_tmpDir, "packages");

    private SoftwareInstaller MakeInstaller(FakePackages packages, HttpMessageHandler? server = null) => new(
        NullLogger<SoftwareInstaller>.Instance,
        packages.Runner,
        Options.Create(new AgentConfig
        {
            PackageCacheDir = PackageDir,
            PackageInstallTarget = "/",
            RequirePackageSignature = true,
            AllowInlinePackageScripts = true,
        }),
        new StaticHttpClientFactory(new HttpClient(server ?? new HttpClientHandler())))
    {
        DownloadIdleTimeout = TimeSpan.FromMilliseconds(200),
    };

    private static System.Text.Json.JsonElement Package(string source, string extra = "") => AgentHarness.Parse($$"""
        {"package_id":"com.example.editor","version":"1.0","source":"{{source}}",
         "sha256":"sha256:{{Sha(PkgBytes)}}","action":"Install"{{extra}}}
        """);

    [Fact]
    public async Task Local_package_is_installed_as_it_was_checked()
    {
        // Somebody who may write to the source file replaces it between the
        // check and the installation, which runs as root.
        var source = Path.Combine(_tmpDir, "editor.pkg");
        await File.WriteAllTextAsync(source, PkgBytes);
        var packages = new FakePackages { OnSignatureCheck = () => File.WriteAllText(source, "something else") };

        var outcome = await MakeInstaller(packages).ApplyAsync(Package(source), EnforcementMode.Enforce);

        Assert.True(outcome.Status == EnforcementStatus.Ok, outcome.Error);
        Assert.Equal(PkgBytes, packages.InstalledBytes);
        var checkedPath = packages.Runner.Invocations.Single(x => x.Arguments[0] == "--check-signature").Arguments[1];
        Assert.Contains(packages.Runner.Invocations, x => x.Arguments.SequenceEqual(["-pkg", checkedPath, "-target", "/"]));
        Assert.True(File.Exists(source));
        Assert.Empty(Directory.GetFiles(PackageDir)); // the copy is gone again
    }

    [Fact]
    public async Task Download_that_stops_halfway_does_not_block_the_agent()
    {
        var apply = MakeInstaller(new FakePackages(), new StalledHandler()).ApplyAsync(
            Package("https://packages.example.com/editor.pkg?token=secret"), EnforcementMode.Enforce);

        Assert.Same(apply, await Task.WhenAny(apply, Task.Delay(TimeSpan.FromSeconds(20))));
        var outcome = await apply;
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.Equal(
            "Could not download com.example.editor: packages.example.com did not answer in time. "
            + "The agent tries again on the next poll.", outcome.Error);
        Assert.Empty(Directory.GetFiles(PackageDir));
    }

    [Fact]
    public async Task Failed_post_install_script_is_tried_again()
    {
        // The package itself is there after the first attempt, so "already
        // installed" would hide that its script never ran.
        var source = Path.Combine(_tmpDir, "editor.pkg");
        await File.WriteAllTextAsync(source, PkgBytes);
        var package = Package(source, ",\"post_install_script\":\"set-up-editor\"");
        var packages = new FakePackages { ScriptExitCode = 1 };
        var installer = MakeInstaller(packages);
        int Scripts() => packages.Runner.Invocations.Count(x => x.FileName == "/bin/zsh");

        Assert.Equal(EnforcementStatus.Failed, (await installer.ApplyAsync(package, EnforcementMode.Enforce)).Status);
        Assert.Equal(EnforcementStatus.Failed, (await installer.ApplyAsync(package, EnforcementMode.Enforce)).Status);

        packages.ScriptExitCode = 0;
        var outcome = await installer.ApplyAsync(package, EnforcementMode.Enforce);
        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Equal(["Install com.example.editor v1.0"], outcome.Changes);
        Assert.Equal(3, Scripts());
        Assert.Single(packages.Runner.Invocations, x => x.FileName == "/usr/sbin/installer");

        await installer.ApplyAsync(package, EnforcementMode.Enforce);
        Assert.Equal(3, Scripts());
    }
}
