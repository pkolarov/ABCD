// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.MacOS.Config;
using DDS.PolicyAgent.MacOS.Enforcers;
using DDS.PolicyAgent.MacOS.Runtime;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.MacOS.Tests;

// Joined to the same non-parallel collection as BackendOperationTests:
// the A-6 tests below mutate `DDS_POLICYAGENT_ASSUME_ROOT` and would
// otherwise race with that class's ctor/Dispose.
[Collection("PolicyAgentEnvSerial")]
public class EnforcerTests
{
    [Fact]
    public async Task PreferenceEnforcer_enforce_mode_writes_and_noops_when_unchanged()
    {
        var ops = new InMemoryMacPreferenceOperations();
        var enforcer = new PreferenceEnforcer(ops, NullLogger<PreferenceEnforcer>.Instance);
        var directive = JsonDocument.Parse("""
        [
          {"domain":"com.apple.screensaver","key":"idleTime","value":600,"scope":"System","action":"Set"}
        ]
        """).RootElement;

        var first = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);
        var second = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, first.Status);
        Assert.Equal("600", ops.GetValueJson("com.apple.screensaver", "idleTime", PreferenceScope.System));
        Assert.Equal(EnforcementStatus.Ok, second.Status);
        Assert.Contains("[NO-OP]", second.Changes![0]);
    }

    [Fact]
    public async Task MacAccountEnforcer_creates_and_modifies_local_user()
    {
        var ops = new InMemoryMacAccountOperations();
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var create = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Create","full_name":"Alice Example","shell":"/bin/zsh","admin":true}
        ]
        """).RootElement;
        var modify = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Modify","hidden":true}
        ]
        """).RootElement;

        var createOutcome = await enforcer.ApplyAsync(create, EnforcementMode.Enforce);
        var modifyOutcome = await enforcer.ApplyAsync(modify, EnforcementMode.Enforce);
        var account = ops.Peek("alice");

        Assert.Equal(EnforcementStatus.Ok, createOutcome.Status);
        Assert.Equal(EnforcementStatus.Ok, modifyOutcome.Status);
        Assert.NotNull(account);
        Assert.True(account!.Admin);
        Assert.True(account.Hidden);
        Assert.Equal("/bin/zsh", account.Shell);
    }

    [Fact]
    public async Task MacAccountEnforcer_refuses_on_directory_bound_host()
    {
        var ops = new InMemoryMacAccountOperations
        {
            SimulateDirectoryBinding = DirectoryBindingState.Bound,
        };
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);
        var directive = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Create"}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Skipped, outcome.Status);
        Assert.Contains("out of scope", outcome.Error);
        Assert.False(ops.UserExists("alice"));
    }

    [Fact]
    public async Task MacAccountEnforcer_refuses_fail_closed_when_binding_state_unknown()
    {
        // S2.2 contract (2c53707 port): a failed probe must refuse with
        // its own "could not be determined" reason — never proceed as
        // if NotBound (the old bool defect), never claim the host is
        // directory-bound when the truth is the probe failed.
        var ops = new InMemoryMacAccountOperations
        {
            SimulateDirectoryBinding = DirectoryBindingState.Unknown,
        };
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);
        var directive = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Create"}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Skipped, outcome.Status);
        Assert.Contains("could not be determined", outcome.Error);
        Assert.Contains("fail-closed", outcome.Error);
        Assert.DoesNotContain("out of scope", outcome.Error);
        Assert.False(ops.UserExists("alice"));
    }

    public static readonly TheoryData<bool, int, string, int, string, DirectoryBindingState>
        DirectoryBindingProbeTruthTable = new()
    {
        // (adOk, adExit, adStdout, dsclExit, dsclStdout, expected)
        // dsconfigad reports an AD bind -> Bound, dscl never consulted.
        { true, 0, "Active Directory Forest = example.com", 0, "", DirectoryBindingState.Bound },
        // Clean never-bound host: dsconfigad exits 0 with empty output
        // (a "no AD signal" answer, NOT a failure), dscl shows only
        // local nodes.
        { true, 0, "", 0, "CSPSearchPath: /Local/Default /BSD/local", DirectoryBindingState.NotBound },
        // dscl search path carries an external node -> Bound.
        { true, 0, "", 0, "CSPSearchPath: /Local/Default /LDAPv3/ldap.example.com", DirectoryBindingState.Bound },
        // dsconfigad ERRORS but dscl answers conclusively -> its answer wins.
        { false, 1, "", 0, "CSPSearchPath: /Local/Default", DirectoryBindingState.NotBound },
        { false, 1, "", 0, "CSPSearchPath: /Local/Default /Active Directory/EXAMPLE", DirectoryBindingState.Bound },
        // The defect 2c53707 fixed: authoritative probe FAILS -> Unknown,
        // not NotBound (old bool version returned false here, silently
        // defeating the fail-closed gate).
        { true, 0, "", 1, "", DirectoryBindingState.Unknown },
        { false, 1, "", 1, "", DirectoryBindingState.Unknown },
    };

    [Theory]
    [MemberData(nameof(DirectoryBindingProbeTruthTable))]
    public void HostMacAccountOperations_binding_probe_truth_table(
        bool adOk, int adExit, string adStdout, int dsclExit, string dsclStdout,
        DirectoryBindingState expected)
    {
        _ = adOk; // readability alias for the table; exit code is authoritative
        var runner = new RecordingCommandRunner((file, args, _) => file switch
        {
            "/usr/sbin/dsconfigad" => new CommandResult(adExit, adStdout, adExit == 0 ? "" : "error"),
            "/usr/bin/dscl" => new CommandResult(dsclExit, dsclStdout, dsclExit == 0 ? "" : "error"),
            _ => throw new InvalidOperationException($"unexpected command {file} {string.Join(' ', args)}"),
        });
        var ops = new HostMacAccountOperations(runner);

        Assert.Equal(expected, ops.GetDirectoryBindingState());
    }

    [Fact]
    public async Task LaunchdEnforcer_configures_and_loads_job()
    {
        var ops = new InMemoryLaunchdOperations();
        var enforcer = new LaunchdEnforcer(ops, NullLogger<LaunchdEnforcer>.Instance);
        var directive = JsonDocument.Parse("""
        [
          {"label":"com.dds.policyagent","plist_path":"/Library/LaunchDaemons/com.dds.policyagent.plist","enabled":true,"action":"Configure"},
          {"label":"com.dds.policyagent","action":"Load"}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);
        var job = ops.Peek("com.dds.policyagent");

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.NotNull(job);
        Assert.True(job!.Loaded);
        Assert.True(job.Enabled);
    }

    [Fact]
    public async Task ProfileEnforcer_installs_and_noops_for_same_payload()
    {
        var ops = new InMemoryProfileOperations();
        var enforcer = new ProfileEnforcer(ops, NullLogger<ProfileEnforcer>.Instance);
        var directive = JsonDocument.Parse("""
        [
          {
            "identifier":"com.dds.test",
            "display_name":"DDS Test Profile",
            "payload_sha256":"sha256:185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969",
            "mobileconfig_b64":"SGVsbG8=",
            "action":"Install"
          }
        ]
        """).RootElement;

        var first = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);
        var second = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, first.Status);
        Assert.Equal(EnforcementStatus.Ok, second.Status);
        Assert.Contains("[NO-OP]", second.Changes![0]);
    }

    private const string HelloSha = "185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969";

    private static JsonElement ProfileInstall(string payloadSha256)
        => JsonSerializer.SerializeToElement(new[]
        {
            new
            {
                identifier = "com.dds.test",
                display_name = "DDS Test Profile",
                payload_sha256 = payloadSha256,
                mobileconfig_b64 = "SGVsbG8=", // "Hello"
                action = "Install",
            },
        });

    [Theory]
    [InlineData(HelloSha)]
    [InlineData("sha256:" + HelloSha)]
    [InlineData("SHA256:185F8DB32271FE25F561A6FC938B2E264306EC304EDA518007D1764826381969")]
    public async Task ProfileEnforcer_accepts_matching_payload_hash(string declared)
    {
        var ops = new InMemoryProfileOperations();
        var enforcer = new ProfileEnforcer(ops, NullLogger<ProfileEnforcer>.Instance);

        var outcome = await enforcer.ApplyAsync(ProfileInstall(declared), EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.True(ops.IsInstalled("com.dds.test", declared));
    }

    [Theory]
    [InlineData("sha256:0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData("sha256:test")]
    [InlineData("")]
    public async Task ProfileEnforcer_refuses_payload_that_does_not_match_its_hash(string declared)
    {
        var ops = new InMemoryProfileOperations();
        var enforcer = new ProfileEnforcer(ops, NullLogger<ProfileEnforcer>.Instance);

        var outcome = await enforcer.ApplyAsync(ProfileInstall(declared), EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.Contains("hash mismatch", outcome.Error);
        Assert.False(ops.IsInstalled("com.dds.test", declared));
    }

    [Fact]
    public async Task ProfileEnforcer_refuses_mismatch_even_when_declared_hash_is_installed()
    {
        // The document declares the hash of the profile that is already
        // installed but carries different bytes. It must not pass as a no-op.
        const string installedSha = "sha256:4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a";
        var ops = new InMemoryProfileOperations();
        ops.Install("com.dds.test", "DDS Test Profile", installedSha, [0x01]);
        var enforcer = new ProfileEnforcer(ops, NullLogger<ProfileEnforcer>.Instance);

        var outcome = await enforcer.ApplyAsync(ProfileInstall(installedSha), EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.Contains("hash mismatch", outcome.Error);
        // The good profile stays in place.
        Assert.True(ops.IsInstalled("com.dds.test", installedSha));
    }

    [Fact]
    public async Task SoftwareInstaller_audit_mode_reports_intent()
    {
        var enforcer = new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance,
            new RecordingCommandRunner((_, _, _) => new CommandResult(0, string.Empty, string.Empty)),
            Options.Create(new AgentConfig()),
            new StaticHttpClientFactory(new HttpClient()));
        var directive = JsonDocument.Parse("""
        {"package_id":"com.example.editor","version":"1.0","action":"Install","source":"/tmp/editor.pkg","sha256":"sha256:deadbeef"}
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Audit);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.NotNull(outcome.Changes);
        Assert.Single(outcome.Changes);
        Assert.Contains("[AUDIT]", outcome.Changes[0]);
    }

    // --- A-6: bounded software downloads -------------------------------------

    /// <summary>
    /// Helper: build a `SoftwareInstaller` whose HTTP client serves a
    /// synthetic body of <paramref name="bodyLen"/> bytes (Content-Length
    /// optional). Sets <c>MaxPackageBytes</c> to <paramref name="cap"/>.
    /// `pkgutil --pkg-info` is stubbed to return non-zero so the
    /// "already installed" short-circuit doesn't fire.
    /// </summary>
    private static (SoftwareInstaller installer, JsonElement directive) MakeA6Installer(
        long bodyLen, bool emitContentLength, long cap, string packageId, string version)
    {
        var http = new HttpClient(new FakeBytesHandler(bodyLen, emitContentLength));
        var cfg = new AgentConfig
        {
            RequirePackageSignature = false,
            MaxPackageBytes = cap,
            PackageCacheDir = Path.Combine(Path.GetTempPath(),
                $"dds-a6-{Guid.NewGuid():N}"),
        };
        var runner = new RecordingCommandRunner(
            (file, _, _) => file == "/usr/sbin/pkgutil"
                ? new CommandResult(1, string.Empty, string.Empty)
                : new CommandResult(0, string.Empty, string.Empty));
        var installer = new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance,
            runner,
            Options.Create(cfg),
            new StaticHttpClientFactory(http));
        var directive = JsonDocument.Parse($$"""
        {
            "package_id": "{{packageId}}",
            "version": "{{version}}",
            "action": "Install",
            "source": "https://example.invalid/pkg.pkg",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
        }
        """).RootElement;
        return (installer, directive);
    }

    /// <summary>
    /// Save/restore wrapper around `DDS_POLICYAGENT_ASSUME_ROOT` so
    /// that A-6 tests don't trample on parallel test classes (e.g.
    /// `BackendOperationTests`) that also depend on this env var.
    /// </summary>
    private readonly struct AssumeRootScope : IDisposable
    {
        private readonly string? _prev;
        public AssumeRootScope(string? prev) { _prev = prev; }
        public static AssumeRootScope Enter()
        {
            var prev = Environment.GetEnvironmentVariable("DDS_POLICYAGENT_ASSUME_ROOT");
            Environment.SetEnvironmentVariable("DDS_POLICYAGENT_ASSUME_ROOT", "1");
            return new AssumeRootScope(prev);
        }
        public void Dispose()
            => Environment.SetEnvironmentVariable("DDS_POLICYAGENT_ASSUME_ROOT", _prev);
    }

    /// <summary>
    /// A-6: when `Content-Length` declares a body larger than the cap,
    /// the download is refused before any bytes are written.
    /// </summary>
    [Fact]
    public async Task SoftwareInstaller_a6_refuses_download_when_content_length_exceeds_cap()
    {
        using var _ = AssumeRootScope.Enter();
        var (installer, directive) = MakeA6Installer(
            bodyLen: 4 * 1024,
            emitContentLength: true,
            cap: 1024,
            packageId: "com.example.a6.declared",
            version: "1.0");
        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("Content-Length", outcome.Error);
        Assert.Contains("exceeds cap", outcome.Error);
    }

    /// <summary>
    /// A-6: when no `Content-Length` is sent and the body actually
    /// exceeds the cap, the streaming loop aborts mid-flight and the
    /// partial file is deleted.
    /// </summary>
    [Fact]
    public async Task SoftwareInstaller_a6_refuses_download_when_stream_exceeds_cap()
    {
        using var _ = AssumeRootScope.Enter();
        var (installer, directive) = MakeA6Installer(
            bodyLen: 4 * 1024,
            emitContentLength: false,
            cap: 1024,
            packageId: "com.example.a6.streamed",
            version: "1.0");
        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("exceeded cap", outcome.Error);
    }

    /// <summary>
    /// A-6: when the body fits under the cap, the download succeeds.
    /// (The hash check then fails because we feed 0xAA bytes against
    /// the all-zero placeholder sha — which is the expected next
    /// failure mode and confirms the download path completed.)
    /// </summary>
    [Fact]
    public async Task SoftwareInstaller_a6_under_cap_proceeds_to_hash_check()
    {
        using var _ = AssumeRootScope.Enter();
        var (installer, directive) = MakeA6Installer(
            bodyLen: 256,
            emitContentLength: true,
            cap: 4096,
            packageId: "com.example.a6.under",
            version: "1.0");
        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);
        // Download completes; hash mismatch is the next gate.
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("hash mismatch", outcome.Error);
    }

    // --- Reconciliation: ExtractManagedKey ---

    [Fact]
    public void PreferenceEnforcer_ExtractManagedKey_returns_key_for_Set()
    {
        var item = JsonDocument.Parse("""
        {"domain":"com.apple.screensaver","key":"idleTime","value":600,"scope":"System","action":"Set"}
        """).RootElement;
        Assert.Equal("System:com.apple.screensaver:idleTime", PreferenceEnforcer.ExtractManagedKey(item));
    }

    [Fact]
    public void PreferenceEnforcer_ExtractManagedKey_returns_null_for_Delete()
    {
        var item = JsonDocument.Parse("""
        {"domain":"com.apple.screensaver","key":"idleTime","action":"Delete"}
        """).RootElement;
        Assert.Null(PreferenceEnforcer.ExtractManagedKey(item));
    }

    [Fact]
    public void LaunchdEnforcer_ExtractManagedKey_returns_label_for_Configure()
    {
        var item = JsonDocument.Parse("""
        {"label":"com.dds.agent","plist_path":"/Library/LaunchDaemons/com.dds.agent.plist","action":"Configure"}
        """).RootElement;
        Assert.Equal("com.dds.agent", LaunchdEnforcer.ExtractManagedKey(item));
    }

    [Fact]
    public void LaunchdEnforcer_ExtractManagedKey_returns_null_for_Load()
    {
        var item = JsonDocument.Parse("""
        {"label":"com.dds.agent","action":"Load"}
        """).RootElement;
        Assert.Null(LaunchdEnforcer.ExtractManagedKey(item));
    }

    [Fact]
    public void MacAccountEnforcer_ExtractManagedKey_returns_username_for_Create()
    {
        var item = JsonDocument.Parse("""
        {"username":"alice","action":"Create","full_name":"Alice"}
        """).RootElement;
        Assert.Equal("alice", MacAccountEnforcer.ExtractManagedKey(item));
    }

    [Fact]
    public void MacAccountEnforcer_ExtractManagedKey_returns_null_for_Delete()
    {
        var item = JsonDocument.Parse("""
        {"username":"alice","action":"Delete"}
        """).RootElement;
        Assert.Null(MacAccountEnforcer.ExtractManagedKey(item));
    }

    [Fact]
    public void MacAccountEnforcer_ExtractManagedGroups_returns_username_colon_group_pairs()
    {
        var item = JsonDocument.Parse("""
        {"username":"alice","action":"Create","groups":["staff","wheel"]}
        """).RootElement;
        var groups = MacAccountEnforcer.ExtractManagedGroups(item).ToList();
        Assert.Equal(2, groups.Count);
        Assert.Contains("alice:staff", groups);
        Assert.Contains("alice:wheel", groups);
    }

    [Fact]
    public void ProfileEnforcer_ExtractManagedKey_returns_identifier_for_Install()
    {
        var item = JsonDocument.Parse("""
        {"identifier":"com.dds.wifi","action":"Install","display_name":"WiFi","payload_sha256":"sha256:aaa","mobileconfig_b64":"SGVsbG8="}
        """).RootElement;
        Assert.Equal("com.dds.wifi", ProfileEnforcer.ExtractManagedKey(item));
    }

    [Fact]
    public void ProfileEnforcer_ExtractManagedKey_returns_null_for_Remove()
    {
        var item = JsonDocument.Parse("""
        {"identifier":"com.dds.wifi","action":"Remove"}
        """).RootElement;
        Assert.Null(ProfileEnforcer.ExtractManagedKey(item));
    }

    [Fact]
    public void SoftwareInstaller_ExtractManagedKey_returns_package_id_for_Install()
    {
        var directive = JsonDocument.Parse("""
        {"package_id":"com.example.app","version":"1.0","action":"Install","source":"/tmp/app.pkg","sha256":"sha256:aaa"}
        """).RootElement;
        Assert.Equal("com.example.app", SoftwareInstaller.ExtractManagedKey(directive));
    }

    [Fact]
    public void SoftwareInstaller_ExtractManagedKey_returns_null_for_Uninstall()
    {
        var directive = JsonDocument.Parse("""
        {"package_id":"com.example.app","action":"Uninstall"}
        """).RootElement;
        Assert.Null(SoftwareInstaller.ExtractManagedKey(directive));
    }

    // --- Reconciliation: Reconcile* methods ---

    [Fact]
    public void PreferenceEnforcer_ReconcileStaleItems_enforce_mode_deletes_values()
    {
        var ops = new InMemoryMacPreferenceOperations();
        ops.SetValueJson("com.apple.screensaver", "idleTime", PreferenceScope.System, "600");
        var enforcer = new PreferenceEnforcer(ops, NullLogger<PreferenceEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleItems(
            new HashSet<string>(["System:com.apple.screensaver:idleTime"]),
            EnforcementMode.Enforce);

        Assert.Single(changes);
        Assert.Contains("Reconcile-Delete", changes[0]);
        Assert.Null(ops.GetValueJson("com.apple.screensaver", "idleTime", PreferenceScope.System));
    }

    [Fact]
    public void PreferenceEnforcer_ReconcileStaleItems_audit_mode_does_not_delete()
    {
        var ops = new InMemoryMacPreferenceOperations();
        ops.SetValueJson("com.apple.screensaver", "idleTime", PreferenceScope.System, "600");
        var enforcer = new PreferenceEnforcer(ops, NullLogger<PreferenceEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleItems(
            new HashSet<string>(["System:com.apple.screensaver:idleTime"]),
            EnforcementMode.Audit);

        Assert.Single(changes);
        Assert.Contains("[AUDIT]", changes[0]);
        Assert.Equal("600", ops.GetValueJson("com.apple.screensaver", "idleTime", PreferenceScope.System));
    }

    [Fact]
    public void LaunchdEnforcer_ReconcileStaleItems_enforce_mode_unloads_jobs()
    {
        var ops = new InMemoryLaunchdOperations();
        ops.Load("com.dds.old");
        var enforcer = new LaunchdEnforcer(ops, NullLogger<LaunchdEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleItems(
            new HashSet<string>(["com.dds.old"]),
            EnforcementMode.Enforce);

        Assert.Single(changes);
        Assert.Contains("Reconcile-Unload", changes[0]);
        Assert.False(ops.Peek("com.dds.old")!.Loaded);
    }

    [Fact]
    public void LaunchdEnforcer_ReconcileStaleItems_audit_mode_does_not_unload()
    {
        var ops = new InMemoryLaunchdOperations();
        ops.Load("com.dds.old");
        var enforcer = new LaunchdEnforcer(ops, NullLogger<LaunchdEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleItems(
            new HashSet<string>(["com.dds.old"]),
            EnforcementMode.Audit);

        Assert.Single(changes);
        Assert.Contains("[AUDIT]", changes[0]);
        Assert.True(ops.Peek("com.dds.old")!.Loaded);
    }

    [Fact]
    public void MacAccountEnforcer_ReconcileStaleAccounts_enforce_mode_disables_users()
    {
        var ops = new InMemoryMacAccountOperations();
        ops.CreateUser("alice", null, null, false, false);
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleAccounts(
            new HashSet<string>(["alice"], StringComparer.OrdinalIgnoreCase),
            EnforcementMode.Enforce);

        Assert.Single(changes);
        Assert.Contains("Reconcile-Disable", changes[0]);
        Assert.False(ops.IsEnabled("alice"));
    }

    [Fact]
    public void MacAccountEnforcer_ReconcileStaleAccounts_audit_mode_does_not_disable()
    {
        var ops = new InMemoryMacAccountOperations();
        ops.CreateUser("alice", null, null, false, false);
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleAccounts(
            new HashSet<string>(["alice"], StringComparer.OrdinalIgnoreCase),
            EnforcementMode.Audit);

        Assert.Single(changes);
        Assert.Contains("[AUDIT]", changes[0]);
        Assert.True(ops.IsEnabled("alice"));
    }

    [Fact]
    public void MacAccountEnforcer_ReconcileStaleGroups_enforce_mode_removes_memberships()
    {
        var ops = new InMemoryMacAccountOperations();
        ops.CreateUser("alice", null, null, false, false);
        ops.Peek("alice")!.Groups.Add("staff");
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleGroups(
            new HashSet<string>(["alice:staff"], StringComparer.OrdinalIgnoreCase),
            EnforcementMode.Enforce);

        Assert.Single(changes);
        Assert.Contains("Reconcile-RemoveGroup", changes[0]);
        Assert.False(ops.IsInGroup("alice", "staff"));
    }

    [Fact]
    public void MacAccountEnforcer_ReconcileStaleGroups_audit_mode_does_not_remove()
    {
        var ops = new InMemoryMacAccountOperations();
        ops.CreateUser("alice", null, null, false, false);
        ops.Peek("alice")!.Groups.Add("staff");
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleGroups(
            new HashSet<string>(["alice:staff"], StringComparer.OrdinalIgnoreCase),
            EnforcementMode.Audit);

        Assert.Single(changes);
        Assert.Contains("[AUDIT]", changes[0]);
        Assert.True(ops.IsInGroup("alice", "staff"));
    }

    [Fact]
    public void MacAccountEnforcer_ReconcileStaleGroups_skips_invalid_group_name()
    {
        var ops = new InMemoryMacAccountOperations();
        ops.CreateUser("alice", null, null, false, false);
        ops.Peek("alice")!.Groups.Add("-evil");
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleGroups(
            new HashSet<string>(["alice:-evil"], StringComparer.OrdinalIgnoreCase),
            EnforcementMode.Enforce);

        Assert.Empty(changes);
        Assert.True(ops.IsInGroup("alice", "-evil")); // NOT removed — invalid key was skipped
    }

    [Fact]
    public void MacAccountEnforcer_ReconcileStaleAccounts_skips_invalid_username()
    {
        // A stale account key with an invalid username must be skipped before
        // any dscl call — symmetric with the group-name validation added for
        // ReconcileStaleGroups in the 75th pass.
        var ops = new InMemoryMacAccountOperations();
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleAccounts(
            new HashSet<string>(["-evil"], StringComparer.OrdinalIgnoreCase),
            EnforcementMode.Enforce);

        Assert.Empty(changes);
    }

    [Fact]
    public void MacAccountEnforcer_ReconcileStaleGroups_skips_invalid_username_in_key()
    {
        // A stale group key whose username part is invalid must be skipped
        // before any dseditgroup call — symmetric with the group-name check
        // added in the 75th pass.
        var ops = new InMemoryMacAccountOperations();
        ops.CreateUser("alice", null, null, false, false);
        ops.Peek("alice")!.Groups.Add("staff");
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleGroups(
            new HashSet<string>(["-evil:staff"], StringComparer.OrdinalIgnoreCase),
            EnforcementMode.Enforce);

        Assert.Empty(changes);
        Assert.True(ops.IsInGroup("alice", "staff")); // untouched
    }

    // --- MacAccountEnforcer: username and shell validation ---

    [Theory]
    [InlineData("alice")]
    [InlineData("alice.smith")]
    [InlineData("alice_smith")]
    [InlineData("alice-smith")]
    [InlineData("alice123")]
    public void MacAccountEnforcer_IsValidUsername_accepts_valid_names(string name)
        => Assert.True(MacAccountEnforcer.IsValidUsername(name));

    [Theory]
    [InlineData("")]                     // empty
    [InlineData("alice smith")]          // space in middle
    [InlineData("alice!")]               // exclamation mark
    [InlineData("alice\tname")]          // tab (control character)
    [InlineData("-alice")]               // starts with dash
    [InlineData("alice\0null")]          // null byte
    public void MacAccountEnforcer_IsValidUsername_rejects_invalid_names(string name)
        => Assert.False(MacAccountEnforcer.IsValidUsername(name));

    [Theory]
    [InlineData("/bin/zsh")]
    [InlineData("/bin/bash")]
    [InlineData("/usr/local/bin/fish")]
    public void MacAccountEnforcer_IsSafeShellPath_accepts_valid_paths(string shell)
        => Assert.True(MacAccountEnforcer.IsSafeShellPath(shell));

    [Theory]
    [InlineData("bin/zsh")]             // not absolute
    [InlineData("/bin/zsh arg")]        // space — argument injection
    [InlineData("/bin/zsh;id")]         // semicolon injection
    [InlineData("/bin/$SHELL")]         // dollar sign
    [InlineData("")]                    // empty
    public void MacAccountEnforcer_IsSafeShellPath_rejects_unsafe_paths(string shell)
        => Assert.False(MacAccountEnforcer.IsSafeShellPath(shell));

    [Fact]
    public async Task MacAccountEnforcer_invalid_username_returns_skipped_tag()
    {
        var ops = new InMemoryMacAccountOperations();
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var directive = JsonDocument.Parse("""
        [
          {"username":"alice smith","action":"Create","shell":"/bin/zsh"}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Single(outcome.Changes!);
        Assert.Contains("[SKIPPED]", outcome.Changes![0]);
        Assert.False(ops.UserExists("alice smith"));
    }

    [Fact]
    public async Task MacAccountEnforcer_unsafe_shell_on_create_returns_skipped_tag()
    {
        var ops = new InMemoryMacAccountOperations();
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var directive = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Create","shell":"/bin/zsh --login"}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Single(outcome.Changes!);
        Assert.Contains("[SKIPPED]", outcome.Changes![0]);
        Assert.False(ops.UserExists("alice"));
    }

    [Fact]
    public async Task MacAccountEnforcer_unsafe_shell_on_modify_ignored_other_changes_applied()
    {
        var ops = new InMemoryMacAccountOperations();
        ops.CreateUser("alice", null, "/bin/bash", false, false);
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var directive = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Modify","shell":"/bin/zsh;id","admin":true}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Equal("/bin/bash", ops.GetShell("alice"));  // shell unchanged
        Assert.True(ops.IsAdmin("alice"));                  // admin change still applied
    }

    // --- MacAccountEnforcer: group name validation ---

    [Theory]
    [InlineData("staff")]
    [InlineData("wheel")]
    [InlineData("admin")]
    [InlineData("Remote Desktop Users")]  // spaces allowed within name
    [InlineData("dds-ops")]
    [InlineData("dds_team")]
    public void MacAccountEnforcer_IsValidGroupName_accepts_valid_names(string name)
        => Assert.True(MacAccountEnforcer.IsValidGroupName(name));

    [Theory]
    [InlineData("")]                  // empty
    [InlineData("-admin")]            // starts with dash (flag injection)
    [InlineData("group\tname")]       // tab (control character)
    [InlineData("group\nname")]       // newline
    [InlineData("group\0name")]       // null byte
    public void MacAccountEnforcer_IsValidGroupName_rejects_invalid_names(string name)
        => Assert.False(MacAccountEnforcer.IsValidGroupName(name));

    // --- MacAccountEnforcer: group enforcement ---

    [Fact]
    public async Task MacAccountEnforcer_Create_applies_groups_to_new_user()
    {
        var ops = new InMemoryMacAccountOperations();
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var directive = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Create","groups":["staff","wheel"]}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.True(ops.UserExists("alice"));
        Assert.True(ops.IsInGroup("alice", "staff"));
        Assert.True(ops.IsInGroup("alice", "wheel"));
    }

    [Fact]
    public async Task MacAccountEnforcer_Create_existing_user_applies_groups_via_Modify()
    {
        var ops = new InMemoryMacAccountOperations();
        ops.CreateUser("alice", null, null, false, false);
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var directive = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Create","groups":["staff"]}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.True(ops.IsInGroup("alice", "staff"));
    }

    [Fact]
    public async Task MacAccountEnforcer_Modify_applies_new_groups()
    {
        var ops = new InMemoryMacAccountOperations();
        ops.CreateUser("alice", null, null, false, false);
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var directive = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Modify","groups":["wheel"]}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.True(ops.IsInGroup("alice", "wheel"));
    }

    [Fact]
    public async Task MacAccountEnforcer_Create_skips_unsafe_group_applies_safe_group()
    {
        var ops = new InMemoryMacAccountOperations();
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var directive = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Create","groups":["-G root","staff"]}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.True(ops.UserExists("alice"));
        Assert.True(ops.IsInGroup("alice", "staff"));
        Assert.False(ops.IsInGroup("alice", "-G root"));
    }

    [Fact]
    public async Task MacAccountEnforcer_Create_group_already_member_is_noop()
    {
        var ops = new InMemoryMacAccountOperations();
        ops.CreateUser("alice", null, null, false, false);
        ops.AddToGroup("alice", "staff");
        var enforcer = new MacAccountEnforcer(ops, NullLogger<MacAccountEnforcer>.Instance);

        var directive = JsonDocument.Parse("""
        [
          {"username":"alice","action":"Create","groups":["staff"]}
        ]
        """).RootElement;

        var outcome = await enforcer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.True(ops.IsInGroup("alice", "staff"));
        // Changes should NOT mention group+= since it was already a member
        Assert.DoesNotContain(outcome.Changes!, c => c.Contains("group+=staff"));
    }

    [Fact]
    public void ProfileEnforcer_ReconcileStaleProfiles_enforce_mode_removes_profiles()
    {
        var ops = new InMemoryProfileOperations();
        ops.Install("com.dds.wifi", "WiFi", "sha256:aaa", [0x01]);
        var enforcer = new ProfileEnforcer(ops, NullLogger<ProfileEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleProfiles(
            new HashSet<string>(["com.dds.wifi"]),
            EnforcementMode.Enforce);

        Assert.Single(changes);
        Assert.Contains("Reconcile-Remove", changes[0]);
        Assert.False(ops.IsInstalled("com.dds.wifi", "sha256:aaa"));
    }

    [Fact]
    public void ProfileEnforcer_ReconcileStaleProfiles_audit_mode_does_not_remove()
    {
        var ops = new InMemoryProfileOperations();
        ops.Install("com.dds.wifi", "WiFi", "sha256:aaa", [0x01]);
        var enforcer = new ProfileEnforcer(ops, NullLogger<ProfileEnforcer>.Instance);

        var changes = enforcer.ReconcileStaleProfiles(
            new HashSet<string>(["com.dds.wifi"]),
            EnforcementMode.Audit);

        Assert.Single(changes);
        Assert.Contains("[AUDIT]", changes[0]);
        Assert.True(ops.IsInstalled("com.dds.wifi", "sha256:aaa"));
    }

    [Fact]
    public void SoftwareInstaller_ReconcileStalePackages_always_logs_manual_action()
    {
        var installer = new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance,
            new RecordingCommandRunner((_, _, _) => new CommandResult(0, string.Empty, string.Empty)),
            Options.Create(new AgentConfig()),
            new StaticHttpClientFactory(new HttpClient()));

        var changes = installer.ReconcileStalePackages(
            new HashSet<string>(["com.example.app"]),
            EnforcementMode.Enforce);

        Assert.Single(changes);
        Assert.Contains("[MANUAL]", changes[0]);
        Assert.Contains("com.example.app", changes[0]);
    }

    [Fact]
    public void SoftwareInstaller_ReconcileStalePackages_audit_mode_returns_audit_prefix()
    {
        var installer = new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance,
            new RecordingCommandRunner((_, _, _) => new CommandResult(0, string.Empty, string.Empty)),
            Options.Create(new AgentConfig()),
            new StaticHttpClientFactory(new HttpClient()));

        var changes = installer.ReconcileStalePackages(
            new HashSet<string>(["com.example.app"]),
            EnforcementMode.Audit);

        Assert.Single(changes);
        Assert.Contains("[AUDIT]", changes[0]);
        Assert.Contains("com.example.app", changes[0]);
    }

    // --- macOS Uninstall via uninstall_script -----------------------------------

    [Fact]
    public async Task SoftwareInstaller_Uninstall_with_script_executes_zsh_and_succeeds()
    {
        using var _ = AssumeRootScope.Enter();
        var invocations = new List<string>();
        var runner = new RecordingCommandRunner((file, args, _) =>
        {
            invocations.Add($"{file} {string.Join(' ', args)}");
            return new CommandResult(0, string.Empty, string.Empty);
        });
        var installer = new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance,
            runner,
            Options.Create(new AgentConfig { AllowInlinePackageScripts = true }),
            new StaticHttpClientFactory(new HttpClient()));

        var directive = JsonDocument.Parse("""
        {"package_id":"com.example.app","version":"1.0","action":"Uninstall",
         "uninstall_script":"rm -rf /Applications/Example.app"}
        """).RootElement;

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.NotNull(outcome.Changes);
        Assert.Single(outcome.Changes);
        Assert.Contains("Uninstall", outcome.Changes[0]);
        Assert.Contains("com.example.app", outcome.Changes[0]);
        // Must have invoked /bin/zsh with -lc and the script.
        Assert.Contains(invocations, s => s.Contains("/bin/zsh") && s.Contains("-lc"));
    }

    [Fact]
    public async Task SoftwareInstaller_Uninstall_without_script_throws_helpful_error()
    {
        var installer = new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance,
            new RecordingCommandRunner((_, _, _) => new CommandResult(0, string.Empty, string.Empty)),
            Options.Create(new AgentConfig { AllowInlinePackageScripts = true }),
            new StaticHttpClientFactory(new HttpClient()));

        var directive = JsonDocument.Parse("""
        {"package_id":"com.example.app","version":"1.0","action":"Uninstall"}
        """).RootElement;

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("uninstall_script", outcome.Error);
    }

    [Fact]
    public async Task SoftwareInstaller_Uninstall_with_script_but_scripts_disabled_throws()
    {
        var installer = new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance,
            new RecordingCommandRunner((_, _, _) => new CommandResult(0, string.Empty, string.Empty)),
            Options.Create(new AgentConfig { AllowInlinePackageScripts = false }),
            new StaticHttpClientFactory(new HttpClient()));

        var directive = JsonDocument.Parse("""
        {"package_id":"com.example.app","version":"1.0","action":"Uninstall",
         "uninstall_script":"rm -rf /Applications/Example.app"}
        """).RootElement;

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("AllowInlinePackageScripts", outcome.Error);
    }

    [Fact]
    public async Task SoftwareInstaller_Uninstall_audit_mode_reports_intent_without_running_script()
    {
        var runner = new RecordingCommandRunner((_, _, _) => new CommandResult(0, string.Empty, string.Empty));
        var installer = new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance,
            runner,
            Options.Create(new AgentConfig { AllowInlinePackageScripts = true }),
            new StaticHttpClientFactory(new HttpClient()));

        var directive = JsonDocument.Parse("""
        {"package_id":"com.example.app","version":"1.0","action":"Uninstall",
         "uninstall_script":"rm -rf /Applications/Example.app"}
        """).RootElement;

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Audit);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Contains("[AUDIT]", outcome.Changes![0]);
        // Must not have executed any shell command in audit mode.
        Assert.Empty(runner.Invocations);
    }

    // --- SC-5 Phase B.3: macOS Apple Developer Team ID gate ------------------
    //
    // The Rust-side schema (`dds-domain::PublisherIdentity`) and the
    // node-side fail-closed gate (`LocalService::list_applicable_software`)
    // already shipped — Phase B.3 is the agent half. The tests below pin
    // the four states that matter:
    //   1. parser: directive → spec
    //   2. parser: pkgutil stdout → Team ID
    //   3. integration: matching Team ID proceeds past the signature gate
    //   4. integration: missing / mismatched / wrong-platform pin fails closed

    [Fact]
    public void PublisherIdentitySpec_TryParse_returns_null_when_field_absent()
    {
        var directive = JsonDocument.Parse("""
        {"package_id":"com.example.app","action":"Install"}
        """).RootElement;
        Assert.Null(PublisherIdentitySpec.TryParse(directive));
    }

    [Fact]
    public void PublisherIdentitySpec_TryParse_returns_null_when_field_explicit_null()
    {
        var directive = JsonDocument.Parse("""
        {"package_id":"com.example.app","action":"Install","publisher_identity":null}
        """).RootElement;
        Assert.Null(PublisherIdentitySpec.TryParse(directive));
    }

    [Fact]
    public void PublisherIdentitySpec_TryParse_extracts_AppleDeveloperId_team_id()
    {
        var directive = JsonDocument.Parse("""
        {"publisher_identity":{"AppleDeveloperId":{"team_id":"ABCDE12345"}}}
        """).RootElement;
        var parsed = PublisherIdentitySpec.TryParse(directive);
        var apple = Assert.IsType<PublisherIdentitySpec.AppleDeveloperId>(parsed);
        Assert.Equal("ABCDE12345", apple.TeamId);
    }

    [Fact]
    public void PublisherIdentitySpec_TryParse_extracts_Authenticode_subject()
    {
        // The Authenticode variant should round-trip through the parser
        // (so the macOS agent can recognise + reject it as a wrong-platform
        // pin), even though it has no enforcement path on macOS.
        var directive = JsonDocument.Parse("""
        {"publisher_identity":{"Authenticode":{"subject":"Acme Corp"}}}
        """).RootElement;
        var parsed = PublisherIdentitySpec.TryParse(directive);
        var auth = Assert.IsType<PublisherIdentitySpec.Authenticode>(parsed);
        Assert.Equal("Acme Corp", auth.Subject);
    }

    [Theory]
    [InlineData("ABCDE1234")]   // 9 chars
    [InlineData("ABCDE123456")] // 11 chars
    [InlineData("abcde12345")]  // lowercase
    [InlineData("ABCDE-1234")]  // non-alphanumeric
    public void PublisherIdentitySpec_TryParse_rejects_malformed_team_id(string teamId)
    {
        var json = "{\"publisher_identity\":{\"AppleDeveloperId\":{\"team_id\":\"" + teamId + "\"}}}";
        var directive = JsonDocument.Parse(json).RootElement;
        Assert.Throws<InvalidOperationException>(() => PublisherIdentitySpec.TryParse(directive));
    }

    [Fact]
    public void PublisherIdentitySpec_TryParse_rejects_unknown_variant()
    {
        var directive = JsonDocument.Parse("""
        {"publisher_identity":{"Bogus":{"team_id":"ABCDE12345"}}}
        """).RootElement;
        Assert.Throws<InvalidOperationException>(() => PublisherIdentitySpec.TryParse(directive));
    }

    [Fact]
    public void PkgutilSignatureParser_ExtractTeamId_finds_first_developer_id_team_id()
    {
        // Real `pkgutil --check-signature` output shape, leaf cert at idx 1.
        const string output = """
        Package "com.example.editor.pkg":
           Status: signed by a developer certificate issued by Apple for distribution
           Notarization: trusted by the Apple notary service
           Certificate Chain:
            1. Developer ID Installer: Acme Corp (ABCDE12345)
               Expires: 2030-01-01 12:00:00 +0000
               SHA1 fingerprint: AA AA AA AA AA AA AA AA AA AA
               -----------------------------------------------------------------
            2. Developer ID Certification Authority
               Expires: 2030-02-01 12:00:00 +0000
               -----------------------------------------------------------------
            3. Apple Root CA
        """;
        Assert.Equal("ABCDE12345", PkgutilSignatureParser.ExtractTeamId(output));
    }

    [Fact]
    public void PkgutilSignatureParser_ExtractTeamId_returns_null_for_unsigned_output()
    {
        const string output = """
        Package "com.example.unsigned.pkg":
           Status: no signature
        """;
        Assert.Null(PkgutilSignatureParser.ExtractTeamId(output));
    }

    [Fact]
    public void PkgutilSignatureParser_ExtractTeamId_returns_null_for_empty_output()
    {
        Assert.Null(PkgutilSignatureParser.ExtractTeamId(string.Empty));
        Assert.Null(PkgutilSignatureParser.ExtractTeamId(null!));
    }

    [Fact]
    public void PkgutilSignatureParser_ExtractTeamId_ignores_unrelated_parenthesised_runs()
    {
        // A parenthesised string elsewhere in the output (e.g. an
        // explanatory note) must not be picked up as the Team ID. Only
        // a leaf-cert line shape — "  N. <text with colon> (XXXXXXXXXX)" —
        // counts.
        const string output = """
        Package "com.example.fake.pkg":
           Note: signed (NOT-A-TEAMID)
           Comment: see (FAKEFAKE12)
        """;
        Assert.Null(PkgutilSignatureParser.ExtractTeamId(output));
    }

    /// <summary>
    /// Build a Phase B.3 installer fixture with a local file source so
    /// the test does not depend on the HTTP download path. The package
    /// payload is whatever <paramref name="payload"/> is; the directive
    /// embeds the matching SHA-256 so the hash gate passes and we
    /// reach <c>EnforcePackageSignature</c>.
    /// </summary>
    private static (SoftwareInstaller installer, JsonElement directive, string pkgPath) MakeB3Installer(
        byte[] payload,
        string? publisherIdentityJson,
        Func<string, IReadOnlyList<string>, CommandResult> pkgutilHandler,
        bool requirePackageSignature = true)
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"dds-b3-{Guid.NewGuid():N}.pkg");
        File.WriteAllBytes(tmp, payload);
        var sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(payload))
            .ToLowerInvariant();

        var cfg = new AgentConfig
        {
            RequirePackageSignature = requirePackageSignature,
            PackageCacheDir = Path.Combine(Path.GetTempPath(), $"dds-b3-cache-{Guid.NewGuid():N}"),
        };
        var runner = new RecordingCommandRunner((file, args, _) =>
        {
            if (file == "/usr/sbin/pkgutil" && args.Count >= 2 && args[0] == "--check-signature")
                return pkgutilHandler(file, args);
            // `--pkg-info` lookup: pretend not-installed so the install path runs.
            if (file == "/usr/sbin/pkgutil")
                return new CommandResult(1, string.Empty, string.Empty);
            // `/usr/sbin/installer` and any post-install pkgutil receipt-check
            // succeed so the test can observe the post-signature path. We
            // then short-circuit the receipt-version check below by returning
            // an empty stdout, so the call site throws "installed without a
            // readable receipt" — that is the expected next gate after the
            // signature check, and lets us prove the signature check passed.
            return new CommandResult(0, string.Empty, string.Empty);
        });

        var installer = new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance,
            runner,
            Options.Create(cfg),
            new StaticHttpClientFactory(new HttpClient()));

        var pi = publisherIdentityJson is null
            ? string.Empty
            : $",\"publisher_identity\":{publisherIdentityJson}";
        var directive = JsonDocument.Parse($$"""
        {
            "package_id": "com.example.b3",
            "version": "1.0",
            "action": "Install",
            "source": "file://{{tmp}}",
            "sha256": "{{sha}}"{{pi}}
        }
        """).RootElement;
        return (installer, directive, tmp);
    }

    [Fact]
    public async Task SoftwareInstaller_phase_b3_accepts_matching_team_id()
    {
        using var _ = AssumeRootScope.Enter();
        const string pkgutilStdout = """
        Package "com.example.b3.pkg":
           Status: signed by a developer certificate issued by Apple for distribution
           Certificate Chain:
            1. Developer ID Installer: Acme Corp (ABCDE12345)
            2. Developer ID Certification Authority
            3. Apple Root CA
        """;
        var (installer, directive, _) = MakeB3Installer(
            payload: new byte[] { 0x01, 0x02, 0x03 },
            publisherIdentityJson: """{"AppleDeveloperId":{"team_id":"ABCDE12345"}}""",
            pkgutilHandler: (_, _) => new CommandResult(0, pkgutilStdout, string.Empty));

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);

        // Signature gate passes; install proceeds; the next gate
        // ("readable receipt") is what fails — confirming the signature
        // path is no longer the load-bearing block.
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("readable receipt", outcome.Error);
    }

    [Fact]
    public async Task SoftwareInstaller_phase_b3_rejects_mismatched_team_id()
    {
        using var _ = AssumeRootScope.Enter();
        const string pkgutilStdout = """
        Package "com.example.b3.pkg":
           Status: signed by a developer certificate issued by Apple for distribution
           Certificate Chain:
            1. Developer ID Installer: Other Corp (ZZZZZ99999)
            2. Developer ID Certification Authority
            3. Apple Root CA
        """;
        var (installer, directive, _) = MakeB3Installer(
            payload: new byte[] { 0x10, 0x11 },
            publisherIdentityJson: """{"AppleDeveloperId":{"team_id":"ABCDE12345"}}""",
            pkgutilHandler: (_, _) => new CommandResult(0, pkgutilStdout, string.Empty));

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("Team ID mismatch", outcome.Error);
        Assert.Contains("ABCDE12345", outcome.Error);
        Assert.Contains("ZZZZZ99999", outcome.Error);
    }

    [Fact]
    public async Task SoftwareInstaller_phase_b3_rejects_unsigned_pkg_when_publisher_identity_set()
    {
        using var _ = AssumeRootScope.Enter();
        // pkgutil reports the package is unsigned — exit non-zero.
        var (installer, directive, _) = MakeB3Installer(
            payload: new byte[] { 0x20 },
            publisherIdentityJson: """{"AppleDeveloperId":{"team_id":"ABCDE12345"}}""",
            pkgutilHandler: (_, _) => new CommandResult(1, string.Empty, "Package has no signature."));

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("pkgutil --check-signature failed", outcome.Error);
    }

    [Fact]
    public async Task SoftwareInstaller_phase_b3_rejects_signed_pkg_with_no_developer_id_team_id()
    {
        // Edge case: pkgutil exits zero (the package is signed by
        // *something*) but the leaf cert is not a Developer ID — e.g.
        // an Apple-system component. With a publisher_identity pinned,
        // we must still refuse.
        using var _ = AssumeRootScope.Enter();
        const string pkgutilStdout = """
        Package "com.apple.system.pkg":
           Status: signed by Apple
           Certificate Chain:
            1. Software Signing
            2. Apple Code Signing Certification Authority
            3. Apple Root CA
        """;
        var (installer, directive, _) = MakeB3Installer(
            payload: new byte[] { 0x30 },
            publisherIdentityJson: """{"AppleDeveloperId":{"team_id":"ABCDE12345"}}""",
            pkgutilHandler: (_, _) => new CommandResult(0, pkgutilStdout, string.Empty));

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("Developer ID leaf certificate", outcome.Error);
    }

    [Fact]
    public async Task SoftwareInstaller_phase_b3_rejects_authenticode_publisher_identity()
    {
        using var _ = AssumeRootScope.Enter();
        var (installer, directive, _) = MakeB3Installer(
            payload: new byte[] { 0x40 },
            publisherIdentityJson: """{"Authenticode":{"subject":"Acme Corp"}}""",
            pkgutilHandler: (_, _) => new CommandResult(0, "irrelevant", string.Empty));

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("Authenticode publisher_identity", outcome.Error);
    }

    [Fact]
    public async Task SoftwareInstaller_phase_b3_signature_check_runs_when_publisher_identity_set_even_if_require_off()
    {
        // Backward-compat angle: an operator who explicitly turned
        // RequirePackageSignature off must still get the signature gate
        // when a directive carries publisher_identity. Otherwise a
        // legacy "I trust hash only" config silently downgrades the
        // two-signature gate to one signature.
        using var _ = AssumeRootScope.Enter();
        var (installer, directive, _) = MakeB3Installer(
            payload: new byte[] { 0x50 },
            publisherIdentityJson: """{"AppleDeveloperId":{"team_id":"ABCDE12345"}}""",
            pkgutilHandler: (_, _) => new CommandResult(1, string.Empty, "no signature"),
            requirePackageSignature: false);

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("pkgutil --check-signature failed", outcome.Error);
    }

    /// <summary>
    /// SC-5 Phase B.4 cross-platform test
    /// <c>software_install_accepts_signed_blob_with_no_publisher_identity_directive</c>:
    /// when <c>RequirePackageSignature</c> is on but the directive does
    /// not pin a <c>publisher_identity</c>, a pkg that <c>pkgutil
    /// --check-signature</c> reports as signed must proceed past the
    /// signature gate. This is the legacy hash + sig path that pre-Phase-B
    /// publishers will live on during the migration window; the existing
    /// "matching team_id" / "mismatched team_id" tests both pin a
    /// publisher, leaving this no-pin path uncovered. A future regression
    /// that always required <c>publisher_identity</c> alongside
    /// <c>RequirePackageSignature</c> would silently break legacy
    /// publishers without this assertion.
    /// </summary>
    [Fact]
    public async Task SoftwareInstaller_phase_b3_accepts_signed_blob_with_no_publisher_identity_directive()
    {
        using var _ = AssumeRootScope.Enter();
        const string pkgutilStdout = """
        Package "com.example.legacy.pkg":
           Status: signed by a developer certificate issued by Apple for distribution
           Certificate Chain:
            1. Developer ID Installer: Acme Corp (ABCDE12345)
            2. Developer ID Certification Authority
            3. Apple Root CA
        """;
        var (installer, directive, _) = MakeB3Installer(
            payload: new byte[] { 0x60, 0x61, 0x62 },
            publisherIdentityJson: null,
            pkgutilHandler: (_, _) => new CommandResult(0, pkgutilStdout, string.Empty));

        var outcome = await installer.ApplyAsync(directive, EnforcementMode.Enforce);

        // The signature gate proceeds without comparing a Team ID
        // (none was pinned). The next gate ("readable receipt") is what
        // fails — which confirms the signature path is no longer the
        // load-bearing block, just like phase_b3_accepts_matching_team_id.
        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.Error);
        Assert.Contains("readable receipt", outcome.Error);
    }
}
