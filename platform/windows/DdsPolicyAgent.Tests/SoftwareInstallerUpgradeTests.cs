// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.Enforcers;
using Microsoft.Extensions.Logging.Abstractions;

namespace DDS.PolicyAgent.Tests;

/// <summary>
/// Upgrade behaviour of <see cref="SoftwareInstaller"/>. The installer
/// used to skip every package that was already present without looking at
/// its version, so publishing a newer version never reached the machine.
/// </summary>
public sealed class SoftwareInstallerUpgradeTests
{
    private const string Pkg = "com.example.editor";
    private const string Url = "https://cdn.example.com/editor.msi";

    private static Task<EnforcementOutcome> Apply(
        InMemorySoftwareOperations ops, string version, string action = "Install",
        EnforcementMode mode = EnforcementMode.Enforce)
        => new SoftwareInstaller(ops, NullLogger<SoftwareInstaller>.Instance)
            .ApplyAsync(JsonSerializer.SerializeToElement(new
            {
                package_id = Pkg,
                version,
                action,
                source = Url,
                sha256 = "abc123",
            }), mode);

    [Theory]
    [InlineData("Install")]
    [InlineData("Update")]
    public async Task Older_version_is_upgraded(string action)
    {
        var ops = new InMemorySoftwareOperations();
        ops.SeedInstalled(Pkg, "1.0.0.0");

        var outcome = await Apply(ops, "2.0", action);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Equal(Url, Assert.Single(ops.Downloads));
        Assert.Single(ops.MsiInstalls);
        Assert.Contains("upgrade from 1.0.0.0", outcome.Changes![0]);
    }

    [Theory]
    [InlineData("2.0.0.0", "already installed")]
    [InlineData("3.1", "newer version 3.1")]
    public async Task Same_or_newer_version_is_left_alone(string installed, string expected)
    {
        var ops = new InMemorySoftwareOperations();
        ops.SeedInstalled(Pkg, installed);

        var outcome = await Apply(ops, "2.0");

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Empty(ops.Downloads);
        Assert.Contains("NO-OP", outcome.Changes![0]);
        Assert.Contains(expected, outcome.Changes[0]);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("2024 Spring Edition")]
    public async Task Incomparable_version_is_left_alone_and_reported(string? installed)
    {
        var ops = new InMemorySoftwareOperations();
        ops.SeedInstalled(Pkg, installed);

        var outcome = await Apply(ops, "2.0");

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Empty(ops.Downloads);
        Assert.Contains($"cannot compare with installed version '{installed ?? "unknown"}'", outcome.Changes![0]);
    }

    [Fact]
    public async Task Missing_package_is_installed_by_Update()
    {
        var ops = new InMemorySoftwareOperations();

        var outcome = await Apply(ops, "2.0", "Update");

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Single(ops.MsiInstalls);
        Assert.DoesNotContain("upgrade", outcome.Changes![0]);
    }

    [Fact]
    public async Task Audit_mode_does_not_upgrade()
    {
        var ops = new InMemorySoftwareOperations();
        ops.SeedInstalled(Pkg, "1.0");

        var outcome = await Apply(ops, "2.0", mode: EnforcementMode.Audit);

        Assert.Empty(ops.Downloads);
        Assert.Contains("[AUDIT]", outcome.Changes![0]);
    }

    [Fact]
    public async Task Upgrade_with_same_product_code_is_reinstalled_in_place()
    {
        var ops = new InMemorySoftwareOperations();
        ops.SeedInstalled(Pkg, "1.0");
        ops.InstallExitCodes.Enqueue(1638);

        var outcome = await Apply(ops, "1.1");

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Equal([null, "REINSTALL=ALL REINSTALLMODE=vomus"], ops.MsiInstalls);
    }

    [Fact]
    public async Task Fresh_install_does_not_retry_as_a_reinstall()
    {
        var ops = new InMemorySoftwareOperations();
        ops.InstallExitCodes.Enqueue(1638);

        var outcome = await Apply(ops, "1.1");

        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.Single(ops.MsiInstalls);
    }

    [Theory]
    [InlineData(3010)]
    [InlineData(1641)]
    public async Task Restart_required_counts_as_success(int exitCode)
    {
        var ops = new InMemorySoftwareOperations();
        ops.SeedInstalled(Pkg, "1.0");
        ops.InstallExitCodes.Enqueue(exitCode);

        var outcome = await Apply(ops, "2.0");

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Contains("restart required", outcome.Changes![0]);
    }

    [Fact]
    public async Task Failed_upgrade_is_reported_as_failed()
    {
        var ops = new InMemorySoftwareOperations();
        ops.SeedInstalled(Pkg, "1.0");
        ops.InstallExitCodes.Enqueue(1603);

        var outcome = await Apply(ops, "2.0");

        Assert.Equal(EnforcementStatus.Failed, outcome.Status);
        Assert.Contains("1603", outcome.Error);
    }

    /// <summary>
    /// The field names are those of <c>SoftwareAssignment</c> in
    /// <c>dds-domain/src/types.rs</c>, which is what the node serves.
    /// The agent used to read only <c>source_url</c>, which that document
    /// does not have, so every real assignment failed before download.
    /// </summary>
    [Fact]
    public async Task Document_as_served_by_the_node_is_installed()
    {
        var ops = new InMemorySoftwareOperations();
        var document = JsonDocument.Parse("""
        {"package_id":"com.example.editor","display_name":"Editor","version":"2.0.0",
         "source":"https://cdn.example.com/editor.msi","sha256":"feedface",
         "action":"Install",
         "scope":{"device_tags":["developer"],"org_units":[],"identity_urns":[]},
         "silent":true,"pre_install_script":null,"post_install_script":null,
         "enforcement":"Enforce"}
        """).RootElement;

        var outcome = await new SoftwareInstaller(ops, NullLogger<SoftwareInstaller>.Instance)
            .ApplyAsync(document, EnforcementMode.Enforce);

        Assert.Equal(EnforcementStatus.Ok, outcome.Status);
        Assert.Equal(Url, Assert.Single(ops.Downloads));
    }

    [Fact]
    public void Update_keeps_the_package_managed()
    {
        var item = JsonDocument.Parse("""
        {"package_id":"com.example.editor","action":"Update"}
        """).RootElement;
        Assert.Equal(Pkg, SoftwareInstaller.ExtractManagedKey(item));
    }

    [Theory]
    [InlineData("1.0", "1.0.0.0", 0)]
    [InlineData("v2.1", "2.1", 0)]
    [InlineData("1.9", "1.10", -1)]
    [InlineData("120.0.6099.71", "119.0.9999.99", 1)]
    [InlineData("20260101123456789012", "20260101123456789011", 1)]
    [InlineData("2.0-beta", "2.0-BETA", 0)]
    [InlineData("2.0-beta", "2.0", null)]
    [InlineData("?", "1.0", null)]
    [InlineData("", "1.0", null)]
    [InlineData(null, "1.0", null)]
    [InlineData("1..2", "1.0", null)]
    public void PackageVersion_Compare(string? a, string? b, int? expected)
    {
        var actual = PackageVersion.Compare(a, b);
        Assert.Equal(expected, actual is null ? null : Math.Sign(actual.Value));
    }

    [Fact]
    public void PackageVersion_Newest_prefers_the_highest_comparable_version()
    {
        Assert.Equal("10.0", PackageVersion.Newest(["9.0", null, "10.0", "Legacy"]));
        Assert.Equal("2.0", PackageVersion.Newest(["Legacy", "2.0"]));
        Assert.Equal("Legacy", PackageVersion.Newest([null, "", "Legacy"]));
        Assert.Null(PackageVersion.Newest([null]));
    }
}
