// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Diagnostics;
using System.Runtime.Versioning;
using DDS.PolicyAgent.Enforcers;

namespace DDS.PolicyAgent.Tests;

/// <summary>
/// The decisions inside the real Windows operations that do not need
/// Windows themselves.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsOperationsLogicTests
{
    // --- password ages ---

    [Theory]
    [InlineData(0u, 0u)] // may be changed at any time, not "never"
    [InlineData(1u, 86400u)]
    [InlineData(30u, 2592000u)]
    public void Minimum_password_age(uint days, uint seconds)
    {
        Assert.Equal(seconds, PasswordAge.MinAgeDaysToSeconds(days));
        Assert.Equal(days, PasswordAge.SecondsToDays(seconds));
    }

    [Theory]
    [InlineData(0u, uint.MaxValue)] // never expires
    [InlineData(1u, 86400u)]
    [InlineData(90u, 7776000u)]
    public void Maximum_password_age(uint days, uint seconds)
    {
        Assert.Equal(seconds, PasswordAge.MaxAgeDaysToSeconds(days));
        Assert.Equal(days, PasswordAge.SecondsToDays(seconds));
    }

    [Fact]
    public void Password_age_that_is_too_long_is_refused_instead_of_becoming_short()
    {
        var e = Assert.Throws<InvalidOperationException>(() => PasswordAge.MaxAgeDaysToSeconds(50000));
        Assert.Equal("50000 days is more than Windows can store", e.Message);
        Assert.Throws<InvalidOperationException>(() => PasswordAge.MinAgeDaysToSeconds(uint.MaxValue));
    }

    // --- finding an installed product ---

    private static readonly InstalledProduct[] Installed =
    [
        new("GitHubDesktop", "GitHub Desktop", IsMsi: false),
        new("Git_is1", "Git", IsMsi: false),
        new("{11111111-1111-1111-1111-111111111111}", "7-Zip 24.08 (x64 edition)", IsMsi: true),
        new("{22222222-2222-2222-2222-222222222222}", "Example Editor", IsMsi: true),
        new("ExampleEditorSetup", "Example Editor", IsMsi: false),
        new("{33333333-3333-3333-3333-333333333333}", "Example Editor Plugins 2", IsMsi: true),
    ];

    [Theory]
    [InlineData("Git", null, "Git_is1")]
    [InlineData("git", null, "Git_is1")]
    [InlineData("7-Zip", null, "{11111111-1111-1111-1111-111111111111}")]
    [InlineData("{11111111-1111-1111-1111-111111111111}", null, "{11111111-1111-1111-1111-111111111111}")]
    [InlineData("com.example.editor", "Example Editor", "{22222222-2222-2222-2222-222222222222}")]
    [InlineData("com.example.editor", null, null)]
    [InlineData("Hub", null, null)] // part of another name
    [InlineData("Example", null, null)] // the first word of several names
    [InlineData("", "", null)]
    public void Product_is_found_by_code_or_by_its_whole_name(string packageId, string? displayName, string? expected)
        => Assert.Equal(expected, InstalledProduct.Find(Installed, packageId, displayName)?.Id);

    // --- installer exit codes ---

    [Theory]
    [InlineData(0, true)]
    [InlineData(3010, true)]
    [InlineData(1641, true)]
    [InlineData(1, false)]
    [InlineData(1603, false)]
    [InlineData(-1, false)]
    public void Exit_code_success(int code, bool expected)
        => Assert.Equal(expected, InstallerExitCode.IsSuccess(code));

    [Fact]
    public void Exit_code_without_a_known_meaning_is_still_shown()
        => Assert.Equal("The installer failed (exit code 7)", InstallerExitCode.Describe("The installer failed", 7));

    // --- running the installer ---

    private static (string File, string Arguments) Sleep(int seconds) => OperatingSystem.IsWindows()
        ? ("ping", $"-n {seconds + 1} 127.0.0.1")
        : ("sleep", $"{seconds}");

    private static (string File, string Arguments) ExitWith(int code) => OperatingSystem.IsWindows()
        ? ("cmd.exe", $"/c exit {code}")
        : ("/bin/sh", $"-c \"exit {code}\"");

    [Fact]
    public void Installer_exit_code_is_returned()
    {
        var (file, arguments) = ExitWith(7);
        Assert.Equal(7, WindowsSoftwareOperations.RunProcess(
            file, arguments, TimeSpan.FromSeconds(30), stopOnTimeout: true));
    }

    [Fact]
    public void Installer_that_waits_forever_is_stopped()
    {
        var (file, arguments) = Sleep(30);
        var clock = Stopwatch.StartNew();

        Assert.Null(WindowsSoftwareOperations.RunProcess(
            file, arguments, TimeSpan.FromMilliseconds(300), stopOnTimeout: true));

        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20), $"took {clock.Elapsed}");
    }

    [Fact]
    public void Installer_that_prints_a_lot_does_not_hang()
    {
        // More than a pipe holds; it used to block with nobody reading.
        var (file, arguments) = OperatingSystem.IsWindows()
            ? ("cmd.exe", "/c \"for /L %i in (1,1,4000) do @echo 0123456789012345678901234567890123456789\"")
            : ("/bin/sh", "-c \"head -c 200000 /dev/zero | tr '\\\\0' ' '\"");
        Assert.Equal(0, WindowsSoftwareOperations.RunProcess(
            file, arguments, TimeSpan.FromSeconds(60), stopOnTimeout: true));
    }
}
