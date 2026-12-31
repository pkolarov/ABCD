// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Config;
using Microsoft.Extensions.Configuration;

namespace DDS.PolicyAgent.Linux.Tests;

/// Every way to misconfigure the agent ends in one line that names the file, the setting
/// and the fix.
public sealed class ConfigLoaderTests : IDisposable
{
    private static readonly string Key = Convert.ToBase64String(new byte[32]);
    private const string Restart =
        "then restart the agent: sudo systemctl restart dds-policy-agent (sudo rc-service dds-policy-agent restart on Alpine).";

    private readonly TempDir _dir = new();
    public void Dispose() => _dir.Dispose();
    private string ConfigFile => _dir.File("policy-agent.json");

    private string? Load(string? json, out AgentConfig config)
    {
        if (json is not null) File.WriteAllText(ConfigFile, json);
        return ConfigLoader.Load(new ConfigurationManager(), ConfigFile, out config);
    }

    private static string Settings(
        string urn = "urn:vouchsafe:dev.x", string? key = null, string url = "unix:/var/lib/dds/dds.sock", string extra = "")
        => $$$"""{"DdsPolicyAgent":{"DeviceUrn":"{{{urn}}}","PinnedNodePubkeyB64":"{{{key ?? Key}}}","NodeBaseUrl":"{{{url}}}"{{{extra}}}}}""";

    [Fact]
    public void Complete_file_loads()
    {
        Assert.Null(Load(Settings(extra: ""","PollIntervalSeconds":30,"AuditOnly":false"""), out var config));
        Assert.Equal("urn:vouchsafe:dev.x", config.DeviceUrn);
        Assert.Equal(30, config.PollIntervalSeconds);
        Assert.False(config.AuditOnly);
        Assert.Equal(ConfigFile, config.ConfigPath);
    }

    [Fact]
    public void Agent_does_not_need_the_ICU_library()
    {
        // .NET reads this file when the agent starts. Without the setting it stops there on
        // a small server: "Couldn't find a valid ICU package installed on the system."
        using var runtime = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "DdsPolicyAgent.Linux.runtimeconfig.json")));
        Assert.True(runtime.RootElement.GetProperty("runtimeOptions").GetProperty("configProperties")
            .GetProperty("System.Globalization.Invariant").GetBoolean());

        // These tests run the same way.
        Assert.Throws<CultureNotFoundException>(() => new CultureInfo("de-DE"));
    }

    [Fact]
    public void Missing_file()
        => Assert.Equal(
            $"DDS policy agent is not set up yet: config file {ConfigFile} not found. Run sudo dds-status; it names the command that sets this up.",
            Load(null, out _));

    [Fact]
    public void Shipped_template_that_nobody_filled_in()
    {
        var template = Path.Combine(RepoFiles.Root, "platform/linux/packaging/config/policy-agent.json");
        Assert.Equal(
            $"DDS policy agent is not set up yet: DeviceUrn is empty in {ConfigFile}. Run sudo dds-status; it names the command that sets this up.",
            Load(File.ReadAllText(template), out _));
    }

    [Fact]
    public void Shipped_template_applies_policies_once_it_is_filled_in()
    {
        var text = File.ReadAllText(Path.Combine(RepoFiles.Root, "platform/linux/packaging/config/policy-agent.json"))
            .Replace("__DEVICE_URN__", "urn:vouchsafe:dev.x").Replace("__NODE_PUBKEY_B64__", Key);
        Assert.Null(Load(text, out var config));
        Assert.False(config.AuditOnly);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not base64!")]
    [InlineData("AAAA")]
    [InlineData("__NODE_PUBKEY_B64__")]
    public void Missing_or_wrong_node_key(string key)
        => Assert.Equal(
            $"DDS policy agent cannot start: PinnedNodePubkeyB64 in {ConfigFile} is empty or not a valid key. Copy node_pubkey_b64 from the output of: sudo curl --unix-socket /var/lib/dds/dds.sock http://localhost/v1/node/info, {Restart}",
            Load(Settings(key: key), out _));

    [Fact]
    public void Node_key_hint_matches_a_node_on_tcp()
        => Assert.Contains("the output of: curl http://127.0.0.1:5551/v1/node/info, then",
            Load(Settings(key: "", url: "http://127.0.0.1:5551/"), out _));

    [Theory]
    [InlineData("")]
    [InlineData("unix:")]
    [InlineData("127.0.0.1:5551")]
    [InlineData("ftp://node")]
    public void Unusable_node_address(string url)
        => Assert.Equal(
            $"DDS policy agent cannot start: NodeBaseUrl in {ConfigFile} is not a usable address. Set it to unix:/var/lib/dds/dds.sock, {Restart}",
            Load(Settings(url: url), out _));

    [Fact]
    public void Broken_json_names_the_line()
        => Assert.Equal(
            $"DDS policy agent cannot start: config file {ConfigFile} is not valid JSON: line 3. Correct it, {Restart}",
            Load("{\n  \"DdsPolicyAgent\": {\n    \"DeviceUrn\" \"x\"\n  }\n}\n", out _));

    [Fact]
    public void Value_of_the_wrong_kind_names_the_setting()
        => Assert.Equal(
            $"DDS policy agent cannot start: PollIntervalSeconds in {ConfigFile} has a value of the wrong kind. Correct it, {Restart}",
            Load(Settings(extra: ""","PollIntervalSeconds":"often" """), out _));

    [Fact]
    public void Interval_of_zero()
        => Assert.Equal(
            $"DDS policy agent cannot start: PollIntervalSeconds in {ConfigFile} must be 1 or more. The usual value is 60. Correct it, {Restart}",
            Load(Settings(extra: ""","PollIntervalSeconds":0"""), out _));

    [Fact]
    public void Service_unit_does_not_restart_the_agent_on_the_configuration_exit_code()
        => Assert.Contains(
            $"\nRestartPreventExitStatus={ConfigLoader.ExitCode}\n",
            File.ReadAllText(Path.Combine(RepoFiles.Root, "platform/linux/packaging/systemd/dds-policy-agent.service")));

    /// The real program, because the point is what happens before the host is built.
    [Fact]
    public async Task Program_prints_one_line_and_exits_with_78()
    {
        var dll = Path.Combine(AppContext.BaseDirectory, "DdsPolicyAgent.Linux.dll");
        var start = new ProcessStartInfo("dotnet", [dll])
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            WorkingDirectory = _dir.Path,
        };
        start.Environment["DDS_POLICY_AGENT_CONFIG"] = ConfigFile;
        using var process = Process.Start(start)!;
        var stderr = process.StandardError.ReadToEndAsync();
        var stdout = process.StandardOutput.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        finally
        {
            if (!process.HasExited) process.Kill();
        }

        Assert.Equal(ConfigLoader.ExitCode, process.ExitCode);
        Assert.Equal(
            $"DDS policy agent is not set up yet: config file {ConfigFile} not found. Run sudo dds-status; it names the command that sets this up.",
            (await stderr).Trim());
        Assert.Empty(await stdout);
    }
}

static class RepoFiles
{
    /// The repository this test was built from.
    public static string Root { get; } = Find();

    private static string Find()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (Directory.Exists(Path.Combine(d.FullName, "platform", "linux", "packaging")))
                return d.FullName;
        throw new DirectoryNotFoundException("repository root not found above " + AppContext.BaseDirectory);
    }
}
