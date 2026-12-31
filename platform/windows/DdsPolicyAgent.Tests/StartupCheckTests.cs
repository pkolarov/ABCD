// SPDX-License-Identifier: MIT OR Apache-2.0

using DDS.PolicyAgent.Config;
using Microsoft.Extensions.Configuration;

namespace DDS.PolicyAgent.Tests;

public sealed class StartupCheckTests : IDisposable
{
    private const string Join =
        "Join this PC to a DDS domain, then run \"C:\\Program Files\\DDS\\bin\\Enroll-DdsDevice.ps1\" as administrator.";
    private const string Restart =
        "restart the agent in an administrator PowerShell: Restart-Service DdsPolicyAgent";
    private static readonly string Key = Convert.ToBase64String(new byte[32]);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"dds-win-cfg-{Guid.NewGuid():N}");
    private string ConfigFile => Path.Combine(_dir, "appsettings.json");

    public StartupCheckTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); }
        catch { }
    }

    /// <summary>The same steps as the program.</summary>
    private string? Check(string? json)
    {
        if (json is not null)
            File.WriteAllText(ConfigFile, json);
        return StartupCheck.CheckFile(ConfigFile) ?? StartupCheck.Check(
            new ConfigurationBuilder().AddJsonFile(ConfigFile, optional: true).Build(), ConfigFile);
    }

    private string Settings(
        string urn = "urn:vouchsafe:pc.abc", string? key = null, string url = "pipe:dds-api",
        string poll = "60", string? stateDir = null)
        => $$"""
        {"DdsPolicyAgent":{"DeviceUrn":"{{urn}}","PinnedNodePubkeyB64":"{{key ?? Key}}","NodeBaseUrl":"{{url}}",
         "PollIntervalSeconds":{{poll}},"StateDir":"{{(stateDir ?? Path.Combine(_dir, "state")).Replace("\\", "\\\\")}}"} }
        """;

    /// <summary>
    /// Starts the real program; the check makes it return at once. As a
    /// new process, because the exit code is what a service manager sees.
    /// </summary>
    [Fact]
    public void Program_prints_one_line_and_exits_with_78()
    {
        var start = new System.Diagnostics.ProcessStartInfo("dotnet")
        {
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add(typeof(Worker).Assembly.Location);
        start.ArgumentList.Add("--contentRoot");
        start.ArgumentList.Add(_dir);

        using var agent = System.Diagnostics.Process.Start(start)!;
        var stderr = agent.StandardError.ReadToEnd();
        agent.WaitForExit();

        var expected = $"DDS policy agent is not set up yet: Config file {ConfigFile} not found. {Join}";
        Assert.Equal(expected, stderr.Split(Environment.NewLine)[0]);
        Assert.DoesNotContain("   at ", stderr);
        Assert.Equal(78, agent.ExitCode);
    }

    [Fact]
    public void Broken_json_names_the_line()
        => Assert.Equal(
            $"DDS policy agent cannot start: Config file {ConfigFile} is not valid JSON: line 3. "
            + $"Correct that line, then {Restart}",
            Check("{\n  \"DdsPolicyAgent\": {\n    \"DeviceUrn\" \"x\"\n  }\n}"));

    [Fact]
    public void Empty_device_as_in_a_fresh_installation()
        => Assert.Equal(
            $"DDS policy agent is not set up yet: DeviceUrn is empty in {ConfigFile}. {Join}",
            Check(Settings(urn: "")));

    [Fact]
    public void Placeholder_device()
        => Assert.Equal(
            $"DDS policy agent is not set up yet: DeviceUrn in {ConfigFile} is \"__DEVICE_URN__\", "
            + $"which is not a device URN. {Join}",
            Check(Settings(urn: "__DEVICE_URN__")));

    [Theory]
    [InlineData("")]
    [InlineData("__NODE_PUBKEY_B64__")]
    [InlineData("c2hvcnQ=")] // valid base64, wrong length
    public void Wrong_node_key(string key)
        => Assert.Equal(
            $"DDS policy agent cannot start: PinnedNodePubkeyB64 in {ConfigFile} is empty or not a valid key. "
            + "Write the key of this PC's node with: & \"C:\\Program Files\\DDS\\bin\\dds-node.exe\" "
            + "stamp-agent-pubkey --data-dir \"C:\\ProgramData\\DDS\\node-data\" "
            + $"--config-dir \"{_dir}\" , then {Restart}",
            Check(Settings(key: key)));

    [Theory]
    [InlineData("dds-api")]
    [InlineData("pipe:")]
    public void Wrong_node_address(string url)
        => Assert.Equal(
            $"DDS policy agent cannot start: NodeBaseUrl in {ConfigFile} is \"{url}\", which is not an "
            + $"address the agent can use. Set it to pipe:dds-api, then {Restart}",
            Check(Settings(url: url)));

    [Fact]
    public void Wrong_poll_interval()
        => Assert.Equal(
            $"DDS policy agent cannot start: PollIntervalSeconds in {ConfigFile} is 0. "
            + $"Use a number of seconds from 1 to 86400, for example 60, then {Restart}",
            Check(Settings(poll: "0")));

    [Fact]
    public void Wrong_type_names_the_file_and_the_setting()
    {
        var problem = Check(Settings(poll: "\"often\""));
        Assert.StartsWith($"DDS policy agent cannot start: a setting in {ConfigFile} has the wrong type.", problem);
        Assert.Contains("PollIntervalSeconds", problem);
    }

    [Fact]
    public void State_dir_that_cannot_be_created()
    {
        var file = Path.Combine(_dir, "a-file");
        File.WriteAllText(file, "");
        var stateDir = Path.Combine(file, "state");
        Assert.StartsWith(
            $"DDS policy agent cannot start: the folder {stateDir} (StateDir in {ConfigFile}) cannot be created:",
            Check(Settings(stateDir: stateDir)));
    }

    [Theory]
    [InlineData("pipe:dds-api")]
    [InlineData("http://127.0.0.1:5551")]
    public void Valid_settings_pass(string url) => Assert.Null(Check(Settings(url: url)));

    [Fact]
    public void Empty_state_dir_means_the_default()
        => Assert.Equal(new AgentConfig().StateDir, new AgentConfig { StateDir = "" }.ResolveStateDir());

    [Fact]
    public void Config_path_follows_contentRoot()
    {
        Assert.Equal(ConfigFile, StartupCheck.ResolveConfigPath(["--contentRoot", _dir], isWindowsService: true));
        Assert.Equal(ConfigFile, StartupCheck.ResolveConfigPath([$"--contentRoot={_dir}"], isWindowsService: false));
        Assert.Equal(
            Path.Combine(AppContext.BaseDirectory, "appsettings.json"),
            StartupCheck.ResolveConfigPath([], isWindowsService: true));
        Assert.Equal(
            Path.Combine(Directory.GetCurrentDirectory(), "appsettings.json"),
            StartupCheck.ResolveConfigPath([], isWindowsService: false));
    }
}
