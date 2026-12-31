// SPDX-License-Identifier: MIT OR Apache-2.0

using DDS.PolicyAgent.MacOS.Config;
using Microsoft.Extensions.Configuration;

namespace DDS.PolicyAgent.MacOS.Tests;

// Redirects Console.Error, so it must not run next to other tests.
[Collection("PolicyAgentEnvSerial")]
public sealed class StartupCheckTests : IDisposable
{
    private const string Restart = "restart the agent: sudo launchctl kickstart -k system/com.dds.policyagent";
    private static readonly string Key = Convert.ToBase64String(new byte[32]);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"dds-macos-cfg-{Guid.NewGuid():N}");
    private string ConfigFile => Path.Combine(_dir, "appsettings.json");

    public StartupCheckTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); }
        catch { }
    }

    /// <summary>Starts the real program; the check makes it return at once.</summary>
    private (int ExitCode, string Stderr) Run(string? json)
    {
        if (json is not null)
            File.WriteAllText(ConfigFile, json);
        var previous = Console.Error;
        using var stderr = new StringWriter();
        Console.SetError(stderr);
        try
        {
            var exitCode = typeof(Worker).Assembly.EntryPoint!
                .Invoke(null, [new[] { "--contentRoot", _dir }]);
            return ((int)exitCode!, stderr.ToString());
        }
        finally
        {
            Console.SetError(previous);
        }
    }

    private void AssertRefused(string? json, string expected)
    {
        var (exitCode, stderr) = Run(json);
        Assert.Equal(expected + Environment.NewLine, stderr); // exactly one line
        Assert.Equal(78, exitCode);
    }

    private static string Settings(
        string urn = "urn:vouchsafe:mac.abc", string? key = null,
        string url = "unix:/Library/Application Support/DDS/dds.sock", string poll = "60")
        => $$"""
        {"DdsPolicyAgent":{"DeviceUrn":"{{urn}}","PinnedNodePubkeyB64":"{{key ?? Key}}","NodeBaseUrl":"{{url}}",
         "PollIntervalSeconds":{{poll}},"StateDir":""} }
        """;

    [Fact]
    public void Missing_file()
        => AssertRefused(null,
            $"DDS policy agent is not set up yet: Config file {ConfigFile} not found. "
            + "Run sudo dds-status; it names the command that sets this up.");

    [Fact]
    public void Broken_json_names_the_line()
        => AssertRefused("{\n  \"DdsPolicyAgent\": {\n    \"DeviceUrn\" \"x\"\n  }\n}",
            $"DDS policy agent cannot start: Config file {ConfigFile} is not valid JSON: line 3. "
            + $"Correct that line, then {Restart}");

    [Fact]
    public void Empty_device()
        => AssertRefused(Settings(urn: ""),
            $"DDS policy agent is not set up yet: DeviceUrn is empty in {ConfigFile}. "
            + "Run sudo dds-status; it names the command that sets this up.");

    [Fact]
    public void Agent_looks_for_the_node_where_the_installed_one_listens()
    {
        const string socket = "unix:/Library/Application Support/DDS/dds.sock";
        Assert.Equal(socket, new AgentConfig().NodeBaseUrl);
        // The settings file that is built with the agent.
        var shipped = new ConfigurationBuilder()
            .AddJsonFile(Path.Combine(AppContext.BaseDirectory, "appsettings.json")).Build();
        Assert.Equal(socket, shipped[$"{AgentConfig.SectionName}:NodeBaseUrl"]);
    }

    [Fact]
    public void Placeholder_device()
        => AssertRefused(Settings(urn: "__DEVICE_URN__"),
            $"DDS policy agent is not set up yet: DeviceUrn in {ConfigFile} is \"__DEVICE_URN__\", "
            + "which is not a device URN. Run sudo dds-status; it names the command that sets this up.");

    [Theory]
    [InlineData("")]
    [InlineData("__NODE_PUBKEY_B64__")]
    [InlineData("c2hvcnQ=")] // valid base64, wrong length
    public void Wrong_node_key(string key)
        => AssertRefused(Settings(key: key),
            $"DDS policy agent cannot start: PinnedNodePubkeyB64 in {ConfigFile} is empty or not a valid key. "
            + "Copy node_pubkey_b64 from the output of: sudo curl --unix-socket "
            + "\"/Library/Application Support/DDS/dds.sock\" http://localhost/v1/node/info , "
            + $"then {Restart}");

    [Fact]
    public void Wrong_node_address()
        => AssertRefused(Settings(url: "dds.sock"),
            $"DDS policy agent cannot start: NodeBaseUrl in {ConfigFile} is \"dds.sock\", which is not an "
            + "address the agent can use. Set it to unix:/Library/Application Support/DDS/dds.sock, "
            + $"then {Restart}");

    [Fact]
    public void Wrong_poll_interval()
        => AssertRefused(Settings(poll: "0"),
            $"DDS policy agent cannot start: PollIntervalSeconds in {ConfigFile} is 0. "
            + $"Use a number of seconds from 1 to 86400, for example 60, then {Restart}");

    [Fact]
    public void Wrong_type_names_the_file_and_the_setting()
    {
        var (exitCode, stderr) = Run(Settings(poll: "\"often\""));
        Assert.Equal(78, exitCode);
        Assert.StartsWith($"DDS policy agent cannot start: a setting in {ConfigFile} has the wrong type.", stderr);
        Assert.Contains("PollIntervalSeconds", stderr);
    }

    [Fact]
    public void State_dir_that_cannot_be_created()
    {
        var file = Path.Combine(_dir, "a-file");
        File.WriteAllText(file, "");
        AssertStartsWith(new AgentConfig
        {
            DeviceUrn = "urn:x", PinnedNodePubkeyB64 = Key, StateDir = Path.Combine(file, "state"),
        }, $"DDS policy agent cannot start: the folder {file}/state (StateDir in {ConfigFile}) cannot be created:");
    }

    [Fact]
    public void Valid_settings_pass_and_need_no_file()
        => Assert.Null(Check(new AgentConfig
        {
            DeviceUrn = "urn:x", PinnedNodePubkeyB64 = Key, StateDir = Path.Combine(_dir, "state"),
        }));

    [Fact]
    public void Config_path_follows_contentRoot()
    {
        Assert.Equal(ConfigFile, StartupCheck.ResolveConfigPath(["--contentRoot", _dir]));
        Assert.Equal(ConfigFile, StartupCheck.ResolveConfigPath([$"--contentRoot={_dir}"]));
        Assert.Equal(
            Path.Combine(Directory.GetCurrentDirectory(), "appsettings.json"),
            StartupCheck.ResolveConfigPath([]));
    }

    private void AssertStartsWith(AgentConfig config, string expected)
        => Assert.StartsWith(expected, Check(config));

    private string? Check(AgentConfig config)
        => StartupCheck.Check(
            new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DdsPolicyAgent:DeviceUrn"] = config.DeviceUrn,
                ["DdsPolicyAgent:PinnedNodePubkeyB64"] = config.PinnedNodePubkeyB64,
                ["DdsPolicyAgent:StateDir"] = config.StateDir,
            }).Build(), ConfigFile);
}
