// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.MacOS.Client;

namespace DDS.PolicyAgent.MacOS.Config;

/// <summary>
/// Checks the settings before the agent starts, so a missing or wrong one
/// gives a single line that says how to fix it. Every method returns that
/// line, or null when all is well.
/// </summary>
internal static class StartupCheck
{
    /// <summary>EX_CONFIG from sysexits.h: the configuration is wrong.</summary>
    public const int ConfigErrorExitCode = 78;

    private const string SetUpHint = "Run sudo dds-status; it names the command that sets this up.";
    private const string RestartHint =
        "restart the agent: sudo launchctl kickstart -k system/com.dds.policyagent";

    /// <summary>
    /// The appsettings.json the host is going to read: next to
    /// <c>--contentRoot</c>, or in the current directory without it.
    /// </summary>
    public static string ResolveConfigPath(string[] args)
    {
        var contentRoot = new ConfigurationBuilder()
            .AddEnvironmentVariables("DOTNET_")
            .AddCommandLine(args)
            .Build()[HostDefaults.ContentRootKey];
        return Path.GetFullPath(Path.Combine(
            string.IsNullOrEmpty(contentRoot) ? Directory.GetCurrentDirectory() : contentRoot,
            "appsettings.json"));
    }

    /// <summary>Must run before the host is built: the host cannot load broken JSON.</summary>
    public static string? CheckFile(string path)
    {
        if (!File.Exists(path))
            return null; // reported by Validate, which knows whether a setting is missing

        try
        {
            using var _ = JsonDocument.Parse(File.ReadAllText(path), new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            });
            return null;
        }
        catch (JsonException e)
        {
            return $"DDS policy agent cannot start: Config file {path} is not valid JSON: "
                + $"line {(e.LineNumber ?? 0) + 1}. Correct that line, then {RestartHint}";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return $"DDS policy agent cannot start: Config file {path} cannot be read ({e.Message}). "
                + "The agent must run as root.";
        }
    }

    /// <summary>Reads the settings the way the host does and checks them.</summary>
    public static string? Check(IConfiguration configuration, string path)
    {
        AgentConfig config;
        try
        {
            config = configuration.GetSection(AgentConfig.SectionName).Get<AgentConfig>() ?? new AgentConfig();
        }
        catch (InvalidOperationException e)
        {
            return $"DDS policy agent cannot start: a setting in {path} has the wrong type. "
                + $"{e.Message} Correct it, then {RestartHint}";
        }
        return Validate(config, path) ?? CheckStateDir(config, path);
    }

    public static string? Validate(AgentConfig config, string path)
    {
        // A value may also come from the command line or the environment,
        // so a missing file only matters when something is missing.
        if (string.IsNullOrWhiteSpace(config.DeviceUrn))
        {
            return File.Exists(path)
                ? $"DDS policy agent is not set up yet: DeviceUrn is empty in {path}. {SetUpHint}"
                : $"DDS policy agent is not set up yet: Config file {path} not found. {SetUpHint}";
        }

        if (!config.DeviceUrn.StartsWith("urn:", StringComparison.Ordinal))
        {
            return $"DDS policy agent is not set up yet: DeviceUrn in {path} is \"{config.DeviceUrn}\", "
                + $"which is not a device URN. {SetUpHint}";
        }

        if (!IsNodeUrl(config.NodeBaseUrl))
        {
            return $"DDS policy agent cannot start: NodeBaseUrl in {path} is \"{config.NodeBaseUrl}\", "
                + "which is not an address the agent can use. Set it to "
                + $"unix:/Library/Application Support/DDS/dds.sock, then {RestartHint}";
        }

        if (!IsNodeKey(config.PinnedNodePubkeyB64))
        {
            return $"DDS policy agent cannot start: PinnedNodePubkeyB64 in {path} is empty or not a valid key. "
                + $"Copy node_pubkey_b64 from the output of: {NodeInfoCommand(config.NodeBaseUrl)} , "
                + $"then {RestartHint}";
        }

        if (config.PollIntervalSeconds is < 1 or > 86400)
        {
            return $"DDS policy agent cannot start: PollIntervalSeconds in {path} is "
                + $"{config.PollIntervalSeconds}. Use a number of seconds from 1 to 86400, for example 60, "
                + $"then {RestartHint}";
        }

        return null;
    }

    private static string? CheckStateDir(AgentConfig config, string path)
    {
        var stateDir = config.ResolveStateDir();
        try
        {
            Directory.CreateDirectory(stateDir);
            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return $"DDS policy agent cannot start: the folder {stateDir} (StateDir in {path}) cannot be "
                + $"created: {e.Message} The agent must run as root.";
        }
    }

    private static bool IsNodeKey(string value)
    {
        Span<byte> key = stackalloc byte[64];
        return Convert.TryFromBase64String(value.Trim(), key, out var length) && length == 32;
    }

    private static bool IsNodeUrl(string value)
    {
        if (DdsNodeHttpFactory.IsUnixSocket(value))
            return value.Length > DdsNodeHttpFactory.UnixScheme.Length;
        return Uri.TryCreate(value, UriKind.Absolute, out var uri)
            && uri.Scheme is "http" or "https";
    }

    private static string NodeInfoCommand(string baseUrl)
        => DdsNodeHttpFactory.IsUnixSocket(baseUrl)
            ? $"sudo curl --unix-socket \"{DdsNodeHttpFactory.ExtractSocketPath(baseUrl)}\" http://localhost/v1/node/info"
            : $"curl {baseUrl.TrimEnd('/')}/v1/node/info";
}
