// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Diagnostics;
using System.Text.Json;
using DDS.PolicyAgent.Client;

namespace DDS.PolicyAgent.Config;

/// <summary>
/// Checks the settings before the agent starts, so a missing or wrong one
/// gives a single line that says how to fix it. Every check returns that
/// line, or null when all is well.
/// </summary>
internal static class StartupCheck
{
    /// <summary>EX_CONFIG from sysexits.h: the configuration is wrong.</summary>
    public const int ConfigErrorExitCode = 78;

    private const string JoinHint =
        "Join this PC to a DDS domain, then run \"C:\\Program Files\\DDS\\bin\\Enroll-DdsDevice.ps1\" "
        + "as administrator.";
    private const string RestartHint =
        "restart the agent in an administrator PowerShell: Restart-Service DdsPolicyAgent";

    /// <summary>The command that writes the key of this PC's node into the settings.</summary>
    public static string PinNodeKeyCommand(string configPath)
        => "& \"C:\\Program Files\\DDS\\bin\\dds-node.exe\" stamp-agent-pubkey "
            + "--data-dir \"C:\\ProgramData\\DDS\\node-data\" "
            + $"--config-dir \"{Path.GetDirectoryName(configPath)}\"";

    /// <summary>
    /// The appsettings.json the host is going to read: next to
    /// <c>--contentRoot</c>. Without it, a Windows service looks next to
    /// the program and a console start in the current directory.
    /// </summary>
    public static string ResolveConfigPath(string[] args, bool isWindowsService)
    {
        var contentRoot = new ConfigurationBuilder()
            .AddEnvironmentVariables("DOTNET_")
            .AddCommandLine(args)
            .Build()[HostDefaults.ContentRootKey];
        if (string.IsNullOrEmpty(contentRoot))
            contentRoot = isWindowsService ? AppContext.BaseDirectory : Directory.GetCurrentDirectory();
        return Path.GetFullPath(Path.Combine(contentRoot, "appsettings.json"));
    }

    /// <summary>
    /// Shows the problem on the console, and for a service also in the
    /// Application event log: it has no console anybody sees.
    /// </summary>
    public static void Report(string problem, bool isWindowsService)
    {
        Console.Error.WriteLine(problem);
        if (!isWindowsService || !OperatingSystem.IsWindows())
            return;
        try
        {
            EventLog.WriteEntry("DdsPolicyAgent", problem, EventLogEntryType.Error, ConfigErrorExitCode);
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"(This message could not be written to the event log: {e.Message})");
        }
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
                + "The DdsPolicyAgent service must run as LocalSystem.";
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
                ? $"DDS policy agent is not set up yet: DeviceUrn is empty in {path}. {JoinHint}"
                : $"DDS policy agent is not set up yet: Config file {path} not found. {JoinHint}";
        }

        if (!config.DeviceUrn.StartsWith("urn:", StringComparison.Ordinal))
        {
            return $"DDS policy agent is not set up yet: DeviceUrn in {path} is \"{config.DeviceUrn}\", "
                + $"which is not a device URN. {JoinHint}";
        }

        if (!IsNodeUrl(config.NodeBaseUrl))
        {
            return $"DDS policy agent cannot start: NodeBaseUrl in {path} is \"{config.NodeBaseUrl}\", "
                + $"which is not an address the agent can use. Set it to pipe:dds-api, then {RestartHint}";
        }

        if (!IsNodeKey(config.PinnedNodePubkeyB64))
        {
            return $"DDS policy agent cannot start: PinnedNodePubkeyB64 in {path} is empty or not a valid key. "
                + $"Write the key of this PC's node with: {PinNodeKeyCommand(path)} , then {RestartHint}";
        }

        if (config.PollIntervalSeconds is < 1 or > 86400)
        {
            return $"DDS policy agent cannot start: PollIntervalSeconds in {path} is "
                + $"{config.PollIntervalSeconds}. Use a number of seconds from 1 to 86400, for example 60, "
                + $"then {RestartHint}";
        }

        if (config.MaxPackageBytes <= 0)
        {
            return $"DDS policy agent cannot start: MaxPackageBytes in {path} is {config.MaxPackageBytes}. "
                + $"Use a number of bytes above 0, for example 1073741824, then {RestartHint}";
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
                + $"created: {e.Message} The DdsPolicyAgent service must run as LocalSystem.";
        }
    }

    private static bool IsNodeKey(string value)
    {
        Span<byte> key = stackalloc byte[64];
        return Convert.TryFromBase64String(value.Trim(), key, out var length) && length == 32;
    }

    private static bool IsNodeUrl(string value)
    {
        if (DdsNodeHttpFactory.IsNamedPipe(value))
            return DdsNodeHttpFactory.PipeScheme.Length < value.Length;
        if (DdsNodeHttpFactory.IsUnixSocket(value))
            return DdsNodeHttpFactory.UnixScheme.Length < value.Length;
        return Uri.TryCreate(value, UriKind.Absolute, out var uri)
            && uri.Scheme is "http" or "https";
    }
}
