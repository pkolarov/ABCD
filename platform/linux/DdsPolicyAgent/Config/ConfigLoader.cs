// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using System.Text.RegularExpressions;

namespace DDS.PolicyAgent.Linux.Config;

/// Reads and checks the settings before anything else starts, so that a missing or wrong
/// setting ends in one readable line instead of a dependency-injection stack trace.
public static class ConfigLoader
{
    /// EX_CONFIG from sysexits.h. The systemd unit does not restart the agent on this
    /// code: nothing changes until somebody edits the file.
    public const int ExitCode = 78;

    /// Adds <paramref name="path"/> to <paramref name="configuration"/> and checks the result.
    /// Returns null and the settings when the agent can start, otherwise the line to print.
    public static string? Load(ConfigurationManager configuration, string? path, out AgentConfig config)
    {
        config = new AgentConfig();
        var shownPath = string.IsNullOrWhiteSpace(path) ? "appsettings.json" : path;
        var fileMissing = false;

        if (!string.IsNullOrWhiteSpace(path))
        {
            fileMissing = !File.Exists(path);
            if (!fileMissing)
            {
                var problem = CheckJson(path);
                if (problem is not null) return problem;
            }
            configuration.AddJsonFile(Path.GetFullPath(path), optional: true, reloadOnChange: true);
        }

        try
        {
            config = configuration.GetSection(AgentConfig.SectionName).Get<AgentConfig>() ?? new AgentConfig();
        }
        catch (InvalidOperationException ex)
        {
            var name = Regex.Match(ex.Message, $"'{AgentConfig.SectionName}:([A-Za-z0-9]+)'");
            return name.Success
                ? $"DDS policy agent cannot start: {name.Groups[1].Value} in {shownPath} has a value of the wrong kind. Correct it, {AgentConfig.RestartHint}."
                : $"DDS policy agent cannot start: a setting in {shownPath} has a value of the wrong kind. Correct it, {AgentConfig.RestartHint}.";
        }

        config.ConfigPath = shownPath;
        var invalid = config.Validate();
        // The settings may also come from the environment, so a missing file only matters
        // when something is missing.
        return invalid is not null && fileMissing
            ? $"DDS policy agent is not set up yet: config file {shownPath} not found. Run sudo dds-status; it names the command that sets this up."
            : invalid;
    }

    private static string? CheckJson(string path)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path), new JsonDocumentOptions
            {
                // What the configuration system accepts.
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            });
            return doc.RootElement.ValueKind == JsonValueKind.Object
                ? null
                : $"DDS policy agent cannot start: config file {path} is not valid JSON: it must start with {{. Correct it, {AgentConfig.RestartHint}.";
        }
        catch (JsonException ex)
        {
            return $"DDS policy agent cannot start: config file {path} is not valid JSON: line {(ex.LineNumber ?? 0) + 1}. Correct it, {AgentConfig.RestartHint}.";
        }
        catch (UnauthorizedAccessException)
        {
            return $"DDS policy agent cannot start: config file {path} cannot be read. The agent must run as root.";
        }
    }
}
