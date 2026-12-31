// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text;
using DDS.PolicyAgent.Linux.Runtime;

namespace DDS.PolicyAgent.Linux.Enforcers;

/// Turns command output and policy-supplied values into text that is safe and
/// readable in one log/report line.
internal static class PlainText
{
    private const int MaxLength = 300;

    /// Which package provides a command, for "install the ... package" hints.
    private static readonly Dictionary<string, string> PackageFor = new(StringComparer.Ordinal)
    {
        ["visudo"]  = "sudo",
        ["useradd"] = "shadow (named passwd on Debian and Ubuntu)",
        ["usermod"] = "shadow (named passwd on Debian and Ubuntu)",
        ["userdel"] = "shadow (named passwd on Debian and Ubuntu)",
        ["gpasswd"] = "shadow (named passwd on Debian and Ubuntu)",
        ["sysctl"]  = "procps",
    };

    /// Collapses whitespace and control characters (command output and policy values
    /// are untrusted) and limits the length.
    internal static string OneLine(string? text)
    {
        if (string.IsNullOrEmpty(text)) return string.Empty;
        var sb = new StringBuilder();
        foreach (var c in text)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                if (sb.Length > 0 && sb[^1] != ' ') sb.Append(' ');
            }
            else
            {
                sb.Append(c);
            }
            if (sb.Length >= MaxLength)
            {
                sb.Append("...");
                break;
            }
        }
        return sb.ToString().TrimEnd();
    }

    /// The text as one line that ends like a sentence, so another one can follow it.
    internal static string Sentence(string? text)
        => OneLine(text).TrimEnd('.', ' ') + ".";

    /// Why a command failed, e.g. "useradd: UID 1000 is not unique (useradd exit 4)".
    /// No trailing full stop.
    internal static string Describe(string command, CommandResult result)
    {
        var name = Path.GetFileName(command);
        if (result.NotInstalled)
        {
            var text = $"{name} is not installed on this machine";
            return PackageFor.TryGetValue(name, out var package)
                ? $"{text}. Install the {package} package"
                : text;
        }

        var detail = OneLine(string.IsNullOrWhiteSpace(result.Stderr) ? result.Stdout : result.Stderr)
            .TrimEnd('.');
        return detail.Length == 0
            ? $"{name} failed (exit {result.ExitCode})"
            : $"{detail} ({name} exit {result.ExitCode})";
    }
}
