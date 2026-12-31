// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Runtime.Versioning;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Enforcers;

namespace DDS.PolicyAgent.Linux.Runtime;

/// Settings that exist once on a machine but that several policies set differently, for
/// example a general policy and an exception for some machines. The policy published last
/// wins. Without this, an older policy that is tried again every minute takes the machine
/// back from the newer one, and the settings of a withdrawn policy stay in force although
/// another policy still sets them.
[SupportedOSPlatform("linux")]
internal static class SharedSettings
{
    private const string Ssh = "ssh";

    /// Per policy id: its settings that are not used, each with the policy that wins.
    public static Dictionary<string, Dictionary<string, string>> Overruled(
        IEnumerable<(string PolicyId, ulong PublishedAt, JsonElement Linux)> enforced)
    {
        var overruled = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        var all = enforced
            .OrderBy(p => p.PublishedAt).ThenBy(p => p.PolicyId, StringComparer.Ordinal)
            .SelectMany(p => Settings(p.Linux).Select(s => (p.PolicyId, s.Name, s.Content)));
        foreach (var setting in all.GroupBy(s => s.Name, StringComparer.Ordinal))
        {
            var winner = setting.Last();
            foreach (var other in setting)
            {
                if (other.PolicyId == winner.PolicyId || other.Content == winner.Content)
                    continue;
                if (!overruled.TryGetValue(other.PolicyId, out var names))
                    overruled[other.PolicyId] = names = new(StringComparer.Ordinal);
                names[other.Name] = winner.PolicyId;
            }
        }
        return overruled;
    }

    /// The name of the one thing on the machine that a directive sets, or null when several
    /// policies can ask for it together (accounts, packages, service actions).
    public static string? NameOf(string section, JsonElement directive)
        => section switch
        {
            Ssh       => "ssh section",
            "sudoers" => $"sudo rule {DirectiveJson.Str(directive, "filename")}",
            "files"   => $"file {DirectiveJson.Str(directive, "path")}",
            "sysctl"  => $"sysctl setting {DirectiveJson.Str(directive, "key")}",
            "systemd" when DirectiveJson.Str(directive, "action") is "ConfigureDropin" or "RemoveDropin"
                      => $"systemd drop-in {DirectiveJson.Str(directive, "unit")}/{DirectiveJson.Str(directive, "dropin_name")}",
            _         => null,
        };

    public static DirectiveResult NotUsed(string name, string winner)
        => DirectiveResult.Skipped($"overruled:{name}",
            $"The {PlainText.OneLine(name)} of this policy is not used, because the policy {winner} also sets it and was published later. Set it in one policy only.");

    private static IEnumerable<(string Name, string Content)> Settings(JsonElement linux)
    {
        foreach (var section in linux.EnumerateObject())
        {
            if (section.Name == Ssh && SshdEnforcer.HasValidDirectives(section.Value))
                yield return (NameOf(Ssh, section.Value)!, section.Value.GetRawText());
            if (section.Value.ValueKind != JsonValueKind.Array)
                continue;
            foreach (var directive in section.Value.EnumerateArray())
                if (NameOf(section.Name, directive) is { } name)
                    yield return (name, directive.GetRawText());
        }
    }
}
