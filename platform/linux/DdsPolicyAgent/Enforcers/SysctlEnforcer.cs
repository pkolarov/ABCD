// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Runtime;

namespace DDS.PolicyAgent.Linux.Enforcers;

/// Applies SysctlDirective entries by maintaining a DDS-managed drop-in file at
/// `/etc/sysctl.d/60-dds-managed.conf` and reloading via `sysctl --system`.
///
/// Safety invariants:
///   - Key must match the allowlist pattern: dotted segments of alphanumeric + underscore chars.
///   - Values are validated to contain only printable ASCII with no shell metacharacters.
///   - The drop-in file is written atomically (temp + rename).
///   - `Delete` removes a key from the managed drop-in; it does not touch other drop-ins.
[SupportedOSPlatform("linux")]
public sealed class SysctlEnforcer
{
    private const string DefaultDropinPath = "/etc/sysctl.d/60-dds-managed.conf";
    // Encoding.UTF8 would write a byte order mark, which sysctl reads as part of line 1.
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly ICommandRunner _runner;
    private readonly bool _auditOnly;
    private readonly ILogger _log;
    private readonly string _dropinPath;

    public SysctlEnforcer(ICommandRunner runner, bool auditOnly, ILogger log,
        string? dropinPath = null)
    {
        _runner = runner;
        _auditOnly = auditOnly;
        _log = log;
        _dropinPath = dropinPath ?? DefaultDropinPath;
    }

    public async Task<List<DirectiveResult>> ApplyAsync(
        IReadOnlyList<JsonElement> directives, CancellationToken ct)
    {
        if (directives.Count == 0)
            return [];

        // Load the current managed drop-in (if any) into a mutable dictionary.
        var before  = LoadDropin();
        var current = new Dictionary<string, string>(before, StringComparer.Ordinal);

        var results = await DirectiveLoop.RunAsync(
            directives,
            Identify,
            (d, r) => { r.Add(Stage(d, current)); return Task.CompletedTask; },
            ct).ConfigureAwait(false);

        // A file from an agent version up to 1.8.4 starts with a byte order mark, and that
        // version did not notice a failed reload: treat every value in it as not loaded.
        var removed = before.Keys.Any(k => !current.ContainsKey(k));
        if (StartsWithBom(_dropinPath))
            before.Clear();

        var newlySet = current
            .Where(e => !before.TryGetValue(e.Key, out var old) || old != e.Value)
            .Select(e => e.Key)
            .ToHashSet(StringComparer.Ordinal);
        if (newlySet.Count == 0 && !removed)
            return results;

        await WriteDropinAsync(current, ct).ConfigureAwait(false);
        CommandResult? error;
        try
        {
            error = await ReloadAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            // Never leave values in the file that were not loaded: the next poll would
            // take them for applied.
            await WriteDropinAsync(before, CancellationToken.None).ConfigureAwait(false);
            throw;
        }
        if (error is null)
        {
            if (!_auditOnly)
                _log.LogInformation("SysctlEnforcer: wrote {Path} ({N} entries)", _dropinPath, current.Count);
            return results;
        }

        // The drop-in is also the record of what is set. Take the keys the kernel refused
        // out again, so the next poll sees them as not applied and tries once more.
        var refused = newlySet.Where(k => Mentions(error.Value, k)).ToHashSet(StringComparer.Ordinal);
        if (refused.Count == 0)
            refused = newlySet;
        if (refused.Count == 0)
        {
            _log.LogWarning("The kernel settings could not be reloaded: {Error}",
                PlainText.Describe("sysctl", error.Value));
            return results;
        }

        foreach (var key in refused)
        {
            if (before.TryGetValue(key, out var old)) current[key] = old;
            else current.Remove(key);
        }
        await WriteDropinAsync(current, ct).ConfigureAwait(false);

        return results.ConvertAll(r =>
            r.Status == DirectiveStatus.Applied && r.Tag.StartsWith(SetPrefix, StringComparison.Ordinal)
                && refused.Contains(r.Tag[SetPrefix.Length..])
                ? DirectiveResult.Failed(r.Tag,
                    $"Could not set the kernel setting {r.Tag[SetPrefix.Length..]}: {PlainText.Describe("sysctl", error.Value)}.")
                : r);
    }

    private static bool StartsWithBom(string path)
    {
        if (!File.Exists(path)) return false;
        using var stream = File.OpenRead(path);
        Span<byte> head = stackalloc byte[3];
        return stream.ReadAtLeast(head, 3, throwOnEndOfStream: false) == 3
            && head.SequenceEqual(Encoding.UTF8.Preamble);
    }

    private const string SetPrefix = "sysctl:set:";

    private static (string Tag, string Problem) Identify(JsonElement d)
    {
        var key    = PlainText.OneLine(DirectiveJson.Str(d, "key"));
        var action = PlainText.OneLine(DirectiveJson.Str(d, "action")).ToLowerInvariant();
        return ($"sysctl:{action}:{key}", $"Could not {action} the kernel setting {key}");
    }

    /// Validates one directive and applies it to the in-memory copy of the drop-in.
    private DirectiveResult Stage(JsonElement d, Dictionary<string, string> current)
    {
        var key   = DirectiveJson.Str(d, "key");
        var value = DirectiveJson.Str(d, "value");
        var (tag, problem) = Identify(d);

        if (string.IsNullOrWhiteSpace(key) || !IsValidKey(key))
            return DirectiveResult.Failed(tag,
                $"{problem}: the name is missing or not valid (expected something like net.ipv4.ip_forward). Correct the policy.");

        switch (DirectiveJson.Str(d, "action"))
        {
            case "Set":
                if (string.IsNullOrEmpty(value))
                    return DirectiveResult.Failed(tag, $"{problem}: the policy gives no value. Correct the policy.");
                if (!IsValidValue(value))
                    return DirectiveResult.Failed(tag, $"{problem}: the value contains characters that are not allowed. Correct the policy.");
                current[key] = value;
                break;

            case "Delete":
                current.Remove(key);
                break;

            default:
                return DirectiveResult.Failed(tag,
                    $"{problem}: this agent does not know that action. Update the agent or correct the policy.");
        }

        return _auditOnly ? DirectiveResult.Audited(tag) : DirectiveResult.Applied(tag);
    }

    /// sysctl names a key either as net.ipv4.x or as /proc/sys/net/ipv4/x.
    private static bool Mentions(CommandResult error, string key)
    {
        var text = error.Stderr + "\n" + error.Stdout;
        return text.Contains(key, StringComparison.Ordinal)
            || text.Contains(key.Replace('.', '/'), StringComparison.Ordinal);
    }

    private Dictionary<string, string> LoadDropin()
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);

        if (!File.Exists(_dropinPath))
            return result;

        foreach (var raw in File.ReadAllLines(_dropinPath))
        {
            var line = raw.Trim();
            if (line.StartsWith('#') || line.Length == 0)
                continue;

            var eq = line.IndexOf('=');
            if (eq < 1) continue;

            var k = line[..eq].Trim();
            var v = line[(eq + 1)..].Trim();

            if (IsValidKey(k))
                result[k] = v;
        }

        return result;
    }

    [SupportedOSPlatform("linux")]
    private async Task WriteDropinAsync(
        Dictionary<string, string> entries, CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# Managed by DDS — do not edit manually.");

        foreach (var (k, v) in entries.OrderBy(e => e.Key, StringComparer.Ordinal))
            sb.AppendLine($"{k} = {v}");

        var content = sb.ToString();

        if (_auditOnly)
        {
            _log.LogInformation(
                "[AUDIT] would write {Path} ({N} entries)", _dropinPath, entries.Count);
            return;
        }

        var dir = Path.GetDirectoryName(_dropinPath)!;
        Directory.CreateDirectory(dir);

        var tmp = _dropinPath + ".dds-tmp";
        await File.WriteAllTextAsync(tmp, content, Utf8NoBom, ct).ConfigureAwait(false);
        File.SetUnixFileMode(tmp,
            UnixFileMode.UserRead | UnixFileMode.UserWrite |
            UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        File.Move(tmp, _dropinPath, overwrite: true);
    }

    /// Loads the settings into the kernel. Returns null when the DDS settings are active,
    /// otherwise the failed command.
    private async Task<CommandResult?> ReloadAsync(CancellationToken ct)
    {
        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would run: sysctl --system");
            return null;
        }

        var all = await _runner.RunAsync("sysctl", ["--system"], ct).ConfigureAwait(false);
        if (all.Success) return null;
        if (all.NotInstalled) return all;

        // `--system` also fails for a mistake in somebody else's file. Only the DDS file
        // decides whether the DDS settings failed.
        var own = await _runner.RunAsync("sysctl", ["-p", _dropinPath], ct).ConfigureAwait(false);
        if (!own.Success) return own;
        _log.LogDebug("sysctl --system reported a problem outside the DDS file: {Error}",
            PlainText.Describe("sysctl", all));
        return null;
    }

    /// Remove sysctl keys that are no longer declared in any applicable policy.
    ///
    /// Loads the current drop-in, computes the stale set (current keys minus
    /// <paramref name="desiredKeys"/>), removes them, and rewrites the file.
    /// Returns empty if the drop-in does not exist or no keys are stale.
    public async Task<List<DirectiveResult>> ReconcileStaleKeysAsync(
        IReadOnlySet<string> desiredKeys, CancellationToken ct)
    {
        var current = LoadDropin();
        var stale = current.Keys.Where(k => !desiredKeys.Contains(k)).ToList();
        if (stale.Count == 0)
            return [];

        _log.LogDebug(
            "SysctlEnforcer reconciliation: {Count} stale key(s) to remove", stale.Count);

        foreach (var k in stale)
            current.Remove(k);

        try
        {
            await WriteDropinAsync(current, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return stale.ConvertAll(k => DirectiveResult.Failed($"sysctl:delete:{k}",
                $"Could not remove the kernel setting {k}: {PlainText.Sentence(ex.Message)}"));
        }

        // The keys are out of the file, which is the clean-up. A failed reload only
        // concerns the settings that stay.
        var error = await ReloadAsync(ct).ConfigureAwait(false);
        if (error is not null)
            _log.LogWarning("The kernel settings could not be reloaded: {Error}",
                PlainText.Describe("sysctl", error.Value));

        return stale.ConvertAll(k => _auditOnly
            ? DirectiveResult.Audited($"sysctl:delete:{k}")
            : DirectiveResult.Applied($"sysctl:delete:{k}"));
    }

    // Valid sysctl key: one or more dotted segments of [a-zA-Z0-9_], e.g. "net.ipv4.ip_forward".
    internal static bool IsValidKey(string key)
    {
        if (string.IsNullOrEmpty(key) || key.Length > 128) return false;
        foreach (var segment in key.Split('.'))
        {
            if (segment.Length == 0) return false;
            foreach (var c in segment)
                if (!char.IsAsciiLetterOrDigit(c) && c != '_') return false;
        }
        return true;
    }

    // Valid sysctl value: printable ASCII, no shell metacharacters or newlines.
    internal static bool IsValidValue(string value)
    {
        if (value.Length > 256) return false;
        foreach (var c in value)
        {
            if (c < 0x20 || c > 0x7E) return false;      // non-printable / non-ASCII
            if (c is '`' or '$' or ';' or '|' or '&' or '>' or '<' or '\\' or '"' or '\'')
                return false;
        }
        return true;
    }
}
