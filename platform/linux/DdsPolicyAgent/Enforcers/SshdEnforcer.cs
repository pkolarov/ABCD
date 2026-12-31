// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Runtime;

namespace DDS.PolicyAgent.Linux.Enforcers;

/// Applies an SshdPolicy by writing a DDS-managed drop-in at
/// `/etc/ssh/sshd_config.d/60-dds.conf` and reloading sshd via
/// `systemctl reload sshd` (or `ssh` on distros that use that unit name).
///
/// Safety invariants:
///   - Only the fields present in the policy are written; absent fields are omitted.
///   - PermitRootLogin value is restricted to known safe enum strings.
///   - AllowUsers / AllowGroups entries must pass the same username-safety check
///     as UserEnforcer.
///   - The drop-in is written atomically (temp + rename); original sshd_config is
///     never touched.
///   - `sshd -t` must accept the new configuration before sshd is told to use it.
///     Otherwise the previous drop-in is put back: a configuration sshd rejects would
///     lock everybody out at the next restart.
///   - A list of names with an entry that is not valid is not used in part: AllowUsers
///     without that person would lock them out. The list that is active stays.
///   - A setting counts as applied only when `sshd -T` shows it.
///   - Settings that never worked with an agent up to 1.8.4 are not switched on by the
///     upgrade alone, see <see cref="HoldBack"/>.
///   - Passing `null` for the policy removes the drop-in entirely. Only the
///     reconciliation pass does that, once no policy declares ssh settings any more.
[SupportedOSPlatform("linux")]
public sealed class SshdEnforcer
{
    private const string DefaultDropinPath = "/etc/ssh/sshd_config.d/60-dds.conf";
    // Full path: older sshd versions refuse to run, even for -t, without one.
    internal const string SshdBinary = "/usr/sbin/sshd";
    private const string DefaultPrivsepDir = "/run/sshd";
    internal const string RemoveTag = "sshd:remove";
    private const string DropinTag = "sshd:dropin";
    private const string SetTag = "sshd:set:";

    private static readonly HashSet<string> ValidPermitRootLogin =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "yes", "no", "prohibit-password", "forced-commands-only"
        };

    private readonly ICommandRunner _runner;
    private readonly bool _auditOnly;
    private readonly ILogger _log;
    private readonly string _dropinPath;
    private readonly string _privsepDir;

    public SshdEnforcer(ICommandRunner runner, bool auditOnly, ILogger log,
        string? dropinPath = null, string? privsepDir = null)
    {
        _runner = runner;
        _auditOnly = auditOnly;
        _log = log;
        _dropinPath = dropinPath ?? DefaultDropinPath;
        _privsepDir = privsepDir ?? DefaultPrivsepDir;
    }

    /// Apply the given policy object (deserialized from the `ssh` field of
    /// `LinuxSettings`).  Pass a `null`-valued JsonElement to remove the drop-in.
    /// A policy without a single valid setting changes nothing.
    public async Task<List<DirectiveResult>> ApplyAsync(JsonElement? policy, CancellationToken ct)
    {
        // Null / absent ssh field → remove our drop-in if present.
        if (policy is null || policy.Value.ValueKind != JsonValueKind.Object)
        {
            if (!File.Exists(_dropinPath))
                return [];
            var removeError = await ReplaceDropinAsync(null, ct).ConfigureAwait(false);
            return [removeError is null
                ? Done(RemoveTag)
                : DirectiveResult.Failed(RemoveTag, $"Could not take the DDS SSH settings away again: {removeError}")];
        }

        var (lines, wrongLists, results) = Parse(policy.Value);
        var exists = File.Exists(_dropinPath);
        var isUnreadable = exists && StartsWithBom(File.ReadAllBytes(_dropinPath));
        if (lines.Count == 0 && !isUnreadable)
            return results;
        if (exists && !isUnreadable)
            lines.AddRange(File.ReadAllLines(_dropinPath)
                .Where(l => wrongLists.Any(o => l.StartsWith(o + " ", StringComparison.Ordinal))));

        var sb = new StringBuilder();
        sb.AppendLine("# Managed by DDS — do not edit manually.");
        foreach (var line in lines)
            sb.AppendLine(line);

        // GetBytes adds no byte order mark (File.WriteAllText with Encoding.UTF8 does). sshd
        // rejects a file with one: "Bad configuration option: \357\273\277#".
        // Without a line there is only the unreadable file of an older agent to take away.
        var error = await ReplaceDropinAsync(
            lines.Count == 0 ? null : Encoding.UTF8.GetBytes(sb.ToString()), ct).ConfigureAwait(false);
        if (error is not null)
        {
            // One file, one outcome: none of the settings is active.
            results.RemoveAll(r => r.Status == DirectiveStatus.Applied);
            results.Insert(0, DirectiveResult.Failed(DropinTag, error));
        }
        else if (!_auditOnly)
        {
            await FailOverriddenAsync(lines, results, ct).ConfigureAwait(false);
        }
        return _auditOnly
            ? results.ConvertAll(r => r.Status == DirectiveStatus.Applied ? DirectiveResult.Audited(r.Tag) : r)
            : results;
    }

    /// For a policy that an agent up to 1.8.4 reported as applied. It wrote a file sshd
    /// rejects, so nobody knows whether people can still sign in with these settings.
    /// Returns null when they are in the file and readable (somebody repaired it, or
    /// another policy sets the same), otherwise why they are not used.
    public DirectiveResult? HoldBack(JsonElement policy)
    {
        var (lines, _, _) = Parse(policy);
        if (lines.Count == 0)
            return null;
        if (File.Exists(_dropinPath))
        {
            if (!StartsWithBom(File.ReadAllBytes(_dropinPath)))
            {
                if (!lines.Except(File.ReadAllLines(_dropinPath)).Any())
                    return null;
            }
            else
            {
                // sshd never read this file, so it needs no reload; but it could not start
                // again as long as the file is there.
                File.Delete(_dropinPath);
                _log.LogInformation("SshdEnforcer: deleted {Path}, which an older agent wrote and sshd could not read", _dropinPath);
            }
        }
        return DirectiveResult.Failed("sshd:onhold",
            $"The SSH settings of this policy ({PlainText.OneLine(string.Join(", ", lines))}) were never active on this machine, because agents up to version 1.8.4 saved them in a form that sshd does not accept. The upgrade does not switch them on, because that could lock people out. Check that you can still sign in with them, then publish the policy again with --auto-version.");
    }

    private DirectiveResult Done(string tag)
        => _auditOnly ? DirectiveResult.Audited(tag) : DirectiveResult.Applied(tag);

    /// sshd uses the first value it reads, so a file that sorts before the DDS one (such as
    /// 50-cloud-init.conf on cloud images) silently wins, and an sshd_config without an
    /// Include line never reads the DDS file. Such settings are not applied.
    private async Task FailOverriddenAsync(
        List<string> lines, List<DirectiveResult> results, CancellationToken ct)
    {
        var active = await _runner.RunAsync(SshdBinary, ["-T"], ct).ConfigureAwait(false);
        // Not every sshd can answer: no server, no host keys yet, or a Match block that
        // older versions cannot print. Then nothing is known, as before.
        if (!active.Success || string.IsNullOrWhiteSpace(active.Stdout))
            return;

        var words = active.Stdout
            .Split('\n', StringSplitOptions.TrimEntries)
            .Select(l => l.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .ToList();
        foreach (var line in lines)
        {
            var wanted = line.Split(' ');
            var used = words
                .Where(w => w.Length > 1 && w[0].Equals(wanted[0], StringComparison.OrdinalIgnoreCase))
                .SelectMany(w => w.Skip(1))
                // The old name of the same value; some versions print it.
                .Select(v => v == "without-password" ? "prohibit-password" : v)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (wanted.Skip(1).All(used.Contains))
                continue;

            var i = results.FindIndex(r => r.Tag.StartsWith($"{SetTag}{wanted[0]}=", StringComparison.Ordinal));
            if (i >= 0)
                results[i] = DirectiveResult.Failed($"{SetTag}{wanted[0]}",
                    $"The SSH setting \"{line}\" has no effect on this machine{(used.Count == 0 ? "" : $", sshd still uses {string.Join(' ', used)}")}. Another file sets it first, or sshd does not read {Path.GetDirectoryName(_dropinPath)}. Check the lines {wanted[0]} and Include in /etc/ssh/sshd_config and in the files of that folder.");
        }
    }

    private static bool StartsWithBom(byte[] content) => content is [0xEF, 0xBB, 0xBF, ..];

    /// Turns the policy into sshd_config lines plus one result per setting. Settings
    /// that are not valid become failures and produce no line. WrongLists names the lists
    /// that have an entry that is not valid.
    private static (List<string> Lines, List<string> WrongLists, List<DirectiveResult> Results) Parse(JsonElement p)
    {
        var lines   = new List<string>();
        var wrong   = new List<string>();
        var results = new List<DirectiveResult>();

        void Set(string option, string value, string shown)
        {
            lines.Add($"{option} {value}");
            results.Add(DirectiveResult.Applied($"{SetTag}{option}={shown}"));
        }

        void Bool(string field, string option)
        {
            if (p.TryGetProperty(field, out var el) && el.ValueKind is JsonValueKind.True or JsonValueKind.False)
                Set(option, el.GetBoolean() ? "yes" : "no", el.GetBoolean().ToString());
        }

        void Names(string field, string option)
        {
            if (!p.TryGetProperty(field, out var el) || el.ValueKind != JsonValueKind.Array)
                return;
            var names = new List<string>();
            var isWrong = false;
            foreach (var item in el.EnumerateArray())
            {
                var name = item.ValueKind == JsonValueKind.String ? item.GetString() : null;
                if (string.IsNullOrWhiteSpace(name))
                    continue;
                names.Add(name);
                if (IsValidName(name))
                    continue;
                isWrong = true;
                results.Add(DirectiveResult.Failed($"{SetTag}{option}",
                    $"The SSH setting {field} contains {PlainText.OneLine(name)}, which is not a valid name, so this list was not changed. Correct the policy."));
            }
            if (isWrong)
                wrong.Add(option);
            else if (names.Count > 0)
                Set(option, string.Join(' ', names), string.Join(',', names));
        }

        Bool("password_authentication", "PasswordAuthentication");
        Bool("pubkey_authentication", "PubkeyAuthentication");

        if (DirectiveJson.Str(p, "permit_root_login") is { } rootLogin)
        {
            if (ValidPermitRootLogin.Contains(rootLogin))
                Set("PermitRootLogin", rootLogin, rootLogin);
            else
                results.Add(DirectiveResult.Failed($"{SetTag}PermitRootLogin",
                    $"The SSH setting permit_root_login cannot be {PlainText.OneLine(rootLogin)}. Use yes, no, prohibit-password or forced-commands-only."));
        }

        Names("allow_users", "AllowUsers");
        Names("allow_groups", "AllowGroups");
        return (lines, wrong, results);
    }

    /// Returns true if <paramref name="policy"/> is an object that would produce at
    /// least one valid sshd directive, or keeps a list that is active because its new
    /// version has a mistake. Used by the Worker to determine whether any
    /// current policy "owns" the DDS sshd drop-in; if no policy returns true the
    /// reconciliation pass removes the drop-in regardless of content-hash state.
    internal static bool HasValidDirectives(JsonElement policy)
        => policy.ValueKind == JsonValueKind.Object
            && Parse(policy) is var (lines, wrongLists, _)
            && lines.Count + wrongLists.Count > 0;

    /// Puts <paramref name="content"/> in place (null: removes the drop-in), checks it and
    /// makes sshd use it. When any step fails the previous drop-in is put back, so the
    /// file always matches what sshd is running and the next poll tries again.
    /// Returns null on success, otherwise a sentence for the report.
    private async Task<string?> ReplaceDropinAsync(byte[]? content, CancellationToken ct)
    {
        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would {What} {Path} and run: systemctl reload sshd",
                content is null ? "remove" : "write", _dropinPath);
            return null;
        }

        var previous = File.Exists(_dropinPath)
            ? await File.ReadAllBytesAsync(_dropinPath, ct).ConfigureAwait(false)
            : null;
        // Agent versions up to 1.8.4 wrote a byte order mark, so sshd never accepted that
        // file. It must not be put back, whatever happens below.
        if (previous is not null && StartsWithBom(previous))
            previous = null;
        if (content is not null && previous is not null && previous.AsSpan().SequenceEqual(content))
            return null;

        try
        {
            WriteOrDelete(content);
            var check = await TestConfigAsync(ct).ConfigureAwait(false);
            string? error = null;
            if (check.NotInstalled)
            {
                // Nothing to reload; the settings are in place for when a server is installed.
                _log.LogInformation("SshdEnforcer: there is no OpenSSH server on this machine; the settings are saved for later");
            }
            else if (!check.Success)
            {
                WriteOrDelete(previous);
                // Is it the DDS file, or was the configuration broken before?
                var without = await TestConfigAsync(ct).ConfigureAwait(false);
                return without.Success
                    ? $"sshd rejected the DDS SSH settings, so they were not applied: {PlainText.Describe(SshdBinary, check)}. The previous SSH configuration is still active."
                    : $"The SSH configuration on this machine already has a mistake that does not come from DDS, so the DDS SSH settings were not changed: {PlainText.Describe(SshdBinary, without)}. Correct it soon: sshd cannot restart until then.";
            }
            else
            {
                error = await ReloadSshdAsync(ct).ConfigureAwait(false);
            }

            if (error is not null)
                WriteOrDelete(previous);
            else
                _log.LogInformation("SshdEnforcer: {What} {Path}", content is null ? "removed" : "wrote", _dropinPath);
            return error;
        }
        catch
        {
            WriteOrDelete(previous);
            throw;
        }
    }

    private void WriteOrDelete(byte[]? content)
    {
        if (content is null)
        {
            File.Delete(_dropinPath);
            return;
        }

        Directory.CreateDirectory(Path.GetDirectoryName(_dropinPath)!);
        var tmp = _dropinPath + ".dds-tmp";
        File.WriteAllBytes(tmp, content);
        File.SetUnixFileMode(tmp,
            UnixFileMode.UserRead | UnixFileMode.UserWrite |
            UnixFileMode.GroupRead);
        File.Move(tmp, _dropinPath, overwrite: true);
    }

    private async Task<CommandResult> TestConfigAsync(CancellationToken ct)
    {
        var check = await _runner.RunAsync(SshdBinary, ["-t"], ct).ConfigureAwait(false);
        // sshd looks for its host keys after it accepted the configuration. They are missing
        // until its first start on distributions that create them then.
        if (check.Stderr?.Contains("no hostkeys available", StringComparison.OrdinalIgnoreCase) == true)
            return default;
        if (check.Success
            || check.Stderr?.Contains("privilege separation directory", StringComparison.OrdinalIgnoreCase) != true)
            return check;

        // Debian and Ubuntu create this folder only while the SSH service runs, and with
        // socket activation it is not running most of the time.
        Directory.CreateDirectory(_privsepDir,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        return await _runner.RunAsync(SshdBinary, ["-t"], ct).ConfigureAwait(false);
    }

    /// Returns null when sshd uses the new settings (or will when it starts), otherwise a
    /// sentence for the report.
    private async Task<string?> ReloadSshdAsync(CancellationToken ct)
    {
        // Try "sshd" first; fall back to "ssh" for distros that use that unit name.
        var failed = new List<(string Unit, CommandResult Result)>();
        foreach (var unit in new[] { "sshd", "ssh" })
        {
            var result = await _runner.RunAsync("systemctl", ["reload", unit], ct).ConfigureAwait(false);
            if (result.Success) return null;
            if (result.NotInstalled) return await ReloadWithOpenRcAsync(ct).ConfigureAwait(false);
            failed.Add((unit, result));
        }

        // A service that is not running (stopped, or started per connection by a socket)
        // cannot be reloaded and reads the new settings when it starts.
        foreach (var (unit, result) in failed)
            if ((await _runner.RunAsync("systemctl", ["is-active", "--quiet", unit], ct).ConfigureAwait(false)).Success)
                return ReloadError(PlainText.Describe("systemctl", result));

        _log.LogInformation("SshdEnforcer: the SSH service is not running; it reads the settings when it starts");
        return null;
    }

    private async Task<string?> ReloadWithOpenRcAsync(CancellationToken ct)
    {
        var reload = await _runner.RunAsync("rc-service", ["sshd", "reload"], ct).ConfigureAwait(false);
        if (reload.Success) return null;
        var running = await _runner.RunAsync("rc-service", ["sshd", "status"], ct).ConfigureAwait(false);
        return running.Success ? ReloadError(PlainText.Describe("rc-service", reload)) : null;
    }

    private static string ReloadError(string reason)
        => $"The running SSH service could not be told to use the DDS SSH settings, so they were not applied: {reason}. The previous SSH configuration is still active.";

    // Names (users/groups) must be safe POSIX identifiers.
    internal static bool IsValidName(string name)
    {
        if (name.Length == 0 || name.Length > 32) return false;
        if (char.IsDigit(name[0])) return false;
        foreach (var c in name)
            if (!char.IsAsciiLetterOrDigit(c) && c != '_' && c != '-' && c != '.') return false;
        return true;
    }
}
