// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Runtime;

namespace DDS.PolicyAgent.Linux.Enforcers;

/// Applies LinuxSudoersDirective entries (write / delete `/etc/sudoers.d/` drop-ins).
///
/// Safety invariants:
///   - Filename must be a safe single-component stem (no path separators, no `.`, no `..`).
///   - Content is validated via `visudo -cf` before being moved into place.
///   - SHA-256 of the content is verified before writing to detect policy-server corruption.
///   - Delete is only performed for files whose path begins with the managed prefix.
///   - A rule that somebody else already put there with the same content is reported as
///     `sudoers:exists`, so it is not recorded as written by DDS and stays when the policy
///     is withdrawn.
[SupportedOSPlatform("linux")]
public sealed class SudoersEnforcer
{
    internal const string DefaultSudoersDir = "/etc/sudoers.d";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly ICommandRunner _runner;
    private readonly bool _auditOnly;
    private readonly ILogger _log;
    private readonly string _sudoersDir;

    public SudoersEnforcer(ICommandRunner runner, bool auditOnly, ILogger log, string? sudoersDir = null)
    {
        _runner = runner;
        _auditOnly = auditOnly;
        _log = log;
        _sudoersDir = sudoersDir ?? DefaultSudoersDir;
    }

    /// <param name="managedFilenames">Rules DDS wrote and still manages.</param>
    public Task<List<DirectiveResult>> ApplyAsync(
        IReadOnlyList<JsonElement> directives, CancellationToken ct,
        IReadOnlySet<string>? managedFilenames = null)
        => DirectiveLoop.RunAsync(
            directives, Identify,
            (d, results) => ApplyOneAsync(d, managedFilenames, results, ct), ct);

    private static (string Tag, string Problem) Identify(JsonElement d)
    {
        var filename = PlainText.OneLine(DirectiveJson.Str(d, "filename"));
        return DirectiveJson.Str(d, "content") is { Length: 0 }
            ? ($"sudoers:delete:{filename}", $"Could not remove the sudo rule {filename}")
            : ($"sudoers:set:{filename}", $"Could not set the sudo rule {filename}");
    }

    private async Task ApplyOneAsync(
        JsonElement d, IReadOnlySet<string>? managedFilenames,
        List<DirectiveResult> results, CancellationToken ct)
    {
        var filename      = DirectiveJson.Str(d, "filename");
        var content       = DirectiveJson.Str(d, "content");
        var contentSha256 = DirectiveJson.Str(d, "content_sha256");
        var (tag, problem) = Identify(d);

        if (string.IsNullOrWhiteSpace(filename) || content == null)
        {
            results.Add(DirectiveResult.Failed(tag,
                "A sudo rule in this policy has no file name or no content. Correct the policy."));
            return;
        }

        if (!IsSafeFilename(filename))
        {
            results.Add(DirectiveResult.Failed(tag,
                $"{problem}: the file name may only contain letters, digits, - and _. Correct the policy."));
            return;
        }

        var targetPath = Path.Combine(_sudoersDir, filename);

        // Empty content signals deletion.
        if (content.Length == 0)
        {
            DeleteDropin(targetPath);
            results.Add(Done(tag));
            return;
        }

        if (!string.IsNullOrEmpty(contentSha256) && !VerifySha256(content, contentSha256))
        {
            results.Add(DirectiveResult.Failed(tag,
                $"{problem}: the content does not match its checksum (content_sha256). Publish the policy again."));
            return;
        }

        var managed = managedFilenames?.Contains(filename) == true;
        var (error, wasThere) = await WriteDropinAsync(targetPath, content, managed, ct).ConfigureAwait(false);
        results.Add(error is not null
            ? DirectiveResult.Failed(tag, $"{problem}: {error}.")
            : wasThere
                ? Done($"sudoers:exists:{filename}",
                    $"The sudo rule {filename} was already on this machine. DDS will not remove it.")
                : Done(tag));
    }

    private DirectiveResult Done(string tag, string? note = null)
        => _auditOnly ? DirectiveResult.Audited(tag) : DirectiveResult.Applied(tag, note);

    /// Error is null on success, otherwise the reason the rule was not activated. WasThere:
    /// DDS did not write this rule and there was nothing to change.
    [SupportedOSPlatform("linux")]
    private async Task<(string? Error, bool WasThere)> WriteDropinAsync(
        string targetPath, string content, bool managed, CancellationToken ct)
    {
        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would write sudoers drop-in {P} ({N} bytes)",
                targetPath, content.Length);
            return (null, false);
        }

        if (!Directory.Exists(_sudoersDir))
            return ($"sudo is not installed on this machine ({_sudoersDir} is missing). Install the sudo package", false);

        // Write to a temp file, validate, then move into place. sudo ignores names with a dot.
        var tmp = targetPath + ".dds-tmp";
        try
        {
            WriteTemp(tmp, content);

            var check = await _runner.RunAsync("visudo", ["-cf", tmp], ct).ConfigureAwait(false);
            if (check.NotInstalled)
                return (PlainText.Describe("visudo", check), false);
            if (!check.Success)
                return ($"the rule has a mistake and was not activated: {PlainText.Describe("visudo", check)}", false);

            var previous = File.Exists(targetPath)
                ? await File.ReadAllTextAsync(targetPath, ct).ConfigureAwait(false)
                : null;
            var isNew = previous != content;
            if (!isNew && !managed && await SudoReadsAsync(targetPath, ct).ConfigureAwait(false))
                return (null, true);
            File.Move(tmp, targetPath, overwrite: true);

            // A rule that is fine alone can break all of sudo, for example with an alias
            // that another file defines too. Then nobody could become root any more.
            var all = await _runner.RunAsync("visudo", ["-c"], ct).ConfigureAwait(false);
            if (!all.Success)
            {
                if (isNew && previous is not null)
                {
                    WriteTemp(tmp, previous);
                    File.Move(tmp, targetPath, overwrite: true);
                }
                else
                {
                    File.Delete(targetPath);
                }

                if ((await _runner.RunAsync("visudo", ["-c"], ct).ConfigureAwait(false)).Success)
                    return ($"together with the other sudo rules of this machine it has a mistake, so it was not activated: {PlainText.Describe("visudo", all)}", false);

                // Something else is wrong, also without this rule. That is not its fault.
                WriteTemp(tmp, content);
                File.Move(tmp, targetPath, overwrite: true);
            }

            _log.Log(isNew ? LogLevel.Information : LogLevel.Debug, "SudoersEnforcer: wrote {P}", targetPath);
            return (null, false);
        }
        finally
        {
            if (File.Exists(tmp))
                File.Delete(tmp);
        }
    }

    /// sudo refuses a file that does not belong to root or that others may write.
    [SupportedOSPlatform("linux")]
    private async Task<bool> SudoReadsAsync(string path, CancellationToken ct)
        => await FileState.ReadAsync(_runner, path, ct).ConfigureAwait(false)
            is { Uid: "0", OthersCanWrite: false };

    [SupportedOSPlatform("linux")]
    private static void WriteTemp(string tmp, string content)
    {
        // Not ASCII: that would silently turn every other character into '?', which
        // is a wildcard in a sudoers rule.
        File.WriteAllText(tmp, content, Utf8NoBom);
        File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.GroupRead);
    }

    private void DeleteDropin(string targetPath)
    {
        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would delete sudoers drop-in {P}", targetPath);
            return;
        }

        if (File.Exists(targetPath))
        {
            File.Delete(targetPath);
            _log.LogInformation("SudoersEnforcer: deleted {P}", targetPath);
        }
    }

    /// Deletes each sudoers drop-in whose filename is in <paramref name="staleFilenames"/>.
    /// Only filenames that pass <see cref="IsSafeFilename"/> are removed; others are skipped.
    public Task<List<DirectiveResult>> ReconcileStaleSudoersAsync(
        IReadOnlySet<string> staleFilenames, CancellationToken ct)
        => DirectiveLoop.RunAsync(
            staleFilenames,
            f => ($"sudoers:delete:{f}", $"Could not remove the sudo rule {f}"),
            (filename, results) =>
            {
                var tag = $"sudoers:delete:{filename}";
                if (!IsSafeFilename(filename))
                {
                    results.Add(DirectiveResult.Skipped(tag,
                        $"Ignored the stored sudo rule name {PlainText.OneLine(filename)}: it is not valid."));
                    return Task.CompletedTask;
                }
                DeleteDropin(Path.Combine(_sudoersDir, filename));
                results.Add(Done(tag));
                return Task.CompletedTask;
            },
            ct);

    internal static bool IsSafeFilename(string name)
    {
        if (name.Length == 0 || name.Length > 64) return false;
        if (name.Contains('/') || name.Contains('\\')) return false;
        if (name == "." || name == "..") return false;
        foreach (var c in name)
            if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_') return false;
        return true;
    }

    private static bool VerifySha256(string content, string expectedHex)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(content));
        var actual = Convert.ToHexString(hash).ToLowerInvariant();
        return actual == expectedHex.ToLowerInvariant();
    }
}
