// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Runtime;

namespace DDS.PolicyAgent.Linux.Enforcers;

/// Applies LinuxFileDirective entries (set / delete / ensure-dir).
///
/// Safety invariants:
///   - Path must be absolute, normalised (no `..`), and under an allowlisted root.
///   - Delete is only applied to paths in the DDS-managed set.
///   - SHA-256 of decoded content is verified before writing.
///   - Files are written atomically via a temp file + rename in the same directory.
///   - A file that already was exactly as the policy wants it is reported as `file:exists`,
///     never as `file:set`, so it is not recorded as written by DDS and stays when the
///     policy is withdrawn.
public sealed class FileEnforcer
{
    /// Filesystem roots the agent is permitted to write under (§14.6.4).
    /// Paths outside these prefixes are rejected at the IsSafePath gate regardless
    /// of DDS-managed status, preventing even an attacker-controlled-but-valid policy
    /// from touching /etc/passwd, /boot, user home directories, etc.
    internal static readonly string[] AllowedPrefixes =
    [
        "/etc/dds/",
        "/etc/ssh/sshd_config.d/",
        "/etc/sysctl.d/",
        "/etc/systemd/system/",
        "/usr/local/lib/dds/",
    ];

    private readonly ICommandRunner _runner;
    private readonly bool _auditOnly;
    private readonly ILogger _log;
    private readonly string[] _allowedPrefixes;

    public FileEnforcer(ICommandRunner runner, bool auditOnly, ILogger log,
        string[]? allowedPrefixes = null)
    {
        _runner = runner;
        _auditOnly = auditOnly;
        _log = log;
        _allowedPrefixes = allowedPrefixes ?? AllowedPrefixes;
    }

    public Task<List<DirectiveResult>> ApplyAsync(
        IReadOnlyList<JsonElement> directives,
        IReadOnlySet<string> managedPaths,
        CancellationToken ct)
        => DirectiveLoop.RunAsync(
            directives, Identify, (d, results) => ApplyOneAsync(d, managedPaths, results, ct), ct);

    private static (string Tag, string Problem) Identify(JsonElement d)
    {
        var path   = PlainText.OneLine(DirectiveJson.Str(d, "path"));
        var action = PlainText.OneLine(DirectiveJson.Str(d, "action"));
        var verb = action switch
        {
            "Set"       => "write",
            "EnsureDir" => "create the folder",
            _           => action.ToLowerInvariant(),
        };
        // The exact path: the tag goes into the inventory, and clean-up deletes what is there.
        return ($"file:{action.ToLowerInvariant()}:{DirectiveJson.Str(d, "path")}", $"Could not {verb} {path}");
    }

    private async Task ApplyOneAsync(
        JsonElement d, IReadOnlySet<string> managedPaths,
        List<DirectiveResult> results, CancellationToken ct)
    {
        var path   = DirectiveJson.Str(d, "path");
        var action = DirectiveJson.Str(d, "action");
        var (tag, problem) = Identify(d);

        if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(action))
        {
            results.Add(DirectiveResult.Failed(tag,
                "A file entry in this policy has no path or no action. Correct the policy."));
            return;
        }

        if (!IsSafePath(path, _allowedPrefixes))
        {
            results.Add(DirectiveResult.Failed(tag,
                $"{problem}: DDS may only manage files under {string.Join(", ", _allowedPrefixes)}, and the path may not contain \"..\" or end with /. Correct the policy."));
            return;
        }

        string? error;
        switch (action)
        {
            case "Set":
                (error, var wasThere) = await ApplySetAsync(
                    path, d, managedPaths.Contains(path), ct).ConfigureAwait(false);
                if (wasThere)
                {
                    results.Add(Done($"file:exists:{path}",
                        $"{path} was already on this machine with this content. DDS will not delete it."));
                    return;
                }
                break;

            case "Delete":
                if (!managedPaths.Contains(path))
                {
                    if (!Path.Exists(path))
                    {
                        results.Add(Done($"file:absent:{path}", $"{path} does not exist, so there was nothing to delete."));
                        return;
                    }
                    results.Add(DirectiveResult.Skipped(tag,
                        $"Did not delete {path}: DDS did not create it. If it should go, delete it by hand on this machine."));
                    return;
                }
                results.Add(Done(tag, DeleteManaged(path)));
                return;

            case "EnsureDir":
                error = await ApplyEnsureDirAsync(path, d, ct).ConfigureAwait(false);
                break;

            default:
                error = "this agent does not know that action. Update the agent or correct the policy";
                break;
        }

        results.Add(error is null ? Done(tag) : DirectiveResult.Failed(tag, $"{problem}: {error}."));
    }

    private DirectiveResult Done(string tag, string? note = null)
        => _auditOnly ? DirectiveResult.Audited(tag) : DirectiveResult.Applied(tag, note);

    /// Error is null on success, otherwise the reason the file was not written. WasThere: DDS
    /// did not write this file and there was nothing to change.
    private async Task<(string? Error, bool WasThere)> ApplySetAsync(
        string path, JsonElement d, bool managed, CancellationToken ct)
    {
        var contentB64 = DirectiveJson.Str(d, "content_b64");
        if (string.IsNullOrEmpty(contentB64))
            return ("the policy has no content for it (content_b64). Correct the policy", false);

        byte[] bytes;
        try { bytes = Convert.FromBase64String(contentB64); }
        catch (FormatException)
        {
            return ("its content is not valid base64 (content_b64). Correct the policy", false);
        }

        var expectedSha = DirectiveJson.Str(d, "content_sha256");
        if (expectedSha is not null)
        {
            var actualSha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            if (!string.Equals(actualSha, expectedSha.ToLowerInvariant(), StringComparison.Ordinal))
                return ("the content does not match its checksum (content_sha256). Publish the policy again", false);
        }

        var invalid = CheckOwnerAndMode(d);
        if (invalid is not null)
            return (invalid, false);

        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would write {P} ({N} bytes)", path, bytes.Length);
            return (null, false);
        }

        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        // A policy that keeps failing is applied every minute; the log needs one line for it.
        var isSame = File.Exists(path) && bytes.AsSpan().SequenceEqual(File.ReadAllBytes(path));
        if (isSame && !managed && await HasOwnerAndModeAsync(path, d, ct).ConfigureAwait(false))
            return (null, true);

        var tmp = path + ".dds-tmp";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        // Content that not everybody may read must not be readable before chmod runs.
        if (DirectiveJson.Str(d, "mode") is not null && !OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        try
        {
            await using (var stream = new FileStream(tmp, options))
                await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
            // A file with the wrong owner or permissions must not go live.
            var error = await ApplyOwnerAndModeAsync(tmp, d, ct).ConfigureAwait(false);
            if (error is not null)
                return (error, false);
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
                File.Delete(tmp);
        }
        _log.Log(isSame ? LogLevel.Debug : LogLevel.Information, "FileEnforcer: wrote {P}", path);
        return (null, false);
    }

    /// Whether a file already has the owner and the permissions the policy asks for. When it
    /// asks for none, DDS makes files that belong to root and that nobody else can change. A
    /// file that somebody else can change does not count: the content would not last.
    private async Task<bool> HasOwnerAndModeAsync(string path, JsonElement d, CancellationToken ct)
    {
        var state = await FileState.ReadAsync(_runner, path, ct).ConfigureAwait(false);
        return state is not null
            && (DirectiveJson.Str(d, "owner") is { } owner ? state.IsOwnedBy(owner) : state.Uid == "0")
            && (DirectiveJson.Str(d, "mode") is { } mode
                ? state.Mode == Convert.ToInt32(mode, 8)
                : !state.OthersCanWrite);
    }

    /// Deletes a file DDS wrote. Folders are left in place: other files may have been
    /// put there since. Returns a note when there is something to tell.
    private string? DeleteManaged(string path)
    {
        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would delete {P}", path);
            return null;
        }

        if (Directory.Exists(path))
            return $"The folder {path} was left in place.";

        if (File.Exists(path))
        {
            File.Delete(path);
            _log.LogInformation("FileEnforcer: deleted {P}", path);
        }
        return null;
    }

    private async Task<string?> ApplyEnsureDirAsync(string path, JsonElement d, CancellationToken ct)
    {
        var invalid = CheckOwnerAndMode(d);
        if (invalid is not null)
            return invalid;

        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would ensure dir {P}", path);
            return null;
        }

        var isThere = Directory.Exists(path);
        Directory.CreateDirectory(path);
        var error = await ApplyOwnerAndModeAsync(path, d, ct).ConfigureAwait(false);
        if (error is null)
            _log.Log(isThere ? LogLevel.Debug : LogLevel.Information, "FileEnforcer: ensured dir {P}", path);
        return error;
    }

    private static string? CheckOwnerAndMode(JsonElement d)
    {
        if (DirectiveJson.Str(d, "owner") is { } owner && !IsSafeOwner(owner))
            return $"the owner {PlainText.OneLine(owner)} is not valid (use user or user:group). Correct the policy";
        if (DirectiveJson.Str(d, "mode") is { } mode && !IsSafeMode(mode))
            return $"the mode {PlainText.OneLine(mode)} is not valid (use 3 or 4 digits such as 0644). Correct the policy";
        return null;
    }

    private async Task<string?> ApplyOwnerAndModeAsync(string path, JsonElement d, CancellationToken ct)
    {
        if (DirectiveJson.Str(d, "owner") is { } owner)
        {
            var result = await _runner.RunAsync("chown", [owner, path], ct).ConfigureAwait(false);
            if (!result.Success)
                return PlainText.Describe("chown", result);
        }

        if (DirectiveJson.Str(d, "mode") is { } mode)
        {
            var result = await _runner.RunAsync("chmod", [mode, path], ct).ConfigureAwait(false);
            if (!result.Success)
                return PlainText.Describe("chmod", result);
        }

        return null;
    }

    /// Deletes each stale DDS-managed file. Only safe, allowlisted paths are processed.
    public List<DirectiveResult> ReconcileStaleFiles(IEnumerable<string> stalePaths)
    {
        var results = new List<DirectiveResult>();
        foreach (var path in stalePaths)
        {
            var tag = $"file:delete:{path}";
            if (!IsSafePath(path, _allowedPrefixes))
            {
                results.Add(DirectiveResult.Skipped(tag,
                    $"Ignored the stored path {PlainText.OneLine(path)}: DDS may not manage files there."));
                continue;
            }
            try
            {
                results.Add(Done(tag, DeleteManaged(path)));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                results.Add(DirectiveResult.Failed(tag,
                    $"Could not delete {path}: {PlainText.Sentence(ex.Message)}"));
            }
        }
        return results;
    }

    /// Validates a path against the production allowlist. Used by tests and by the static
    /// reconcile caller path that always uses production prefixes.
    internal static bool IsSafePath(string path)
        => IsSafePath(path, AllowedPrefixes);

    internal static bool IsSafePath(string path, string[] allowedPrefixes)
    {
        if (!Path.IsPathRooted(path) || path.Any(char.IsControl)) return false;
        var normalized = Path.GetFullPath(path);
        if (normalized != path.TrimEnd('/')) return false;
        return allowedPrefixes.Any(prefix =>
            normalized.StartsWith(prefix, StringComparison.Ordinal));
    }

    // Valid owner: "user" or "user:group" where each part is a POSIX name ([a-zA-Z0-9_.-]+, ≤32 chars).
    // No spaces — prevents injecting extra arguments to chown (e.g. "nobody /etc/shadow") —
    // and no "-" in front, which chown takes for an option.
    internal static bool IsSafeOwner(string owner)
    {
        if (string.IsNullOrEmpty(owner) || owner.Length > 65 || owner[0] == '-') return false;
        var parts = owner.Split(':', 2);
        foreach (var part in parts)
        {
            if (part.Length == 0 || part.Length > 32) return false;
            foreach (var c in part)
                if (!char.IsAsciiLetterOrDigit(c) && c != '_' && c != '-' && c != '.')
                    return false;
        }
        return true;
    }

    // Valid mode: 3 or 4 octal digits only (e.g. "644", "0644", "1777").
    // Rejects symbolic notation to prevent spaces and argument injection.
    internal static bool IsSafeMode(string mode)
    {
        if (mode.Length is < 3 or > 4) return false;
        foreach (var c in mode)
            if (c < '0' || c > '7') return false;
        return true;
    }
}
