// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Runtime;

namespace DDS.PolicyAgent.Linux.Enforcers;

/// Applies LinuxSystemdDirective entries (enable/disable/start/stop/restart, drop-ins).
///
/// Safety invariants:
///   - Unit name must be a safe single-component name with a recognised suffix.
///   - Drop-in filenames must pass the same single-component safety check as sudoers.
///   - After writing any drop-in the daemon is reloaded.
///   - A drop-in that somebody else already put there with the same content is reported as
///     `systemd:dropinexists`, so it is not recorded as written by DDS and stays when the
///     policy is withdrawn.
[SupportedOSPlatform("linux")]
public sealed class SystemdEnforcer
{
    private static readonly HashSet<string> AllowedSuffixes =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".service", ".socket", ".timer", ".target", ".mount",
            ".automount", ".swap", ".path", ".slice", ".scope"
        };

    private const string DefaultDropinBase = "/etc/systemd/system";
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly ICommandRunner _runner;
    private readonly bool _auditOnly;
    private readonly ILogger _log;
    private readonly string _dropinBase;

    public SystemdEnforcer(ICommandRunner runner, bool auditOnly, ILogger log,
        string? dropinBase = null)
    {
        _runner = runner;
        _auditOnly = auditOnly;
        _log = log;
        _dropinBase = dropinBase ?? DefaultDropinBase;
    }

    /// <param name="memory">What earlier attempts at this policy version already restarted.</param>
    /// <param name="unitFilesWritten">The files section of the policy wrote unit files.</param>
    /// <param name="managedDropins">Drop-ins ("unit/stem") DDS wrote and still manages.</param>
    public async Task<List<DirectiveResult>> ApplyAsync(
        IReadOnlyList<JsonElement> directives, CancellationToken ct, RestartMemory? memory = null,
        bool unitFilesWritten = false, IReadOnlySet<string>? managedDropins = null)
    {
        memory ??= new RestartMemory();
        var needReload = unitFilesWritten && directives.Count > 0;

        // systemd keeps using the old unit configuration until it is told to reload, so
        // this must happen before a unit is started or restarted, not only at the end.
        async Task ReloadIfNeededAsync(List<DirectiveResult> results)
        {
            if (!needReload) return;
            needReload = false;
            var reload = await RunCtlOrLogAsync("daemon-reload", string.Empty, ct).ConfigureAwait(false);
            if (reload.Success)
                memory.Observe(RestartMemory.DaemonReloadTag, DirectiveStatus.Applied);
            else
                results.Add(DirectiveResult.Failed(RestartMemory.DaemonReloadTag,
                    $"The service settings were saved, but systemd could not load them: {PlainText.Describe("systemctl", reload)}."));
        }

        var all = await DirectiveLoop.RunAsync(
            directives,
            Identify,
            async (d, results) =>
            {
                if (DirectiveJson.Str(d, "action") is "ConfigureDropin" or "RemoveDropin")
                {
                    var result = await ApplyDropinAsync(d, managedDropins, ct).ConfigureAwait(false);
                    if (result.Status is DirectiveStatus.Applied or DirectiveStatus.Audited)
                        needReload = true;
                    memory.Observe(result.Tag, result.Status);
                    results.Add(result);
                    return;
                }

                await ReloadIfNeededAsync(results).ConfigureAwait(false);
                results.Add(await ApplyUnitActionAsync(d, memory, ct).ConfigureAwait(false));
            },
            ct).ConfigureAwait(false);

        if (!ct.IsCancellationRequested)
            await ReloadIfNeededAsync(all).ConfigureAwait(false);
        return all;
    }

    private static (string Tag, string Problem) Identify(JsonElement d)
    {
        var unit   = PlainText.OneLine(DirectiveJson.Str(d, "unit"));
        var action = PlainText.OneLine(DirectiveJson.Str(d, "action")).ToLowerInvariant();
        var stem   = PlainText.OneLine(DirectiveJson.Str(d, "dropin_name"));
        return action switch
        {
            "configuredropin" => ($"systemd:configuredropin:{unit}/{stem}", $"Could not save the settings {stem} for {unit}"),
            "removedropin"    => ($"systemd:removedropin:{unit}/{stem}", $"Could not remove the settings {stem} for {unit}"),
            _                 => ($"systemd:{action}:{unit}", $"Could not {action} {unit}"),
        };
    }

    private DirectiveResult Done(string tag, string? note = null)
        => _auditOnly ? DirectiveResult.Audited(tag) : DirectiveResult.Applied(tag, note);

    private static string? CheckUnit(string? unit)
        => string.IsNullOrWhiteSpace(unit)
            ? "the entry has no unit name. Correct the policy"
            : IsSafeUnitName(unit)
                ? null
                : "the unit name must end in .service, .timer or another systemd unit type and may not contain a path. Correct the policy";

    private async Task<DirectiveResult> ApplyUnitActionAsync(
        JsonElement d, RestartMemory memory, CancellationToken ct)
    {
        var unit   = DirectiveJson.Str(d, "unit");
        var action = DirectiveJson.Str(d, "action");
        var (tag, problem) = Identify(d);

        var invalid = CheckUnit(unit);
        if (invalid is not null)
            return DirectiveResult.Failed(tag, $"{problem}: {invalid}.");

        if (action is not ("Enable" or "Disable" or "Start" or "Stop" or "Restart" or "Mask" or "Unmask"))
            return DirectiveResult.Failed(tag,
                $"{problem}: this agent does not know that action. Update the agent or correct the policy.");

        if (action == "Restart" && memory.IsDone(tag))
        {
            // Also saved when it was only assumed: the next attempt cannot know it any more.
            memory.RecordRestart(tag);
            return Done(tag, $"{unit} was already restarted for this policy version.");
        }

        var result = await RunCtlOrLogAsync(action.ToLowerInvariant(), unit!, ct).ConfigureAwait(false);
        if (!result.Success)
            return DirectiveResult.Failed(tag, $"{problem}: {PlainText.Describe("systemctl", result)}.");

        if (action == "Restart" && !_auditOnly)
            memory.RecordRestart(tag);
        return Done(tag);
    }

    private async Task<DirectiveResult> ApplyDropinAsync(
        JsonElement d, IReadOnlySet<string>? managedDropins, CancellationToken ct)
    {
        var unit = DirectiveJson.Str(d, "unit");
        var stem = DirectiveJson.Str(d, "dropin_name");
        var (tag, problem) = Identify(d);

        var invalid = CheckUnit(unit);
        if (invalid is not null)
            return DirectiveResult.Failed(tag, $"{problem}: {invalid}.");
        if (string.IsNullOrWhiteSpace(stem) || !IsSafeDropinStem(stem))
            return DirectiveResult.Failed(tag,
                $"{problem}: dropin_name is missing or contains characters other than letters, digits, - and _. Correct the policy.");

        if (DirectiveJson.Str(d, "action") == "ConfigureDropin")
        {
            var content = DirectiveJson.Str(d, "dropin_content");
            if (string.IsNullOrWhiteSpace(content))
                return DirectiveResult.Failed(tag, $"{problem}: dropin_content is empty. Correct the policy.");
            var managed = managedDropins?.Contains($"{unit}/{stem}") == true;
            if (await WriteDropinAsync(unit!, stem, content, managed, ct).ConfigureAwait(false))
                return Done($"systemd:dropinexists:{unit}/{stem}",
                    $"The settings {stem} for {unit} were already on this machine. DDS will not remove them.");
        }
        else
        {
            RemoveDropin(unit!, stem);
        }
        return Done(tag);
    }

    /// Deletes drop-in files that were written by DDS but are no longer declared in any
    /// current policy. <paramref name="staleDropins"/> is a set of "unit/stem" keys
    /// (managed set ∖ desired set).
    public Task<List<DirectiveResult>> ReconcileStaleDropinsAsync(
        IReadOnlySet<string> staleDropins, CancellationToken ct)
        => DirectiveLoop.RunAsync(
            staleDropins,
            k => ($"systemd:removedropin:{k}", $"Could not remove the service settings {k}"),
            async (key, results) =>
            {
                var tag = $"systemd:removedropin:{key}";
                var slash = key.IndexOf('/');
                var unit = slash < 0 ? string.Empty : key[..slash];
                var stem = slash < 0 ? string.Empty : key[(slash + 1)..];

                if (!IsSafeUnitName(unit) || !IsSafeDropinStem(stem))
                {
                    results.Add(DirectiveResult.Skipped(tag,
                        $"Ignored the stored service settings name {PlainText.OneLine(key)}: it is not valid."));
                    return;
                }

                RemoveDropin(unit, stem);
                // Also when the file was already gone: an earlier attempt may have deleted
                // it and then failed to reload.
                var reload = await RunCtlOrLogAsync("daemon-reload", string.Empty, ct).ConfigureAwait(false);
                results.Add(reload.Success || reload.NotInstalled
                    ? Done(tag)
                    : DirectiveResult.Failed(tag,
                        $"The settings {stem} for {unit} were removed, but systemd still uses them: {PlainText.Describe("systemctl", reload)}."));
            },
            ct);

    /// Returns true when DDS did not write this file and there was nothing to change.
    [SupportedOSPlatform("linux")]
    private async Task<bool> WriteDropinAsync(
        string unit, string stem, string content, bool managed, CancellationToken ct)
    {
        var dropinDir  = Path.Combine(_dropinBase, $"{unit}.d");
        var dropinPath = Path.Combine(dropinDir, $"{stem}.conf");

        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would write dropin {P}", dropinPath);
            return false;
        }

        Directory.CreateDirectory(dropinDir);
        var isSame = File.Exists(dropinPath)
            && await File.ReadAllTextAsync(dropinPath, ct).ConfigureAwait(false) == content;
        if (isSame && !managed)
            return true;
        var tmp = dropinPath + ".dds-tmp";
        await File.WriteAllTextAsync(tmp, content, Utf8NoBom, ct).ConfigureAwait(false);
        File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                                  UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        File.Move(tmp, dropinPath, overwrite: true);
        _log.Log(isSame ? LogLevel.Debug : LogLevel.Information, "SystemdEnforcer: wrote dropin {P}", dropinPath);
        return false;
    }

    private void RemoveDropin(string unit, string stem)
    {
        var dropinPath = Path.Combine(_dropinBase, $"{unit}.d", $"{stem}.conf");

        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would remove dropin {P}", dropinPath);
            return;
        }

        if (File.Exists(dropinPath))
        {
            File.Delete(dropinPath);
            _log.LogInformation("SystemdEnforcer: removed dropin {P}", dropinPath);
        }
    }

    private async Task<CommandResult> RunCtlOrLogAsync(string subcommand, string unit, CancellationToken ct)
    {
        // `unit` is a single validated argv element (or empty for daemon-reload).
        string[] argv = string.IsNullOrEmpty(unit) ? [subcommand] : [subcommand, unit];

        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would run: systemctl {Args}", string.Join(" ", argv));
            return default;
        }

        return await _runner.RunAsync("systemctl", argv, ct).ConfigureAwait(false);
    }

    internal static bool IsSafeUnitName(string name)
    {
        // systemctl takes "-x" for an option.
        if (name.Length == 0 || name.Length > 128 || name[0] == '-') return false;
        if (name.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))) return false;
        if (name.Contains('/') || name.Contains('\\') || name.Contains("..")) return false;
        return AllowedSuffixes.Any(s => name.EndsWith(s, StringComparison.OrdinalIgnoreCase));
    }

    internal static bool IsSafeDropinStem(string stem)
    {
        if (stem.Length == 0 || stem.Length > 64) return false;
        if (stem.Contains('/') || stem.Contains('\\') || stem.Contains('.')) return false;
        foreach (var c in stem)
            if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_') return false;
        return true;
    }
}
