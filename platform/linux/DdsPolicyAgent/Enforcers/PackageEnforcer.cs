// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.Linux.Runtime;

namespace DDS.PolicyAgent.Linux.Enforcers;

/// Applies LinuxPackageDirective entries (install / remove) via the host package manager.
///
/// Package manager detection order: dpkg (apt-get) → dnf → zypper → rpm (which can only
/// remove: it cannot fetch packages).
/// Remove is refused for packages not in the `managedPackages` set (caller-supplied).
public sealed class PackageEnforcer
{
    private readonly ICommandRunner _runner;
    private readonly bool _auditOnly;
    private readonly ILogger _log;

    public PackageEnforcer(ICommandRunner runner, bool auditOnly, ILogger log)
    {
        _runner = runner;
        _auditOnly = auditOnly;
        _log = log;
    }

    /// <param name="from184">
    /// An agent up to 1.8.4 reported this policy as applied. It never managed to install a
    /// certain version with dnf, so that request may be old and the installed package newer.
    /// </param>
    public Task<List<DirectiveResult>> ApplyAsync(
        IReadOnlyList<JsonElement> directives,
        IReadOnlySet<string> managedPackages,
        CancellationToken ct,
        bool from184 = false)
        => DirectiveLoop.RunAsync(
            directives, Identify,
            (d, results) => ApplyOneAsync(d, managedPackages, from184, results, ct), ct);

    private static (string Tag, string Problem) Identify(JsonElement d)
    {
        var name   = PlainText.OneLine(DirectiveJson.Str(d, "name"));
        var action = PlainText.OneLine(DirectiveJson.Str(d, "action")).ToLowerInvariant();
        return ($"pkg:{action}:{name}", $"Could not {action} the package {name}");
    }

    private async Task ApplyOneAsync(
        JsonElement d, IReadOnlySet<string> managedPackages, bool from184,
        List<DirectiveResult> results, CancellationToken ct)
    {
        var name    = DirectiveJson.Str(d, "name");
        var action  = DirectiveJson.Str(d, "action");
        var version = DirectiveJson.Str(d, "version");
        var (tag, problem) = Identify(d);

        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(action))
        {
            results.Add(DirectiveResult.Failed(tag,
                "A package entry in this policy has no name or no action. Correct the policy."));
            return;
        }

        if (!IsValidPackageName(name))
        {
            results.Add(DirectiveResult.Failed(tag, $"{problem}: this is not a valid package name. Correct the policy."));
            return;
        }

        if (version != null && !IsValidVersion(version))
        {
            results.Add(DirectiveResult.Failed(tag, $"{problem}: the version is not valid. Correct the policy."));
            return;
        }

        switch (action)
        {
            case "Install":
                results.Add(await InstallAsync(
                    name, version, managedPackages.Contains(name), from184, tag, ct).ConfigureAwait(false));
                break;

            case "Remove":
                if (!managedPackages.Contains(name))
                {
                    results.Add(DirectiveResult.Skipped(tag,
                        $"Did not remove the package {name}: DDS did not install it. If it should go, remove it by hand on this machine."));
                    break;
                }
                results.Add(await RemoveAsync(name, tag, ct).ConfigureAwait(false));
                break;

            default:
                results.Add(DirectiveResult.Failed(tag,
                    $"{problem}: this agent does not know that action. Update the agent or correct the policy."));
                break;
        }
    }

    private const string NoPackageManager =
        "no supported package manager (apt, dnf, zypper or rpm) was found on this machine";

    private async Task<DirectiveResult> InstallAsync(
        string name, string? version, bool managed, bool from184, string tag, CancellationToken ct)
    {
        var shown = string.IsNullOrEmpty(version) ? name : $"{name} {version}";

        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would install package {Spec}", shown);
            return DirectiveResult.Audited(tag);
        }

        var pm = await DetectPackageManagerAsync(ct).ConfigureAwait(false);
        if (pm == PackageManager.Unknown)
            return DirectiveResult.Failed(tag, $"Could not install the package {name}: {NoPackageManager}.");

        bool IsThere(HashSet<string>? versions)
            => versions is { Count: > 0 } && (string.IsNullOrEmpty(version) || versions.Contains(version));

        // Asked first so that a policy that is tried again every minute does not take the
        // lock of the package manager each time.
        var before = await InstalledVersionsAsync(pm, name, ct).ConfigureAwait(false);
        var present = before is { Count: > 0 };
        string? note = null;
        if (!IsThere(before))
        {
            if (pm == PackageManager.Rpm)
                return DirectiveResult.Failed(tag,
                    $"Could not install the package {shown}: this machine only has the tool rpm, which cannot fetch packages. Install dnf or zypper first, or install the package by hand.");

            if (pm == PackageManager.Dnf && present && from184)
                return DirectiveResult.Failed(tag,
                    $"The package {name} was not changed. This policy asks for version {version}, which agents up to version 1.8.4 could not install with dnf, and another version is installed. The upgrade does not change it, because that could replace a newer package by an older one. If version {version} is still what you want, publish the policy again with --auto-version.");

            var cmd = pm switch
            {
                PackageManager.Apt => "apt-get",
                PackageManager.Dnf => "dnf",
                _                  => "zypper",
            };
            // dnf looks for a package called "name=version" and finds none.
            var separator = pm == PackageManager.Dnf ? '-' : '=';
            var spec = string.IsNullOrEmpty(version) ? name : $"{name}{separator}{version}";

            var result = await _runner.RunAsync(cmd, ["install", "-y", spec], ct).ConfigureAwait(false);
            if (!result.Success)
            {
                // zypper also exits with an error (107) after installing a package whose own
                // script had a problem. It is there now, and DDS brought it.
                if (!IsThere(await InstalledVersionsAsync(pm, name, ct).ConfigureAwait(false)))
                    return DirectiveResult.Failed(tag,
                        $"Could not install the package {shown}: {PlainText.Describe(cmd, result)}.");
                note = $"The package {shown} was installed, but the package manager reported a problem: {PlainText.Describe(cmd, result)}.";
            }
        }

        // A package that was here before DDS is not recorded as installed by DDS, so
        // withdrawing the policy never uninstalls it (it may be openssh-server).
        return present && !managed
            ? DirectiveResult.Applied($"pkg:exists:{name}",
                $"The package {name} was already installed on this machine. DDS will not remove it.")
            : DirectiveResult.Applied(tag, note);
    }

    private async Task<DirectiveResult> RemoveAsync(string name, string tag, CancellationToken ct)
    {
        if (_auditOnly)
        {
            _log.LogInformation("[AUDIT] would remove package {Name}", name);
            return DirectiveResult.Audited(tag);
        }

        var pm = await DetectPackageManagerAsync(ct).ConfigureAwait(false);
        if (pm == PackageManager.Unknown)
            return DirectiveResult.Failed(tag, $"Could not remove the package {name}: {NoPackageManager}.");

        (string cmd, string[] args) = pm switch
        {
            PackageManager.Apt    => ("apt-get", new[] { "remove", "-y", name }),
            PackageManager.Dnf    => ("dnf",     new[] { "remove", "-y", name }),
            PackageManager.Zypper => ("zypper",  new[] { "remove", "-y", name }),
            _                     => ("rpm",     new[] { "-e", name }),
        };

        var result = await _runner.RunAsync(cmd, args, ct).ConfigureAwait(false);
        if (result.Success)
            return DirectiveResult.Applied(tag);
        // Several package managers fail when the package is not installed (any more).
        return await InstalledVersionsAsync(pm, name, ct).ConfigureAwait(false) is { Count: 0 }
            ? DirectiveResult.Applied(tag, $"The package {name} was already gone.")
            : DirectiveResult.Failed(tag, $"Could not remove the package {name}: {PlainText.Describe(cmd, result)}.");
    }

    /// The installed versions in every way a policy may write them, empty when the package is
    /// not installed, null when the package database could not be read.
    private async Task<HashSet<string>?> InstalledVersionsAsync(PackageManager pm, string name, CancellationToken ct)
    {
        var (cmd, args, expected) = pm == PackageManager.Apt
            ? ("dpkg-query", new[] { "-W", "-f", "${db:Status-Status} ${Version}\n", name }, "installed")
            : ("rpm", new[] { "-q", "--qf", "%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE}\n", name }, name);
        var result = await _runner.RunAsync(cmd, args, ct).ConfigureAwait(false);
        if (result.ExitCode is not (0 or 1)) return null;

        var versions = new HashSet<string>(StringComparer.Ordinal);
        if (result.ExitCode == 1) return versions; // both tools: no such package
        foreach (var line in result.Stdout.Split('\n'))
        {
            var fields = line.Split(' ', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 2 || fields[0] != expected) continue;
            if (fields is [_, var epoch, var version, var release])
                versions.UnionWith([version, $"{version}-{release}", $"{epoch}:{version}", $"{epoch}:{version}-{release}"]);
            else
                versions.Add(fields[1]);
        }
        return versions;
    }

    private enum PackageManager { Apt, Dnf, Zypper, Rpm, Unknown }

    private async Task<PackageManager> DetectPackageManagerAsync(CancellationToken ct)
    {
        if ((await _runner.RunAsync("which", ["apt-get"], ct).ConfigureAwait(false)).Success)
            return PackageManager.Apt;
        if ((await _runner.RunAsync("which", ["dnf"], ct).ConfigureAwait(false)).Success)
            return PackageManager.Dnf;
        // zypper is detected before rpm because openSUSE hosts have both; zypper is the
        // correct high-level frontend and handles dependency resolution correctly.
        if ((await _runner.RunAsync("which", ["zypper"], ct).ConfigureAwait(false)).Success)
            return PackageManager.Zypper;
        if ((await _runner.RunAsync("which", ["rpm"], ct).ConfigureAwait(false)).Success)
            return PackageManager.Rpm;
        return PackageManager.Unknown;
    }

    /// Removes each stale DDS-managed package via the host package manager.
    public Task<List<DirectiveResult>> ReconcileStalePackagesAsync(
        IEnumerable<string> stalePackages, CancellationToken ct)
        => DirectiveLoop.RunAsync(
            stalePackages,
            n => ($"pkg:remove:{n}", $"Could not remove the package {n}"),
            async (name, results) =>
            {
                var tag = $"pkg:remove:{name}";
                if (!IsValidPackageName(name))
                {
                    results.Add(DirectiveResult.Skipped(tag,
                        $"Ignored the stored package name {PlainText.OneLine(name)}: it is not valid."));
                    return;
                }
                if (!_auditOnly)
                    _log.LogDebug("Reconciliation: removing stale DDS-managed package {N}", name);
                results.Add(await RemoveAsync(name, tag, ct).ConfigureAwait(false));
            },
            ct);

    internal static bool IsValidPackageName(string name)
    {
        if (name.Length == 0 || name.Length > 128) return false;
        // "-x" would be an option, and "apt-get install x-" removes x.
        if (name[0] is '-' or '+' or '.' || name[^1] == '-') return false;
        foreach (var c in name)
            if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_' && c != '.' && c != '+')
                return false;
        return true;
    }

    /// Validates a package version string against the union of Debian and RPM version character sets.
    /// Rejects any value that contains whitespace or shell-special characters that could be
    /// split into extra arguments by ProcessStartInfo's argument tokeniser.
    internal static bool IsValidVersion(string version)
    {
        if (version.Length == 0 || version.Length > 64) return false;
        foreach (var c in version)
            if (!char.IsAsciiLetterOrDigit(c) && c != '.' && c != '-' && c != '_'
                && c != '+' && c != '~' && c != ':')
                return false;
        return true;
    }
}
