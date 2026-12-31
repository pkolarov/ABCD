// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Security.Cryptography;
using System.Text.Json;
using DDS.PolicyAgent.MacOS.Config;
using DDS.PolicyAgent.MacOS.Runtime;
using DDS.PolicyAgent.MacOS.State;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.MacOS.Enforcers;

/// <summary>
/// macOS software installer backed by `/usr/sbin/installer` and
/// `/usr/sbin/pkgutil`. Supports local or HTTPS `.pkg` install/update
/// flows with SHA-256 verification and optional signature checks.
///
/// For <c>Uninstall</c> actions, there is no universal macOS package-
/// removal primitive, so the caller must supply an <c>uninstall_script</c>
/// inline shell command in the directive. The agent runs it via
/// <c>/bin/zsh -lc</c> (same as <c>pre_install_script</c> /
/// <c>post_install_script</c>) when
/// <see cref="AgentConfig.AllowInlinePackageScripts"/> is enabled.
/// </summary>
public sealed class SoftwareInstaller : IEnforcer
{
    private readonly ILogger<SoftwareInstaller> _log;
    private readonly ICommandRunner _runner;
    private readonly AgentConfig _config;
    private readonly IHttpClientFactory _httpClientFactory;

    // Packages that are installed but whose post_install_script failed. The
    // next attempt runs the script; "already installed" would hide that.
    private readonly HashSet<string> _postInstallPending = new(StringComparer.Ordinal);

    public string Name => "Software";

    /// <summary>
    /// How long a download may send nothing. The time limit of HttpClient
    /// ends with the headers; without this one, a server that goes quiet
    /// would stop the whole agent for good.
    /// </summary>
    internal TimeSpan DownloadIdleTimeout { get; init; } = TimeSpan.FromMinutes(2);

    public SoftwareInstaller(
        ILogger<SoftwareInstaller> log,
        ICommandRunner runner,
        IOptions<AgentConfig> config,
        IHttpClientFactory httpClientFactory)
    {
        _log = log;
        _runner = runner;
        _config = config.Value;
        _httpClientFactory = httpClientFactory;
    }

    public async Task<EnforcementOutcome> ApplyAsync(
        JsonElement directive,
        EnforcementMode mode,
        IManagedInventory inventory,
        CancellationToken ct = default)
    {
        var pkgId = directive.TryGetProperty("package_id", out var id)
            ? id.GetString()
            : "unknown";
        var version = directive.TryGetProperty("version", out var v)
            ? v.GetString()
            : "?";
        var action = directive.TryGetProperty("action", out var a)
            ? a.GetString()
            : "Install";

        var desc = $"{action} {pkgId} v{version}";
        if (mode == EnforcementMode.Audit)
        {
            _log.LogInformation("[AUDIT] Software: would {Action}", desc);
            return new EnforcementOutcome(
                EnforcementStatus.Ok,
                null,
                [$"[AUDIT] {desc}"]);
        }

        try
        {
            var change = await ApplyOneAsync(
                directive, pkgId ?? "unknown", version ?? "?", action ?? "Install", inventory, ct)
                .ConfigureAwait(false);
            return new EnforcementOutcome(EnforcementStatus.Ok, null, [change]);
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Software install failed for {PackageId}", pkgId);
            return new EnforcementOutcome(
                EnforcementStatus.Failed,
                ex.Message,
                [$"FAILED: {desc} — {ex.Message}"]);
        }
    }

    private async Task<string> ApplyOneAsync(
        JsonElement directive,
        string packageId,
        string version,
        string action,
        IManagedInventory inventory,
        CancellationToken ct)
    {
        // Uninstall is handled separately: no source/sha256/download needed.
        if (string.Equals(action, "Uninstall", StringComparison.OrdinalIgnoreCase))
        {
            var removed = ApplyUninstall(directive, packageId, version);
            inventory.RemoveManagedItem(ManagedCategory.Software, packageId);
            return removed;
        }

        if (!directive.TryGetProperty("source", out var sourceValue) ||
            string.IsNullOrWhiteSpace(sourceValue.GetString()))
        {
            throw new InvalidOperationException("software assignment is missing source");
        }

        if (!directive.TryGetProperty("sha256", out var shaValue) ||
            string.IsNullOrWhiteSpace(shaValue.GetString()))
        {
            throw new InvalidOperationException("software assignment is missing sha256");
        }

        if (HasInlineScript(directive, "pre_install_script") || HasInlineScript(directive, "post_install_script"))
        {
            if (!_config.AllowInlinePackageScripts)
            {
                throw new InvalidOperationException(
                    "inline pre/post install scripts are disabled for macOS package assignments");
            }
        }

        var currentVersion = TryGetInstalledVersion(packageId);
        if (string.Equals(currentVersion, version, StringComparison.Ordinal))
        {
            if (_postInstallPending.Contains(packageId))
            {
                RunPostInstallScript(directive, packageId);
                return $"{action} {packageId} v{version}";
            }
            return $"[NO-OP] {action} {packageId} v{version} (already installed)";
        }

        PrivilegeGuard.DemandRoot("macOS package installation");

        var expectedSha = NormalizeSha(shaValue.GetString()!);
        var packagePath = await StagePackageAsync(sourceValue.GetString()!, packageId, ct).ConfigureAwait(false);
        try
        {
            var actualSha = await ComputeSha256Async(packagePath, ct).ConfigureAwait(false);
            if (!string.Equals(expectedSha, actualSha, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"package hash mismatch for '{packageId}': expected {expectedSha}, got {actualSha}");
            }

            var publisherIdentity = PublisherIdentitySpec.TryParse(directive);
            if (_config.RequirePackageSignature || publisherIdentity is not null)
            {
                EnforcePackageSignature(packagePath, packageId, publisherIdentity);
            }

            if (_config.AllowInlinePackageScripts)
            {
                RunInlineScriptIfPresent(directive, "pre_install_script", $"pre-install:{packageId}");
            }

            _runner.RunChecked(
                "/usr/sbin/installer",
                ["-pkg", packagePath, "-target", _config.PackageInstallTarget]);
        }
        finally
        {
            TryDelete(packagePath);
        }

        // A package that was there before DDS is not DDS's to clean up.
        if (currentVersion is null)
            inventory.AddManagedItem(ManagedCategory.Software, packageId);

        RunPostInstallScript(directive, packageId);

        var installedVersion = TryGetInstalledVersion(packageId);
        if (installedVersion is null)
            throw new InvalidOperationException($"package '{packageId}' installed without a readable receipt");

        return $"{action} {packageId} v{version}";
    }

    private void RunPostInstallScript(JsonElement directive, string packageId)
    {
        if (!_config.AllowInlinePackageScripts)
            return;
        _postInstallPending.Add(packageId);
        RunInlineScriptIfPresent(directive, "post_install_script", $"post-install:{packageId}");
        _postInstallPending.Remove(packageId);
    }

    /// <summary>
    /// SC-5 Phase B.3: run <c>pkgutil --check-signature</c> on the
    /// staged package, refuse on a non-zero exit, and — when the
    /// directive specified an Apple Developer ID publisher identity —
    /// pin the leaf-cert Team ID against the expected value. Both the
    /// signature check itself and the Team ID match must succeed; a
    /// mismatch fails closed.
    /// </summary>
    private void EnforcePackageSignature(
        string packagePath,
        string packageId,
        PublisherIdentitySpec? publisherIdentity)
    {
        if (publisherIdentity is PublisherIdentitySpec.Authenticode)
        {
            // Authenticode is Windows-only. A macOS-scoped assignment
            // carrying an Authenticode pin is a misconfiguration — the
            // policy author either targeted the wrong device class or
            // mis-tagged the publisher field. Fail closed instead of
            // silently downgrading to "RequirePackageSignature only".
            throw new InvalidOperationException(
                $"package '{packageId}' carries an Authenticode publisher_identity but " +
                "this is a macOS agent — refuse to install");
        }

        var result = _runner.Run("/usr/sbin/pkgutil", ["--check-signature", packagePath]);
        if (!result.Succeeded)
        {
            throw new InvalidOperationException(
                $"pkgutil --check-signature failed for '{packageId}' (exit {result.ExitCode}): " +
                $"{Trim(result.StandardError, result.StandardOutput)}");
        }

        if (publisherIdentity is PublisherIdentitySpec.AppleDeveloperId expected)
        {
            var teamId = PkgutilSignatureParser.ExtractTeamId(result.StandardOutput);
            if (teamId is null)
            {
                throw new InvalidOperationException(
                    $"package '{packageId}' is signed but pkgutil output does not " +
                    "contain a Developer ID leaf certificate with a Team ID — " +
                    $"expected Team ID '{expected.TeamId}'");
            }
            if (!string.Equals(teamId, expected.TeamId, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"package '{packageId}' signer Team ID mismatch: " +
                    $"expected '{expected.TeamId}', got '{teamId}'");
            }
        }
    }

    /// <summary>
    /// Handle an <c>Uninstall</c> action using the caller-supplied
    /// <c>uninstall_script</c> field. Because macOS has no universal
    /// package-removal primitive, the admin must embed a shell removal
    /// recipe. The script is run via <c>/bin/zsh -lc</c> (same path as
    /// <c>pre_install_script</c> / <c>post_install_script</c>).
    /// Requires <see cref="AgentConfig.AllowInlinePackageScripts"/>.
    /// </summary>
    private string ApplyUninstall(JsonElement directive, string packageId, string version)
    {
        if (!directive.TryGetProperty("uninstall_script", out var scriptEl) ||
            string.IsNullOrWhiteSpace(scriptEl.GetString()))
        {
            throw new InvalidOperationException(
                $"cannot uninstall '{packageId}': macOS has no universal package-removal primitive. " +
                "Set 'uninstall_script' in the software assignment with a package-native removal recipe.");
        }

        if (!_config.AllowInlinePackageScripts)
        {
            throw new InvalidOperationException(
                $"cannot uninstall '{packageId}': uninstall_script requires " +
                "AllowInlinePackageScripts to be enabled in agent configuration");
        }

        PrivilegeGuard.DemandRoot("macOS package uninstall");

        var script = scriptEl.GetString()!;
        _log.LogWarning("Executing uninstall script for {PackageId} v{Version}", packageId, version);
        _runner.RunChecked("/bin/zsh", ["-lc", script]);

        return $"Uninstall {packageId} v{version}";
    }

    private static string Trim(string stderr, string stdout)
    {
        var s = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
        return string.IsNullOrWhiteSpace(s) ? "(no output)" : s.Trim();
    }

    /// <summary>
    /// Copies the package into the agent's own folder. The bytes that are
    /// checked must be the bytes that are installed, also when somebody else
    /// may write to the source. The caller deletes the copy.
    /// </summary>
    private async Task<string> StagePackageAsync(string source, string packageId, CancellationToken ct)
    {
        if (!Uri.TryCreate(source, UriKind.Absolute, out var uri))
            uri = new Uri(Path.GetFullPath(source));
        if (!uri.IsFile && uri.Scheme is not "https")
            throw new InvalidOperationException($"unsupported package source URI scheme '{uri.Scheme}'");

        var extension = Path.GetExtension(uri.AbsolutePath);
        if (string.IsNullOrWhiteSpace(extension))
            extension = ".pkg";
        Directory.CreateDirectory(_config.ResolvePackageCacheDir());
        var stagedPath = Path.Combine(
            _config.ResolvePackageCacheDir(),
            $"{SanitizeFileName(packageId)}-{Guid.NewGuid():N}{extension}");
        try
        {
            await using var output = File.Create(stagedPath);
            if (uri.IsFile)
            {
                await using var input = File.OpenRead(uri.LocalPath);
                await input.CopyToAsync(output, ct).ConfigureAwait(false);
            }
            else
            {
                await DownloadPackageAsync(uri, output, packageId, ct).ConfigureAwait(false);
            }
        }
        catch
        {
            TryDelete(stagedPath);
            throw;
        }
        return stagedPath;
    }

    private async Task DownloadPackageAsync(
        Uri uri,
        Stream output,
        string packageId,
        CancellationToken ct)
    {
        // **A-6 (security review)**: stream-copy the response with a
        // hard byte cap. Pre-A-6 the agent called `CopyToAsync` with no
        // bound, so a hostile or MITM'd publisher URL could fill the
        // disk before the trailing SHA-256 mismatch was caught (the
        // hash check at the call site still ran, but only *after* the
        // bytes had already landed). We now:
        //   1. Pre-flight `Content-Length` against `_config.MaxPackageBytes`.
        //   2. Stream in 64 KiB chunks; abort the moment the running
        //      total crosses the cap (closes the case where the server
        //      omits or lies about the header).
        // SHA-256 stays at the call site because the file:// path also
        // needs to be hashed (no download stream there).
        using var client = _httpClientFactory.CreateClient(nameof(SoftwareInstaller));
        try
        {
            using var response = await client
                .GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct)
                .ConfigureAwait(false);
            response.EnsureSuccessStatusCode();

            var maxBytes = _config.MaxPackageBytes;
            var declared = response.Content.Headers.ContentLength;
            if (declared.HasValue && declared.Value > maxBytes)
            {
                throw new InvalidOperationException(
                    $"package download refused for '{packageId}': server-declared " +
                    $"Content-Length {declared.Value} exceeds cap {maxBytes} bytes");
            }

            await using var input = await response.Content
                .ReadAsStreamAsync(ct)
                .ConfigureAwait(false);
            await CopyWithCapAsync(input, output, maxBytes, packageId, ct)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or HttpIOException)
        {
            // Only the host: the full address may hold an access token.
            throw new InvalidOperationException(
                $"Could not download {packageId} from {uri.Host}: {ex.Message} "
                + "The agent tries again on the next poll.", ex);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new InvalidOperationException(
                $"Could not download {packageId}: {uri.Host} did not answer in time. "
                + "The agent tries again on the next poll.");
        }
    }

    /// <summary>
    /// <b>A-6 (security review)</b>: stream <paramref name="input"/>
    /// into <paramref name="output"/> with a hard byte cap, aborting
    /// with <see cref="InvalidOperationException"/> the moment the
    /// running total crosses <paramref name="maxBytes"/>.
    /// </summary>
    private async Task CopyWithCapAsync(
        Stream input,
        Stream output,
        long maxBytes,
        string packageId,
        CancellationToken ct)
    {
        var buffer = new byte[64 * 1024];
        long total = 0;
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
        while (true)
        {
            idle.CancelAfter(DownloadIdleTimeout);
            var read = await input
                .ReadAsync(buffer.AsMemory(0, buffer.Length), idle.Token)
                .ConfigureAwait(false);
            if (read == 0) break;

            total += read;
            if (total > maxBytes)
            {
                throw new InvalidOperationException(
                    $"package download exceeded cap for '{packageId}': read " +
                    $"{total} bytes, max {maxBytes}");
            }

            await output.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
        }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch { /* best-effort cleanup */ }
    }

    private string? TryGetInstalledVersion(string packageId)
    {
        var result = _runner.Run("/usr/sbin/pkgutil", ["--pkg-info", packageId]);
        if (!result.Succeeded)
            return null;

        foreach (var rawLine in result.StandardOutput.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("version:", StringComparison.OrdinalIgnoreCase))
                return line["version:".Length..].Trim();
        }

        return null;
    }

    private static bool HasInlineScript(JsonElement directive, string propertyName)
        => directive.TryGetProperty(propertyName, out var script)
            && script.ValueKind != JsonValueKind.Null
            && !string.IsNullOrWhiteSpace(script.GetString());

    private void RunInlineScriptIfPresent(JsonElement directive, string propertyName, string label)
    {
        if (!HasInlineScript(directive, propertyName))
            return;

        var script = directive.GetProperty(propertyName).GetString()
            ?? throw new InvalidOperationException($"missing {propertyName}");

        _log.LogWarning("Executing inline package script {Label}", label);
        _runner.RunChecked("/bin/zsh", ["-lc", script]);
    }

    private static async Task<string> ComputeSha256Async(string path, CancellationToken ct)
    {
        await using var stream = File.OpenRead(path);
        var hash = await SHA256.HashDataAsync(stream, ct).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static string NormalizeSha(string sha)
        => sha.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase)
            ? sha["sha256:".Length..].ToLowerInvariant()
            : sha.ToLowerInvariant();

    /// <summary>
    /// The package this directive takes care of. Uninstall counts too:
    /// it removes the package itself, so reconciliation must not report
    /// the same package as left over.
    /// </summary>
    public static string? ExtractDesiredKey(JsonElement directive)
        => directive.TryGetProperty("package_id", out var id) ? id.GetString() : null;

    /// <summary>
    /// Log stale software packages that are no longer in the policy.
    /// Auto-uninstall during reconciliation is not supported because the
    /// removed directive (and its <c>uninstall_script</c>) is no longer
    /// available once the package leaves the policy; operators must
    /// either add an explicit <c>Uninstall</c> directive or remove the
    /// package manually.
    /// </summary>
    public List<string> ReconcileStalePackages(IReadOnlySet<string> staleKeys, EnforcementMode mode)
    {
        var changes = new List<string>();
        foreach (var packageId in staleKeys)
        {
            var desc = $"[MANUAL] Reconcile-Uninstall {packageId} (add Uninstall directive with uninstall_script, or remove manually)";
            if (mode == EnforcementMode.Audit)
            {
                _log.LogInformation("[AUDIT] Software reconcile: package '{PackageId}' is no longer in policy", packageId);
                changes.Add($"[AUDIT] {desc}");
            }
            else
            {
                _log.LogWarning(
                    "Software reconcile: package '{PackageId}' is no longer in policy; " +
                    "add an Uninstall directive with uninstall_script to remove automatically, " +
                    "or remove the package manually",
                    packageId);
                changes.Add(desc);
            }
        }
        return changes;
    }

    private static string SanitizeFileName(string value)
    {
        var invalid = Path.GetInvalidFileNameChars();
        return new string(value.Select(c => invalid.Contains(c) ? '_' : c).ToArray());
    }
}
