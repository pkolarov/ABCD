// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.Config;
using DDS.PolicyAgent.State;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.Enforcers;

/// <summary>
/// Enforces <c>SoftwareAssignment</c> directives by dispatching
/// through <see cref="ISoftwareOperations"/>. Supports MSI and EXE
/// installers with SHA-256 verification.
///
/// The directive JSON has the shape:
/// <code>
/// {
///   "package_id": "com.example.editor",
///   "display_name": "Example Editor",
///   "version": "2.1",
///   "action": "Install" | "Update" | "Uninstall",
///   "source": "https://.../editor-2.1.msi",
///   "sha256": "abcdef...",
///   "silent": true,
///   "publisher_identity": {"Authenticode":{"subject":"Acme","root_thumbprint":null}}
/// }
/// </code>
/// This is the node's <c>SoftwareAssignment</c>. The kind of installer
/// follows from the file name in <c>source</c>. The names used by earlier
/// agents (<c>source_url</c>, <c>installer_type</c>, <c>silent_args</c>)
/// are still accepted.
///
/// <c>Install</c> and <c>Update</c> both mean "this version or newer":
/// a missing package is installed, an older one is upgraded, and an
/// equal or newer one is left alone, as is one whose version cannot be
/// compared.
///
/// <b>SC-5 Phase B.2 (security review)</b>: between the SHA-256 verify
/// and the launch, the installer routes the staged blob through
/// <see cref="IAuthenticodeVerifier"/>. The signature gate runs whenever
/// <c>AgentConfig.RequirePackageSignature</c> is <c>true</c> *or* the
/// directive carries <c>publisher_identity</c> — flipping
/// <c>RequirePackageSignature</c> off cannot silently downgrade a
/// pinned-publisher assignment to hash-only.
/// </summary>
public sealed class SoftwareInstaller : IEnforcer
{
    private readonly ISoftwareOperations _ops;
    private readonly IAuthenticodeVerifier _verifier;
    private readonly AgentConfig _config;
    private readonly ILogger<SoftwareInstaller> _log;
    public string Name => "Software";

    // Windows Installer: the same product code with another version.
    private const int ErrorProductVersion = 1638;

    /// <summary>
    /// Production constructor. Used by the DI container.
    /// </summary>
    public SoftwareInstaller(
        ISoftwareOperations ops,
        IAuthenticodeVerifier verifier,
        IOptions<AgentConfig> config,
        ILogger<SoftwareInstaller> log)
    {
        _ops = ops;
        _verifier = verifier;
        _config = config.Value;
        _log = log;
    }

    /// <summary>
    /// Test/legacy constructor. Defaults the signature gate to
    /// <c>RequirePackageSignature = false</c> + a permissive verifier
    /// so existing call sites that pre-date SC-5 Phase B.2 keep
    /// working without modification.
    /// </summary>
    public SoftwareInstaller(ISoftwareOperations ops, ILogger<SoftwareInstaller> log)
        : this(
            ops,
            new StubAuthenticodeVerifier(),
            Options.Create(new AgentConfig { RequirePackageSignature = false }),
            log)
    {
    }

    public async Task<EnforcementOutcome> ApplyAsync(
        JsonElement directive, EnforcementMode mode, IManagedInventory inventory,
        CancellationToken ct = default)
    {
        var pkgId = directive.TryGetProperty("package_id", out var id)
            ? id.GetString() ?? "unknown"
            : "unknown";
        var version = directive.TryGetProperty("version", out var v)
            ? v.GetString() ?? "?"
            : "?";
        var action = directive.TryGetProperty("action", out var a)
            ? a.GetString() ?? "Install"
            : "Install";
        var desc = $"{action} {pkgId} v{version}";

        if (mode == EnforcementMode.Audit)
        {
            _log.LogInformation("[AUDIT] Software: would {Action}", desc);
            return new EnforcementOutcome(
                EnforcementStatus.Ok, null, [$"[AUDIT] {desc}"]);
        }

        try
        {
            switch (action)
            {
                case "Install":
                case "Update":
                    return await ApplyInstallAsync(directive, pkgId, version, desc, inventory, ct);

                case "Uninstall":
                    return ApplyUninstall(directive, pkgId, desc, inventory);

                default:
                    return new EnforcementOutcome(
                        EnforcementStatus.Failed,
                        $"Unknown software action: {action}",
                        [$"FAILED: {desc} — unknown action"]);
            }
        }
        catch (DirectiveRefusedException ex)
        {
            _log.LogWarning("Software: {Desc} not carried out: {Reason}", desc, ex.Message);
            return new EnforcementOutcome(
                EnforcementStatus.Skipped, ex.Message,
                [$"[SKIPPED] {desc} — {ex.Message}"]);
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Software enforcer failed: {Desc}", desc);
            return new EnforcementOutcome(
                EnforcementStatus.Failed, ex.Message,
                [$"FAILED: {desc} — {ex.Message}"]);
        }
    }

    private async Task<EnforcementOutcome> ApplyInstallAsync(
        JsonElement directive, string pkgId, string version, string desc,
        IManagedInventory inventory, CancellationToken ct)
    {
        var displayName = GetOptionalString(directive, "display_name");
        var installed = FindNewestInstalled(pkgId, displayName, inventory);
        // A package that was there before DDS is not DDS's to uninstall.
        var isOurs = installed is null || inventory.IsManaged(ManagedCategory.Software, pkgId);
        var note = isOurs ? string.Empty : ". It was on this machine before DDS, so DDS will not uninstall it";

        // Only an older version is worth replacing.
        var upgrading = false;
        if (installed is not null)
        {
            var order = PackageVersion.Compare(installed.Version, version);
            if (order is < 0)
            {
                upgrading = true;
                desc += $" (upgrade from {installed.Version})";
            }
            else
            {
                // An installation that took too long is finished by now; its
                // product code is still missing.
                if (isOurs)
                    inventory.AddManagedItem(ManagedCategory.Software, pkgId, installed.Id);

                // When nobody can tell which is newer, a downgrade is the
                // greater risk: leave it, and say so.
                var why = order switch
                {
                    null => "already installed, cannot compare with installed version "
                        + $"'{installed.Version ?? "unknown"}'",
                    0 => "already installed",
                    _ => $"newer version {installed.Version} installed",
                };
                _log.LogDebug("Software: {Pkg} {Why} — skip", pkgId, why);
                return new EnforcementOutcome(
                    EnforcementStatus.Ok, null, [$"[NO-OP] {desc} ({why}){note}"]);
            }
        }

        var (source, isMsi) = ReadSource(directive, pkgId);
        var sha256 = NormalizeSha(GetOptionalString(directive, "sha256"));
        if (string.IsNullOrEmpty(sha256))
            throw new InvalidOperationException(
                $"Cannot install {pkgId}: the assignment has no sha256, the checksum of the package file.");

        var installerArgs = isMsi
            ? GetOptionalString(directive, "silent_args")
            : ReadExeArguments(directive, pkgId);

        // Parse the optional publisher_identity pin once, before the
        // download so a malformed directive fails fast (no point burning
        // bandwidth on a directive that can never satisfy the gate).
        PublisherIdentitySpec? publisherIdentity;
        try
        {
            publisherIdentity = PublisherIdentitySpec.TryParse(directive);
        }
        catch (InvalidOperationException ex)
        {
            return new EnforcementOutcome(
                EnforcementStatus.Failed,
                $"publisher_identity parse failed: {ex.Message}",
                [$"FAILED: {desc} — {ex.Message}"]);
        }

        // Download + verify
        _log.LogInformation("Software: downloading {Url}", source);
        var localPath = await DownloadAsync(source, sha256, pkgId, ct);

        // SC-5 Phase B.2: Authenticode gate. Runs whenever
        // RequirePackageSignature is on OR a publisher_identity pin is
        // present, so flipping the flag off cannot silently downgrade a
        // pinned assignment.
        if (_config.RequirePackageSignature || publisherIdentity is not null)
        {
            try
            {
                EnforceAuthenticode(localPath, pkgId, publisherIdentity);
            }
            catch (InvalidOperationException ex)
            {
                TryDelete(localPath);
                _log.LogError("Software: {Desc} — Authenticode gate failed: {Reason}",
                    desc, ex.Message);
                return new EnforcementOutcome(
                    EnforcementStatus.Failed, ex.Message,
                    [$"FAILED: {desc} — {ex.Message}"]);
            }
        }

        // Install
        int exitCode;
        try
        {
            exitCode = isMsi
                ? _ops.InstallMsi(localPath, installerArgs)
                : _ops.InstallExe(localPath, installerArgs!);
            if (isMsi && upgrading && exitCode == ErrorProductVersion)
            {
                // The new .msi kept the old product code (a "minor upgrade").
                // Windows Installer refuses a plain /i for those and wants an
                // in-place reinstall.
                exitCode = _ops.InstallMsi(
                    localPath, $"{installerArgs} REINSTALL=ALL REINSTALLMODE=vomus".TrimStart());
            }
        }
        catch (TimeoutException) when (isMsi)
        {
            // Windows Installer goes on and still needs the file. Once it
            // is done the package is one that DDS installed.
            if (isOurs)
                inventory.AddManagedItem(ManagedCategory.Software, pkgId);
            throw;
        }
        catch
        {
            TryDelete(localPath);
            throw;
        }
        TryDelete(localPath);

        if (!InstallerExitCode.IsSuccess(exitCode))
            return ExitCodeFailure(desc, "The installer failed", exitCode);

        if (isOurs)
        {
            // Windows needs the product code to uninstall the package, and
            // by then the assignment with its display name is gone.
            var product = _ops.FindProduct(pkgId, displayName);
            inventory.AddManagedItem(ManagedCategory.Software, pkgId, product?.Id);
            if (product is null)
            {
                note = $". Windows lists no app named \"{displayName ?? pkgId}\", so DDS cannot uninstall it "
                    + "later. Set display_name to the name shown under Installed apps";
            }
        }

        var change = desc + RestartNote(exitCode) + note;
        _log.LogInformation("Software: {Desc} — success", change);
        return new EnforcementOutcome(
            EnforcementStatus.Ok, null, [change]);
    }

    private async Task<string> DownloadAsync(
        string source, string sha256, string pkgId, CancellationToken ct)
    {
        try
        {
            return await _ops.DownloadAndVerifyAsync(source, sha256, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or HttpIOException)
        {
            // Only the host: the full address may hold an access token.
            throw new InvalidOperationException(
                $"Could not download {pkgId} from {new Uri(source).Host}: {ex.Message} "
                + "The agent tries again on the next poll.", ex);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new InvalidOperationException(
                $"Could not download {pkgId}: {new Uri(source).Host} did not answer in time. "
                + "The agent tries again on the next poll.");
        }
    }

    /// <summary>The download address, and whether the file is an .msi.</summary>
    private static (string Source, bool IsMsi) ReadSource(JsonElement directive, string pkgId)
    {
        var source = GetOptionalString(directive, "source") ?? GetOptionalString(directive, "source_url");
        if (string.IsNullOrWhiteSpace(source))
            throw new InvalidOperationException(
                $"Cannot install {pkgId}: the assignment has no source, the download address of the package.");

        if (!Uri.TryCreate(source, UriKind.Absolute, out var uri) || uri.Scheme is not ("https" or "http"))
            throw new InvalidOperationException(
                $"Cannot install {pkgId}: the source must be a full web address, "
                + "for example https://packages.example.com/editor.msi.");

        var fileName = Path.GetFileName(uri.LocalPath);
        var type = GetOptionalString(directive, "installer_type")?.ToLowerInvariant()
            ?? Path.GetExtension(fileName).TrimStart('.').ToLowerInvariant();
        return type switch
        {
            "msi" => (source, true),
            "exe" => (source, false),
            _ => throw new InvalidOperationException(
                $"Cannot install {pkgId}: the source must be an .msi or .exe file, "
                + $"got {(fileName.Length == 0 ? "no file name" : fileName)}"),
        };
    }

    private static string ReadExeArguments(JsonElement directive, string pkgId)
    {
        if (GetOptionalString(directive, "silent_args") is { } args)
            return args;
        if (directive.TryGetProperty("silent", out var silent) && silent.ValueKind == JsonValueKind.False)
        {
            throw new DirectiveRefusedException(
                $"Cannot install {pkgId}: \"silent\" is false, but the agent has no screen on which somebody "
                + "could answer the installer. Set \"silent\" to true.");
        }
        return "/quiet /norestart";
    }

    private static string? GetOptionalString(JsonElement directive, string name)
        => directive.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null
            ? value.GetString()
            : null;

    private static string? NormalizeSha(string? sha)
        => sha is not null && sha.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase)
            ? sha["sha256:".Length..]
            : sha;

    private static string RestartNote(int exitCode)
        => InstallerExitCode.NeedsRestart(exitCode) ? " (restart needed to finish)" : string.Empty;

    private EnforcementOutcome ExitCodeFailure(string desc, string what, int exitCode)
    {
        var msg = InstallerExitCode.Describe(what, exitCode);
        _log.LogError("Software: {Desc} — {Msg}", desc, msg);
        return new EnforcementOutcome(
            EnforcementStatus.Failed, msg,
            [$"FAILED: {desc} — {msg}"]);
    }

    private InstalledProduct? FindInstalled(
        string pkgId, string? displayName, IManagedInventory? inventory)
        => inventory?.GetProductCode(pkgId) is { } code && _ops.FindProduct(code) is { } known
            ? known
            : _ops.FindProduct(pkgId, displayName);

    private InstalledProduct? FindNewestInstalled(
        string pkgId, string? displayName, IManagedInventory inventory)
    {
        var known = FindInstalled(pkgId, displayName, inventory);
        // Somebody may have put a newer copy next to the one DDS recorded.
        return known is not null
            && _ops.FindProduct(pkgId, displayName) is { } named
            && PackageVersion.Compare(named.Version, known.Version) > 0
                ? named
                : known;
    }

    /// <summary>
    /// SC-5 Phase B.2: route the staged installer through
    /// <see cref="IAuthenticodeVerifier"/>, refuse on a verification
    /// failure, and — when the directive specified an Authenticode
    /// publisher identity — pin both the signer subject and (if
    /// requested) the chain-root SHA-1 thumbprint against the expected
    /// values. A mismatch fails closed. Mirrors the macOS
    /// <c>EnforcePackageSignature</c>.
    /// </summary>
    private void EnforceAuthenticode(
        string filePath, string packageId, PublisherIdentitySpec? publisherIdentity)
    {
        if (publisherIdentity is PublisherIdentitySpec.AppleDeveloperId)
        {
            // AppleDeveloperId is macOS-only. A Windows-scoped
            // assignment carrying an AppleDeveloperId pin is a
            // misconfiguration — the policy author either targeted the
            // wrong device class or mis-tagged the publisher field.
            // Fail closed instead of silently downgrading.
            throw new InvalidOperationException(
                $"package '{packageId}' carries an AppleDeveloperId publisher_identity but " +
                "this is a Windows agent — refuse to install");
        }

        var result = _verifier.Verify(filePath);
        if (!result.IsValid)
        {
            throw new InvalidOperationException(
                $"Authenticode verify failed for '{packageId}': " +
                $"{result.Reason ?? "unknown reason"}");
        }

        if (publisherIdentity is PublisherIdentitySpec.Authenticode expected)
        {
            if (string.IsNullOrEmpty(result.SignerSubject))
            {
                throw new InvalidOperationException(
                    $"package '{packageId}' is signed but no signer subject could be " +
                    $"extracted — expected subject '{expected.Subject}'");
            }
            if (!string.Equals(result.SignerSubject, expected.Subject, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"package '{packageId}' signer subject mismatch: " +
                    $"expected '{expected.Subject}', got '{result.SignerSubject}'");
            }
            if (expected.RootThumbprintSha1Hex is { } expectedThumb)
            {
                var observed = result.RootThumbprintSha1Hex;
                if (string.IsNullOrEmpty(observed))
                {
                    throw new InvalidOperationException(
                        $"package '{packageId}' chain has no root thumbprint to pin — " +
                        $"expected '{expectedThumb}'");
                }
                if (!string.Equals(observed, expectedThumb, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"package '{packageId}' chain root thumbprint mismatch: " +
                        $"expected '{expectedThumb}', got '{observed}'");
                }
            }
        }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch { /* best-effort cleanup */ }
    }

    /// <summary>
    /// The package this directive takes care of. Uninstall counts too:
    /// it removes the package itself, so reconciliation must not do the
    /// same a second time.
    /// </summary>
    public static string? ExtractDesiredKey(JsonElement directive)
        => directive.TryGetProperty("package_id", out var id) ? id.GetString() : null;

    /// <summary>
    /// Reconcile stale software — uninstall packages that were
    /// previously managed by DDS but are no longer assigned.
    /// </summary>
    /// <param name="failedKeys">
    /// Receives the packages that could not be uninstalled; the caller
    /// keeps them in the inventory so the next poll tries again.
    /// </param>
    /// <param name="inventory">Knows the product code of each package.</param>
    public List<string> ReconcileStalePackages(
        IReadOnlySet<string> stalePackageIds, EnforcementMode mode,
        ICollection<string>? failedKeys = null, IManagedInventory? inventory = null)
    {
        var changes = new List<string>();
        foreach (var pkgId in stalePackageIds)
        {
            var desc = $"Reconcile-Uninstall {pkgId}";
            try
            {
                if (FindInstalled(pkgId, displayName: null, inventory) is not { } product)
                {
                    // Without a product code this may also mean that Windows
                    // lists the package under a name DDS does not know.
                    if (inventory is not null && inventory.GetProductCode(pkgId) is null)
                    {
                        changes.Add(
                            $"[MANUAL] {desc} — Windows lists no app with this name. "
                            + "If it is still installed, uninstall it by hand.");
                    }
                    continue;
                }

                if (mode == EnforcementMode.Audit)
                {
                    _log.LogInformation("[AUDIT] Software reconcile: would uninstall stale '{Pkg}'", pkgId);
                    changes.Add($"[AUDIT] {desc}");
                    continue;
                }

                if (!product.IsMsi)
                {
                    _log.LogWarning(
                        "Software reconcile: '{Pkg}' is no longer assigned. {Reason}", pkgId, NotAnMsi(product));
                    changes.Add($"[MANUAL] {desc} — {NotAnMsi(product)}");
                    continue;
                }

                var exitCode = _ops.UninstallMsi(product.Id);
                if (!InstallerExitCode.IsSuccess(exitCode))
                {
                    var msg = InstallerExitCode.Describe("The uninstall failed", exitCode);
                    _log.LogError("Software reconcile: {Desc} — {Msg}", desc, msg);
                    changes.Add($"FAILED: {desc} — {msg}");
                    failedKeys?.Add(pkgId);
                }
                else
                {
                    _log.LogInformation("Software reconcile: uninstalled stale '{Pkg}'", pkgId);
                    changes.Add(desc + RestartNote(exitCode));
                }
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Software reconcile failed for '{Pkg}'", pkgId);
                changes.Add($"FAILED: {desc} — {ex.Message}");
                failedKeys?.Add(pkgId);
            }
        }
        return changes;
    }

    private EnforcementOutcome ApplyUninstall(
        JsonElement directive, string pkgId, string desc, IManagedInventory inventory)
    {
        var displayName = GetOptionalString(directive, "display_name");
        if (FindInstalled(pkgId, displayName, inventory) is not { } product)
        {
            inventory.RemoveManagedItem(ManagedCategory.Software, pkgId);
            _log.LogDebug("Software: {Pkg} not installed — skip uninstall", pkgId);
            return new EnforcementOutcome(
                EnforcementStatus.Ok, null,
                [$"[NO-OP] {desc} (not installed)"]);
        }

        if (!product.IsMsi)
            throw new DirectiveRefusedException(NotAnMsi(product));

        var exitCode = _ops.UninstallMsi(product.Id);
        if (!InstallerExitCode.IsSuccess(exitCode))
            return ExitCodeFailure(desc, "The uninstall failed", exitCode);

        inventory.RemoveManagedItem(ManagedCategory.Software, pkgId);
        var change = desc + RestartNote(exitCode);
        _log.LogInformation("Software: {Desc} — success", change);
        return new EnforcementOutcome(
            EnforcementStatus.Ok, null, [change]);
    }

    private static string NotAnMsi(InstalledProduct product)
        => $"{product.DisplayName} was not installed from an .msi file, and DDS can only uninstall those. "
            + "Uninstall it by hand.";
}
