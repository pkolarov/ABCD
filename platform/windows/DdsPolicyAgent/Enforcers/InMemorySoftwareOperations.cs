// SPDX-License-Identifier: MIT OR Apache-2.0

namespace DDS.PolicyAgent.Enforcers;

/// <summary>
/// In-memory test double for <see cref="ISoftwareOperations"/>.
/// Tracks installed packages for assertion in unit tests.
/// </summary>
public sealed class InMemorySoftwareOperations : ISoftwareOperations
{
    private readonly List<InstalledProduct> _installed = [];

    /// <summary>Whether to simulate SHA-256 verification failure.</summary>
    public bool SimulateHashMismatch { get; set; }

    /// <summary>What the next downloads fail with.</summary>
    public Exception? DownloadError { get; set; }

    /// <summary>What Windows lists after the next install.</summary>
    public InstalledProduct? InstallsAs { get; set; }

    /// <summary>The installation succeeds, but later than the agent waits.</summary>
    public bool InstallTimesOut { get; set; }

    public int InstallExitCode { get; set; }
    public int UninstallExitCode { get; set; }

    /// <summary>Every install and uninstall, for example "exe /quiet".</summary>
    public List<string> Calls { get; } = [];

    /// <summary>Exit codes for the next installs, in order; then <see cref="InstallExitCode"/>.</summary>
    public Queue<int> InstallExitCodes { get; } = new();

    /// <summary>Extra arguments of each <see cref="InstallMsi"/> call.</summary>
    public List<string?> MsiInstalls { get; } = [];

    /// <summary>Every download address.</summary>
    public List<string> Downloads { get; } = [];

    /// <summary>The expected hash of each download.</summary>
    public List<string> Hashes { get; } = [];

    public Task<string> DownloadAndVerifyAsync(
        string sourceUrl, string expectedSha256, CancellationToken ct = default)
    {
        Downloads.Add(sourceUrl);
        Hashes.Add(expectedSha256);
        if (DownloadError is not null)
            throw DownloadError;
        if (SimulateHashMismatch)
            throw new InvalidOperationException(
                $"SHA-256 mismatch: expected {expectedSha256}, got 0000000000000000");

        return Task.FromResult(Path.Combine(Path.GetTempPath(), $"dds-fake-{Guid.NewGuid():N}.msi"));
    }

    public int InstallMsi(string msiPath, string? extraArgs = null)
    {
        MsiInstalls.Add(extraArgs);
        return Install("msi", msiPath, extraArgs, isMsi: true);
    }

    public int InstallExe(string exePath, string silentArgs)
        => Install("exe", exePath, silentArgs, isMsi: false);

    private int Install(string kind, string path, string? args, bool isMsi)
    {
        Calls.Add($"{kind} {args}".TrimEnd());
        var exitCode = InstallExitCodes.TryDequeue(out var next) ? next : InstallExitCode;
        if (!InstallerExitCode.IsSuccess(exitCode))
            return exitCode;

        var product = InstallsAs ?? new InstalledProduct(path, path, isMsi);
        _installed.RemoveAll(p => p.Id == product.Id);
        _installed.Add(product);
        if (InstallTimesOut)
            throw new TimeoutException("still busy");
        return exitCode;
    }

    /// <summary>Like msiexec, this only knows product codes.</summary>
    public int UninstallMsi(string productCode)
    {
        Calls.Add($"uninstall {productCode}");
        if (!InstallerExitCode.IsSuccess(UninstallExitCode))
            return UninstallExitCode;
        const int unknownProduct = 1605;
        return _installed.RemoveAll(p => p.IsMsi && p.Id == productCode) > 0
            ? UninstallExitCode
            : unknownProduct;
    }

    public InstalledProduct? FindProduct(string packageId, string? displayName = null)
        => InstalledProduct.Find(_installed, packageId, displayName);

    public bool IsInstalled(string packageId) => FindProduct(packageId) is not null;

    public string? GetInstalledVersion(string packageId) => FindProduct(packageId)?.Version;

    public string? GetUninstallString(string packageId)
        => FindProduct(packageId) is { } product ? $"msiexec /x {product.Id}" : null;

    /// <summary>Mark a package as installed (for test setup).</summary>
    public void SeedInstalled(
        string displayName, string? version = null, string? productCode = null, bool isMsi = true)
        => _installed.Add(new InstalledProduct(
            productCode ?? Guid.NewGuid().ToString("B"), displayName, isMsi, version));
}
