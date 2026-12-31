// SPDX-License-Identifier: MIT OR Apache-2.0

namespace DDS.PolicyAgent.Enforcers;

/// <summary>
/// In-memory test double for <see cref="ISoftwareOperations"/>.
/// Tracks installed packages for assertion in unit tests.
/// </summary>
public sealed class InMemorySoftwareOperations : ISoftwareOperations
{
    private readonly Dictionary<string, string?> _installed = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _downloadedFiles = new();

    /// <summary>Whether to simulate SHA-256 verification failure.</summary>
    public bool SimulateHashMismatch { get; set; }

    /// <summary>Source URLs passed to <see cref="DownloadAndVerifyAsync"/>.</summary>
    public List<string> Downloads { get; } = [];

    /// <summary>Extra arguments of each <see cref="InstallMsi"/> call.</summary>
    public List<string?> MsiInstalls { get; } = [];

    /// <summary>Exit codes for the next installs, in order; 0 once empty.</summary>
    public Queue<int> InstallExitCodes { get; } = new();

    public Task<string> DownloadAndVerifyAsync(
        string sourceUrl, string expectedSha256, CancellationToken ct = default)
    {
        if (SimulateHashMismatch)
            throw new InvalidOperationException(
                $"SHA-256 mismatch: expected {expectedSha256}, got 0000000000000000");

        var fakePath = Path.Combine(Path.GetTempPath(), $"dds-fake-{Guid.NewGuid():N}.msi");
        _downloadedFiles[sourceUrl] = fakePath;
        Downloads.Add(sourceUrl);
        return Task.FromResult(fakePath);
    }

    public int InstallMsi(string msiPath, string? extraArgs = null)
    {
        MsiInstalls.Add(extraArgs);
        return FinishInstall(msiPath);
    }

    public int UninstallMsi(string productCode)
    {
        _installed.Remove(productCode);
        return 0;
    }

    public int InstallExe(string exePath, string silentArgs)
    {
        return FinishInstall(exePath);
    }

    private int FinishInstall(string path)
    {
        var exitCode = InstallExitCodes.TryDequeue(out var code) ? code : 0;
        if (exitCode == 0)
            _installed[path] = null;
        return exitCode;
    }

    public bool IsInstalled(string packageId)
        => _installed.ContainsKey(packageId);

    public string? GetInstalledVersion(string packageId)
        => _installed.GetValueOrDefault(packageId);

    public string? GetUninstallString(string packageId)
        => _installed.ContainsKey(packageId) ? $"msiexec /x {packageId}" : null;

    /// <summary>Mark a package as installed (for test setup).</summary>
    public void SeedInstalled(string packageId, string? version = null)
        => _installed[packageId] = version;
}
