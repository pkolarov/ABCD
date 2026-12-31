// SPDX-License-Identifier: MIT OR Apache-2.0

namespace DDS.PolicyAgent.Enforcers;

/// <summary>
/// What the exit code of an installer means. The numbers are those of
/// Windows Installer; most .exe installers use the same ones.
/// </summary>
internal static class InstallerExitCode
{
    public static bool IsSuccess(int code) => code is 0 || NeedsRestart(code);

    public static bool NeedsRestart(int code) => code is 1641 or 3010;

    /// <summary>One sentence for a code that is not a success.</summary>
    public static string Describe(string what, int code)
        => Meaning(code) is { } meaning
            ? $"{what}: {meaning} (exit code {code})"
            : $"{what} (exit code {code})";

    private static string? Meaning(int code) => code switch
    {
        1602 => "it was cancelled",
        1603 => "the package reported a fatal error. See the Application event log, source MsiInstaller",
        1605 => "Windows Installer does not know this product",
        1618 => "another installation is running. The agent tries again on the next poll",
        1619 => "the package could not be opened",
        1620 => "the file is not a valid .msi package",
        1625 => "a Windows policy forbids this installation",
        1633 => "the package is made for another processor type",
        1638 => "another version of this product is already installed. Uninstall it first",
        _ => null,
    };
}
