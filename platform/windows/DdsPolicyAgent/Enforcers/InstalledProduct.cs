// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.RegularExpressions;

namespace DDS.PolicyAgent.Enforcers;

/// <summary>
/// One entry of the list Windows shows under "Installed apps".
/// </summary>
/// <param name="Id">
/// The name of its uninstall registry key: the product code for an .msi
/// package, any text the vendor chose for others.
/// </param>
/// <param name="DisplayName">The name shown to people.</param>
/// <param name="IsMsi">Installed by Windows Installer, so msiexec can remove it.</param>
/// <param name="Version">The version it registered, when it registered one.</param>
public sealed record InstalledProduct(string Id, string DisplayName, bool IsMsi, string? Version = null)
{
    // Many vendors add the version or the platform to the name, as in
    // "7-Zip 24.08 (x64)". Anything else after the name is another product:
    // "GitHub Desktop" is not "Git".
    private static readonly Regex VersionSuffix = new(
        @"^\s+(\(|-?\s*(version\s+|v)?\d)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>
    /// The entry that belongs to a package, or null. A package is known by
    /// its product code, or by the name Windows shows for it.
    /// </summary>
    internal static InstalledProduct? Find(
        IEnumerable<InstalledProduct> products, string packageId, string? displayName)
    {
        var all = products.OrderByDescending(p => p.IsMsi).ToList();
        return Newest(all.Where(p => p.Id.Equals(packageId, StringComparison.OrdinalIgnoreCase)))
            ?? Newest(all.Where(p => p.IsNamed(packageId)))
            ?? Newest(all.Where(p => p.IsNamed(displayName)));
    }

    // Two versions of a product can be installed side by side.
    private static InstalledProduct? Newest(IEnumerable<InstalledProduct> matches)
    {
        var list = matches.ToList();
        var version = PackageVersion.Newest(list.Select(p => p.Version));
        return list.FirstOrDefault(p => p.Version == version) ?? list.FirstOrDefault();
    }

    private bool IsNamed(string? wanted)
        => !string.IsNullOrWhiteSpace(wanted)
            && DisplayName.StartsWith(wanted, StringComparison.OrdinalIgnoreCase)
            && (DisplayName.Length == wanted.Length || VersionSuffix.IsMatch(DisplayName[wanted.Length..]));
}
