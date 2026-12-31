// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Numerics;

namespace DDS.PolicyAgent.Enforcers;

/// <summary>
/// Compares dotted numeric versions such as a <c>SoftwareAssignment</c>
/// version ("2.1") and a Windows <c>DisplayVersion</c> ("2.1.0.0").
/// Missing trailing parts count as zero, so those two are equal.
/// </summary>
public static class PackageVersion
{
    /// <summary>
    /// Returns a negative, zero or positive number as <paramref name="a"/>
    /// is older than, equal to or newer than <paramref name="b"/>, or
    /// <c>null</c> when they cannot be ordered (missing, or not purely
    /// numeric and not identical).
    /// </summary>
    public static int? Compare(string? a, string? b)
    {
        a = a?.Trim();
        b = b?.Trim();
        if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b))
            return null;
        if (string.Equals(a, b, StringComparison.OrdinalIgnoreCase))
            return 0;

        var left = Parse(a);
        var right = Parse(b);
        if (left is null || right is null)
            return null;

        for (var i = 0; i < Math.Max(left.Length, right.Length); i++)
        {
            var order = (i < left.Length ? left[i] : BigInteger.Zero)
                .CompareTo(i < right.Length ? right[i] : BigInteger.Zero);
            if (order != 0)
                return order;
        }
        return 0;
    }

    /// <summary>
    /// The newest version in <paramref name="versions"/>. Falls back to
    /// the first non-empty entry when none of them can be ordered.
    /// </summary>
    public static string? Newest(IEnumerable<string?> versions)
    {
        string? best = null;
        foreach (var version in versions)
        {
            if (string.IsNullOrWhiteSpace(version))
                continue;
            if (best is null
                || Compare(version, best) > 0
                || (Parse(best) is null && Parse(version) is not null))
            {
                best = version;
            }
        }
        return best;
    }

    private static BigInteger[]? Parse(string version)
    {
        var text = version.Trim();
        if (text.StartsWith('v') || text.StartsWith('V'))
            text = text[1..];

        var parts = text.Split('.');
        var numbers = new BigInteger[parts.Length];
        for (var i = 0; i < parts.Length; i++)
        {
            if (parts[i].Length is 0 or > 32 || !parts[i].All(char.IsAsciiDigit))
                return null;
            numbers[i] = BigInteger.Parse(parts[i]);
        }
        return numbers;
    }
}
