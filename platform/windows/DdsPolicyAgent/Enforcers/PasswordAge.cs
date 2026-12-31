// SPDX-License-Identifier: MIT OR Apache-2.0

namespace DDS.PolicyAgent.Enforcers;

/// <summary>
/// Windows stores password ages in seconds. For the maximum age, 0 days
/// in a policy means "never expires", which Windows writes as the highest
/// number. For the minimum age, 0 is an ordinary value: the password may
/// be changed at any time.
/// </summary>
internal static class PasswordAge
{
    private const uint SecondsPerDay = 86400;
    private const uint Forever = uint.MaxValue;

    public static uint MaxAgeDaysToSeconds(uint days) => days == 0 ? Forever : ToSeconds(days);

    public static uint MinAgeDaysToSeconds(uint days) => ToSeconds(days);

    public static uint SecondsToDays(uint seconds) => seconds == Forever ? 0 : seconds / SecondsPerDay;

    // Without the check a very large number of days wraps around to a
    // short time.
    private static uint ToSeconds(uint days) => days < Forever / SecondsPerDay
        ? days * SecondsPerDay
        : throw new InvalidOperationException($"{days} days is more than Windows can store");
}
