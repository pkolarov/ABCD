// SPDX-License-Identifier: MIT OR Apache-2.0

using DDS.PolicyAgent.Linux.Runtime;

namespace DDS.PolicyAgent.Linux.Enforcers;

/// Owner and permissions of a file that is already on the machine.
internal sealed record FileState(string User, string Group, string Uid, string Gid, int Mode)
{
    public bool OthersCanWrite
        => (Mode & (int)(UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0;

    /// Null when they cannot be read, and for a link: DDS writes real files.
    public static async Task<FileState?> ReadAsync(ICommandRunner runner, string path, CancellationToken ct)
    {
        if (OperatingSystem.IsWindows() || new FileInfo(path).LinkTarget is not null)
            return null;
        // The path is absolute, so it cannot be taken for an option.
        var result = await runner.RunAsync("stat", ["-c", "%U %G %u %g", path], ct).ConfigureAwait(false);
        return result.Success
            && result.Stdout.Split(' ', StringSplitOptions.TrimEntries) is [var user, var group, var uid, var gid]
            ? new FileState(user, group, uid, gid, (int)File.GetUnixFileMode(path))
            : null;
    }

    /// <param name="owner">As in a policy: user or user:group, by name or by number.</param>
    public bool IsOwnedBy(string owner)
    {
        var parts = owner.Split(':', 2);
        return (parts[0] == User || parts[0] == Uid)
            && (parts.Length == 1 || parts[1] == Group || parts[1] == Gid);
    }
}
