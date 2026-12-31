// SPDX-License-Identifier: MIT OR Apache-2.0

namespace DDS.PolicyAgent.Linux.Enforcers;

/// Remembers which `Restart` directives earlier attempts at the same policy version
/// already carried out. A policy with a failing directive is tried again on every
/// poll; without this a service would be restarted every minute until somebody fixes
/// the unrelated failure.
///
/// A restart is repeated when a file or drop-in that failed before was written this
/// time, because the service has not seen that change yet.
public sealed class RestartMemory
{
    private readonly HashSet<string> _done;
    private readonly HashSet<string> _failedBefore;
    private readonly bool _assumeDone;
    private bool _configRecovered;

    /// <param name="assumeDone">
    /// The policy was already applied by an agent version that did not keep this
    /// memory: treat every restart in it as done.
    /// </param>
    public RestartMemory(
        IEnumerable<string>? done = null,
        IEnumerable<string>? failedBefore = null,
        bool assumeDone = false)
    {
        _done = new HashSet<string>(done ?? [], StringComparer.Ordinal);
        _failedBefore = new HashSet<string>(failedBefore ?? [], StringComparer.Ordinal);
        _assumeDone = assumeDone;
    }

    public const string DaemonReloadTag = "systemd:daemon-reload";

    public IReadOnlyCollection<string> Done => _done;

    public bool IsDone(string restartTag)
        => !_configRecovered && (_assumeDone || _done.Contains(restartTag));

    public void RecordRestart(string restartTag) => _done.Add(restartTag);

    public void Observe(string tag, DirectiveStatus status)
    {
        // Somebody else may have written the file that DDS could not write before.
        tag = tag
            .Replace("file:exists:", "file:set:", StringComparison.Ordinal)
            .Replace("systemd:dropinexists:", "systemd:configuredropin:", StringComparison.Ordinal);
        if (status == DirectiveStatus.Applied && ChangesServiceConfig(tag) && _failedBefore.Contains(tag))
            _configRecovered = true;
    }

    private static bool ChangesServiceConfig(string tag)
        => tag.StartsWith("file:", StringComparison.Ordinal)
           || tag.StartsWith("systemd:configuredropin:", StringComparison.Ordinal)
           || tag.StartsWith("systemd:removedropin:", StringComparison.Ordinal)
           || tag == DaemonReloadTag;
}
