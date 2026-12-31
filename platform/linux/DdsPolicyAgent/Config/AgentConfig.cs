// SPDX-License-Identifier: MIT OR Apache-2.0

namespace DDS.PolicyAgent.Linux.Config;

public sealed class AgentConfig
{
    public const string SectionName = "DdsPolicyAgent";

    public string DeviceUrn { get; set; } = string.Empty;
    public string NodeBaseUrl { get; set; } = "unix:/var/lib/dds/dds.sock";
    public int PollIntervalSeconds { get; set; } = 60;
    public string StateDir { get; set; } = OperatingSystem.IsLinux()
        ? "/var/lib/dds/policy-agent"
        : "./dds-linux-agent-state";
    public string PinnedNodePubkeyB64 { get; set; } = string.Empty;
    public int EnvelopeMaxClockSkewSeconds { get; set; } = 300;

    /// Device-wide veto: when true nothing on this machine is changed, whatever the
    /// policies say. Stays true when the setting is missing.
    public bool AuditOnly { get; set; } = true;

    /// The file the settings came from, for messages. Not a setting (the binder only
    /// sets public properties).
    internal string ConfigPath { get; set; } = "/etc/dds/policy-agent.json";

    public string ResolveStateDir()
        => string.IsNullOrWhiteSpace(StateDir)
            ? (OperatingSystem.IsLinux()
                ? "/var/lib/dds/policy-agent"
                : "./dds-linux-agent-state")
            : StateDir;

    /// Checks everything the agent needs to start. Returns null when the settings are
    /// usable, otherwise the one line to show, naming the file, the setting and the fix.
    public string? Validate()
    {
        if (IsMissing(DeviceUrn))
            return $"DDS policy agent is not set up yet: DeviceUrn is empty in {ConfigPath}. Run sudo dds-status; it names the command that sets this up.";

        // Before the key, whose message contains the node address.
        if (!IsUsableNodeUrl(NodeBaseUrl))
            return $"DDS policy agent cannot start: NodeBaseUrl in {ConfigPath} is not a usable address. Set it to unix:/var/lib/dds/dds.sock, {RestartHint}.";

        if (IsMissing(PinnedNodePubkeyB64) || !TryDecodeNodeKey(out _))
            return $"DDS policy agent cannot start: PinnedNodePubkeyB64 in {ConfigPath} is empty or not a valid key. Copy node_pubkey_b64 from the output of: {NodeInfoCommand}, {RestartHint}.";

        if (PollIntervalSeconds < 1)
            return $"DDS policy agent cannot start: PollIntervalSeconds in {ConfigPath} must be 1 or more. The usual value is 60. Correct it, {RestartHint}.";

        if (EnvelopeMaxClockSkewSeconds < 1)
            return $"DDS policy agent cannot start: EnvelopeMaxClockSkewSeconds in {ConfigPath} must be 1 or more. The usual value is 300. Correct it, {RestartHint}.";

        return null;
    }

    public bool TryDecodeNodeKey(out byte[] key)
    {
        key = [];
        try
        {
            key = Convert.FromBase64String(PinnedNodePubkeyB64);
        }
        catch (FormatException)
        {
            return false;
        }
        return key.Length == 32;
    }

    internal const string RestartCommand = "sudo systemctl restart dds-policy-agent (sudo rc-service dds-policy-agent restart on Alpine)";
    internal const string RestartHint = "then restart the agent: " + RestartCommand;

    private string NodeInfoCommand
        => NodeBaseUrl.StartsWith("unix:", StringComparison.OrdinalIgnoreCase)
            ? $"sudo curl --unix-socket {NodeBaseUrl["unix:".Length..]} http://localhost/v1/node/info"
            : $"curl {NodeBaseUrl.TrimEnd('/')}/v1/node/info";

    /// Empty, or still the placeholder from the shipped template (__DEVICE_URN__).
    private static bool IsMissing(string? value)
        => string.IsNullOrWhiteSpace(value) || value.Trim().StartsWith("__", StringComparison.Ordinal);

    private static bool IsUsableNodeUrl(string? url)
        => !string.IsNullOrWhiteSpace(url)
           && (url.StartsWith("unix:", StringComparison.OrdinalIgnoreCase)
               ? url.Length > "unix:".Length
               : Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme is "http" or "https");
}
