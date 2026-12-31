// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Net;
using System.Text.Json;
using DDS.PolicyAgent.MacOS.Config;

namespace DDS.PolicyAgent.MacOS.Client;

/// <summary>
/// Turns a failed poll into one line that says what is wrong and what to
/// do about it. The raw exception is misleading here: a stopped node on a
/// Unix socket shows up as "Can't assign requested address (localhost:80)".
/// </summary>
internal static class PollErrorText
{
    public static string Describe(Exception ex, AgentConfig config)
    {
        var retry = $"Trying again in {config.PollIntervalSeconds} s.";
        return ex switch
        {
            EnvelopeVerificationException e => DescribeEnvelope(e, config),
            HttpRequestException { StatusCode: HttpStatusCode.Forbidden } =>
                "dds-node refused this agent (HTTP 403). The agent must run as root. " + retry,
            HttpRequestException { StatusCode: HttpStatusCode.ServiceUnavailable } =>
                "dds-node cannot say yet which policies apply, so nothing was changed. "
                + $"The reason is shown by: sudo dds-status. {retry}",
            HttpRequestException { StatusCode: { } code } =>
                $"dds-node answered with an error (HTTP {(int)code}). Check: sudo dds-status. {retry}",
            HttpRequestException =>
                $"Cannot reach dds-node at {config.NodeBaseUrl}. Is it running? "
                + $"Check: sudo dds-status. {retry}",
            // HttpClient reports its own timeout as a cancelled task.
            OperationCanceledException =>
                $"dds-node at {config.NodeBaseUrl} did not answer in time. "
                + $"Check: sudo dds-status. {retry}",
            JsonException =>
                "The answer from dds-node could not be read. dds-node and the policy agent may be "
                + $"different versions; install the same DDS version of both. {retry}",
            _ => $"Policies could not be checked: {ex.Message} {retry}",
        };
    }

    private static string DescribeEnvelope(EnvelopeVerificationException e, AgentConfig config)
        => e.Failure switch
        {
            EnvelopeFailure.OtherNodeKey =>
                $"The node key does not match the one pinned in {config.ConfigPath}. If the node identity "
                + "was rotated or reinstalled, update PinnedNodePubkeyB64 and restart the agent; "
                + "otherwise treat this as a security problem.",
            EnvelopeFailure.OtherDevice =>
                $"The node answered for another device ({Printable(e.AnsweredDeviceUrn)}). "
                + $"Check DeviceUrn in {config.ConfigPath}.",
            EnvelopeFailure.ClockSkew =>
                "The node's answer is too old or comes from the future (more than "
                + $"{config.EnvelopeMaxClockSkewSeconds} s). Check the date and time on this machine.",
            _ =>
                $"The node's answer could not be verified ({e.Message}), so no policy was applied. "
                + "Restart dds-node; if this stays, treat it as a security problem.",
        };

    // The device name comes from an answer that was not verified yet, so
    // it must not be able to write its own log lines.
    private static string Printable(string? text)
        => new((text ?? "unknown").Where(c => !char.IsControl(c)).Take(200).ToArray());
}
