// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Net;
using System.Text.Json;
using DDS.PolicyAgent.Config;

namespace DDS.PolicyAgent.Client;

/// <summary>
/// Turns a failed poll into one line that says what is wrong and what to
/// do about it. The raw exception is misleading here: a stopped node on
/// the named pipe shows up as an error about "localhost:80".
/// </summary>
internal static class PollErrorText
{
    private const string CheckNode = "In an administrator PowerShell, check: Get-Service DdsNode.";

    public static string Describe(Exception ex, AgentConfig config)
    {
        var retry = $"Trying again in {config.PollIntervalSeconds} s.";
        return ex switch
        {
            EnvelopeVerificationException e => DescribeEnvelope(e, config),
            HttpRequestException { StatusCode: HttpStatusCode.Forbidden }
                or HttpRequestException { InnerException: UnauthorizedAccessException } =>
                "dds-node refused this agent. The DdsPolicyAgent service must run as LocalSystem. " + retry,
            HttpRequestException { StatusCode: HttpStatusCode.ServiceUnavailable } =>
                "dds-node cannot say yet which policies apply, so nothing was changed. "
                + $"The reason is shown in DDS Console under Service status. {retry}",
            HttpRequestException { StatusCode: { } code } =>
                $"dds-node answered with an error (HTTP {(int)code}). {CheckNode} {retry}",
            HttpRequestException =>
                $"Cannot reach dds-node at {config.NodeBaseUrl}. Is it running? {CheckNode} {retry}",
            // HttpClient reports its own timeout as a cancelled task.
            OperationCanceledException =>
                $"dds-node at {config.NodeBaseUrl} did not answer in time. {CheckNode} {retry}",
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
                + "was rotated or reinstalled, write the new key and restart the agent, in an administrator "
                + $"PowerShell: {StartupCheck.PinNodeKeyCommand(config.ConfigPath)} ; "
                + "Restart-Service DdsPolicyAgent. Otherwise treat this as a security problem.",
            EnvelopeFailure.OtherDevice =>
                $"The node answered for another device ({Printable(e.AnsweredDeviceUrn)}). "
                + $"Check DeviceUrn in {config.ConfigPath}.",
            EnvelopeFailure.ClockSkew =>
                "The node's answer is too old or comes from the future (more than "
                + $"{config.EnvelopeMaxClockSkewSeconds} s). Check the date and time on this PC.",
            _ =>
                $"The node's answer could not be verified ({e.Message}), so no policy was applied. "
                + "Restart the DdsNode service; if this stays, treat it as a security problem.",
        };

    // The device name comes from an answer that was not verified yet, so
    // it must not be able to write its own log lines.
    private static string Printable(string? text)
        => new((text ?? "unknown").Where(c => !char.IsControl(c)).Take(200).ToArray());
}
