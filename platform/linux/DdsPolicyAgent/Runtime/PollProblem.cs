// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Client;
using DDS.PolicyAgent.Linux.Config;
using DDS.PolicyAgent.Linux.Enforcers;

namespace DDS.PolicyAgent.Linux.Runtime;

/// Explains why talking to dds-node failed: one line that says what is wrong and what to
/// do. The exception itself only goes to the debug log.
internal static class PollProblem
{
    internal static string Describe(Exception ex, AgentConfig config)
    {
        var node = config.NodeBaseUrl;
        var again = $"Trying again every {config.PollIntervalSeconds} s.";

        switch (ex)
        {
            case DdsNodeHttpException http:
            {
                var said = http.NodeMessage is null ? "" : $" It said: {PlainText.Sentence(http.NodeMessage)}";
                return http.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized
                    ? $"dds-node refused this agent (HTTP {(int)http.StatusCode!}). The agent must run as root, and DeviceUrn in {config.ConfigPath} must be this machine's own.{said} {again}"
                    : $"dds-node could not answer (HTTP {(int)http.StatusCode!}).{said} Check: sudo dds-status. {again}";
            }

            case HttpRequestException when HasSocketError(ex, SocketError.AccessDenied):
                return $"This agent may not open the connection to dds-node at {node}. The agent must run as root. {again}";

            case HttpRequestException:
                return $"Cannot reach dds-node at {node}. Is it running? Check: sudo dds-status. {again}";

            // HttpClient reports its own timeout as a cancellation.
            case OperationCanceledException:
                return $"dds-node at {node} did not answer in time. Check: sudo dds-status. {again}";

            case EnvelopeVerificationException { Fault: EnvelopeFault.OtherNodeKey }:
                return $"The node key does not match the one pinned in {config.ConfigPath}, so its policies were ignored. If the node identity was rotated or reinstalled, update PinnedNodePubkeyB64 and restart the agent; otherwise treat this as a security problem.";

            case EnvelopeVerificationException { Fault: EnvelopeFault.OtherDevice } other:
                return $"The node answered for another device ({PlainText.OneLine(other.ClaimedDeviceUrn)}), so its policies were ignored. Check DeviceUrn in {config.ConfigPath}.";

            case EnvelopeVerificationException { Fault: EnvelopeFault.ClockSkew }:
                return $"The node's answer is dated more than {config.EnvelopeMaxClockSkewSeconds} s away from this machine's clock, so its policies were ignored. Check the date and time with: timedatectl. {again}";

            case EnvelopeVerificationException:
                return $"The node's answer could not be verified ({PlainText.OneLine(ex.Message)}), so its policies were ignored. If this keeps happening, treat it as a security problem. {again}";

            case JsonException:
                return $"dds-node sent an answer this agent does not understand. Check that dds-node and the policy agent have the same version. {again}";

            default:
                return $"The policy check failed: {PlainText.Sentence(ex.Message)} {again}";
        }
    }

    private static bool HasSocketError(Exception? ex, SocketError code)
    {
        for (; ex is not null; ex = ex.InnerException)
            if (ex is SocketException s && s.SocketErrorCode == code)
                return true;
        return false;
    }
}
