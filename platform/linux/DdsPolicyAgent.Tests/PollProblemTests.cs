// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Net;
using System.Text;
using System.Text.Json;
using DDS.PolicyAgent.Linux.Client;
using DDS.PolicyAgent.Linux.Config;
using DDS.PolicyAgent.Linux.Runtime;
using DDS.PolicyAgent.Linux.State;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.Linux.Tests;

/// What the log says when dds-node cannot be asked or its answer cannot be trusted.
public sealed class PollProblemTests : IDisposable
{
    private readonly TempDir _dir = new();
    private readonly TestDdsNodeClient _node = new();
    private readonly CapturingLogger<Worker> _log = new();
    private readonly Worker _worker;

    public PollProblemTests()
        => _worker = new Worker(
            _node, new AppliedStateStore(_dir.Path), Options.Create(Config), new NullCommandRunner(), _log);

    public void Dispose() => _dir.Dispose();

    private static AgentConfig Config => new()
    {
        DeviceUrn = "urn:vouchsafe:dev.x",
        PinnedNodePubkeyB64 = Convert.ToBase64String(new byte[32]),
        AuditOnly = false,
    };

    public static TheoryData<Exception, string> Problems => new()
    {
        {
            new HttpRequestException("Can't assign requested address (localhost:80)"),
            "Cannot reach dds-node at unix:/var/lib/dds/dds.sock. Is it running? Check: sudo dds-status. Trying again every 60 s."
        },
        {
            new HttpRequestException("x", new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.AccessDenied)),
            "This agent may not open the connection to dds-node at unix:/var/lib/dds/dds.sock. The agent must run as root. Trying again every 60 s."
        },
        {
            new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout of 10 seconds elapsing."),
            "dds-node at unix:/var/lib/dds/dds.sock did not answer in time. Check: sudo dds-status. Trying again every 60 s."
        },
        {
            new DdsNodeHttpException(HttpStatusCode.Forbidden, null),
            "dds-node refused this agent (HTTP 403). The agent must run as root, and DeviceUrn in /etc/dds/policy-agent.json must be this machine's own. Trying again every 60 s."
        },
        {
            new DdsNodeHttpException(HttpStatusCode.Forbidden, "Only an administrator may do this"),
            "dds-node refused this agent (HTTP 403). The agent must run as root, and DeviceUrn in /etc/dds/policy-agent.json must be this machine's own. It said: Only an administrator may do this. Trying again every 60 s."
        },
        {
            new DdsNodeHttpException(HttpStatusCode.ServiceUnavailable, "The node is still starting."),
            "dds-node could not answer (HTTP 503). It said: The node is still starting. Check: sudo dds-status. Trying again every 60 s."
        },
        {
            new EnvelopeVerificationException("server-claimed pubkey differs from pinned pubkey", EnvelopeFault.OtherNodeKey),
            "The node key does not match the one pinned in /etc/dds/policy-agent.json, so its policies were ignored. If the node identity was rotated or reinstalled, update PinnedNodePubkeyB64 and restart the agent; otherwise treat this as a security problem."
        },
        {
            new EnvelopeVerificationException("envelope device_urn mismatch", EnvelopeFault.OtherDevice, "urn:vouchsafe:other.y"),
            "The node answered for another device (urn:vouchsafe:other.y), so its policies were ignored. Check DeviceUrn in /etc/dds/policy-agent.json."
        },
        {
            new EnvelopeVerificationException("envelope issued_at outside clock-skew window", EnvelopeFault.ClockSkew),
            "The node's answer is dated more than 300 s away from this machine's clock, so its policies were ignored. Check the date and time with: timedatectl. Trying again every 60 s."
        },
        {
            new EnvelopeVerificationException("signature verification failed"),
            "The node's answer could not be verified (signature verification failed), so its policies were ignored. If this keeps happening, treat it as a security problem. Trying again every 60 s."
        },
        {
            new JsonException("'<' is an invalid start of a value."),
            "dds-node sent an answer this agent does not understand. Check that dds-node and the policy agent have the same version. Trying again every 60 s."
        },
        {
            new InvalidOperationException("dds-node returned empty envelope"),
            "The policy check failed: dds-node returned empty envelope. Trying again every 60 s."
        },
    };

    [Theory]
    [MemberData(nameof(Problems))]
    public async Task Problem_is_one_plain_line_logged_once(Exception error, string expected)
    {
        _node.NextPoliciesError = error;
        await _worker.PollSafelyAsync(CancellationToken.None);
        await _worker.PollSafelyAsync(CancellationToken.None);
        // CapturingLogger also asserts that no stack trace is attached.
        Assert.Equal([expected], _log.Warnings);
    }

    [Fact]
    public async Task Another_problem_and_the_recovery_are_logged()
    {
        _node.NextPoliciesError = new HttpRequestException("down");
        await _worker.PollSafelyAsync(CancellationToken.None);
        _node.NextPoliciesError = new JsonException("x");
        await _worker.PollSafelyAsync(CancellationToken.None);
        Assert.Equal(2, _log.Warnings.Count());

        _node.NextPoliciesError = null;
        await _worker.PollSafelyAsync(CancellationToken.None);
        await _worker.PollSafelyAsync(CancellationToken.None);
        Assert.Single(_log.Entries, e => e.Text == "dds-node answers again. Policies are being checked as usual.");
    }

    [Fact]
    public async Task Stopping_the_agent_is_not_a_problem()
    {
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();
        _node.NextPoliciesError = new OperationCanceledException(stop.Token);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _worker.PollSafelyAsync(stop.Token));
        Assert.Empty(_log.Warnings);
    }

    // ---- what the node says in an error answer ----

    [Theory]
    [InlineData("""{"error":"admin_required","message":"Only an administrator may do this."}""", "Only an administrator may do this.")]
    [InlineData("""{"error":"device URN is not valid"}""", "device URN is not valid")]   // node before 1.8.5
    [InlineData("""{"error":"admin_required"}""", null)]                                // a bare code helps nobody
    [InlineData("""{"error":{"code":1}}""", null)]
    [InlineData("""["a b"]""", null)]
    [InlineData("<html>Bad gateway</html>", null)]
    [InlineData("", null)]
    public async Task Node_message_reaches_the_exception(string body, string? expected)
    {
        using var http = new HttpClient(new FixedAnswer(HttpStatusCode.Forbidden, body)) { BaseAddress = new Uri("http://localhost/") };
        var client = new DdsNodeClient(http, new EnvelopeVerifier(new byte[32], Config.DeviceUrn));

        var ex = await Assert.ThrowsAsync<DdsNodeHttpException>(() => client.GetPoliciesAsync(Config.DeviceUrn));
        Assert.Equal(expected, ex.NodeMessage);
        Assert.Equal(HttpStatusCode.Forbidden, ex.StatusCode);
        await Assert.ThrowsAsync<DdsNodeHttpException>(() => client.ReportAppliedAsync(new AppliedReport()));
    }

    [Fact]
    public async Task Software_is_read_from_its_own_endpoint()
    {
        var answer = new FixedAnswer(HttpStatusCode.NotFound, "");
        using var http = new HttpClient(answer) { BaseAddress = new Uri("http://localhost/") };
        var client = new DdsNodeClient(http, new EnvelopeVerifier(new byte[32], Config.DeviceUrn));
        await Assert.ThrowsAsync<DdsNodeHttpException>(() => client.GetSoftwareAsync("urn:a b"));
        Assert.Equal("/v1/linux/software?device_urn=urn%3Aa%20b", answer.LastPath);
    }

    private sealed class FixedAnswer(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public string? LastPath { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            LastPath = request.RequestUri!.PathAndQuery;
            return Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            });
        }
    }
}
