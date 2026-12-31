// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Net;
using DDS.PolicyAgent.MacOS.Client;
using Microsoft.Extensions.Logging;

namespace DDS.PolicyAgent.MacOS.Tests;

/// <summary>What the log says when a poll fails.</summary>
public sealed class PollErrorTests : IDisposable
{
    private const string Socket = "unix:/tmp/dds-no-such-socket-for-tests.sock";

    private readonly AgentHarness _agent = new();

    public PollErrorTests()
    {
        _agent.Config.NodeBaseUrl = Socket;
        _agent.Config.ConfigPath = "/etc/x/appsettings.json";
    }

    public void Dispose() => _agent.Dispose();

    private sealed class ThrowingClient(Func<Exception?> next) : IDdsNodeClient
    {
        public Task<List<ApplicableMacOsPolicy>> GetPoliciesAsync(string deviceUrn, CancellationToken ct = default)
            => next() is { } ex ? Task.FromException<List<ApplicableMacOsPolicy>>(ex) : Task.FromResult<List<ApplicableMacOsPolicy>>([]);
        public Task<List<ApplicableSoftware>> GetSoftwareAsync(string deviceUrn, CancellationToken ct = default)
            => Task.FromResult<List<ApplicableSoftware>>([]);
        public Task ReportAppliedAsync(AppliedReport report, CancellationToken ct = default) => Task.CompletedTask;
    }

    private Worker MakeWorker(IDdsNodeClient client) => _agent.MakeWorker(client);

    private async Task<string> LogLineFor(Exception ex)
    {
        await MakeWorker(new ThrowingClient(() => ex)).RunPollCycleAsync(CancellationToken.None);
        var entry = Assert.Single(_agent.Log.Entries, e => e.Level >= LogLevel.Information);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Null(entry.Exception); // no stack trace
        return entry.Text;
    }

    [Fact]
    public async Task Stopped_node()
    {
        // The real transport against a socket nobody listens on.
        using var http = new HttpClient(DdsNodeHttpFactory.BuildHandler(Socket))
        {
            BaseAddress = DdsNodeHttpFactory.ResolveBaseAddress(Socket),
        };
        var client = new DdsNodeClient(
            http, new EnvelopeVerifier(new byte[32], "urn:dds:device:test"));

        await MakeWorker(client).RunPollCycleAsync(CancellationToken.None);

        Assert.Equal(
            $"Cannot reach dds-node at {Socket}. Is it running? Check: sudo dds-status. Trying again in 60 s.",
            Assert.Single(_agent.Log.At(LogLevel.Warning)));
    }

    [Fact]
    public async Task Refused_by_the_node()
        => Assert.Equal(
            "dds-node refused this agent (HTTP 403). The agent must run as root. Trying again in 60 s.",
            await LogLineFor(new HttpRequestException("x", null, HttpStatusCode.Forbidden)));

    [Fact]
    public async Task Node_that_cannot_say_yet()
        => Assert.Equal(
            "dds-node cannot say yet which policies apply, so nothing was changed. "
            + "The reason is shown by: sudo dds-status. Trying again in 60 s.",
            await LogLineFor(new HttpRequestException("x", null, HttpStatusCode.ServiceUnavailable)));

    [Fact]
    public async Task Error_in_the_node()
        => Assert.Equal(
            "dds-node answered with an error (HTTP 500). Check: sudo dds-status. Trying again in 60 s.",
            await LogLineFor(new HttpRequestException("x", null, HttpStatusCode.InternalServerError)));

    [Fact]
    public async Task Node_that_does_not_answer()
        => Assert.Equal(
            $"dds-node at {Socket} did not answer in time. Check: sudo dds-status. Trying again in 60 s.",
            await LogLineFor(new TaskCanceledException("HttpClient.Timeout")));

    [Fact]
    public async Task Other_node_key()
        => Assert.Equal(
            "The node key does not match the one pinned in /etc/x/appsettings.json. If the node identity was "
            + "rotated or reinstalled, update PinnedNodePubkeyB64 and restart the agent; otherwise treat this "
            + "as a security problem.",
            await LogLineFor(FromVerifier(env => env.NodePubkeyB64 = Convert.ToBase64String(new byte[32]))));

    [Fact]
    public async Task Answer_for_another_device()
        => Assert.Equal(
            "The node answered for another device (urn:other fake: line). Check DeviceUrn in /etc/x/appsettings.json.",
            await LogLineFor(FromVerifier(env => env.DeviceUrn = "urn:other\n fake: line")));

    [Fact]
    public async Task Wrong_clock()
        => Assert.Equal(
            "The node's answer is too old or comes from the future (more than 300 s). "
            + "Check the date and time on this machine.",
            await LogLineFor(FromVerifier(env => env.IssuedAt -= 1000)));

    [Fact]
    public async Task Same_problem_is_logged_once_and_recovery_is_logged()
    {
        Exception? next = new HttpRequestException("down");
        var worker = MakeWorker(new ThrowingClient(() => next));

        await worker.RunPollCycleAsync(CancellationToken.None);
        await worker.RunPollCycleAsync(CancellationToken.None);
        Assert.Single(_agent.Log.At(LogLevel.Warning));

        next = new HttpRequestException("x", null, HttpStatusCode.Forbidden);
        await worker.RunPollCycleAsync(CancellationToken.None);
        Assert.Equal(2, _agent.Log.At(LogLevel.Warning).Count());

        next = null;
        await worker.RunPollCycleAsync(CancellationToken.None);
        await worker.RunPollCycleAsync(CancellationToken.None);
        Assert.Equal("Policies were read from dds-node again.", Assert.Single(_agent.Log.At(LogLevel.Information)));
    }

    /// <summary>The exception the real verifier throws for a changed answer.</summary>
    private static Exception FromVerifier(Action<SignedPolicyEnvelope> change)
    {
        var pinned = Enumerable.Repeat((byte)7, 32).ToArray();
        var envelope = new SignedPolicyEnvelope
        {
            Version = 1,
            Kind = EnvelopeKind.MacOsPolicies,
            DeviceUrn = "urn:dds:device:test",
            IssuedAt = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            NodePubkeyB64 = Convert.ToBase64String(pinned),
            PayloadB64 = "",
            SignatureB64 = "",
        };
        change(envelope);
        return Record.Exception(() => new EnvelopeVerifier(pinned, "urn:dds:device:test")
            .VerifyAndUnwrap(envelope, EnvelopeKind.MacOsPolicies))!;
    }
}
