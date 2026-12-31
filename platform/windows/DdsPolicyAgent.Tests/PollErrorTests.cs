// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Net;
using DDS.PolicyAgent.Client;
using DDS.PolicyAgent.HostState;
using DDS.PolicyAgent.State;
using Microsoft.Extensions.Logging;

namespace DDS.PolicyAgent.Tests;

/// <summary>What the log says when a poll fails.</summary>
public sealed class PollErrorTests : IDisposable
{
    private static readonly string Settings = Path.Combine(Path.GetTempPath(), "x", "appsettings.json");
    private const string CheckNode = "In an administrator PowerShell, check: Get-Service DdsNode.";

    private readonly AgentHarness _agent = new();

    public PollErrorTests()
    {
        _agent.Config.NodeBaseUrl = "pipe:dds-api";
        _agent.Config.ConfigPath = Settings;
    }

    public void Dispose() => _agent.Dispose();

    private sealed class ThrowingClient(Func<Exception?> next) : IDdsNodeClient
    {
        public List<AppliedReport> Reports { get; } = [];

        public Task<List<ApplicableWindowsPolicy>> GetPoliciesAsync(string deviceUrn, CancellationToken ct = default)
            => next() is { } ex
                ? Task.FromException<List<ApplicableWindowsPolicy>>(ex)
                : Task.FromResult<List<ApplicableWindowsPolicy>>([]);
        public Task<List<ApplicableSoftware>> GetSoftwareAsync(string deviceUrn, CancellationToken ct = default)
            => Task.FromResult<List<ApplicableSoftware>>([]);
        public Task ReportAppliedAsync(AppliedReport report, CancellationToken ct = default)
        {
            Reports.Add(report);
            return Task.CompletedTask;
        }
    }

    private async Task<string> LogLineFor(Exception ex)
    {
        await _agent.MakeWorker(new ThrowingClient(() => ex)).RunPollCycleAsync(CancellationToken.None);
        var entry = Assert.Single(_agent.Log.Entries, e => e.Level >= LogLevel.Information);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Null(entry.Exception); // no stack trace
        return entry.Text;
    }

    [Fact]
    public async Task Stopped_node()
    {
        // The real transport. Named pipes only fail quickly on Windows,
        // so a closed local port stands in for the stopped node here.
        const string url = "http://127.0.0.1:1";
        _agent.Config.NodeBaseUrl = url;
        using var http = new HttpClient(DdsNodeHttpFactory.BuildHandler(url))
        {
            BaseAddress = DdsNodeHttpFactory.ResolveBaseAddress(url),
        };
        var client = new DdsNodeClient(
            http, new EnvelopeVerifier(new byte[32], "urn:dds:device:test"));

        await _agent.MakeWorker(client).RunPollCycleAsync(CancellationToken.None);

        Assert.Equal(
            $"Cannot reach dds-node at {url}. Is it running? {CheckNode} Trying again in 60 s.",
            Assert.Single(_agent.Log.At(LogLevel.Warning)));
    }

    [Fact]
    public async Task Stopped_node_on_the_named_pipe()
        => Assert.Equal(
            $"Cannot reach dds-node at pipe:dds-api. Is it running? {CheckNode} Trying again in 60 s.",
            await LogLineFor(new HttpRequestException("localhost:80", new TimeoutException())));

    [Fact]
    public async Task Refused_by_the_node()
    {
        const string expected = "dds-node refused this agent. The DdsPolicyAgent service must run as "
            + "LocalSystem. Trying again in 60 s.";
        Assert.Equal(expected, await LogLineFor(new HttpRequestException("x", null, HttpStatusCode.Forbidden)));
        _agent.Log.Entries.Clear();
        // A pipe the account may not open.
        Assert.Equal(expected, await LogLineFor(
            new HttpRequestException("localhost:80", new UnauthorizedAccessException())));
    }

    [Fact]
    public async Task Node_that_cannot_say_yet()
        => Assert.Equal(
            "dds-node cannot say yet which policies apply, so nothing was changed. "
            + "The reason is shown in DDS Console under Service status. Trying again in 60 s.",
            await LogLineFor(new HttpRequestException("x", null, HttpStatusCode.ServiceUnavailable)));

    [Fact]
    public async Task Error_in_the_node()
        => Assert.Equal(
            $"dds-node answered with an error (HTTP 500). {CheckNode} Trying again in 60 s.",
            await LogLineFor(new HttpRequestException("x", null, HttpStatusCode.InternalServerError)));

    [Fact]
    public async Task Node_that_does_not_answer()
        => Assert.Equal(
            $"dds-node at pipe:dds-api did not answer in time. {CheckNode} Trying again in 60 s.",
            await LogLineFor(new TaskCanceledException("HttpClient.Timeout")));

    [Fact]
    public async Task Other_node_key()
        => Assert.Equal(
            $"The node key does not match the one pinned in {Settings}. If the node identity was rotated or "
            + "reinstalled, write the new key and restart the agent, in an administrator PowerShell: "
            + "& \"C:\\Program Files\\DDS\\bin\\dds-node.exe\" stamp-agent-pubkey "
            + "--data-dir \"C:\\ProgramData\\DDS\\node-data\" "
            + $"--config-dir \"{Path.GetDirectoryName(Settings)}\" ; Restart-Service DdsPolicyAgent. "
            + "Otherwise treat this as a security problem.",
            await LogLineFor(FromVerifier(env => env.NodePubkeyB64 = Convert.ToBase64String(new byte[32]))));

    [Fact]
    public async Task Answer_for_another_device()
        => Assert.Equal(
            $"The node answered for another device (urn:other fake: line). Check DeviceUrn in {Settings}.",
            await LogLineFor(FromVerifier(env => env.DeviceUrn = "urn:other\n fake: line")));

    [Fact]
    public async Task Wrong_clock()
        => Assert.Equal(
            "The node's answer is too old or comes from the future (more than 300 s). "
            + "Check the date and time on this PC.",
            await LogLineFor(FromVerifier(env => env.IssuedAt -= 1000)));

    [Fact]
    public async Task Same_problem_is_logged_once_and_recovery_is_logged()
    {
        Exception? next = new HttpRequestException("down");
        var worker = _agent.MakeWorker(new ThrowingClient(() => next));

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

    [Fact]
    public async Task Entra_only_PC_reports_a_status_the_node_accepts()
    {
        _agent.Host.Current = JoinState.EntraOnlyJoined;

        await _agent.MakeWorker().RunPollCycleAsync(CancellationToken.None);

        var report = Assert.Single(_agent.Client.ReceivedReports);
        Assert.Equal("skipped", report.Status);
        Assert.Equal(AppliedReason.UnsupportedEntra, report.Reason);
        Assert.Equal(
            "This PC is joined to Microsoft Entra ID only. DDS policies are not supported on such PCs, "
            + "so nothing was applied.", report.Error);
    }

    /// <summary>The exception the real verifier throws for a changed answer.</summary>
    private static Exception FromVerifier(Action<SignedPolicyEnvelope> change)
    {
        var pinned = Enumerable.Repeat((byte)7, 32).ToArray();
        var envelope = new SignedPolicyEnvelope
        {
            Version = 1,
            Kind = EnvelopeKind.WindowsPolicies,
            DeviceUrn = "urn:dds:device:test",
            IssuedAt = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            NodePubkeyB64 = Convert.ToBase64String(pinned),
            PayloadB64 = "",
            SignatureB64 = "",
        };
        change(envelope);
        return Record.Exception(() => new EnvelopeVerifier(pinned, "urn:dds:device:test")
            .VerifyAndUnwrap(envelope, EnvelopeKind.WindowsPolicies))!;
    }
}
