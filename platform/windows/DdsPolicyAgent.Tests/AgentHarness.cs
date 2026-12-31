// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.Client;
using DDS.PolicyAgent.Config;
using DDS.PolicyAgent.Enforcers;
using DDS.PolicyAgent.HostState;
using DDS.PolicyAgent.State;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.Tests;

/// <summary>
/// The whole agent with a real state file and in-memory machine
/// operations, so a test can walk through "publish, change, withdraw"
/// the way an admin does.
/// </summary>
internal sealed class AgentHarness : IDisposable
{
    public string StateDir { get; } =
        Path.Combine(Path.GetTempPath(), $"dds-win-agent-{Guid.NewGuid():N}");

    public FaultyAccountOperations Accounts { get; } = new();
    public InMemoryRegistryOperations Registry { get; } = new();
    public InMemoryPasswordPolicyOperations Passwords { get; } = new();
    public InMemoryServiceOperations Services { get; } = new();
    public InMemorySoftwareOperations Software { get; } = new();
    public InMemoryJoinStateProbe Host { get; } = new();
    public TestWindowsDdsNodeClient Client { get; } = new();
    public CapturingLogger<Worker> Log { get; } = new();
    public AgentConfig Config { get; } = new() { DeviceUrn = "urn:dds:device:test" };

    /// <summary>
    /// Set to let one running agent do all the polls. Without it every
    /// poll starts a new agent.
    /// </summary>
    public Worker? Running { get; set; }

    /// <summary>Read from disk each time, as after a restart of the agent.</summary>
    public AppliedState State => new AppliedStateStore(StateDir).Load();

    public IReadOnlySet<string> Managed(string category)
        => new AppliedStateStore(StateDir).GetManagedItems(category);

    /// <summary>Publish exactly these policies, poll once and return the reports.</summary>
    public Task<List<AppliedReport>> PollAsync(params string[] policies)
        => PollWithSoftwareAsync(policies, []);

    public async Task<List<AppliedReport>> PollWithSoftwareAsync(string[] policies, string[] software)
    {
        Client.NextPolicies = policies
            .Select((json, i) => new ApplicableWindowsPolicy { Jti = $"p{i}", Document = Parse(json) })
            .ToList();
        Client.NextSoftware = software
            .Select((json, i) => new ApplicableSoftware { Jti = $"s{i}", Document = Parse(json) })
            .ToList();
        Client.ReceivedReports.Clear();
        await (Running ?? MakeWorker()).PollAndApplyAsync(Host.Current, CancellationToken.None);
        return [.. Client.ReceivedReports];
    }

    public Worker MakeWorker(IDdsNodeClient? client = null, TimeSpan? repeatReportsAfter = null) => new(
        client ?? Client,
        new AppliedStateStore(StateDir),
        Host,
        Options.Create(Config),
        Log,
        new RegistryEnforcer(Registry, NullLogger<RegistryEnforcer>.Instance),
        new AccountEnforcer(Accounts, Host, NullLogger<AccountEnforcer>.Instance),
        new PasswordPolicyEnforcer(Passwords, NullLogger<PasswordPolicyEnforcer>.Instance),
        new SoftwareInstaller(Software, NullLogger<SoftwareInstaller>.Instance),
        new ServiceEnforcer(Services, NullLogger<ServiceEnforcer>.Instance))
    {
        RepeatReportsAfter = repeatReportsAfter ?? TimeSpan.FromHours(1),
    };

    public static string Policy(
        string id, int version, string windows, string enforcement = "Enforce")
        => $$"""{"policy_id":"{{id}}","version":{{version}},"enforcement":"{{enforcement}}","windows":{{windows}}}""";

    /// <summary>A policy with only <c>local_accounts</c>.</summary>
    public static string AccountPolicy(
        string id, int version, string accounts, string enforcement = "Enforce")
        => Policy(id, version, $$"""{"local_accounts":[{{accounts}}]}""", enforcement);

    public static JsonElement Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }

    public void Dispose()
    {
        try { Directory.Delete(StateDir, recursive: true); }
        catch { }
    }
}

/// <summary>In-memory accounts where single operations can be made to fail.</summary>
internal sealed class FaultyAccountOperations : IAccountOperations
{
    private readonly InMemoryAccountOperations _inner = new();

    public string? DeleteError { get; set; }
    public string? DisableError { get; set; }
    public string? AddToGroupError { get; set; }

    public InMemoryAccountOperations.AccountState? Peek(string username) => _inner.Peek(username);

    /// <summary>An account that was there before DDS.</summary>
    public void AddExisting(string username) => _inner.CreateUser(username, null, null);

    private static void ThrowIf(string? error)
    {
        if (error is not null)
            throw new InvalidOperationException(error);
    }

    public bool UserExists(string username) => _inner.UserExists(username);
    public void CreateUser(string username, string? fullName, string? description)
        => _inner.CreateUser(username, fullName, description);
    public void DeleteUser(string username) { ThrowIf(DeleteError); _inner.DeleteUser(username); }
    public void DisableUser(string username) { ThrowIf(DisableError); _inner.DisableUser(username); }
    public void EnableUser(string username) => _inner.EnableUser(username);
    public bool IsEnabled(string username) => _inner.IsEnabled(username);
    public IReadOnlyList<string> GetGroups(string username) => _inner.GetGroups(username);
    public void AddToGroup(string username, string group) { ThrowIf(AddToGroupError); _inner.AddToGroup(username, group); }
    public void SetPasswordNeverExpires(string username, bool neverExpires)
        => _inner.SetPasswordNeverExpires(username, neverExpires);
    public void RemoveFromGroup(string username, string group) => _inner.RemoveFromGroup(username, group);
}

/// <summary>Keeps the rendered log lines.</summary>
internal sealed class CapturingLogger<T> : ILogger<T>
{
    public List<(LogLevel Level, string Text, Exception? Exception)> Entries { get; } = [];

    public IEnumerable<string> At(LogLevel level)
        => Entries.Where(e => e.Level == level).Select(e => e.Text);

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter)
        => Entries.Add((logLevel, formatter(state, exception), exception));
}
