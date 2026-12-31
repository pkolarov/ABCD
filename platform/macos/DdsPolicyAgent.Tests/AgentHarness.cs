// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.MacOS.Client;
using DDS.PolicyAgent.MacOS.Config;
using DDS.PolicyAgent.MacOS.Enforcers;
using DDS.PolicyAgent.MacOS.Runtime;
using DDS.PolicyAgent.MacOS.State;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.MacOS.Tests;

/// <summary>
/// The whole agent with a real state file and in-memory machine
/// operations, so a test can walk through "publish, change, withdraw"
/// the way an admin does.
/// </summary>
internal sealed class AgentHarness : IDisposable
{
    public string StateDir { get; } =
        Path.Combine(Path.GetTempPath(), $"dds-macos-agent-{Guid.NewGuid():N}");

    public FaultyAccountOperations Accounts { get; } = new();
    public InMemoryMacPreferenceOperations Preferences { get; } = new();
    public InMemoryLaunchdOperations Launchd { get; } = new();
    public IProfileOperations Profiles { get; set; } = new InMemoryProfileOperations();
    public RecordingCommandRunner Runner { get; set; } =
        new((_, _, _) => new CommandResult(1, string.Empty, "no such package"));
    public TestMacDdsNodeClient Client { get; } = new();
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
            .Select((json, i) => new ApplicableMacOsPolicy { Jti = $"p{i}", Document = Parse(json) })
            .ToList();
        Client.NextSoftware = software
            .Select((json, i) => new ApplicableSoftware { Jti = $"s{i}", Document = Parse(json) })
            .ToList();
        Client.ReceivedReports.Clear();
        await (Running ?? MakeWorker()).PollAndApplyAsync(CancellationToken.None);
        return [.. Client.ReceivedReports];
    }

    public Worker MakeWorker(IDdsNodeClient? client = null, TimeSpan? repeatReportsAfter = null) => new(
        client ?? Client,
        new AppliedStateStore(StateDir),
        Options.Create(Config),
        Log,
        new PreferenceEnforcer(Preferences, NullLogger<PreferenceEnforcer>.Instance),
        new MacAccountEnforcer(Accounts, NullLogger<MacAccountEnforcer>.Instance),
        new LaunchdEnforcer(Launchd, NullLogger<LaunchdEnforcer>.Instance),
        new ProfileEnforcer(Profiles, NullLogger<ProfileEnforcer>.Instance),
        new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance, Runner, Options.Create(Config),
            new StaticHttpClientFactory(new HttpClient())))
    {
        RepeatReportsAfter = repeatReportsAfter ?? TimeSpan.FromHours(1),
    };

    public static string Policy(
        string id, int version, string macos, string enforcement = "Enforce")
        => $$"""{"policy_id":"{{id}}","version":{{version}},"enforcement":"{{enforcement}}","macos":{{macos}}}""";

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
internal sealed class FaultyAccountOperations : IMacAccountOperations
{
    private readonly InMemoryMacAccountOperations _inner = new();

    public string? DeleteError { get; set; }
    public string? DisableError { get; set; }
    public string? AddToGroupError { get; set; }
    public DirectoryBindingState Binding { set => _inner.SimulateDirectoryBinding = value; }

    public InMemoryMacAccountOperations.AccountState? Peek(string username) => _inner.Peek(username);

    /// <summary>An account that was there before DDS.</summary>
    public void AddExisting(string username) => _inner.CreateUser(username, null, null, false, false);

    private static void ThrowIf(string? error)
    {
        if (error is not null)
            throw new InvalidOperationException(error);
    }

    public bool UserExists(string username) => _inner.UserExists(username);
    public void CreateUser(string username, string? fullName, string? shell, bool admin, bool hidden)
        => _inner.CreateUser(username, fullName, shell, admin, hidden);
    public void DeleteUser(string username) { ThrowIf(DeleteError); _inner.DeleteUser(username); }
    public void DisableUser(string username) { ThrowIf(DisableError); _inner.DisableUser(username); }
    public void EnableUser(string username) => _inner.EnableUser(username);
    public bool IsEnabled(string username) => _inner.IsEnabled(username);
    public bool IsAdmin(string username) => _inner.IsAdmin(username);
    public bool IsHidden(string username) => _inner.IsHidden(username);
    public string? GetShell(string username) => _inner.GetShell(username);
    public string? GetFullName(string username) => _inner.GetFullName(username);
    public void SetFullName(string username, string fullName) => _inner.SetFullName(username, fullName);
    public void SetAdmin(string username, bool isAdmin) => _inner.SetAdmin(username, isAdmin);
    public void SetHidden(string username, bool hidden) => _inner.SetHidden(username, hidden);
    public void SetShell(string username, string? shell) => _inner.SetShell(username, shell);
    public bool IsInGroup(string username, string group) => _inner.IsInGroup(username, group);
    public void AddToGroup(string username, string group) { ThrowIf(AddToGroupError); _inner.AddToGroup(username, group); }
    public void RemoveFromGroup(string username, string group) => _inner.RemoveFromGroup(username, group);
    public DirectoryBindingState GetDirectoryBindingState() => _inner.GetDirectoryBindingState();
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
