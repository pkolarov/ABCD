// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using DDS.PolicyAgent.Client;
using DDS.PolicyAgent.Config;
using DDS.PolicyAgent.Enforcers;
using DDS.PolicyAgent.HostState;
using DDS.PolicyAgent.State;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.Tests;

/// <summary>
/// Feeds the agent the documents in <c>platform/testdata</c>, which have
/// the exact JSON shape the node's Rust types produce. Hand-written JSON
/// in other tests cannot notice when the two sides disagree about a
/// field name or a value form.
/// </summary>
public sealed class ContractFixtureTests : IDisposable
{
    private readonly AgentHarness _agent = new();

    public void Dispose() => _agent.Dispose();

    private static string Fixture(string name, [CallerFilePath] string thisFile = "")
        => File.ReadAllText(Path.Combine(
            Path.GetDirectoryName(thisFile)!, "..", "..", "testdata", name));

    private static JsonElement Windows(JsonElement policy) => policy.GetProperty("windows");

    private static IEnumerable<JsonElement> Section(JsonElement policy, string name)
        => Windows(policy).GetProperty(name).EnumerateArray();

    private static string? Text(JsonElement item, string name)
        => item.TryGetProperty(name, out var value) ? value.GetString() : null;

    [Fact]
    public async Task Every_directive_the_node_can_send_is_carried_out()
    {
        var json = Fixture("windows-policy.json");
        var policy = AgentHarness.Parse(json);
        var accounts = Section(policy, "local_accounts").ToList();

        // Everything except a Create works on an account DDS made earlier.
        var store = new AppliedStateStore(_agent.StateDir);
        foreach (var name in accounts.Where(a => Text(a, "action") != "Create")
            .Select(a => Text(a, "username")!).Distinct())
        {
            _agent.Accounts.AddExisting(name);
            store.AddManagedItem(ManagedCategory.Accounts, name);
            if (accounts.Any(a => Text(a, "username") == name && Text(a, "action") == "Enable"))
                _agent.Accounts.DisableUser(name);
        }
        var services = Section(policy, "services").ToList();
        foreach (var service in services)
        {
            _agent.Services.Seed(
                Text(service, "name")!, startType: "Automatic",
                runState: Text(service, "action") == "Stop" ? "Running" : "Stopped");
        }

        var reports = await _agent.PollAsync(json);

        // The node can name any registry hive, but the agent only writes
        // below LocalMachine. That is a security limit, not a mismatch.
        var otherHives = Section(policy, "registry").Count(r => Text(r, "hive") != "LocalMachine");
        var report = reports.Single(r => r.TargetId == Text(policy, "policy_id"));
        Assert.Equal(otherHives == 0 ? "ok" : "failed", report.Status);
        Assert.Equal(otherHives,
            report.Directives.Count(d => d.EndsWith("is outside the allowed registry prefixes")));
        Assert.Equal(otherHives, report.Directives.Count(d => d.Contains("FAILED")));
        Assert.DoesNotContain(report.Directives,
            d => d.Contains("[SKIPPED]") || d.EndsWith("(not found)") || d.EndsWith("(service not found)"));

        foreach (var item in Section(policy, "registry").Where(r => Text(r, "hive") == "LocalMachine"))
        {
            var actual = _agent.Registry.Peek(Text(item, "hive")!, Text(item, "key")!, Text(item, "name"));
            if (Text(item, "action") == "Delete")
            {
                Assert.Null(actual);
                continue;
            }
            // {"Dword":1} etc.: compare the number, text or list inside.
            var expected = item.GetProperty("value").EnumerateObject().Single().Value;
            Assert.Equal(
                JsonNode.Parse(expected.GetRawText())!.ToJsonString(),
                JsonSerializer.SerializeToNode(
                    actual is byte[] bytes ? bytes.Select(b => (int)b).ToArray() : actual)!.ToJsonString());
        }

        foreach (var item in accounts)
        {
            var account = _agent.Accounts.Peek(Text(item, "username")!);
            switch (Text(item, "action"))
            {
                case "Delete":
                    Assert.Null(account);
                    break;
                case "Disable":
                    Assert.False(account!.Enabled);
                    break;
                default:
                    Assert.True(account!.Enabled);
                    break;
            }
            if (Text(item, "full_name") is { } fullName) Assert.Equal(fullName, account!.FullName);
            if (Text(item, "description") is { } description) Assert.Equal(description, account!.Description);
            if (item.TryGetProperty("password_never_expires", out var pne))
                Assert.Equal(pne.GetBoolean(), account!.PasswordNeverExpires);
            if (item.TryGetProperty("groups", out var groups))
                Assert.All(groups.EnumerateArray(), g => Assert.Contains(g.GetString()!, account!.Groups));
        }

        // A service may be listed several times; the last entry counts.
        foreach (var group in services.GroupBy(s => Text(s, "name")!))
        {
            var service = _agent.Services.Peek(group.Key)!;
            if (group.Select(s => Text(s, "start_type")).LastOrDefault(t => t is not null) is { } startType)
                Assert.Equal(startType, service.StartType);
            if (group.Select(s => Text(s, "display_name")).LastOrDefault(t => t is not null) is { } displayName)
                Assert.Equal(displayName, service.DisplayName);
            var last = group.Select(s => Text(s, "action")).LastOrDefault(a => a is "Start" or "Stop");
            if (last is not null)
                Assert.Equal(last == "Start" ? "Running" : "Stopped", service.RunState);
        }

        var wanted = Windows(policy).GetProperty("password_policy");
        var set = _agent.Passwords.GetCurrent();
        Assert.Equal(wanted.GetProperty("min_length").GetUInt32(), set.MinLength);
        Assert.Equal(wanted.GetProperty("max_age_days").GetUInt32(), set.MaxAgeDays);
        Assert.Equal(wanted.GetProperty("min_age_days").GetUInt32(), set.MinAgeDays);
        Assert.Equal(wanted.GetProperty("history_size").GetUInt32(), set.HistorySize);
        Assert.Equal(wanted.GetProperty("complexity_required").GetBoolean(), set.ComplexityRequired);
        Assert.Equal(wanted.GetProperty("lockout_threshold").GetUInt32(), set.LockoutThreshold);
        Assert.Equal(wanted.GetProperty("lockout_duration_minutes").GetUInt32(), set.LockoutDurationMinutes);
    }

    // A new field in the Rust types must be handled here, not ignored.
    private static readonly Dictionary<string, string[]> KnownFields = new()
    {
        ["registry"] = ["hive", "key", "name", "value", "action"],
        // claim_subject_urn is for the logon component, not for the agent.
        ["local_accounts"] =
        [
            "username", "action", "claim_subject_urn", "full_name", "description", "groups",
            "password_never_expires",
        ],
        ["password_policy"] =
        [
            "min_length", "max_age_days", "min_age_days", "history_size", "complexity_required",
            "lockout_threshold", "lockout_duration_minutes",
        ],
        ["services"] = ["name", "display_name", "start_type", "action"],
    };

    [Fact]
    public void The_agent_knows_every_field_the_node_sends()
    {
        foreach (var section in Windows(AgentHarness.Parse(Fixture("windows-policy.json"))).EnumerateObject())
        {
            Assert.True(KnownFields.ContainsKey(section.Name), $"unknown section {section.Name}");
            var items = section.Value.ValueKind == JsonValueKind.Array
                ? section.Value.EnumerateArray().ToArray()
                : [section.Value];
            foreach (var field in items.SelectMany(i => i.EnumerateObject()))
            {
                Assert.True(KnownFields[section.Name].Contains(field.Name),
                    $"the node sends {section.Name}.{field.Name}, but the Windows agent does not know it");
            }
        }
    }

    [Theory]
    [InlineData("Install", "msi")]
    [InlineData("Update", "msi")]
    [InlineData("Uninstall", "msi")]
    [InlineData("Install", "exe")]
    public async Task Software_assignment_is_carried_out(string action, string extension)
    {
        // Only what has to fit this test is changed; every field name and
        // value form stays as the node sends it.
        var document = JsonNode.Parse(Fixture("software-assignment.json"))!.AsObject();
        document["action"] = action;
        document["enforcement"] = "Enforce";
        document["source"] = $"https://packages.example.com/editor-2.1.0.{extension}";
        var name = document["display_name"]!.GetValue<string>();
        // The fixture may name an Apple signer; that has its own tests.
        if (document["publisher_identity"]?["Authenticode"] is not { } pin)
        {
            document.Remove("publisher_identity");
            pin = new JsonObject();
        }

        var software = new InMemorySoftwareOperations
        {
            InstallsAs = new InstalledProduct(Guid.NewGuid().ToString("B"), name, IsMsi: extension == "msi"),
        };
        if (action != "Install")
            // An older copy: Install and Update leave the same version alone.
            software.SeedInstalled(name, "0.1", software.InstallsAs.Id);

        var installer = new SoftwareInstaller(
            software,
            new SignedBy(pin["subject"]?.GetValue<string>(), pin["root_thumbprint"]?.GetValue<string>()),
            Options.Create(new AgentConfig()),
            NullLogger<SoftwareInstaller>.Instance);

        var outcome = await installer.ApplyAsync(
            AgentHarness.Parse(document.ToJsonString()), EnforcementMode.Enforce);

        Assert.True(outcome.Status == EnforcementStatus.Ok, outcome.Error);
        Assert.Equal(action != "Uninstall", software.IsInstalled(name));
        Assert.StartsWith(action == "Uninstall" ? "uninstall" : extension, Assert.Single(software.Calls));
    }

    private sealed class SignedBy(string? subject, string? rootThumbprint) : IAuthenticodeVerifier
    {
        public AuthenticodeVerifyResult Verify(string path) => new(true, subject, rootThumbprint, null);
    }

    /// <summary>
    /// The other direction: the node rejects a report whose status or
    /// kind it does not know, and the admin then never sees it.
    /// </summary>
    [Fact]
    public async Task Reports_only_use_words_the_node_accepts()
    {
        _agent.Accounts.AddExisting("bob");
        var reports = new List<AppliedReport>();
        reports.AddRange(await _agent.PollAsync(
            AgentHarness.AccountPolicy("ok", 1, """{"username":"alice","action":"Create"}"""),
            AgentHarness.AccountPolicy("failed", 1, """{"username":"alice","action":"Explode"}"""),
            AgentHarness.AccountPolicy("skipped", 1, """{"username":"bob","action":"Delete"}""")));
        reports.AddRange(await _agent.PollWithSoftwareAsync([], ["""{"package_id":"p","version":"1"}"""]));
        reports.AddRange(await _agent.PollAsync(
            AgentHarness.AccountPolicy("audit", 1, """{"username":"carol","action":"Create"}""", "Audit")));
        _agent.Client.ReceivedReports.Clear();
        _agent.Host.Current = JoinState.EntraOnlyJoined;
        await _agent.MakeWorker().RunPollCycleAsync(CancellationToken.None);
        reports.AddRange(_agent.Client.ReceivedReports);

        Assert.Equal(
            ["failed", "ok", "skipped"], reports.Select(r => r.Status).Distinct().Order());
        foreach (var report in reports)
        {
            var wire = JsonSerializer.SerializeToElement(report);
            Assert.Contains(wire.GetProperty("status").GetString(), new[] { "ok", "failed", "skipped" });
            Assert.Contains(wire.GetProperty("kind").GetString(),
                new[] { "policy", "software", "reconciliation", "hoststate" });
            Assert.Equal(JsonValueKind.String, wire.GetProperty("device_urn").ValueKind);
            Assert.Equal(JsonValueKind.String, wire.GetProperty("target_id").ValueKind);
            Assert.Equal(JsonValueKind.String, wire.GetProperty("version").ValueKind);
            Assert.Equal(JsonValueKind.Array, wire.GetProperty("directives").ValueKind);
            Assert.Equal(JsonValueKind.Number, wire.GetProperty("applied_at").ValueKind);
        }
    }
}
