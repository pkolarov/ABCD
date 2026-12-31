// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using DDS.PolicyAgent.MacOS.Client;
using DDS.PolicyAgent.MacOS.Config;
using DDS.PolicyAgent.MacOS.Enforcers;
using DDS.PolicyAgent.MacOS.Runtime;
using DDS.PolicyAgent.MacOS.State;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.MacOS.Tests;

/// <summary>
/// Feeds the agent the documents in <c>platform/testdata</c>, which have
/// the exact JSON shape the node's Rust types produce. Hand-written JSON
/// in other tests cannot notice when the two sides disagree about a
/// field name or a value form.
/// </summary>
[Collection("PolicyAgentEnvSerial")]
public sealed class ContractFixtureTests : IDisposable
{
    private readonly AgentHarness _agent = new();
    private readonly string? _previousAssumeRoot =
        Environment.GetEnvironmentVariable("DDS_POLICYAGENT_ASSUME_ROOT");

    public ContractFixtureTests()
        => Environment.SetEnvironmentVariable("DDS_POLICYAGENT_ASSUME_ROOT", "1");

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("DDS_POLICYAGENT_ASSUME_ROOT", _previousAssumeRoot);
        _agent.Dispose();
    }

    private static string Fixture(string name, [CallerFilePath] string thisFile = "")
        => File.ReadAllText(Path.Combine(
            Path.GetDirectoryName(thisFile)!, "..", "..", "testdata", name));

    private static IEnumerable<JsonElement> Section(JsonElement policy, string name)
        => policy.GetProperty("macos").GetProperty(name).EnumerateArray();

    private static string? Text(JsonElement item, string name)
        => item.TryGetProperty(name, out var value) ? value.GetString() : null;

    [Fact]
    public async Task Every_directive_the_node_can_send_is_carried_out()
    {
        var json = Fixture("macos-policy.json");
        var policy = AgentHarness.Parse(json);
        var accounts = Section(policy, "local_accounts").ToList();

        // Everything except a Create works on an account DDS made earlier.
        var store = new AppliedStateStore(_agent.StateDir);
        foreach (var name in accounts.Where(a => Text(a, "action") != "Create")
            .Select(a => Text(a, "username")!).Distinct())
        {
            _agent.Accounts.AddExisting(name);
            store.AddManagedItem(ManagedCategory.Accounts, name);
        }

        var reports = await _agent.PollAsync(json);

        var report = reports.Single(r => r.TargetId == policy.GetProperty("policy_id").GetString());
        Assert.True(report.Status == "ok", string.Join("\n", report.Directives));
        Assert.Null(report.Error);
        Assert.DoesNotContain(report.Directives, d => d.Contains("FAILED") || d.Contains("[SKIPPED]"));
        var directives = policy.GetProperty("macos").EnumerateObject().Sum(s => s.Value.GetArrayLength());
        Assert.Equal(directives, report.Directives.Count);

        foreach (var item in Section(policy, "preferences").Where(p => Text(p, "action") == "Set"))
        {
            Assert.Equal(
                JsonNode.Parse(item.GetProperty("value").GetRawText())!.ToJsonString(),
                _agent.Preferences.GetValueJson(
                    Text(item, "domain")!, Text(item, "key")!,
                    Enum.Parse<PreferenceScope>(Text(item, "scope")!)));
        }

        foreach (var item in accounts.Where(a => Text(a, "action") is "Create" or "Modify"))
        {
            var account = _agent.Accounts.Peek(Text(item, "username")!)!;
            if (Text(item, "full_name") is { } fullName) Assert.Equal(fullName, account.FullName);
            if (Text(item, "shell") is { } shell) Assert.Equal(shell, account.Shell);
            if (item.TryGetProperty("admin", out var admin)) Assert.Equal(admin.GetBoolean(), account.Admin);
            if (item.TryGetProperty("hidden", out var hidden)) Assert.Equal(hidden.GetBoolean(), account.Hidden);
            if (item.TryGetProperty("groups", out var groups))
                Assert.All(groups.EnumerateArray(), g => Assert.Contains(g.GetString()!, account.Groups));
        }
    }

    // A new field in the Rust types must be handled here, not ignored.
    private static readonly Dictionary<string, string[]> KnownFields = new()
    {
        ["preferences"] = ["domain", "key", "value", "scope", "action"],
        ["local_accounts"] = ["username", "action", "full_name", "shell", "admin", "hidden", "groups"],
        ["launchd"] = ["label", "plist_path", "enabled", "action"],
        ["profiles"] = ["identifier", "display_name", "payload_sha256", "mobileconfig_b64", "action"],
    };

    [Fact]
    public void The_agent_knows_every_field_the_node_sends()
    {
        foreach (var section in AgentHarness.Parse(Fixture("macos-policy.json"))
            .GetProperty("macos").EnumerateObject())
        {
            Assert.True(KnownFields.ContainsKey(section.Name), $"unknown section {section.Name}");
            foreach (var field in section.Value.EnumerateArray().SelectMany(i => i.EnumerateObject()))
            {
                Assert.True(KnownFields[section.Name].Contains(field.Name),
                    $"the node sends {section.Name}.{field.Name}, but the macOS agent does not know it");
            }
        }
    }

    [Theory]
    [InlineData("Install")]
    [InlineData("Update")]
    [InlineData("Uninstall")]
    public async Task Software_assignment_is_carried_out(string action)
    {
        // Only what has to fit this test is changed; every field name and
        // value form stays as the node sends it.
        var bytes = "package"u8.ToArray();
        var document = JsonNode.Parse(Fixture("software-assignment.json"))!.AsObject();
        document["action"] = action;
        document["enforcement"] = "Enforce";
        document["sha256"] = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        document["uninstall_script"] ??= "true";
        var uninstallScript = document["uninstall_script"]!.GetValue<string>();
        document.Remove("publisher_identity"); // may name a Windows signer; has its own tests

        var packageId = document["package_id"]!.GetValue<string>();
        var version = document["version"]!.GetValue<string>();
        string? installed = action == "Install" ? null : "0.1";
        var runner = new RecordingCommandRunner((file, args, _) =>
        {
            if (file == "/usr/sbin/installer")
                installed = version;
            else if (file == "/bin/zsh")
                installed = args.Contains(uninstallScript) ? null : installed; // or a pre/post script
            else if (args[0] == "--pkg-info")
            {
                Assert.Equal(packageId, args[1]);
                return installed is null
                    ? new CommandResult(1, string.Empty, "No receipt")
                    : new CommandResult(0, $"version: {installed}\n", string.Empty);
            }
            return new CommandResult(0, string.Empty, string.Empty);
        });
        var installer = new SoftwareInstaller(
            NullLogger<SoftwareInstaller>.Instance,
            runner,
            Options.Create(new AgentConfig { StateDir = _agent.StateDir, AllowInlinePackageScripts = true }),
            new StaticHttpClientFactory(new HttpClient(new PackageHandler(bytes))));

        var outcome = await installer.ApplyAsync(
            AgentHarness.Parse(document.ToJsonString()), EnforcementMode.Enforce);

        Assert.True(outcome.Status == EnforcementStatus.Ok, outcome.Error);
        Assert.Equal(action == "Uninstall" ? null : version, installed);
    }

    private sealed class PackageHandler(byte[] bytes) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) });
    }

    /// <summary>
    /// The other direction: the node rejects a report whose status or
    /// kind it does not know, and the admin then never sees it.
    /// </summary>
    [Fact]
    public async Task Reports_only_use_words_the_node_accepts()
    {
        var reports = new List<AppliedReport>();
        reports.AddRange(await _agent.PollAsync(
            AgentHarness.AccountPolicy("ok", 1, """{"username":"alice","action":"Create"}"""),
            AgentHarness.AccountPolicy("failed", 1, """{"username":"nobody-here","action":"Modify"}"""),
            AgentHarness.AccountPolicy("skipped", 1, """{"username":"root","action":"Disable"}""")));
        reports.AddRange(await _agent.PollWithSoftwareAsync([], ["""{"package_id":"p","version":"1"}"""]));
        reports.AddRange(await _agent.PollAsync(
            AgentHarness.AccountPolicy("audit", 1, """{"username":"bob","action":"Create"}""", "Audit")));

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
