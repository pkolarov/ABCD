// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.Linux.Client;
using DDS.PolicyAgent.Linux.Config;
using DDS.PolicyAgent.Linux.Runtime;
using DDS.PolicyAgent.Linux.State;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DDS.PolicyAgent.Linux.Tests;

/// Feeds the agent a document made of the node's own types (dds-domain/src/types.rs):
/// platform/testdata/linux-policy.json uses every directive and every field. A renamed
/// field or a new action that this agent does not know turns up here instead of in the
/// field, where it would be a policy that silently does less than it says.
public sealed class ContractFixtureTests : IDisposable
{
    private static readonly JsonElement Document = JsonDocument.Parse(
        File.ReadAllText(Path.Combine(RepoFiles.Root, "platform/testdata/linux-policy.json"))).RootElement;

    private readonly TempDir _dir = new();
    private readonly TestDdsNodeClient _node = new();
    public void Dispose() => _dir.Dispose();

    private async Task<AppliedReport> ApplyAsync(JsonElement document, bool auditOnly, ICommandRunner runner)
    {
        foreach (var d in new[] { "sudoers.d", "sshd_config.d", "sysctl.d" })
            Directory.CreateDirectory(_dir.File(d));
        _node.NextPolicies = [new ApplicableLinuxPolicy { Jti = "fixture", Document = document }];
        await new Worker(
            _node, new AppliedStateStore(_dir.File("state")),
            Options.Create(new AgentConfig
            {
                DeviceUrn = "urn:vouchsafe:dev1.fixture",
                PinnedNodePubkeyB64 = Convert.ToBase64String(new byte[32]),
                AuditOnly = auditOnly,
            }),
            runner, NullLogger<Worker>.Instance,
            _dir.File("sshd_config.d/60-dds.conf"), _dir.File("sysctl.d/60-dds-managed.conf"),
            _dir.File("sudoers.d"), _dir.File("systemd")).PollOnceAsync(CancellationToken.None);
        return _node.ReceivedReports[0];
    }

    private static IEnumerable<string> Expected(string section, Func<JsonElement, string> tag)
        => Document.GetProperty("linux").GetProperty(section).EnumerateArray().Select(tag);

    private static string Text(JsonElement d, string name) => d.GetProperty(name).GetString()!;
    private static string Action(JsonElement d) => Text(d, "action").ToLowerInvariant();

    [Fact]
    public async Task Every_directive_is_understood()
    {
        var runner = new NullCommandRunner();
        var report = await ApplyAsync(Document, auditOnly: true, runner);

        Assert.DoesNotContain(report.Directives, d => d.StartsWith("FAILED", StringComparison.Ordinal));
        Assert.Empty(runner.Invocations);

        // Deleting something DDS never created is refused, whatever the document says.
        string[] refused =
        [
            .. Expected("local_users", d => Action(d) == "delete" ? $"the account {Text(d, "username")}:" : ""),
            .. Expected("files", d => Action(d) == "delete" ? $"{Text(d, "path")}:" : ""),
            .. Expected("packages", d => Action(d) == "remove" ? $"the package {Text(d, "name")}:" : ""),
        ];
        foreach (var name in refused.Where(r => r.Length > 0))
            Assert.True(
                report.Directives.Any(d => d.StartsWith("SKIPPED: ", StringComparison.Ordinal) && d.Contains(name))
                || report.Directives.Any(d => d.Contains(":absent:") && d.Contains(name.TrimEnd(':'))),
                $"no result for {name}");

        string[] planned =
        [
            .. Expected("local_users", d => Action(d) == "delete" ? "" : $"user:{Action(d)}:{Text(d, "username")}"),
            .. Expected("sudoers", d => $"sudoers:{(Text(d, "content").Length == 0 ? "delete" : "set")}:{Text(d, "filename")}"),
            .. Expected("files", d => Action(d) == "delete" ? "" : $"file:{Action(d)}:{Text(d, "path")}"),
            .. Expected("systemd", d => Action(d) is "configuredropin" or "removedropin"
                ? $"systemd:{Action(d)}:{Text(d, "unit")}/{Text(d, "dropin_name")}"
                : $"systemd:{Action(d)}:{Text(d, "unit")}"),
            .. Expected("packages", d => Action(d) == "remove" ? "" : $"pkg:{Action(d)}:{Text(d, "name")}"),
            .. Expected("sysctl", d => $"sysctl:{Action(d)}:{Text(d, "key")}"),
        ];
        foreach (var tag in planned.Where(t => t.Length > 0))
            Assert.Contains($"[AUDIT] {tag}", report.Directives);

        foreach (var option in Document.GetProperty("linux").GetProperty("ssh").EnumerateObject())
            Assert.Contains(report.Directives,
                d => d.StartsWith($"[AUDIT] sshd:set:{option.Name.Replace("_", "")}=", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Document_can_be_enforced()
    {
        // Without the files section: its paths are the real ones of the machine.
        var node = System.Text.Json.Nodes.JsonNode.Parse(Document.GetRawText())!;
        node["linux"]!.AsObject().Remove("files");
        var report = await ApplyAsync(
            JsonDocument.Parse(node.ToJsonString()).RootElement, auditOnly: false, new FakeLinuxHost
            {
                Accounts = { ["dds-bob"] = new(), ["dds-carol"] = new(), ["dds-dave"] = new(), ["dds-erin"] = new() },
            });

        Assert.Equal("ok", report.Status);
        Assert.DoesNotContain(report.Directives, d => d.StartsWith("FAILED", StringComparison.Ordinal));
        Assert.DoesNotContain(report.Directives, d => d.StartsWith("[AUDIT]", StringComparison.Ordinal));
    }

    [Fact]
    public void Report_uses_the_field_names_and_values_of_the_node()
    {
        // dds-node/src/service.rs: struct AppliedReport, enum AppliedStatus, enum AppliedKind.
        using var json = JsonDocument.Parse(JsonSerializer.Serialize(new AppliedReport()));
        Assert.Equal(
            ["applied_at", "device_urn", "directives", "error", "kind", "status", "target_id", "version"],
            json.RootElement.EnumerateObject().Select(p => p.Name).Order());
        Assert.Equal(["policy", "software", "reconciliation"],
            [AppliedKind.Policy, AppliedKind.Software, AppliedKind.Reconciliation]);
    }
}
