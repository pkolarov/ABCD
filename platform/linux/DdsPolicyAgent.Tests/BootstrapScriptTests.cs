// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Diagnostics;
using System.Runtime.CompilerServices;
using DDS.PolicyAgent.Linux.Config;
using Microsoft.Extensions.Configuration;

namespace DDS.PolicyAgent.Linux.Tests;

/// <summary>
/// <c>dds-bootstrap-domain.sh</c> stamps the device URN and the pinned
/// node key into <c>/etc/dds/policy-agent.json</c>. It used to write
/// them at the JSON top level, while the agent binds only the
/// <c>DdsPolicyAgent</c> section, so a freshly bootstrapped machine kept
/// the template placeholders and the agent refused to start.
///
/// This runs the stamping command the script uses
/// (<c>dds-helper.py stamp-agent</c>) on the packaged template and binds
/// the result the way <c>Program.cs</c> does.
/// </summary>
public sealed class BootstrapScriptTests
{
    private const string DeviceUrn = "urn:vouchsafe:host-1.abc234";
    private static readonly string NodePubkey =
        Convert.ToBase64String(Enumerable.Range(200, 32).Select(i => (byte)i).ToArray());

    [Fact]
    public void Bootstrap_stamps_the_section_the_agent_reads()
    {
        var packaging = Path.Combine(TestProjectDir(), "..", "packaging");
        var scripts = Path.Combine(packaging, "scripts");
        Assert.Contains(
            "helper stamp-agent", File.ReadAllText(Path.Combine(scripts, "dds-bootstrap-domain.sh")));
        var template = Path.Combine(packaging, "config", "policy-agent.json");

        var cfgPath = Path.Combine(Path.GetTempPath(), $"dds-policy-agent-{Guid.NewGuid():N}.json");
        File.Copy(template, cfgPath);
        try
        {
            Stamp(Path.Combine(scripts, "dds-helper.py"), cfgPath, template);

            var cfg = new ConfigurationBuilder()
                .AddJsonFile(cfgPath)
                .Build()
                .GetSection(AgentConfig.SectionName)
                .Get<AgentConfig>();

            Assert.NotNull(cfg);
            Assert.Equal(DeviceUrn, cfg.DeviceUrn);
            Assert.Equal(NodePubkey, cfg.PinnedNodePubkeyB64);
            // Settings the script does not own must survive the rewrite.
            Assert.Equal("unix:/var/lib/dds/dds.sock", cfg.NodeBaseUrl);
            Assert.False(cfg.AuditOnly);
        }
        finally
        {
            File.Delete(cfgPath);
        }
    }

    private static void Stamp(string helper, string cfgPath, string template)
    {
        var psi = new ProcessStartInfo("python3")
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
        };
        foreach (var argument in new[] { helper, "stamp-agent", cfgPath, template })
            psi.ArgumentList.Add(argument);
        psi.Environment["DDS_DEVICE_URN"] = DeviceUrn;
        psi.Environment["DDS_NODE_PUBKEY"] = NodePubkey;

        using var proc = Process.Start(psi)!;
        proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit();
        Assert.True(proc.ExitCode == 0, $"stamping command failed: {stderr}");
    }

    private static string TestProjectDir([CallerFilePath] string path = "")
        => Path.GetDirectoryName(path)!;
}
