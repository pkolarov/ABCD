// SPDX-License-Identifier: MIT OR Apache-2.0

using DDS.PolicyAgent.Linux;
using DDS.PolicyAgent.Linux.Client;
using DDS.PolicyAgent.Linux.Config;
using DDS.PolicyAgent.Linux.Enforcers;
using DDS.PolicyAgent.Linux.Runtime;
using DDS.PolicyAgent.Linux.State;

var builder = Host.CreateApplicationBuilder(args);

var configPath = Environment.GetEnvironmentVariable("DDS_POLICY_AGENT_CONFIG");
if (string.IsNullOrWhiteSpace(configPath) && OperatingSystem.IsLinux())
    configPath = "/etc/dds/policy-agent.json";

var problem = ConfigLoader.Load(builder.Configuration, configPath, out var config);
if (problem is not null)
{
    Console.Error.WriteLine(problem);
    return ConfigLoader.ExitCode;
}

// Several Information lines per request, every minute, say nothing useful.
builder.Logging.AddFilter("System.Net.Http.HttpClient", LogLevel.Warning);

builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(config));

builder.Services.AddSingleton<IAppliedStateStore>(sp =>
    new AppliedStateStore(config.ResolveStateDir(), sp.GetRequiredService<ILogger<AppliedStateStore>>()));

builder.Services.AddSingleton(_ =>
{
    if (!config.TryDecodeNodeKey(out var pubkey))
        throw new InvalidOperationException("DdsPolicyAgent:PinnedNodePubkeyB64 is not a valid key");
    return new EnvelopeVerifier(
        pubkey, config.DeviceUrn,
        TimeSpan.FromSeconds(config.EnvelopeMaxClockSkewSeconds));
});

builder.Services.AddHttpClient<IDdsNodeClient, DdsNodeClient>(http =>
{
    http.BaseAddress = DdsNodeHttpFactory.ResolveBaseAddress(config.NodeBaseUrl);
    http.Timeout = TimeSpan.FromSeconds(10);
})
.ConfigurePrimaryHttpMessageHandler(() => DdsNodeHttpFactory.BuildHandler(config.NodeBaseUrl));

builder.Services.AddSingleton<ICommandRunner, ProcessCommandRunner>();
builder.Services.AddHostedService<Worker>();

var host = builder.Build();
try
{
    // Opened here so that an unusable folder is one line, not a stack trace.
    host.Services.GetRequiredService<IAppliedStateStore>();
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine(
        $"DDS policy agent cannot start: the state folder {config.ResolveStateDir()} cannot be used: {PlainText.Sentence(ex.Message)} The agent must run as root; check the folder and the free disk space.");
    return 1;
}

host.Run();
return 0;
