// SPDX-License-Identifier: MIT OR Apache-2.0

using DDS.PolicyAgent.MacOS;
using DDS.PolicyAgent.MacOS.Client;
using DDS.PolicyAgent.MacOS.Config;
using DDS.PolicyAgent.MacOS.Enforcers;
using DDS.PolicyAgent.MacOS.Runtime;
using DDS.PolicyAgent.MacOS.State;

// Check the settings first. A wrong one used to end in a page of
// dependency-injection stack trace.
var configPath = StartupCheck.ResolveConfigPath(args);
if (StartupCheck.CheckFile(configPath) is { } fileProblem)
{
    Console.Error.WriteLine(fileProblem);
    return StartupCheck.ConfigErrorExitCode;
}

var builder = Host.CreateApplicationBuilder(args);

if (StartupCheck.Check(builder.Configuration, configPath) is { } problem)
{
    Console.Error.WriteLine(problem);
    return StartupCheck.ConfigErrorExitCode;
}

// HttpClient logs several lines per request; at one poll a minute they
// bury everything else.
builder.Logging.AddFilter("System.Net.Http.HttpClient", LogLevel.Warning);

builder.Services.Configure<AgentConfig>(
    builder.Configuration.GetSection(AgentConfig.SectionName));
builder.Services.PostConfigure<AgentConfig>(cfg => cfg.ConfigPath = configPath);

builder.Services.AddSingleton<IAppliedStateStore>(sp =>
{
    var cfg = sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<AgentConfig>>().Value;
    return new AppliedStateStore(
        cfg.ResolveStateDir(), sp.GetRequiredService<ILogger<AppliedStateStore>>());
});

// **H-3 (security review)**: build the envelope verifier from the
// pinned node pubkey. StartupCheck has already refused to start when the
// pubkey or the device URN is missing or malformed — a root agent must
// not run with an unauthenticated localhost channel. The verifier's own
// checks stay as the second gate.
builder.Services.AddSingleton<EnvelopeVerifier>(sp =>
{
    var cfg = sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<AgentConfig>>().Value;
    return new EnvelopeVerifier(
        Convert.FromBase64String(cfg.PinnedNodePubkeyB64), cfg.DeviceUrn,
        TimeSpan.FromSeconds(cfg.EnvelopeMaxClockSkewSeconds));
});

// **H-7 step-2b (security review)**: primary handler routes `unix:`
// URLs through a `SocketsHttpHandler` with a `ConnectCallback` that
// opens the named Unix domain socket, so the Rust node's UDS listener
// sees a concrete peer-cred-authenticated caller. TCP URLs keep the
// default handler. See `DdsNodeHttpFactory` for the dispatch rules.
builder.Services.AddHttpClient<IDdsNodeClient, DdsNodeClient>((sp, http) =>
{
    var cfg = sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<AgentConfig>>().Value;
    http.BaseAddress = DdsNodeHttpFactory.ResolveBaseAddress(cfg.NodeBaseUrl);
    http.Timeout = TimeSpan.FromSeconds(10);
})
.ConfigurePrimaryHttpMessageHandler(sp =>
{
    var cfg = sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<AgentConfig>>().Value;
    return DdsNodeHttpFactory.BuildHandler(cfg.NodeBaseUrl);
});
builder.Services.AddHttpClient();

builder.Services.AddSingleton<ICommandRunner, ProcessCommandRunner>();
builder.Services.AddSingleton<IMacPreferenceOperations, HostMacPreferenceOperations>();
builder.Services.AddSingleton<IMacAccountOperations, HostMacAccountOperations>();
builder.Services.AddSingleton<ILaunchdOperations, HostLaunchdOperations>();
builder.Services.AddSingleton<IProfileOperations, HostProfileOperations>();

builder.Services.AddSingleton<PreferenceEnforcer>();
builder.Services.AddSingleton<MacAccountEnforcer>();
builder.Services.AddSingleton<LaunchdEnforcer>();
builder.Services.AddSingleton<ProfileEnforcer>();
builder.Services.AddSingleton<SoftwareInstaller>();

builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
return 0;
