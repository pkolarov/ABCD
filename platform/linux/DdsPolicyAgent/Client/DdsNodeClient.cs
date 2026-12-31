// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DDS.PolicyAgent.Linux.Client;

public sealed class ApplicableLinuxPolicy
{
    [JsonPropertyName("jti")]
    public string Jti { get; set; } = string.Empty;

    [JsonPropertyName("issuer")]
    public string Issuer { get; set; } = string.Empty;

    [JsonPropertyName("iat")]
    public ulong Iat { get; set; }

    [JsonPropertyName("document")]
    public JsonElement Document { get; set; }
}

public sealed class LinuxPoliciesResponse
{
    [JsonPropertyName("policies")]
    public List<ApplicableLinuxPolicy> Policies { get; set; } = [];
}

/// One software assignment. The agent only needs to name it: Linux does not install
/// software assignments (see Worker).
public sealed class ApplicableLinuxSoftware
{
    [JsonPropertyName("jti")]
    public string Jti { get; set; } = string.Empty;

    [JsonPropertyName("document")]
    public JsonElement Document { get; set; }
}

public sealed class LinuxSoftwareResponse
{
    [JsonPropertyName("software")]
    public List<ApplicableLinuxSoftware> Software { get; set; } = [];
}

/// dds-node answered with an error status. `NodeMessage` is the node's own explanation
/// when it sent one.
public sealed class DdsNodeHttpException(HttpStatusCode status, string? nodeMessage)
    : HttpRequestException($"dds-node answered HTTP {(int)status}", null, status)
{
    public string? NodeMessage { get; } = nodeMessage;
}

public sealed class AppliedReport
{
    [JsonPropertyName("device_urn")]
    public string DeviceUrn { get; set; } = string.Empty;

    [JsonPropertyName("target_id")]
    public string TargetId { get; set; } = string.Empty;

    [JsonPropertyName("version")]
    public string Version { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = "ok";

    [JsonPropertyName("kind")]
    public string? Kind { get; set; }

    [JsonPropertyName("directives")]
    public List<string> Directives { get; set; } = [];

    [JsonPropertyName("error")]
    public string? Error { get; set; }

    [JsonPropertyName("applied_at")]
    public ulong AppliedAt { get; set; }
}

public static class AppliedKind
{
    public const string Policy = "policy";
    public const string Software = "software";
    public const string Reconciliation = "reconciliation";
}

public interface IDdsNodeClient
{
    Task<List<ApplicableLinuxPolicy>> GetPoliciesAsync(
        string deviceUrn, CancellationToken ct = default);

    Task<List<ApplicableLinuxSoftware>> GetSoftwareAsync(
        string deviceUrn, CancellationToken ct = default);

    Task ReportAppliedAsync(
        AppliedReport report, CancellationToken ct = default);
}

public sealed class DdsNodeClient : IDdsNodeClient
{
    private readonly HttpClient _http;
    private readonly EnvelopeVerifier _verifier;

    private static readonly JsonSerializerOptions PayloadJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    public DdsNodeClient(HttpClient http, EnvelopeVerifier verifier)
    {
        _http = http;
        _verifier = verifier;
    }

    public async Task<List<ApplicableLinuxPolicy>> GetPoliciesAsync(
        string deviceUrn, CancellationToken ct = default)
        => (await GetVerifiedAsync<LinuxPoliciesResponse>(
            "v1/linux/policies", EnvelopeKind.LinuxPolicies, deviceUrn, ct).ConfigureAwait(false))?.Policies ?? [];

    public async Task<List<ApplicableLinuxSoftware>> GetSoftwareAsync(
        string deviceUrn, CancellationToken ct = default)
        => (await GetVerifiedAsync<LinuxSoftwareResponse>(
            "v1/linux/software", EnvelopeKind.LinuxSoftware, deviceUrn, ct).ConfigureAwait(false))?.Software ?? [];

    private async Task<T?> GetVerifiedAsync<T>(
        string path, string envelopeKind, string deviceUrn, CancellationToken ct)
    {
        using var resp = await _http
            .GetAsync($"{path}?device_urn={Uri.EscapeDataString(deviceUrn)}", ct)
            .ConfigureAwait(false);
        await ThrowIfErrorAsync(resp, ct).ConfigureAwait(false);
        var env = await resp.Content.ReadFromJsonAsync<SignedPolicyEnvelope>(ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException("dds-node returned empty envelope");
        var payload = _verifier.VerifyAndUnwrap(env, envelopeKind);
        return JsonSerializer.Deserialize<T>(payload, PayloadJsonOptions);
    }

    public async Task ReportAppliedAsync(
        AppliedReport report, CancellationToken ct = default)
    {
        using var resp = await _http
            .PostAsJsonAsync("v1/linux/applied", report, ct)
            .ConfigureAwait(false);
        await ThrowIfErrorAsync(resp, ct).ConfigureAwait(false);
    }

    private static async Task ThrowIfErrorAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        if (resp.IsSuccessStatusCode) return;
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        throw new DdsNodeHttpException(resp.StatusCode, ReadNodeMessage(body));
    }

    /// Error bodies are {"error": "<short_code>", "message": "<sentence>"}. Older nodes send
    /// only `error`, sometimes holding a sentence. A bare code means nothing to a person,
    /// so it is not returned.
    internal static string? ReadNodeMessage(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return null;
            foreach (var name in new[] { "message", "error" })
                if (doc.RootElement.TryGetProperty(name, out var el)
                    && el.ValueKind == JsonValueKind.String
                    && el.GetString() is { } text
                    && text.Contains(' '))
                    return text;
        }
        catch (JsonException)
        {
            // Not from dds-node, or an old plain-text answer.
        }
        return null;
    }
}
