// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;

namespace DDS.PolicyAgent.Linux.Enforcers;

public enum DirectiveStatus
{
    /// The host is now in the state the directive asked for.
    Applied,
    /// Audit mode: nothing was changed, this is what would have been done.
    Audited,
    /// The directive could not be carried out. The policy is tried again on the next poll.
    Failed,
    /// Deliberately not done (e.g. deleting something DDS did not create). Not retried.
    Skipped,
}

/// Outcome of one policy directive. `Tag` is the machine-readable
/// "category:action:id" the worker uses to keep the managed inventory; only
/// `Applied` results may ever change that inventory. `Note` is a plain sentence
/// for the person reading the report.
public sealed record DirectiveResult(DirectiveStatus Status, string Tag, string? Note = null)
{
    public static DirectiveResult Applied(string tag, string? note = null)
        => new(DirectiveStatus.Applied, tag, note);

    public static DirectiveResult Audited(string tag)
        => new(DirectiveStatus.Audited, tag);

    public static DirectiveResult Failed(string tag, string reason)
        => new(DirectiveStatus.Failed, tag, reason);

    public static DirectiveResult Skipped(string tag, string reason)
        => new(DirectiveStatus.Skipped, tag, reason);

    /// The line sent to the node in the applied report.
    public string Line => Status switch
    {
        DirectiveStatus.Audited => $"[AUDIT] {Tag}",
        DirectiveStatus.Failed  => $"FAILED: {Note}",
        DirectiveStatus.Skipped => $"SKIPPED: {Note}",
        _                       => Note is null ? Tag : $"{Tag} ({Note})",
    };
}

/// Runs directives one after another so that a failure in one never stops the rest.
internal static class DirectiveLoop
{
    /// <param name="identify">Tag and "Could not ..." text used when a directive throws.</param>
    /// <param name="applyOne">Applies one item and adds its result(s) to the list.</param>
    /// <remarks>
    /// On shutdown the results so far are returned instead of an exception, so the
    /// caller can still record what was really done on this machine.
    /// </remarks>
    internal static async Task<List<DirectiveResult>> RunAsync<T>(
        IEnumerable<T> items,
        Func<T, (string Tag, string Problem)> identify,
        Func<T, List<DirectiveResult>, Task> applyOne,
        CancellationToken ct)
    {
        var results = new List<DirectiveResult>();
        foreach (var item in items)
        {
            if (ct.IsCancellationRequested) break;
            try
            {
                await applyOne(item, results).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                var (tag, problem) = identify(item);
                results.Add(DirectiveResult.Failed(tag, $"{problem}: {PlainText.Sentence(ex.Message)}"));
            }
        }
        return results;
    }
}

internal static class DirectiveJson
{
    /// The string value of a property, or null when it is missing or not a string.
    internal static string? Str(JsonElement d, string name)
        => d.ValueKind == JsonValueKind.Object
           && d.TryGetProperty(name, out var el)
           && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;
}
