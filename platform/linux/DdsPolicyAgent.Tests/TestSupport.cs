// SPDX-License-Identifier: MIT OR Apache-2.0

using DDS.PolicyAgent.Linux.Enforcers;
using DDS.PolicyAgent.Linux.Runtime;
using Microsoft.Extensions.Logging;

namespace DDS.PolicyAgent.Linux.Tests;

/// Asserts that a directive was refused and that the person is told why.
static class ResultAssert
{
    public static void Failed(List<DirectiveResult> results, string text)
        => Refused(DirectiveStatus.Failed, results, text);

    public static void Skipped(List<DirectiveResult> results, string text)
        => Refused(DirectiveStatus.Skipped, results, text);

    private static void Refused(DirectiveStatus status, List<DirectiveResult> results, string text)
    {
        Assert.NotEmpty(results);
        Assert.All(results, r => Assert.Equal(status, r.Status));
        Assert.Contains(results, r => r.Note!.Contains(text, StringComparison.Ordinal));
    }
}

/// Command runner whose answers are scripted, including the output of the command.
/// Return null for "exit 0, no output".
sealed class ScriptedCommandRunner(Func<string, CommandResult?> answer) : ICommandRunner
{
    /// Every command line in the order it was run, e.g. "usermod -L -e 1 alice".
    public List<string> Lines { get; } = [];

    public Func<string, CommandResult?> Answer { get; set; } = answer;

    public Task<CommandResult> RunAsync(
        string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default)
    {
        var line = string.Join(' ', arguments.Prepend(fileName));
        Lines.Add(line);
        return Task.FromResult(Answer(line) ?? new CommandResult(0, string.Empty, string.Empty));
    }

    public static CommandResult Fail(int exitCode, string stderr) => new(exitCode, string.Empty, stderr);
    public static CommandResult Print(string stdout) => new(0, stdout, string.Empty);
}

/// Keeps every log line at Information or above.
sealed class CapturingLogger<T> : ILogger<T>
{
    public List<(LogLevel Level, string Text)> Entries { get; } = [];

    public IEnumerable<string> Warnings
        => Entries.Where(e => e.Level >= LogLevel.Warning).Select(e => e.Text);

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state,
        Exception? exception, Func<TState, Exception?, string> formatter)
    {
        if (!IsEnabled(logLevel)) return;
        // A stack trace in the journal is what these messages replace.
        Assert.Null(exception);
        Entries.Add((logLevel, formatter(state, exception)));
    }
}

/// A folder that is deleted with the test class.
public sealed class TempDir : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("dds-linux-agent-").FullName;
    public string File(string name) => System.IO.Path.Combine(Path, name);
    public void Dispose() => Directory.Delete(Path, recursive: true);

    private static readonly TempDir Run = new();
    static TempDir() => AppDomain.CurrentDomain.ProcessExit += (_, _) => Run.Dispose();

    /// A new folder for tests that never look at it. Deleted when the test run ends.
    public static string ForThisRun()
        => Directory.CreateDirectory(Run.File(Guid.NewGuid().ToString("N"))).FullName;
}
