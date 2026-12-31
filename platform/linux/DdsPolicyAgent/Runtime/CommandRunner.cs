// SPDX-License-Identifier: MIT OR Apache-2.0

using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace DDS.PolicyAgent.Linux.Runtime;

public interface ICommandRunner
{
    // Arguments are passed as an explicit argv list (one element per argument),
    // NOT a single joined string. The runner forwards them via
    // ProcessStartInfo.ArgumentList, which hands each element to the child
    // process verbatim without re-parsing on whitespace. Callers must therefore
    // NOT pre-join, pre-split, or shell-quote arguments: a value containing
    // spaces or leading dashes (e.g. a user's full name) stays a single argument
    // and can never be reinterpreted as additional flags. See the macOS agent's
    // ProcessCommandRunner for the same ArgumentList-based contract.
    Task<CommandResult> RunAsync(
        string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default);
}

public readonly record struct CommandResult(int ExitCode, string Stdout, string Stderr)
{
    /// Exit code used when the command itself is missing (same convention as a shell).
    public const int NotInstalledExitCode = 127;

    public bool Success => ExitCode == 0;
    public bool NotInstalled => ExitCode == NotInstalledExitCode;
}

public sealed class ProcessCommandRunner : ICommandRunner
{
    private const int FileNotFoundErrno = 2; // ENOENT

    /// A command may leave a program running that keeps its output open, such as a service
    /// that the script of a package starts. Once the command itself is done, wait only this
    /// long for the rest.
    internal TimeSpan OutputGrace { get; init; } = TimeSpan.FromSeconds(10);

    public async Task<CommandResult> RunAsync(
        string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        // ArgumentList escapes/quotes each element for the platform and does NOT
        // re-tokenise on whitespace — unlike the single-string ProcessStartInfo
        // constructor, which splits its argument string and would let an argument
        // value inject extra flags into the command.
        foreach (var arg in arguments)
            psi.ArgumentList.Add(arg);

        using var proc = new Process { StartInfo = psi };
        try
        {
            proc.Start();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == FileNotFoundErrno)
        {
            // A missing tool is an ordinary failed command, not a crash: the raw
            // exception text ("No such file or directory") does not name the tool.
            return new CommandResult(CommandResult.NotInstalledExitCode, string.Empty, string.Empty);
        }

        var stdout = new Output(proc.StandardOutput);
        var stderr = new Output(proc.StandardError);

        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        await Task.WhenAny(
            Task.WhenAll(stdout.AtEnd, stderr.AtEnd), Task.Delay(OutputGrace, ct)).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        return new CommandResult(proc.ExitCode, stdout.Take().Trim(), stderr.Take().Trim());
    }

    /// Collects what a command prints until somebody takes it. After that it still reads,
    /// so that a program left running is not blocked, but keeps nothing.
    private sealed class Output
    {
        private readonly StringBuilder _text = new();
        private bool _taken;

        public Task AtEnd { get; }

        public Output(StreamReader reader) => AtEnd = ReadAsync(reader);

        public string Take()
        {
            lock (_text)
            {
                _taken = true;
                return _text.ToString();
            }
        }

        private async Task ReadAsync(StreamReader reader)
        {
            var buffer = new char[4096];
            int read;
            while ((read = await reader.ReadAsync(buffer).ConfigureAwait(false)) > 0)
                lock (_text)
                    if (!_taken)
                        _text.Append(buffer, 0, read);
        }
    }
}

/// A single recorded runner invocation. <see cref="Argv"/> is the exact argument
/// vector the enforcer passed — assert on it when argument boundaries matter (e.g.
/// proving an attacker-controlled value stayed one element instead of splitting
/// into injected flags).
public readonly record struct RecordedCommand(string FileName, IReadOnlyList<string> Argv)
{
    /// The argv joined by single spaces. Convenience for substring/equality
    /// assertions on simple commands. LOSSY: an argument that itself contains a
    /// space is indistinguishable from two arguments here, so it must NOT be used
    /// to reason about argument-injection safety — use <see cref="Argv"/> for that.
    public string Arguments => string.Join(" ", Argv);
}

/// Records all commands; returns exit code 0 unless a per-command override is configured.
/// For use in unit tests.
public sealed class NullCommandRunner : ICommandRunner
{
    public List<RecordedCommand> Invocations { get; } = [];

    /// Per-command exit-code overrides keyed by executable name.
    public Dictionary<string, int> ExitCodeOverrides { get; } = new(StringComparer.Ordinal);

    /// Per-invocation exit-code overrides keyed by (executable, space-joined arguments).
    /// Takes precedence over <see cref="ExitCodeOverrides"/> when both match the same call.
    public Dictionary<(string FileName, string Arguments), int> InvocationExitCodeOverrides { get; } = new();

    public Task<CommandResult> RunAsync(
        string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default)
    {
        // Snapshot argv so a caller reusing/mutating its list can't alter the record.
        var argv = arguments.ToArray();
        Invocations.Add(new RecordedCommand(fileName, argv));

        var joined = string.Join(" ", argv);
        var code = InvocationExitCodeOverrides.TryGetValue((fileName, joined), out var ov2) ? ov2
                 : ExitCodeOverrides.TryGetValue(fileName, out var ov) ? ov
                 : 0;
        return Task.FromResult(new CommandResult(code, string.Empty, string.Empty));
    }
}
