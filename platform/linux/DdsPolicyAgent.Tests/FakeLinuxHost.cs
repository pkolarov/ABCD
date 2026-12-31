// SPDX-License-Identifier: MIT OR Apache-2.0

using DDS.PolicyAgent.Linux.Runtime;

namespace DDS.PolicyAgent.Linux.Tests;

/// A Linux machine in memory: accounts, groups and packages change the way the real
/// commands change them, with the exit codes from their manual pages. Lets a test follow
/// one account over several polls instead of scripting every answer.
sealed class FakeLinuxHost : ICommandRunner
{
    public sealed class Account
    {
        public int Uid { get; init; } = 1000;
        /// The expiry field of /etc/shadow, in days since 1970. Null: never expires.
        public long? ExpireDay { get; set; }
        public bool Expired
        {
            get => ExpireDay <= DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 86400;
            set => ExpireDay = value ? 1 : null;
        }
        /// The password field of /etc/shadow. "!" is what useradd leaves behind.
        public string Password { get; set; } = "!";
        public HashSet<string> Groups { get; } = new(StringComparer.Ordinal);
    }

    public Dictionary<string, Account> Accounts { get; } = new(StringComparer.Ordinal);
    public HashSet<string> Packages { get; } = new(StringComparer.Ordinal);

    /// What stat answers for every file: user, group and their numbers.
    public string FileOwner { get; set; } = "root root 0 0";

    /// Every command line in the order it was run.
    public List<string> Lines { get; } = [];

    /// Command lines (by prefix) that fail, with the answer to give.
    public Dictionary<string, CommandResult> Failing { get; } = new(StringComparer.Ordinal);

    public void Break(string commandPrefix, int exitCode, string stderr)
        => Failing[commandPrefix] = new CommandResult(exitCode, string.Empty, stderr);

    public int Count(string commandPrefix)
        => Lines.Count(l => l.StartsWith(commandPrefix, StringComparison.Ordinal));

    public Task<CommandResult> RunAsync(
        string fileName, IReadOnlyList<string> arguments, CancellationToken ct = default)
    {
        var line = string.Join(' ', arguments.Prepend(fileName));
        Lines.Add(line);
        foreach (var (prefix, answer) in Failing)
            if (line.StartsWith(prefix, StringComparison.Ordinal))
                return Task.FromResult(answer);
        return Task.FromResult(Run(fileName, arguments));
    }

    private static readonly CommandResult Ok = new(0, string.Empty, string.Empty);
    private static CommandResult Print(string text) => new(0, text + "\n", string.Empty);
    private static CommandResult Fail(int code, string stderr = "") => new(code, string.Empty, stderr);

    private CommandResult Run(string cmd, IReadOnlyList<string> args)
    {
        var last = args.Count > 0 ? args[^1] : string.Empty;
        Accounts.TryGetValue(last, out var account);

        switch (cmd)
        {
            case "id":
                if (account is null) return Fail(1, $"id: '{last}': no such user");
                return Print(args[0] == "-nG" ? string.Join(' ', account.Groups.Prepend(last)) : account.Uid.ToString());

            case "getent" when args[0] == "passwd":
                return account is null ? Fail(2) : Print($"{last}:x:1000:1000::/home/{last}:/bin/bash");

            case "getent" when args[0] == "shadow":
                return account is null
                    ? Fail(2)
                    : Print($"{last}:{account.Password}:20000:0:99999:7::{account.ExpireDay}:");

            case "useradd":
                if (account is not null) return Fail(9, $"useradd: user '{last}' already exists");
                Accounts[last] = new Account();
                return Ok;

            case "userdel":
                return Accounts.Remove(last) ? Ok : Fail(6, $"userdel: user '{last}' does not exist");

            case "usermod":
                if (account is null) return Fail(6, $"usermod: user '{last}' does not exist");
                for (var i = 0; i < args.Count - 1; i++)
                    switch (args[i])
                    {
                        case "-L" when !account.Password.StartsWith('!'):
                            account.Password = "!" + account.Password;
                            break;
                        // new_pw_passwd() in usermod.c of shadow-utils: takes one "!" away. For
                        // a lone "!" it prints a warning, changes nothing and still exits 0.
                        case "-U" when account.Password == "!":
                            return new CommandResult(0, string.Empty,
                                "usermod: unlocking the user's password would result in a passwordless account.");
                        case "-U" when account.Password.StartsWith('!'):
                            account.Password = account.Password[1..];
                            break;
                        case "-e":
                            account.ExpireDay = args[i + 1].Length == 0 ? null : long.Parse(args[i + 1]);
                            break;
                        case "-aG":
                            account.Groups.Add(args[i + 1]);
                            break;
                    }
                return Ok;

            case "gpasswd": // -d <user> <group>
                return Accounts.TryGetValue(args[1], out var member) && member.Groups.Remove(args[2])
                    ? Ok
                    : Fail(3, $"gpasswd: user '{args[1]}' is not a member of '{args[2]}'");

            case "stat": // -c "%U %G %u %g" <path>
                return File.Exists(last) ? Print(FileOwner) : Fail(1, $"stat: cannot statx '{last}': No such file or directory");

            case "dpkg-query":
                return Packages.Contains(last) ? Print("installed 1.0-1") : Fail(1, $"dpkg-query: no packages found matching {last}");

            case "apt-get" when args[0] == "install":
                Packages.Add(last.Split('=')[0]);
                return Ok;

            case "apt-get" when args[0] == "remove":
                Packages.Remove(last);
                return Ok;

            default:
                return Ok;
        }
    }
}
