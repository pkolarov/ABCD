// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.Linux.State;

namespace DDS.PolicyAgent.Linux.Tests;

public sealed class AppliedStateStoreTests
{
    [Fact]
    public void CreatesStateDirectoryAndRecordsTerminalStatus()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            Assert.True(Directory.Exists(dir));

            Assert.True(store.HasChanged("policy-a", "abc"));
            store.RecordApplied("policy-a", "1", "abc", "ok");
            Assert.False(store.HasChanged("policy-a", "abc"));
            Assert.True(File.Exists(Path.Combine(dir, "applied-state.json")));
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void SkippedStatusIsTerminalAndUnchanged()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordApplied("policy-b", "1", "xyz", "skipped");
            Assert.False(store.HasChanged("policy-b", "xyz"));
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void RetriesFailedStatus()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordApplied("policy-a", "1", "abc", "failed");
            Assert.True(store.HasChanged("policy-a", "abc"));
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void HasChanged_returns_true_when_hash_differs()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordApplied("policy-a", "1", "sha256:old", "ok");
            Assert.True(store.HasChanged("policy-a", "sha256:new"));
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void RemoveManagedUsername_RemovesFromSet()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordManagedUsername("alice");
            Assert.Contains("alice", store.Load().ManagedUsernames);

            store.RemoveManagedUsername("alice");
            Assert.DoesNotContain("alice", store.Load().ManagedUsernames);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void RemoveManagedPath_RemovesFromSet()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordManagedPath("/etc/dds/policy.conf");
            Assert.Contains("/etc/dds/policy.conf", store.Load().ManagedPaths);

            store.RemoveManagedPath("/etc/dds/policy.conf");
            Assert.DoesNotContain("/etc/dds/policy.conf", store.Load().ManagedPaths);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void RemoveManagedPackage_RemovesFromSet()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordManagedPackage("curl");
            Assert.Contains("curl", store.Load().ManagedPackages);

            store.RemoveManagedPackage("curl");
            Assert.DoesNotContain("curl", store.Load().ManagedPackages);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Remove_OnAbsentEntry_IsNoOp()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            // Remove on an entry that was never added must not throw.
            store.RemoveManagedUsername("nobody");
            store.RemoveManagedPath("/nonexistent");
            store.RemoveManagedPackage("missing-pkg");
            store.RemoveManagedSudoersFilename("missing-drop");
            store.RemoveManagedSystemdDropin("sshd.service/missing");
            Assert.Empty(store.Load().ManagedUsernames);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void RemoveManagedSudoersFilename_RemovesFromSet()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordManagedSudoersFilename("dds-ops");
            Assert.Contains("dds-ops", store.Load().ManagedSudoersFilenames);

            store.RemoveManagedSudoersFilename("dds-ops");
            Assert.DoesNotContain("dds-ops", store.Load().ManagedSudoersFilenames);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void RemoveManagedSystemdDropin_RemovesFromSet()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordManagedSystemdDropin("sshd.service/dds-limits");
            Assert.Contains("sshd.service/dds-limits", store.Load().ManagedSystemdDropins);

            store.RemoveManagedSystemdDropin("sshd.service/dds-limits");
            Assert.DoesNotContain("sshd.service/dds-limits", store.Load().ManagedSystemdDropins);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void RecordManagedSudoersFilename_PersistedToDiskAndReloadedCorrectly()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordManagedSudoersFilename("dds-ops");
            store.RecordManagedSudoersFilename("dds-readonly");

            var store2 = new AppliedStateStore(dir);
            var reloaded = store2.Load();
            Assert.Contains("dds-ops", reloaded.ManagedSudoersFilenames);
            Assert.Contains("dds-readonly", reloaded.ManagedSudoersFilenames);
            Assert.Equal(2, reloaded.ManagedSudoersFilenames.Count);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void RecordManagedSystemdDropin_PersistedToDiskAndReloadedCorrectly()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordManagedSystemdDropin("sshd.service/dds-limits");
            store.RecordManagedSystemdDropin("dds-agent.service/hardening");

            var store2 = new AppliedStateStore(dir);
            var reloaded = store2.Load();
            Assert.Contains("sshd.service/dds-limits", reloaded.ManagedSystemdDropins);
            Assert.Contains("dds-agent.service/hardening", reloaded.ManagedSystemdDropins);
            Assert.Equal(2, reloaded.ManagedSystemdDropins.Count);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void ManagedGroups_AreAddedAndRemovedOneByOne()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);

            store.RecordManagedGroup("alice:sudo");
            store.RecordManagedGroup("bob:docker");
            var state = store.Load();
            Assert.Contains("alice:sudo", state.ManagedGroups);
            Assert.Contains("bob:docker", state.ManagedGroups);
            Assert.Equal(2, state.ManagedGroups.Count);

            store.RemoveManagedGroup("bob:docker");
            state = store.Load();
            Assert.Contains("alice:sudo", state.ManagedGroups);
            Assert.DoesNotContain("bob:docker", state.ManagedGroups);
            Assert.Single(state.ManagedGroups);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void ManagedGroups_PersistedToDiskAndReloadedCorrectly()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dds-linux-state-" + Guid.NewGuid());
        try
        {
            var store = new AppliedStateStore(dir);
            store.RecordManagedGroup("alice:sudo");
            store.RecordManagedGroup("alice:adm");

            // Reload from disk via a second store instance pointing at the same directory.
            var store2 = new AppliedStateStore(dir);
            var reloaded = store2.Load();
            Assert.Contains("alice:sudo", reloaded.ManagedGroups);
            Assert.Contains("alice:adm", reloaded.ManagedGroups);
            Assert.Equal(2, reloaded.ManagedGroups.Count);
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    // ---- last_error, audit mode, old files ----

    [Fact]
    public void Last_error_is_saved_under_the_name_dds_status_reads()
    {
        using var dir = new TempDir();
        var store = new AppliedStateStore(dir.Path);
        store.RecordApplied("accounts", "4", "h", "failed", "userdel: user alice is in use");
        store.RecordApplied("fine", "1", "h", "ok");

        using var doc = JsonDocument.Parse(File.ReadAllText(dir.File("applied-state.json")));
        var policies = doc.RootElement.GetProperty("policies");
        var entry = policies.GetProperty("accounts");
        Assert.Equal("userdel: user alice is in use", entry.GetProperty("last_error").GetString());
        Assert.Equal("failed", entry.GetProperty("status").GetString());
        Assert.Equal("4", entry.GetProperty("version").GetString());
        Assert.Equal("h", entry.GetProperty("content_hash").GetString());
        Assert.True(entry.GetProperty("applied_at").GetUInt64() > 0);
        Assert.Equal(JsonValueKind.Null, policies.GetProperty("fine").GetProperty("last_error").ValueKind);
    }

    [Theory]
    [InlineData("audit", true, false)]   // logged, still only logging
    [InlineData("audit", false, true)]   // logged, now to be enforced
    [InlineData("ok", true, true)]       // enforced, now only logging
    [InlineData("ok", false, false)]
    [InlineData("skipped", true, false)]
    [InlineData("skipped", false, false)]
    public void Switching_the_audit_mode_counts_as_a_change(string status, bool auditMode, bool changed)
    {
        using var dir = new TempDir();
        var store = new AppliedStateStore(dir.Path);
        store.RecordApplied("p", "1", "h", status);
        Assert.Equal(changed, store.HasChanged("p", "h", auditMode));
    }

    [Fact]
    public void Old_file_loads_and_every_policy_in_it_is_applied_once_more()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("applied-state.json"), """
            {"policies":{"p":{"version":"1","content_hash":"h","applied_at":5,"status":"ok","from_the_future":1}},
             "managed_usernames":["alice"],"managed_paths":["/etc/dds/motd"],"unknown_field":{"a":[1]}}
            """);
        var store = new AppliedStateStore(dir.Path);
        Assert.Contains("alice", store.Load().ManagedUsernames);
        Assert.Contains("/etc/dds/motd", store.Load().ManagedPaths);
        // Older agents saved a failed command as "ok".
        Assert.True(store.HasChanged("p", "h"));

        store.RecordApplied("p", "1", "h", "ok");
        Assert.False(store.HasChanged("p", "h"));
        Assert.False(new AppliedStateStore(dir.Path).HasChanged("p", "h"));
    }

    // ---- damaged file ----

    [Theory]
    [InlineData("{ truncated")]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("""{"policies":null}""")]
    [InlineData("""{"policies":{"base":null}}""")]
    public void Damaged_file_is_set_aside_and_the_backup_is_used(string damage)
    {
        using var dir = new TempDir();
        var file = dir.File("applied-state.json");
        new AppliedStateStore(dir.Path).RecordManagedUsername("alice");
        File.WriteAllText(file, damage);

        var log = new CapturingLogger<AppliedStateStore>();
        var store = new AppliedStateStore(dir.Path, log);

        Assert.Contains("alice", store.Load().ManagedUsernames);
        var aside = Assert.Single(Directory.GetFiles(dir.Path, "applied-state.json.damaged-*"));
        Assert.Equal(damage, File.ReadAllText(aside));
        Assert.Equal(
            $"The policy agent's state file was damaged and has been set aside as {aside}. The backup copy {file}.bak is used instead; nothing else is needed.",
            Assert.Single(log.Warnings));

        // Nothing was changed since. The next start must not find an empty folder.
        Assert.Contains("alice", new AppliedStateStore(dir.Path).Load().ManagedUsernames);
    }

    [Fact]
    public void Damaged_file_without_a_backup_says_what_is_lost()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("applied-state.json"), "{ truncated");
        var log = new CapturingLogger<AppliedStateStore>();
        var store = new AppliedStateStore(dir.Path, log);

        Assert.Empty(store.Load().ManagedUsernames);
        var aside = Assert.Single(Directory.GetFiles(dir.Path, "applied-state.json.damaged-*"));
        Assert.StartsWith(
            $"The policy agent's state file was damaged and has been set aside as {aside}. All current policies will be applied again.",
            Assert.Single(log.Warnings));
    }

    [Fact]
    public void Missing_file_on_a_new_machine_is_not_a_problem()
    {
        using var dir = new TempDir();
        var log = new CapturingLogger<AppliedStateStore>();
        Assert.True(new AppliedStateStore(dir.Path, log).HasChanged("p", "h"));
        Assert.Empty(log.Entries);
    }

    [Fact]
    public void State_that_cannot_be_saved_is_logged_and_kept_in_memory()
    {
        using var dir = new TempDir();
        var log = new CapturingLogger<AppliedStateStore>();
        var store = new AppliedStateStore(dir.Path, log);
        Directory.CreateDirectory(dir.File("applied-state.json.tmp")); // the write must fail
        store.RecordManagedUsername("alice");
        Assert.Contains("alice", store.Load().ManagedUsernames);
        Assert.StartsWith(
            $"Could not save the policy agent's state to {dir.File("applied-state.json")}: ", Assert.Single(log.Warnings));
    }
}
