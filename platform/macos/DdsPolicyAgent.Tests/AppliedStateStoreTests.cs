// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.MacOS.State;
using Microsoft.Extensions.Logging;

namespace DDS.PolicyAgent.MacOS.Tests;

public class AppliedStateStoreTests : IDisposable
{
    private readonly string _tmpDir;
    private readonly AppliedStateStore _store;

    public AppliedStateStoreTests()
    {
        _tmpDir = Path.Combine(Path.GetTempPath(), $"dds-macos-test-{Guid.NewGuid():N}");
        _store = new AppliedStateStore(_tmpDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tmpDir, recursive: true); }
        catch { }
    }

    [Fact]
    public void Fresh_store_returns_empty_state()
    {
        var state = _store.Load();
        Assert.Empty(state.Policies);
        Assert.Empty(state.Software);
    }

    [Fact]
    public void HasChanged_returns_true_for_unseen_target()
        => Assert.True(_store.HasChanged("p:new", "sha256:aaa"));

    [Fact]
    public void RecordApplied_then_HasChanged_returns_false_for_same_hash()
    {
        _store.RecordApplied("p:test", "1", "sha256:abc", "ok", isSoftware: false);
        Assert.False(_store.HasChanged("p:test", "sha256:abc"));
    }

    [Fact]
    public void HasChanged_returns_true_when_hash_differs()
    {
        _store.RecordApplied("p:test", "1", "sha256:old", "ok", isSoftware: false);
        Assert.True(_store.HasChanged("p:test", "sha256:new"));
    }

    // B-3 (security review): a previously failed apply must remain
    // re-eligible on the next poll, even when the content hash matches.
    // Without this, a transient enforcer failure latches forever and
    // the document is never re-tried.
    [Fact]
    public void HasChanged_returns_true_when_last_status_is_failed_policy()
    {
        _store.RecordApplied("p:test", "1", "sha256:abc", "failed", isSoftware: false);
        Assert.True(_store.HasChanged("p:test", "sha256:abc"));
    }

    [Fact]
    public void HasChanged_returns_true_when_last_status_is_failed_software()
    {
        _store.RecordApplied("com.example.app", "1.0", "sha256:sw", "failed", isSoftware: true);
        Assert.True(_store.HasChanged("com.example.app", "sha256:sw"));
    }

    [Fact]
    public void HasChanged_returns_false_when_last_status_is_skipped_unchanged_content()
    {
        // "skipped" means the doc had nothing applicable on this host;
        // re-running unchanged content cannot change that outcome.
        _store.RecordApplied("p:other", "1", "sha256:s", "skipped", isSoftware: false);
        Assert.False(_store.HasChanged("p:other", "sha256:s"));
    }

    [Fact]
    public void Software_entries_are_stored_separately()
    {
        _store.RecordApplied("com.example.editor", "1.0", "sha256:sw", "ok", isSoftware: true);
        var state = _store.Load();
        Assert.Empty(state.Policies);
        Assert.Single(state.Software);
        Assert.Equal("sha256:sw", state.Software["com.example.editor"].ContentHash);
    }

    [Fact]
    public void State_persists_across_instances()
    {
        _store.RecordApplied("p:persist", "2", "sha256:xyz", "ok", isSoftware: false);
        var store2 = new AppliedStateStore(_tmpDir);
        Assert.False(store2.HasChanged("p:persist", "sha256:xyz"));
    }

    [Fact]
    public void GetManagedItems_returns_empty_set_when_category_not_tracked()
    {
        var items = _store.GetManagedItems("preferences");
        Assert.Empty(items);
    }

    [Fact]
    public void SetManagedItems_and_GetManagedItems_roundtrip()
    {
        _store.SetManagedItems("preferences", ["System:com.apple.screensaver:idleTime", "System:com.apple.dock:tilesize"]);
        var items = _store.GetManagedItems("preferences");
        Assert.Equal(2, items.Count);
        Assert.Contains("System:com.apple.screensaver:idleTime", items);
        Assert.Contains("System:com.apple.dock:tilesize", items);
    }

    [Fact]
    public void SetManagedItems_replaces_existing_category()
    {
        _store.SetManagedItems("launchd", ["com.dds.old1", "com.dds.old2"]);
        _store.SetManagedItems("launchd", ["com.dds.new1"]);
        var items = _store.GetManagedItems("launchd");
        Assert.Single(items);
        Assert.Contains("com.dds.new1", items);
    }

    [Fact]
    public void ManagedItems_persist_across_instances()
    {
        _store.SetManagedItems("profiles", ["com.dds.wifi"]);
        var store2 = new AppliedStateStore(_tmpDir);
        var items = store2.GetManagedItems("profiles");
        Assert.Single(items);
        Assert.Contains("com.dds.wifi", items);
    }

    // --- status and last error ---

    [Fact]
    public void Last_error_is_saved_as_one_line_and_cleared_on_success()
    {
        _store.RecordApplied("p1", "4", "sha256:a", "failed", isSoftware: false,
            "userdel failed.\n  stderr: user alice is in use\n");
        var saved = ReadStateFile().GetProperty("policies").GetProperty("p1");
        Assert.Equal("failed", saved.GetProperty("status").GetString());
        Assert.Equal("userdel failed. stderr: user alice is in use", saved.GetProperty("last_error").GetString());

        _store.RecordApplied("p1", "4", "sha256:a", "ok", isSoftware: false);
        saved = ReadStateFile().GetProperty("policies").GetProperty("p1");
        Assert.Equal(JsonValueKind.Null, saved.GetProperty("last_error").ValueKind);
    }

    [Fact]
    public void Audit_counts_as_done_until_the_document_changes()
    {
        _store.RecordApplied("p1", "1", "sha256:a", "audit", isSoftware: false);
        Assert.False(_store.HasChanged("p1", "sha256:a"));
        Assert.True(_store.HasChanged("p1", "sha256:b"));
    }

    [Fact]
    public void Withdrawn_documents_are_forgotten()
    {
        _store.RecordApplied("kept", "1", "sha256:a", "ok", isSoftware: false);
        _store.RecordApplied("withdrawn", "1", "sha256:b", "ok", isSoftware: false);
        _store.RecordApplied("withdrawn", "1", "sha256:b", "ok", isSoftware: true);

        _store.ForgetMissing(new HashSet<string> { "kept" }, isSoftware: false);

        Assert.Equal(["kept"], _store.Load().Policies.Keys);
        Assert.Equal(["withdrawn"], _store.Load().Software.Keys);
    }

    [Fact]
    public void Account_names_are_compared_without_case_and_other_items_with_case()
    {
        _store.AddManagedItem(ManagedCategory.Accounts, "Alice");
        _store.AddManagedItem(ManagedCategory.Accounts, "alice");
        _store.AddManagedItem(ManagedCategory.Preferences, "System:d:Key");

        Assert.Single(_store.GetManagedItems(ManagedCategory.Accounts));
        Assert.True(_store.IsManaged(ManagedCategory.Accounts, "ALICE"));
        Assert.False(_store.IsManaged(ManagedCategory.Preferences, "System:d:key"));

        _store.RemoveManagedItem(ManagedCategory.Accounts, "aLiCe");
        Assert.Empty(new AppliedStateStore(_tmpDir).GetManagedItems(ManagedCategory.Accounts));
    }

    // --- damaged state file ---

    private string StateFile => Path.Combine(_tmpDir, "applied-state.json");

    private JsonElement ReadStateFile() => AgentHarness.Parse(File.ReadAllText(StateFile));

    [Theory]
    [InlineData("{ truncated")]
    [InlineData("")]
    [InlineData("null")]
    public void Damaged_file_is_set_aside_and_the_previous_copy_is_used(string damaged)
    {
        _store.AddManagedItem(ManagedCategory.Accounts, "alice");
        _store.RecordApplied("p1", "1", "sha256:a", "ok", isSoftware: false);
        File.WriteAllText(StateFile, damaged);

        var log = new CapturingLogger<AppliedStateStore>();
        var store = new AppliedStateStore(_tmpDir, log);

        Assert.True(store.IsManaged(ManagedCategory.Accounts, "alice"));
        var copy = Assert.Single(Directory.GetFiles(_tmpDir, "applied-state.json.damaged-*"));
        Assert.Equal(damaged, File.ReadAllText(copy));
        Assert.Equal(
            $"The policy agent's state file was damaged and has been set aside as {copy}. "
            + $"The previous copy {StateFile}.bak is used instead. No action is needed.",
            Assert.Single(log.At(LogLevel.Error)));

        // The recovered state is on disk again, without a new alarm.
        var second = new CapturingLogger<AppliedStateStore>();
        Assert.True(new AppliedStateStore(_tmpDir, second).IsManaged(ManagedCategory.Accounts, "alice"));
        Assert.Empty(second.Entries);
    }

    [Fact]
    public void Damaged_file_without_a_copy_tells_the_admin_what_is_lost()
    {
        File.WriteAllText(StateFile, "{ truncated");
        var log = new CapturingLogger<AppliedStateStore>();

        var store = new AppliedStateStore(_tmpDir, log);

        Assert.Empty(store.Load().Policies);
        var copy = Assert.Single(Directory.GetFiles(_tmpDir, "applied-state.json.damaged-*"));
        Assert.Equal(
            $"The policy agent's state file was damaged and has been set aside as {copy}. "
            + "All current policies will be applied again. DDS no longer knows which accounts and "
            + "settings it made on this machine, so it will not remove them when a policy is "
            + "withdrawn; check them by hand.",
            Assert.Single(log.At(LogLevel.Error)));
    }
}
