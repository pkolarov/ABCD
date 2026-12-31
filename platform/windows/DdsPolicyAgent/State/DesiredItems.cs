// SPDX-License-Identifier: MIT OR Apache-2.0

using System.Text.Json;
using DDS.PolicyAgent.Enforcers;

namespace DDS.PolicyAgent.State;

/// <summary>
/// Everything the current policies want on this machine, per inventory
/// category. A managed item that is not in here was withdrawn.
/// </summary>
internal sealed class DesiredItems
{
    private readonly Dictionary<string, HashSet<string>> _items = new(StringComparer.Ordinal);
    private readonly HashSet<string> _incomplete = new(StringComparer.Ordinal);

    public HashSet<string> For(string category)
    {
        if (!_items.TryGetValue(category, out var set))
            _items[category] = set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return set;
    }

    public bool IsIncomplete(string category) => _incomplete.Contains(category);

    /// <summary>
    /// Adds what the <c>windows</c> part of one policy wants. Returns the
    /// sections that could not be read.
    /// </summary>
    public IReadOnlyList<string> AddFrom(JsonElement win)
    {
        var unreadable = new List<string>();
        Read(win, "registry", unreadable, [ManagedCategory.Registry],
            item =>
            {
                if (item.TryGetProperty("action", out var action) && action.GetString() == "Set")
                    Add(ManagedCategory.Registry, RegistryEnforcer.ExtractManagedKey(item));
            });
        Read(win, "local_accounts", unreadable, [ManagedCategory.Accounts, ManagedCategory.AccountGroups],
            item =>
            {
                var account = AccountEnforcer.ExtractDesiredKey(item);
                Add(ManagedCategory.Accounts, account);

                // Delete directives must not contribute to the groups — the user is being
                // removed, so its group memberships are stale and must be cleaned up.
                if (account is not null)
                {
                    foreach (var group in AccountEnforcer.ExtractManagedGroups(item))
                        Add(ManagedCategory.AccountGroups, group);
                }
            });
        Read(win, "services", unreadable, [ManagedCategory.Services],
            item => Add(ManagedCategory.Services, ServiceEnforcer.ExtractManagedKey(item)));
        if (win.TryGetProperty("password_policy", out var pp) && pp.ValueKind == JsonValueKind.Object)
            Add(ManagedCategory.PasswordPolicy, ManagedCategory.PasswordPolicyItem);
        return unreadable;
    }

    private void Add(string category, string? key)
    {
        if (key is not null)
            For(category).Add(key);
    }

    private void Read(
        JsonElement win, string section, List<string> unreadable, string[] categories,
        Action<JsonElement> read)
    {
        if (!win.TryGetProperty(section, out var items) || items.ValueKind != JsonValueKind.Array)
            return;

        try
        {
            foreach (var item in items.EnumerateArray())
                read(item);
        }
        catch (Exception e) when (e is InvalidOperationException or KeyNotFoundException)
        {
            _incomplete.UnionWith(categories);
            unreadable.Add(section);
        }
    }
}
