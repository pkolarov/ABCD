// SPDX-License-Identifier: MIT OR Apache-2.0

namespace DDS.PolicyAgent.MacOS.State;

/// <summary>
/// Category names used under <c>managed_items</c> in
/// <c>applied-state.json</c>.
/// </summary>
public static class ManagedCategory
{
    public const string Preferences = "preferences";
    public const string Accounts = "accounts";

    /// <summary>
    /// Accounts DDS created and later disabled because their policy was
    /// withdrawn. A Create that names one again turns it back on.
    /// </summary>
    public const string AccountsDisabled = "accounts_disabled";

    /// <summary>
    /// Accounts DDS created whose policy was withdrawn while they were
    /// already disabled for another reason. DDS may still delete them,
    /// but it does not turn them back on by itself.
    /// </summary>
    public const string AccountsWithdrawn = "accounts_withdrawn";

    public const string AccountGroups = "account_groups";
    public const string Launchd = "launchd";
    public const string Profiles = "profiles";
    public const string Software = "software_managed";

    /// <summary>
    /// macOS account and group names are not case sensitive, so "Alice"
    /// in a policy is the same account as "alice" in the inventory.
    /// </summary>
    public static StringComparer ComparerFor(string category) => category switch
    {
        Accounts or AccountsDisabled or AccountsWithdrawn or AccountGroups
            => StringComparer.OrdinalIgnoreCase,
        _ => StringComparer.Ordinal,
    };
}

/// <summary>
/// What DDS itself created or set on this machine. Enforcers write to it
/// the moment a change succeeded, so a later failure in the same policy
/// (or a crash) cannot make DDS forget what it did.
/// </summary>
public interface IManagedInventory
{
    bool IsManaged(string category, string key);
    void AddManagedItem(string category, string key);
    void RemoveManagedItem(string category, string key);
}

/// <summary>
/// Used when an enforcer runs without a state store. Nothing counts as
/// managed, so nothing that already existed can be deleted.
/// </summary>
public sealed class NoInventory : IManagedInventory
{
    public static readonly NoInventory Instance = new();

    public bool IsManaged(string category, string key) => false;
    public void AddManagedItem(string category, string key) { }
    public void RemoveManagedItem(string category, string key) { }
}
