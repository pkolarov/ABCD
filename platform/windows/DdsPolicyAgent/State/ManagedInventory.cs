// SPDX-License-Identifier: MIT OR Apache-2.0

namespace DDS.PolicyAgent.State;

/// <summary>
/// Category names used under <c>managed_items</c> in
/// <c>applied-state.json</c>.
/// </summary>
public static class ManagedCategory
{
    public const string Registry = "registry";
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
    public const string Software = "software_managed";
    public const string Services = "services";
    public const string PasswordPolicy = "password_policy";

    /// <summary>The one item in <see cref="PasswordPolicy"/>.</summary>
    public const string PasswordPolicyItem = "_applied";
}

/// <summary>
/// What DDS itself created or set on this machine. Enforcers write to it
/// the moment a change succeeded, so a later failure in the same policy
/// (or a crash) cannot make DDS forget what it did. Keys are not case
/// sensitive, as on Windows itself.
/// </summary>
public interface IManagedInventory
{
    bool IsManaged(string category, string key);

    /// <param name="productCode">
    /// For software: the name under which Windows lists the package. It is
    /// needed to uninstall the package after its assignment is gone.
    /// </param>
    void AddManagedItem(string category, string key, string? productCode = null);

    void RemoveManagedItem(string category, string key);

    /// <summary>The product code stored for a managed package, or null.</summary>
    string? GetProductCode(string packageId);
}

/// <summary>
/// Used when an enforcer runs without a state store. Nothing counts as
/// managed, so nothing that already existed can be deleted.
/// </summary>
public sealed class NoInventory : IManagedInventory
{
    public static readonly NoInventory Instance = new();

    public bool IsManaged(string category, string key) => false;
    public void AddManagedItem(string category, string key, string? productCode = null) { }
    public void RemoveManagedItem(string category, string key) { }
    public string? GetProductCode(string packageId) => null;
}
