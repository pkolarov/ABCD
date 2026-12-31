// RefreshVaultFlow.cpp
// Vault refresh: GetAssertion (hmac-secret) -> re-encrypt password -> save
// vault.
//
// Spec: docs/windows-ad-coexistence-spec.md §6.2
//
// No new FIDO2 credential is created. The existing credential_id and salt
// from the vault entry are reused so the vault file format is unchanged.
//
// The bridge's stale-password cooldown needs no message from here: it is tied
// to the stored password that failed, so it ends as soon as a new one is saved.
// (The bridge's pipe admits only SYSTEM, H-5, so the DDS_CLEAR_STALE this flow
// used to send never arrived.)

#include "RefreshVaultFlow.h"
#include "FileLog.h"
#include "PasswordPrompt.h"
#include "TrayCommon.h"
#include "WebAuthnHelper.h"

// JoinState lives under the DdsAuthBridge include path wired by vcxproj.
#include "JoinState.h"

#include <windows.h>
#include <string>
#include <vector>

static const wchar_t* const kTitle = L"DDS - Refresh Stored Password";

static bool Fail(HWND hwnd, const std::wstring& text)
{
    FileLog::Writef("RefreshVaultFlow: %ls\n", text.c_str());
    ShowTrayMessage(hwnd, kTitle, text, MB_OK | MB_ICONERROR);
    return false;
}

static void Wipe(std::wstring& s)
{
    if (!s.empty())
        SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    s.clear();
}

bool RunRefreshVaultFlow(HWND hwnd, const std::wstring& userSid)
{
    FileLog::Write("RefreshVaultFlow: begin\n");

    // -----------------------------------------------------------------------
    // Check JoinState — spec §6.2 + behavior matrix §3
    // EntraOnly: always blocked (no vault path on Entra-only hosts).
    // Unknown: allowed only if an existing vault entry is found for the SID.
    // -----------------------------------------------------------------------
    dds::JoinState joinState = dds::GetCachedJoinState();
    FileLog::Writef("RefreshVaultFlow: JoinState=%ls\n", dds::JoinStateName(joinState));

    if (joinState == dds::JoinState::EntraOnlyJoined)
        return Fail(hwnd, dds::UserText(dds::UserMsg::UnsupportedHost));

    // -----------------------------------------------------------------------
    // Look up the person's keys
    // -----------------------------------------------------------------------
    UserAccount account;
    if (!ResolveUserAccount(userSid, account))
        return Fail(hwnd, dds::UserText(dds::UserMsg::RequestFailed));
    FileLog::Writef("RefreshVaultFlow: SID=%ls\n", account.sid.c_str());

    CCredentialVault vault;
    if (!vault.Load())
        return Fail(hwnd, dds::UserText(dds::UserMsg::SignInDataUnreadable));

    const std::vector<VaultEntry> entries = vault.FindByUserSid(account.sid);
    if (entries.empty())
    {
        // Unknown with no vault entry: block (spec §6.2)
        return Fail(hwnd, dds::UserText(joinState == dds::JoinState::Unknown
                                            ? dds::UserMsg::HostStateUnknown
                                            : dds::UserMsg::NoKeyForRefresh));
    }

    CDdsConfiguration config;
    config.Load();
    std::string rpId = config.RpId();

    // -----------------------------------------------------------------------
    // Ask for the current Windows password
    // -----------------------------------------------------------------------
    std::wstring newPassword;
    if (!PromptForWindowsPassword(hwnd, kTitle, account, newPassword))
    {
        FileLog::Write("RefreshVaultFlow: no password entered\n");
        return false;
    }

    // -----------------------------------------------------------------------
    // GetAssertion with hmac-secret using existing credential_id + salt
    // No MakeCredential — spec §6.2 step 3. All of the person's keys are
    // offered, so whichever one they hold works.
    // -----------------------------------------------------------------------
    if (ShowTrayMessage(hwnd, kTitle,
            L"Choose OK, follow the Windows prompt, and touch your security key when it blinks.",
            MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
    {
        Wipe(newPassword);
        return false;
    }

    std::vector<HmacCredential>       offered;
    std::vector<std::vector<uint8_t>> credentialIds;
    for (const auto& e : entries)
    {
        offered.push_back({ e.credentialId, e.salt });
        credentialIds.push_back(e.credentialId);
    }

    auto assertResult = CWebAuthnHelper::GetAssertionHmacSecret(hwnd, rpId, offered);
    if (!assertResult.success)
    {
        Wipe(newPassword);
        if (assertResult.outcome == dds::WebAuthnOutcome::Cancelled)
        {
            FileLog::Write("RefreshVaultFlow: cancelled at the security key prompt\n");
            return false;
        }
        return Fail(hwnd, dds::WidenUtf8(assertResult.errorMessage) +
                          L"\n\nYour stored password was not changed.");
    }

    const dds::RefreshTargets target =
        dds::SelectRefreshTargets(credentialIds, assertResult.credentialId);

    // -----------------------------------------------------------------------
    // Re-encrypt new password under the hmac-secret derived key — spec §6.2 step 4
    // -----------------------------------------------------------------------
    VaultEntry updated;
    bool sealed = false;
    if (target.found)
    {
        updated = entries[target.index]; // identity fields, credentialId, salt, rpId
        sealed = CCredentialVault::EncryptPassword(
            assertResult.hmacSecretOutput.data(),
            assertResult.hmacSecretOutput.size(),
            newPassword.c_str(),
            updated);
    }
    Wipe(newPassword);
    SecureZeroMemory(assertResult.hmacSecretOutput.data(), assertResult.hmacSecretOutput.size());
    if (!target.found)
        return Fail(hwnd, dds::UserText(dds::UserMsg::KeyNotRegistered));
    if (!sealed)
        return Fail(hwnd, dds::UserText(dds::UserMsg::RequestFailed));

    // -----------------------------------------------------------------------
    // Save updated vault entry — spec §6.2 step 5
    // EnrollUser replaces the entry of this key. The file is read again first:
    // another DDS program may have changed it while the person was typing.
    // -----------------------------------------------------------------------
    if (!vault.Load() || !vault.EnrollUser(updated))
        return Fail(hwnd, dds::UserText(dds::UserMsg::SignInDataNotSaved));

    FileLog::Writef("RefreshVaultFlow: vault saved OK, %zu other key(s)\n", target.others);
    ShowTrayMessage(hwnd, kTitle, dds::RefreshDoneText(target.others), MB_OK | MB_ICONINFORMATION);
    return true;
}
