// EnrollmentFlow.cpp
// User enrollment: password prompt -> MakeCredential -> GetAssertion (hmac-secret)
// -> encrypt password -> vault -> POST /v1/enroll/user.
//
// The flow has two skins:
//   * RunEnrollmentFlow(HWND, sid) — interactive MessageBox skin used by
//                                    DdsTrayAgent.
//   * RunEnrollmentFlowEx(opts)    — generalized: caller can preset the
//                                    password and supply a phase callback so
//                                    the UI lives outside the C++ code (used
//                                    by DdsEnrollUser.exe / the wizard).
//
// Internally both call RunEnrollmentFlowImpl().

#include "EnrollmentFlow.h"
#include "FileLog.h"
#include "PasswordPrompt.h"
#include "TrayCommon.h"
#include "WebAuthnHelper.h"
#include "../DdsCommon/Base64Url.h"

#include <windows.h>
#include <bcrypt.h>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

static const wchar_t* const kTitle = L"DDS Enrollment";

// ---------------------------------------------------------------------------
// JSON string escaping (minimal — for status callback payloads)
// ---------------------------------------------------------------------------

static std::string JsonEscape(const std::string& s)
{
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    sprintf_s(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

// Emit a phase line to the callback, if set.
static void EmitPhase(const EnrollmentFlowOptions& opts, const std::string& json)
{
    if (opts.onPhase) opts.onPhase(json);
}

// Ends the flow with a sentence for the person.
static EnrollmentFlowResult& Fail(EnrollmentFlowResult& result, const EnrollmentFlowOptions& opts,
                                  const char* phase, const std::wstring& text)
{
    FileLog::Writef("EnrollmentFlow: failed at %s: %ls\n", phase, text.c_str());
    result.success      = false;
    result.errorPhase   = phase;
    result.errorMessage = dds::NarrowUtf8(text);
    EmitPhase(opts, std::string("{\"phase\":\"error\",\"at\":\"") + phase + "\",\"message\":\""
        + JsonEscape(result.errorMessage) + "\"}");
    if (opts.interactive)
        ShowTrayMessage(opts.hwnd, kTitle, text, MB_OK | MB_ICONERROR);
    return result;
}

// Ends the flow after the person cancelled: they know, so no error box.
static EnrollmentFlowResult& Cancelled(EnrollmentFlowResult& result, const EnrollmentFlowOptions& opts,
                                       const char* phase)
{
    FileLog::Writef("EnrollmentFlow: cancelled at %s\n", phase);
    result.success      = false;
    result.cancelled    = true;
    result.errorPhase   = phase;
    result.errorMessage = dds::NarrowUtf8(dds::UserText(dds::UserMsg::StepCancelled));
    // The console page for a new person only knows "error".
    if (opts.bareEnroll)
        EmitPhase(opts, std::string("{\"phase\":\"error\",\"at\":\"") + phase + "\",\"message\":\""
            + JsonEscape(result.errorMessage) + "\"}");
    else
        EmitPhase(opts, "{\"phase\":\"cancelled\"}");
    return result;
}

static void Wipe(std::wstring& s)
{
    if (!s.empty())
        SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    s.clear();
}

// ---------------------------------------------------------------------------
// Core enrollment implementation
// ---------------------------------------------------------------------------

static EnrollmentFlowResult RunEnrollmentFlowImpl(const EnrollmentFlowOptions& opts)
{
    EnrollmentFlowResult result = {};
    HWND hwnd = opts.hwnd;
    const bool bare = opts.bareEnroll;

    FileLog::Writef("EnrollmentFlow: begin (interactive=%d, preset=%d, bare=%d)\n",
                    opts.interactive ? 1 : 0,
                    opts.presetPassword.empty() ? 0 : 1,
                    bare ? 1 : 0);
    EmitPhase(opts, "{\"phase\":\"start\"}");

    // Load config
    CDdsConfiguration config;
    config.Load();
    std::string rpId = config.RpId();

    // ---- Identity ----
    // Self-service: the Windows account named by opts.userSid (label = SID,
    //   name = account name); the flow later wraps that account's password into
    //   the vault.
    // New-person (bare): a brand-new user with no account here — identity is
    //   caller-supplied (label / display name), and there is no password/vault.
    UserAccount  account;                 // self-service only
    std::wstring displayName;
    std::string  enrollLabel;             // enroll POST label + CTAP user.id
    std::vector<uint8_t> userId;

    if (bare)
    {
        if (opts.label.empty() || opts.displayNameOverride.empty())
            return Fail(result, opts, "args", L"Type a user name and a full name for the new person.");
        displayName = opts.displayNameOverride;
        enrollLabel = dds::NarrowUtf8(opts.label);
        if (enrollLabel.size() > 64) // it becomes the CTAP2 user.id, see below
            return Fail(result, opts, "args", L"The user name is too long. Use a shorter one.");
        FileLog::Writef("EnrollmentFlow: NEW-PERSON label='%s' name='%ls' rpId='%s'\n",
                        enrollLabel.c_str(), displayName.c_str(), rpId.c_str());
    }
    else
    {
        if (!ResolveUserAccount(opts.userSid, account))
            return Fail(result, opts, "account", dds::UserText(dds::UserMsg::RequestFailed));
        displayName = account.name;
        // CTAP2 limits user.id to 64 bytes; use the narrow (ASCII) SID form.
        enrollLabel = dds::NarrowUtf8(account.sid);
        FileLog::Writef("EnrollmentFlow: user='%ls' rpId='%s'\n",
                        displayName.c_str(), rpId.c_str());
    }
    userId.assign(enrollLabel.begin(), enrollLabel.end());

    // ---- Can it work at all? Asked before the password and the touches. ----
    CDdsNodeHttpClient httpClient;
    ConnectToNode(config, httpClient);
    {
        DdsNodeInfoResult info;
        const std::wstring problem =
            CheckNodeReady(httpClient, config, dds::UserMsg::EnrollNotReady, info);
        if (!problem.empty())
            return Fail(result, opts, "not_ready", problem);
    }
    CCredentialVault vault;
    if (!bare && !vault.Load())
        return Fail(result, opts, "vault_read", dds::UserText(dds::UserMsg::SignInDataUnreadable));

    // ---- Windows password (self-service only; bare has no existing account) ----
    std::wstring password;
    if (!bare)
    {
        if (!opts.presetPassword.empty())
        {
            // A wrong one would be stored and reported as success. A password
            // Windows cannot check now is accepted, as in the dialog.
            const DWORD err = CheckWindowsPassword(account, opts.presetPassword);
            FileLog::Writef("EnrollmentFlow: password check result=%lu\n", err);
            if (dds::PasswordCheckOutcome(err) == dds::PasswordCheck::Wrong)
                return Fail(result, opts, "password", dds::UserText(dds::UserMsg::PasswordWrong));
            password = opts.presetPassword;
        }
        else if (!opts.interactive)
        {
            return Fail(result, opts, "password", L"The Windows password is missing. Try again.");
        }
        else if (!PromptForWindowsPassword(hwnd, kTitle, account, password))
        {
            return Cancelled(result, opts, "password");
        }
    }

    // ---- MakeCredential (Touch 1) ----
    if (opts.interactive &&
        ShowTrayMessage(hwnd, kTitle,
            L"Choose OK, follow the Windows prompt, and touch your security key when it "
            L"blinks.\n\nThis is touch 1 of 2.",
            MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
    {
        Wipe(password);
        return Cancelled(result, opts, "make_credential");
    }
    EmitPhase(opts, "{\"phase\":\"touch1_prompt\"}");

    auto makeResult = CWebAuthnHelper::MakeCredential(
        hwnd, rpId, userId, displayName, true /*hmacSecret - must be enabled at create time*/);

    if (!makeResult.success)
    {
        Wipe(password);
        if (makeResult.outcome == dds::WebAuthnOutcome::Cancelled)
            return Cancelled(result, opts, "make_credential");
        return Fail(result, opts, "make_credential", dds::WidenUtf8(makeResult.errorMessage));
    }
    EmitPhase(opts, "{\"phase\":\"key_made\"}");

    // ---- Self-service only: touch-2 hmac-secret, encrypt the Windows password.
    //      New-person (bare) skips this — the account and its password are
    //      materialized by the first-logon claim, which creates its own vault
    //      entry keyed to the new account. ----
    VaultEntry entry = {};
    if (!bare)
    {
        std::vector<uint8_t> salt(32);
        if (BCryptGenRandom(NULL, salt.data(), (ULONG)salt.size(),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        {
            Wipe(password);
            return Fail(result, opts, "encrypt", dds::UserText(dds::UserMsg::RequestFailed));
        }

        if (opts.interactive &&
            ShowTrayMessage(hwnd, kTitle,
                L"Almost done. Choose OK and touch your security key once more.\n\n"
                L"This is touch 2 of 2.",
                MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
        {
            Wipe(password);
            return Cancelled(result, opts, "get_assertion");
        }
        EmitPhase(opts, "{\"phase\":\"touch2_prompt\"}");

        auto assertResult = CWebAuthnHelper::GetAssertionHmacSecret(
            hwnd, rpId, { HmacCredential{ makeResult.credentialId, salt } });

        if (!assertResult.success)
        {
            Wipe(password);
            if (assertResult.outcome == dds::WebAuthnOutcome::Cancelled)
                return Cancelled(result, opts, "get_assertion");
            return Fail(result, opts, "get_assertion", dds::WidenUtf8(assertResult.errorMessage));
        }
        EmitPhase(opts, "{\"phase\":\"hmac_done\"}");

        entry.userSid      = account.sid;
        entry.displayName  = displayName;
        entry.credentialId = makeResult.credentialId;
        entry.rpId         = rpId;
        entry.salt         = salt;
        entry.authMethod   = 1; // FIDO2

        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        entry.enrollmentTime = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;

        const bool sealed = CCredentialVault::EncryptPassword(
            assertResult.hmacSecretOutput.data(),
            assertResult.hmacSecretOutput.size(),
            password.c_str(), entry);
        Wipe(password);
        SecureZeroMemory(assertResult.hmacSecretOutput.data(), assertResult.hmacSecretOutput.size());
        if (!sealed)
            return Fail(result, opts, "encrypt", dds::UserText(dds::UserMsg::RequestFailed));
    }

    // ---- Save the vault entry, then POST /v1/enroll/user (both modes) ----
    std::string enrollJson = "{";
    enrollJson += "\"label\":\"" + JsonEscape(enrollLabel) + "\",";
    enrollJson += "\"credential_id\":\"" + dds::Base64UrlEncode(
        makeResult.credentialId.data(), makeResult.credentialId.size()) + "\",";
    enrollJson += "\"attestation_object_b64\":\"" + dds::Base64UrlEncode(
        makeResult.attestationObject.data(), makeResult.attestationObject.size()) + "\",";
    enrollJson += "\"client_data_hash_b64\":\"" + dds::Base64UrlEncode(
        makeResult.clientDataHash.data(), makeResult.clientDataHash.size()) + "\",";
    enrollJson += "\"rp_id\":\"" + rpId + "\",";
    enrollJson += "\"display_name\":\"" + JsonEscape(dds::NarrowUtf8(displayName)) + "\",";
    enrollJson += "\"authenticator_type\":\"cross-platform\"";
    enrollJson += "}";

    DdsEnrollResult enrollResult = {};
    const dds::EnrollSave saved = dds::StoreAndRegister(
        [&] {
            if (bare)
                return true;
            // Read the file again: another DDS program may have saved a key
            // while this person was typing.
            if (!vault.Load() || !vault.EnrollUser(entry))
                return false;
            EmitPhase(opts, "{\"phase\":\"vault_written\"}");
            FileLog::Write("EnrollmentFlow: vault saved OK\n");
            return true;
        },
        [&] {
            enrollResult = httpClient.PostEnrollUser(enrollJson);
            return enrollResult.success;
        },
        [&] {
            return bare || (vault.Load() && vault.RemoveCredential(account.sid, entry.credentialId));
        });

    switch (saved)
    {
    case dds::EnrollSave::Registered:
        break;
    case dds::EnrollSave::NotStored:
        return Fail(result, opts, "vault_save", dds::UserText(dds::UserMsg::EnrollVaultWriteFailed));
    case dds::EnrollSave::NotRegistered:
        // The console adds its own "your key was not registered".
        return Fail(result, opts, "post_enroll",
                    opts.interactive ? dds::EnrollNotSavedText(dds::WidenUtf8(enrollResult.errorMessage))
                                     : dds::WidenUtf8(enrollResult.errorMessage));
    case dds::EnrollSave::LeftOnThisPcOnly:
        FileLog::Write("EnrollmentFlow: the node refused the key and its vault entry could not be removed\n");
        result.success      = true;
        result.errorPhase   = "post_enroll";
        result.errorMessage = enrollResult.errorMessage;
        EmitPhase(opts, "{\"phase\":\"enroll_failed_local_only\",\"message\":\""
            + JsonEscape(enrollResult.errorMessage) + "\"}");
        if (opts.interactive)
            ShowTrayMessage(hwnd, kTitle,
                L"Your key was not registered, so it cannot sign you in. Try again.\n\n"
                + dds::WidenUtf8(enrollResult.errorMessage), MB_OK | MB_ICONERROR);
        return result;
    }

    result.success      = true;
    result.serverPosted = true;
    result.urn = enrollResult.urn;
    result.jti = enrollResult.jti;

    FileLog::Writef("EnrollmentFlow: dds-node enroll OK urn='%s' jti='%s'\n",
                    enrollResult.urn.c_str(), enrollResult.jti.c_str());

    EmitPhase(opts, "{\"phase\":\"enroll_posted\",\"urn\":\""
        + JsonEscape(enrollResult.urn) + "\",\"jti\":\""
        + JsonEscape(enrollResult.jti) + "\"}");

    if (opts.interactive)
        ShowTrayMessage(hwnd, kTitle, dds::EnrollDoneText(displayName), MB_OK | MB_ICONINFORMATION);

    return result;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

bool RunEnrollmentFlow(HWND hwnd, const std::wstring& userSid)
{
    EnrollmentFlowOptions opts;
    opts.hwnd        = hwnd;
    opts.interactive = true;
    opts.userSid     = userSid;
    const EnrollmentFlowResult r = RunEnrollmentFlowImpl(opts);
    return r.success && r.serverPosted;
}

EnrollmentFlowResult RunEnrollmentFlowEx(const EnrollmentFlowOptions& opts)
{
    return RunEnrollmentFlowImpl(opts);
}
