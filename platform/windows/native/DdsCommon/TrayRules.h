// TrayRules.h
// Decisions of the tray agent and the enrol tool that do not need Windows.

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include "JsonLite.h"
#include "UserListRules.h"
#include "UserMessages.h"

namespace dds {

// ---------------------------------------------------------------------------
// Can this step work at all? Asked before any password prompt or touch.
// ---------------------------------------------------------------------------

enum class TrayStep { Proceed, NeedElevation, NodeDown };

// The error arguments are the Win32 results of opening vault.dat and the
// node's pipe (0 = opened). The data folder and the node only admit SYSTEM and
// elevated administrators, so without elevation every step fails at its end,
// after the person already typed a password and touched the key.
inline TrayStep TrayPreflight(bool elevated, uint32_t vaultOpenError,
                              uint32_t pipeOpenError, bool needsNode = true)
{
    if (!elevated && (vaultOpenError != 0 || (needsNode && pipeOpenError != 0)))
        return TrayStep::NeedElevation;
    if (needsNode && (pipeOpenError == 2u || pipeOpenError == 3u)) // not found: nobody listens
        return TrayStep::NodeDown;
    return TrayStep::Proceed;
}

// ---------------------------------------------------------------------------
// Handing a step over to the elevated copy of the tray
// ---------------------------------------------------------------------------

enum class TrayAction { None, Enroll, Refresh, Approve, Setup, Status };

inline const wchar_t* TrayActionName(TrayAction a)
{
    switch (a)
    {
    case TrayAction::Enroll:  return L"enroll";
    case TrayAction::Refresh: return L"refresh";
    case TrayAction::Approve: return L"approve";
    case TrayAction::Setup:   return L"setup";
    case TrayAction::Status:  return L"status";
    case TrayAction::None:    break;
    }
    return L"";
}

struct TrayArgs
{
    TrayAction   action = TrayAction::None;
    std::wstring userSid; // the signed-in person the step is for
    bool         minimized = false; // started by Windows at sign-in, not by a person
    bool         refused   = false; // the command line is not one this program was given
};

// The SID travels because the Windows prompt may be answered with another
// person's administrator account: without it that administrator's account
// would be enrolled instead.
inline std::wstring BuildTrayArgs(const TrayArgs& args)
{
    std::wstring out;
    if (args.action != TrayAction::None)
        out = std::wstring(L"--action=") + TrayActionName(args.action);
    if (IsSidText(args.userSid))
        out += (out.empty() ? L"--user-sid=" : L" --user-sid=") + args.userSid;
    return out;
}

// `args` is the command line without the program name. An unknown or repeated
// word, an unknown action and a malformed SID refuse the whole line, so that an
// elevated copy never does something else than the person agreed to.
inline TrayArgs ParseTrayArgs(const std::vector<std::wstring>& args)
{
    static const std::wstring kAction = L"--action=";
    static const std::wstring kSid    = L"--user-sid=";
    TrayArgs refused;
    refused.refused = true;
    TrayArgs out;
    for (const auto& a : args)
    {
        if (a == L"--minimized" && !out.minimized)
        {
            out.minimized = true;
        }
        else if (a.compare(0, kAction.size(), kAction) == 0 && out.action == TrayAction::None)
        {
            const std::wstring v = a.substr(kAction.size());
            for (TrayAction c : { TrayAction::Enroll, TrayAction::Refresh, TrayAction::Approve,
                                  TrayAction::Setup, TrayAction::Status })
                if (v == TrayActionName(c))
                    out.action = c;
            if (out.action == TrayAction::None)
                return refused;
        }
        else if (a.compare(0, kSid.size(), kSid) == 0 && out.userSid.empty())
        {
            out.userSid = a.substr(kSid.size());
            if (!IsSidText(out.userSid))
                return refused;
        }
        else
        {
            return refused;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// "Your Windows password changed" prompt
// ---------------------------------------------------------------------------

enum class VaultKnowledge { Has, None, Unreadable };

// `published` is false when the bridge has not written its list yet.
inline VaultKnowledge KnowledgeFromList(bool published, const std::vector<std::wstring>& sids,
                                        const std::wstring& sid)
{
    if (!published || sid.empty())
        return VaultKnowledge::Unreadable;
    for (const auto& s : sids)
        if (s == sid)
            return VaultKnowledge::Has;
    return VaultKnowledge::None;
}

// REG_MULTI_SZ: every string ends with a NUL, and one more NUL ends the list.
// Sorted and without duplicates, so an unchanged list is not written again.
inline std::wstring JoinMultiSz(std::vector<std::wstring> items)
{
    std::sort(items.begin(), items.end());
    items.erase(std::unique(items.begin(), items.end()), items.end());
    std::wstring out;
    for (const auto& s : items)
        if (!s.empty())
            out.append(s).push_back(L'\0');
    out.push_back(L'\0');
    return out;
}

inline std::vector<std::wstring> SplitMultiSz(const std::wstring& data)
{
    std::vector<std::wstring> out;
    size_t start = 0;
    while (start < data.size())
    {
        size_t end = data.find(L'\0', start);
        if (end == std::wstring::npos)
            end = data.size();
        if (end == start)
            break;
        out.push_back(data.substr(start, end - start));
        start = end + 1;
    }
    return out;
}

struct PasswordChange
{
    bool prompt;         // tell the person now
    bool storeBaseline;  // remember `current` so this change is not handled again
};

// `stored` and `current` are the times the password was last set, in seconds;
// 0 means unknown. `toleranceSec` absorbs the rounding of the account API.
// When it is not known whether this person has a stored password, the change is
// never recorded as handled: that is how the prompt used to be lost for good.
inline PasswordChange PasswordChangeDecision(int64_t stored, int64_t current,
                                             int64_t toleranceSec, VaultKnowledge vault)
{
    if (current <= 0)
        return { false, false };
    if (stored <= 0)
        return { false, vault != VaultKnowledge::Unreadable };
    if (current - stored <= toleranceSec)
        return { false, false };
    switch (vault)
    {
    case VaultKnowledge::Has:  return { true, false };
    case VaultKnowledge::None: return { false, true };
    case VaultKnowledge::Unreadable: break;
    }
    return { true, false };
}

// Whether the person was already asked about this change since the tray
// started. The check runs every minute; asking again is left to the next
// unlock, or not done at all when it is not known that they have a key.
inline bool AlreadyAsked(int64_t askedFor, int64_t current, int64_t toleranceSec,
                         bool fromPoll, VaultKnowledge vault)
{
    if (askedFor <= 0 || current - askedFor > toleranceSec)
        return false;
    return fromPoll || vault == VaultKnowledge::Unreadable;
}

// ---------------------------------------------------------------------------
// Checking a typed Windows password before it is stored
// ---------------------------------------------------------------------------

enum class PasswordCheck { Ok, Wrong, CannotVerify };

constexpr int kMaxPasswordTries = 3;

// `win32Error` is 0 when LogonUserW accepted the password.
inline PasswordCheck PasswordCheckOutcome(uint32_t win32Error)
{
    switch (win32Error)
    {
    case 0u:
        return PasswordCheck::Ok;
    case 1326u: // ERROR_LOGON_FAILURE
        return PasswordCheck::Wrong;
    // Windows checks the password first and these rules after it, so the
    // password itself was right.
    case 1328u: // ERROR_INVALID_LOGON_HOURS
    case 1329u: // ERROR_INVALID_WORKSTATION
    case 1330u: // ERROR_PASSWORD_EXPIRED
    case 1385u: // ERROR_LOGON_TYPE_NOT_GRANTED
    case 1907u: // ERROR_PASSWORD_MUST_CHANGE
        return PasswordCheck::Ok;
    default:
        return PasswordCheck::CannotVerify;
    }
}

// ---------------------------------------------------------------------------
// Refresh with several keys
// ---------------------------------------------------------------------------

struct RefreshTargets
{
    bool   found  = false; // the key that was used is one of the person's keys
    size_t index  = 0;     // its position in the list
    size_t others = 0;     // keys that still hold the old password
};

inline RefreshTargets SelectRefreshTargets(
    const std::vector<std::vector<uint8_t>>& credentialIds,
    const std::vector<uint8_t>& usedCredentialId)
{
    RefreshTargets t;
    for (size_t i = 0; i < credentialIds.size(); ++i)
    {
        if (!t.found && !usedCredentialId.empty() && credentialIds[i] == usedCredentialId)
        {
            t.found = true;
            t.index = i;
        }
        else
        {
            ++t.others;
        }
    }
    return t;
}

inline std::wstring RefreshDoneText(size_t otherKeys)
{
    std::wstring s = L"Your new Windows password is saved for this key. "
                     L"Your next DDS sign-in will use it.";
    if (otherKeys == 1)
        s += L"\n\nYou have 1 other key on this PC. Run Refresh again with it.";
    else if (otherKeys > 1)
        s += L"\n\nYou have " + std::to_wstring(otherKeys) +
             L" other keys on this PC. Run Refresh again with each one.";
    return s;
}

// ---------------------------------------------------------------------------
// Administrator steps
// ---------------------------------------------------------------------------

enum class AdminState { NoAdminYet, NoAdminSetupClosed, AdminOnThisPc, AdminElsewhere };

// `trustedRoots` is the number of administrators the node knows, -1 when it
// did not say.
inline AdminState DetermineAdminState(bool adminKeyKnownHere, bool setupAvailable, int trustedRoots)
{
    if (setupAvailable)
        return AdminState::NoAdminYet; // a key remembered from an earlier domain does not help
    if (trustedRoots == 0)
        return AdminState::NoAdminSetupClosed;
    return adminKeyKnownHere ? AdminState::AdminOnThisPc : AdminState::AdminElsewhere;
}

// Why the step cannot run, or nullptr when it can. Neither text may send the
// person to the other step when that one is closed as well.
inline const wchar_t* ApproveBlockedText(AdminState s)
{
    switch (s)
    {
    case AdminState::AdminOnThisPc:  return nullptr;
    case AdminState::NoAdminYet:     return UserText(UserMsg::NoAdminYet);
    case AdminState::NoAdminSetupClosed: return UserText(UserMsg::AdminSetupNotOpen);
    case AdminState::AdminElsewhere: break;
    }
    return UserText(UserMsg::NoAdminKeyHere);
}

inline const wchar_t* AdminSetupBlockedText(AdminState s)
{
    switch (s)
    {
    case AdminState::NoAdminYet:         return nullptr;
    case AdminState::NoAdminSetupClosed: return UserText(UserMsg::AdminSetupNotOpen);
    case AdminState::AdminOnThisPc:
    case AdminState::AdminElsewhere:     break;
    }
    return UserText(UserMsg::AdminAlreadyExists);
}

// One line of the approval list: name and state first, the long identity last.
inline std::wstring ApprovalListItem(const std::wstring& name, const std::wstring& urn,
                                     bool approved)
{
    return (name.empty() ? std::wstring(L"(no name)") : name) +
           (approved ? L"  -  Approved" : L"  -  Waiting for approval") + L"   (" + urn + L")";
}

// What an administrator signs with a touch: POST /v1/admin/vouch and
// /v1/admin/revoke-vouch. The key, challenge and signature are base64url.
struct AdminGrantRequest
{
    std::string subjectUrn;
    std::string purpose; // empty, only when revoking: whatever this administrator granted
    std::string credentialId;
    std::string challengeId;
    std::string authenticatorData;
    std::string clientDataHash;
    std::string signature;
};

inline std::string AdminGrantJson(const AdminGrantRequest& r)
{
    const auto field = [](const char* name, const std::string& value) {
        return std::string("\"") + name + "\":\"" + EscapeJson(value) + "\",";
    };
    return "{" + field("subject_urn", r.subjectUrn) + field("credential_id", r.credentialId) +
           field("challenge_id", r.challengeId) + field("authenticator_data", r.authenticatorData) +
           field("client_data_hash", r.clientDataHash) + field("signature", r.signature) +
           "\"purpose\":" + (r.purpose.empty() ? "null" : "\"" + EscapeJson(r.purpose) + "\"") + "}";
}

// The body of POST /v1/admin/renew: the touch and nothing else. The node
// refuses a field it does not know, so this is not AdminGrantJson.
inline std::string AdminRenewJson(const AdminGrantRequest& r)
{
    const auto field = [](const char* name, const std::string& value) {
        return std::string("\"") + name + "\":\"" + EscapeJson(value) + "\"";
    };
    return "{" + field("credential_id", r.credentialId) + "," + field("challenge_id", r.challengeId) + "," +
           field("authenticator_data", r.authenticatorData) + "," +
           field("client_data_hash", r.clientDataHash) + "," + field("signature", r.signature) + "}";
}

// Under the approval list, or empty. `leftOut` people have an ID with
// characters that no DDS ID has; see HasUnsafeIdCharacter.
inline std::wstring ApprovalLeftOutText(size_t leftOut)
{
    if (leftOut == 0)
        return L"";
    return std::to_wstring(leftOut) + (leftOut == 1 ? L" entry is" : L" entries are") +
           L" not shown, because the ID contains characters that no DDS ID has.";
}

inline std::wstring ApproveDoneText(const std::wstring& name)
{
    return name + L" is approved. This PC knows it now. Other PCs know it as soon as the "
                  L"approval reaches them, normally within a minute.";
}

// ---------------------------------------------------------------------------
// Enrolment results
// ---------------------------------------------------------------------------

inline std::wstring EnrollDoneText(const std::wstring& name)
{
    return L"The security key of " + name + L" is registered.\n\n"
           L"Next step: ask your DDS administrator to approve it. After that, choose your "
           L"name on the Windows sign-in screen and touch the key.";
}

// Why the node will not take this step, or empty when it will. `info` is the
// answer to a request anybody may send; `gated` one that needs the same
// permission as the step itself.
inline std::wstring NodeProblem(bool infoOk, NodeLink infoLink, UserMsg notReady,
                                uint32_t gatedStatus, const std::string& gatedMessage)
{
    if (!infoOk)
        return UserText(infoLink == NodeLink::AccessDenied ? UserMsg::NodePermissionDenied : notReady);
    if (gatedStatus == 401 || gatedStatus == 403)
        return gatedMessage.empty() ? std::wstring(UserText(UserMsg::NodePermissionDenied))
                                    : WidenUtf8(gatedMessage);
    return std::wstring();
}

enum class EnrollSave
{
    Registered,       // stored here and known to the node
    NotStored,        // could not be stored here; the node was not asked
    NotRegistered,    // the node did not take it; nothing is left here
    LeftOnThisPcOnly, // the node did not take it, and it could not be removed here
};

// Stores the new key here, then tells the node, and takes the first step back
// when the second fails: a stored key the node never heard of cannot sign
// anybody in, and Refresh used to ask for it instead of the working one.
template <class Store, class Register, class Remove>
EnrollSave StoreAndRegister(Store store, Register reg, Remove remove)
{
    if (!store())
        return EnrollSave::NotStored;
    if (reg())
        return EnrollSave::Registered;
    return remove() ? EnrollSave::NotRegistered : EnrollSave::LeftOnThisPcOnly;
}

// `reason` is the node's own sentence, or empty when there was no answer.
inline std::wstring EnrollNotSavedText(const std::wstring& reason)
{
    std::wstring s = UserText(UserMsg::EnrollNotSaved);
    return reason.empty() ? s : s + L"\n\n" + reason;
}

// ---------------------------------------------------------------------------
// Status window
// ---------------------------------------------------------------------------

struct TrayStatus
{
    std::wstring   version;
    std::wstring   serviceProblem;                       // empty: the service runs
    bool           provisioned = false;                  // this PC belongs to a domain
    VaultKnowledge myKey       = VaultKnowledge::Unreadable;
    bool           peopleKnown = false;                  // only administrators may ask
    size_t         people      = 0;
};

inline std::wstring StatusText(const TrayStatus& s)
{
    std::wstring t = L"DDS version " + s.version + L"\n\n";
    t += L"DDS service: " + (s.serviceProblem.empty() ? std::wstring(L"running") : s.serviceProblem);
    t += std::wstring(L"\nThis PC: ") +
         (s.provisioned ? L"set up for DDS" : L"not part of a DDS domain yet");
    t += L"\nYour security key: ";
    switch (s.myKey)
    {
    case VaultKnowledge::Has:        t += L"registered on this PC"; break;
    case VaultKnowledge::None:       t += L"not registered on this PC"; break;
    case VaultKnowledge::Unreadable: t += L"not known"; break;
    }
    if (s.peopleKnown)
        t += L"\nRegistered people: " + std::to_wstring(s.people);
    return t;
}

} // namespace dds
