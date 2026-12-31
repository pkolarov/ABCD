// UserMessages.h
// Every sentence the Windows logon tile, the bridge, the tray agent and the
// enrol tool can show, in one table, plus the pure functions that pick one
// from an error code. No windows.h, so Tests/ checks the texts on any OS.
//
// Rules for a text here: say what happened, then what to do. At most 200
// characters, ASCII only (the sources are compiled without /utf-8), and no
// error names or numbers -- those belong in the log.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include "IpcErrorCodes.h"
#include "TextUtil.h"

namespace dds {

enum class UserMsg : uint32_t
{
    // --- logon tile: services ---
    BridgeNotRunning,
    BridgeStopped,
    NodeNotRunning,
    NodeNotResponding,
    SignInFailed,
    DeviceNotSetUp,
    SignInDataUnreadable,
    SignInDataNotSaved,
    HostStateUnknown,

    // --- logon tile: the node said no ---
    NotApproved,
    KeyNotRecognised,
    NoAccountPolicy,
    AccountPolicyConflict,
    TooManyAttempts,
    ChallengeExpired,
    KeyPinNeeded,

    // --- logon tile: account and stored password ---
    NoKeyForUser,
    KeyCannotProtectPassword,
    PasswordNotOpened,
    AccountWriteFailed,
    AccountLookupFailed,
    StalePassword,
    PasswordChangeRequired,
    PreEnrollmentRequired,
    UnsupportedHost,
    AccountNotFound,

    // --- security key ---
    TouchNow,
    TouchTimeout,
    Cancelled,
    KeyNeedsPinAfterRestart,
    FingerprintNotRecognised,
    KeyLocked,
    NoKeyFound,
    KeyRemoved,
    KeyNotRegistered,
    NoInsertedKeyRegistered,
    KeyUnusable,
    KeyFull,
    KeyAlreadyRegistered,
    SignInOncePerRestart,
    WindowsKeyServiceBusy,

    // --- placeholder tile (second line) ---
    PlaceholderInsertKey,
    PlaceholderNobodyEnrolled,
    PlaceholderBridgeDown,

    // --- tray and enrol tool ---
    NeedsAdministrator,
    ElevationDeclined,
    StepAlreadyOpen,
    AlreadyRunning,
    UnknownCommandLine,
    StepCancelled,
    ServiceNotRunning,
    ServiceNotResponding,
    NodePermissionDenied,
    EnrollNotReady,
    EnrollNotSaved,
    EnrollVaultWriteFailed,
    NotDomainAdmin,
    NoAdminKeyHere,
    NoAdminKeyForTool,
    NoAdminYet,
    AdminAlreadyExists,
    AdminSetupNotOpen,
    AdminKeyNotRemembered,
    AlreadyEnrolled,
    PasswordWrong,
    PasswordWrongTooOften,
    PasswordNotChecked,
    PasswordChanged,
    NoKeyForRefresh,
    RequestFailed,

    Count_
};

struct UserMsgText
{
    UserMsg        id;
    const wchar_t* text;
};

inline const UserMsgText* UserMsgTable(size_t& count)
{
    static const UserMsgText kTable[] = {
        { UserMsg::BridgeNotRunning,
          L"The DDS sign-in service on this PC is not running. Sign in with your Windows password." },
        { UserMsg::BridgeStopped,
          L"DDS sign-in stopped unexpectedly. Try again, or sign in with your Windows password." },
        { UserMsg::NodeNotRunning,
          L"The DDS service on this PC is not running. Sign in with your Windows password." },
        { UserMsg::NodeNotResponding,
          L"The DDS service on this PC is not responding. Sign in with your Windows password, or restart the PC and try again." },
        { UserMsg::SignInFailed,
          L"DDS could not finish the sign-in. Try again, or sign in with your Windows password." },
        { UserMsg::DeviceNotSetUp,
          L"This PC has not finished DDS setup. Ask your administrator to run DDS setup again." },
        { UserMsg::SignInDataUnreadable,
          L"DDS could not read its stored sign-in data. Try again in a moment." },
        { UserMsg::SignInDataNotSaved,
          L"DDS could not save your sign-in data on this PC. Try again. If it happens again, ask your administrator to check the DDS log." },
        { UserMsg::HostStateUnknown,
          L"DDS is still checking this PC. Wait a few seconds and try again, or use your Windows password." },

        { UserMsg::NotApproved,
          L"Your security key is not approved for sign-in, or its approval was removed. Ask your DDS administrator to approve you, wait a minute, then try again." },
        { UserMsg::KeyNotRecognised,
          L"DDS did not recognise this security key. Use the key you registered, or ask your administrator to register this one." },
        { UserMsg::NoAccountPolicy,
          L"You are approved, but no Windows account is set up for you on this PC. Ask your administrator to check the account policy for this computer." },
        { UserMsg::AccountPolicyConflict,
          L"More than one Windows account is set up for you on this PC. Ask your administrator to correct the account policy for this computer." },
        { UserMsg::TooManyAttempts,
          L"Too many attempts. Wait a few seconds and try again." },
        { UserMsg::ChallengeExpired,
          L"The sign-in took too long. Try again and touch your key as soon as it blinks." },
        { UserMsg::KeyPinNeeded,
          L"DDS needs the PIN or fingerprint of your security key for this. Try again and confirm with your PIN or fingerprint." },

        { UserMsg::NoKeyForUser,
          L"No security key is registered for you on this PC. Use Enroll FIDO2 Key in the DDS tray menu." },
        { UserMsg::KeyCannotProtectPassword,
          L"This key cannot protect a Windows password (it has no hmac-secret support). Use a different key." },
        { UserMsg::PasswordNotOpened,
          L"The saved password could not be opened with this key. Sign in with your Windows password, then enrol the key again." },
        { UserMsg::AccountWriteFailed,
          L"DDS could not create or update your Windows account on this PC. Ask your administrator to check the DDS log." },
        { UserMsg::AccountLookupFailed,
          L"DDS could not look up your account right now. Check the network, or sign in with your Windows password." },
        { UserMsg::StalePassword,
          L"Your DDS stored password may be out of date. Sign in normally with your Windows password, then refresh DDS from the system tray." },
        { UserMsg::PasswordChangeRequired,
          L"AD requires you to set a new password. Sign in normally to change it, then refresh DDS." },
        { UserMsg::PreEnrollmentRequired,
          L"DDS sign-in is available only after enrollment on this AD-joined machine." },
        { UserMsg::UnsupportedHost,
          L"DDS sign-in is not yet supported on Entra-joined machines." },
        { UserMsg::AccountNotFound,
          L"This DDS account no longer exists in your directory. Contact your administrator." },

        { UserMsg::TouchNow,
          L"Touch your security key now. It is blinking." },
        { UserMsg::TouchTimeout,
          L"Your security key was not touched in time. Try again and touch the key when it blinks." },
        { UserMsg::Cancelled,
          L"Cancelled. Try again or use a different sign-in." },
        { UserMsg::KeyNeedsPinAfterRestart,
          L"This key needs its PIN, which is not possible right after a restart. Sign in once with your Windows password; the key works after that." },
        { UserMsg::FingerprintNotRecognised,
          L"Fingerprint not recognised. Try again." },
        { UserMsg::KeyLocked,
          L"This key is locked after too many wrong tries. Use another key or ask your administrator." },
        { UserMsg::NoKeyFound,
          L"No security key found. Plug it in and try again." },
        { UserMsg::KeyRemoved,
          L"The key was removed too early. Plug it back in and try again." },
        { UserMsg::KeyNotRegistered,
          L"This key is not registered for you. Use your registered key." },
        { UserMsg::NoInsertedKeyRegistered,
          L"None of the plugged-in keys is registered for you. Insert your registered key and try again." },
        { UserMsg::KeyUnusable,
          L"The security key could not be used. Unplug it, plug it back in and try again." },
        { UserMsg::KeyFull,
          L"This key has no room for another sign-in. Remove an old one with the key maker's app, or use a different key." },
        { UserMsg::KeyAlreadyRegistered,
          L"This key is already registered. Use a different key." },
        { UserMsg::SignInOncePerRestart,
          L"Security-key sign-in isn't ready yet after a restart. Sign in once with your Windows password; your security key works right after." },
        { UserMsg::WindowsKeyServiceBusy,
          L"The Windows security-key service is not ready. Try again in a moment, or sign in with your Windows password." },

        { UserMsg::PlaceholderInsertKey,
          L"Plug in your security key." },
        { UserMsg::PlaceholderNobodyEnrolled,
          L"No one has registered a security key on this PC yet. Use your Windows password." },
        { UserMsg::PlaceholderBridgeDown,
          L"DDS service is not running. Use your Windows password." },

        { UserMsg::NeedsAdministrator,
          L"DDS needs administrator rights for this step. Choose Yes in the Windows prompt to continue." },
        { UserMsg::ElevationDeclined,
          L"Nothing was changed. This step needs administrator rights. Try again and choose Yes, or ask your administrator." },
        { UserMsg::StepAlreadyOpen,
          L"Another DDS window is still open. Finish or close it first, then try again." },
        { UserMsg::AlreadyRunning,
          L"DDS is already running. Right-click the DDS icon next to the clock to choose a step." },
        { UserMsg::UnknownCommandLine,
          L"DDS was started in a way it does not know, so nothing was done. Open DDS from the Start menu and choose the step there." },
        { UserMsg::StepCancelled,
          L"Cancelled. Nothing was changed. Try again when you are ready." },
        { UserMsg::ServiceNotRunning,
          L"The DDS service on this PC is not running. Restart the PC and try again, or ask your administrator." },
        { UserMsg::ServiceNotResponding,
          L"The DDS service on this PC is not responding. Try again in a minute, or restart the PC." },
        { UserMsg::NodePermissionDenied,
          L"DDS is running, but this window does not have permission to use it. Open it as administrator." },
        { UserMsg::EnrollNotReady,
          L"DDS is not ready on this PC, so your key cannot be registered yet. Nothing was changed. Try again in a minute." },
        { UserMsg::EnrollNotSaved,
          L"Your key was not registered. Nothing was saved. Try again." },
        { UserMsg::EnrollVaultWriteFailed,
          L"DDS could not save the sign-in data for your key, so the key was not registered. Try again in a moment." },
        { UserMsg::NotDomainAdmin,
          L"Your key is not allowed to approve people. Use an administrator key." },
        { UserMsg::NoAdminKeyHere,
          L"This PC does not have an admin key set up. Approve people on the PC where the administrator was created." },
        { UserMsg::NoAdminKeyForTool,
          L"This PC does not have an admin key set up. Do this step on the PC where the administrator was created." },
        { UserMsg::NoAdminYet,
          L"This domain has no administrator yet. Choose Admin Setup in the DDS tray menu first." },
        { UserMsg::AdminAlreadyExists,
          L"This domain already has an administrator. To let another PC approve people, open DDS Console on that PC, choose Manage people & admins and click Make THIS PC able to approve." },
        { UserMsg::AdminSetupNotOpen,
          L"This domain has no administrator yet, and this PC may not create one now. On the PC where the domain was created, choose Admin Setup in the DDS tray menu." },
        { UserMsg::AdminKeyNotRemembered,
          L"The administrator was created, but this PC could not remember the key, so people cannot be approved here yet. Open the DDS log; it says how to correct this." },
        { UserMsg::AlreadyEnrolled,
          L"This key is already registered. You do not need to register it again." },
        { UserMsg::PasswordWrong,
          L"That is not your current Windows password. Your PIN will not work here. Try again." },
        { UserMsg::PasswordWrongTooOften,
          L"The password was wrong 3 times. Nothing was changed. Check your Windows password, then try again." },
        { UserMsg::PasswordNotChecked,
          L"Could not check the password right now. If you mistyped it, your key will not sign you in; run Refresh Stored Password to correct it." },
        { UserMsg::PasswordChanged,
          L"Your Windows password changed. If you sign in with a DDS security key, update DDS now." },
        { UserMsg::NoKeyForRefresh,
          L"No security key is registered for you on this PC, so there is no stored password to update. Use Enroll FIDO2 Key first." },
        { UserMsg::RequestFailed,
          L"DDS could not do this. Try again. If it happens again, ask your administrator to check the DDS log." },
    };
    count = sizeof(kTable) / sizeof(kTable[0]);
    return kTable;
}

inline const wchar_t* UserText(UserMsg id)
{
    size_t n = 0;
    const UserMsgText* t = UserMsgTable(n);
    for (size_t i = 0; i < n; ++i)
        if (t[i].id == id)
            return t[i].text;
    return L"DDS could not finish the sign-in. Try again, or sign in with your Windows password.";
}

// ---------------------------------------------------------------------------
// Logon tile: fixed text per IPC error code (AD-10)
// ---------------------------------------------------------------------------
//
// The credential provider, not the bridge, owns the visible string for these
// codes (docs/windows-ad-coexistence-spec.md 4.4), so the person sees the same
// sentence whatever build the bridge is. Codes that are not listed keep the
// text the bridge sent.

enum class TileIcon { Warning, Error };

struct TileText
{
    uint32_t code;
    UserMsg  msg;
    TileIcon icon;
};

inline const TileText* TileTextTable(size_t& count)
{
    static const TileText kTable[] = {
        { IPC_ERROR::STALE_VAULT_PASSWORD,        UserMsg::StalePassword,          TileIcon::Warning },
        { IPC_ERROR::AD_PASSWORD_CHANGE_REQUIRED, UserMsg::PasswordChangeRequired, TileIcon::Warning },
        { IPC_ERROR::AD_PASSWORD_EXPIRED,         UserMsg::PasswordChangeRequired, TileIcon::Warning },
        { IPC_ERROR::PRE_ENROLLMENT_REQUIRED,     UserMsg::PreEnrollmentRequired,  TileIcon::Warning },
        { IPC_ERROR::UNSUPPORTED_HOST,            UserMsg::UnsupportedHost,        TileIcon::Error },
        { IPC_ERROR::ACCOUNT_NOT_FOUND,           UserMsg::AccountNotFound,        TileIcon::Error },
        { IPC_ERROR::HOST_STATE_UNKNOWN,          UserMsg::HostStateUnknown,       TileIcon::Warning },
    };
    count = sizeof(kTable) / sizeof(kTable[0]);
    return kTable;
}

inline const TileText* FindTileText(uint32_t code)
{
    size_t n = 0;
    const TileText* t = TileTextTable(n);
    for (size_t i = 0; i < n; ++i)
        if (t[i].code == code)
            return &t[i];
    return nullptr;
}

// ---------------------------------------------------------------------------
// dds-node replies
// ---------------------------------------------------------------------------

enum class NodeCall { Challenge, Assert, Claim, Enroll, Vouch, RevokeVouch, AdminSetup, Query };

// How far the request got. AccessDenied means the node's pipe exists but this
// process may not open it, which must not be reported as "not running".
enum class NodeLink { Answered, NotRunning, AccessDenied, NoAnswer };

struct NodeFailure
{
    NodeCall    call   = NodeCall::Query;
    NodeLink    link   = NodeLink::Answered;
    uint32_t    status = 0;   // HTTP status when link == Answered
    std::string code;         // "error" field, for the log and for mapping
    std::string message;      // "message" field (nodes after v1.8.4)
};

// True when a sentence from the node can be put on screen as it is. A bare
// code, an over-long text or one with control characters is mapped here
// instead.
inline bool IsDisplayableSentence(const std::string& s)
{
    if (s.size() < 8 || s.size() > 400)
        return false;
    bool hasSpace = false;
    for (char c : s)
    {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7F)
            return false;
        if (c == ' ')
            hasSpace = true;
    }
    return hasSpace;
}

inline UserMsg ClassifyNodeFailure(const NodeFailure& f)
{
    const bool logon = f.call == NodeCall::Challenge || f.call == NodeCall::Assert ||
                       f.call == NodeCall::Claim;

    if (f.link == NodeLink::AccessDenied)
        return UserMsg::NodePermissionDenied;
    if (f.link == NodeLink::NotRunning)
        return logon ? UserMsg::NodeNotRunning : UserMsg::ServiceNotRunning;
    if (f.link == NodeLink::NoAnswer)
        return logon ? UserMsg::NodeNotResponding : UserMsg::ServiceNotResponding;

    // Codes that mean the same thing on every route.
    if (f.code == "not_approved")            return UserMsg::NotApproved;
    if (f.code == "challenge_expired")       return UserMsg::ChallengeExpired;
    if (f.code == "pin_required")            return UserMsg::KeyPinNeeded;
    if (f.code == "no_account_policy")       return UserMsg::NoAccountPolicy;
    if (f.code == "account_policy_conflict") return UserMsg::AccountPolicyConflict;
    if (f.code == "already_enrolled")        return UserMsg::AlreadyEnrolled;
    if (f.code == "admin_exists")            return UserMsg::AdminAlreadyExists;
    if (f.code == "not_authorized")          return UserMsg::NodePermissionDenied;
    if (f.code == "not_a_domain_admin" || f.code == "approval_right_missing")
        return UserMsg::NotDomainAdmin;
    if (f.code == "admin_key_not_on_this_machine") return UserMsg::NoAdminKeyForTool;
    if (f.code == "setup_not_opened")        return UserMsg::AdminSetupNotOpen;
    if (f.code == "no_admin_yet")            return UserMsg::NoAdminYet;
    if (f.code == "setup_not_saved")         return UserMsg::RequestFailed;
    if (f.code == "busy")                    return UserMsg::TooManyAttempts;

    if (f.status == 429)
        return UserMsg::TooManyAttempts;
    if (f.status >= 500)
        return logon ? UserMsg::NodeNotResponding : UserMsg::ServiceNotResponding;

    switch (f.call)
    {
    case NodeCall::Assert:
        if (f.status == 401) return UserMsg::KeyNotRecognised;
        if (f.status == 403) return UserMsg::NotApproved;
        break;
    case NodeCall::Claim:
        if (f.status == 401) return UserMsg::ChallengeExpired;
        if (f.status == 403 || f.status == 404) return UserMsg::NoAccountPolicy;
        if (f.status == 409) return UserMsg::AccountPolicyConflict;
        break;
    case NodeCall::Vouch:
    case NodeCall::RevokeVouch:
        if (f.status == 401) return UserMsg::KeyNotRecognised;
        if (f.status == 403) return UserMsg::NotDomainAdmin;
        break;
    case NodeCall::AdminSetup:
        if (f.status == 403) return UserMsg::AdminAlreadyExists;
        break;
    case NodeCall::Enroll:
    case NodeCall::Query:
        if (f.status == 403) return UserMsg::NodePermissionDenied;
        break;
    case NodeCall::Challenge:
        break;
    }
    return logon ? UserMsg::SignInFailed : UserMsg::RequestFailed;
}

// The sentence to show. The node's own message wins when it is a sentence;
// otherwise the code and status are mapped. Never returns a bare code.
inline std::wstring NodeFailureText(const NodeFailure& f)
{
    if (f.link == NodeLink::Answered && IsDisplayableSentence(f.message))
        return WidenUtf8(f.message);
    return UserText(ClassifyNodeFailure(f));
}

// ---------------------------------------------------------------------------
// Windows WebAuthn API (webauthn.dll)
// ---------------------------------------------------------------------------

enum class WebAuthnOutcome
{
    Ok,
    Cancelled,
    TimedOut,
    KeyNotRegistered,
    KeyRemoved,
    KeyFull,
    KeyAlreadyRegistered,
    KeyLacksFeature,
    BrokerNotReady,   // 0x8000401A: no interactive session yet
    Other,
};

// Values are spelled out because this header is built without the SDK.
inline WebAuthnOutcome ClassifyWebAuthnError(uint32_t hr)
{
    if ((hr & 0x80000000u) == 0)
        return WebAuthnOutcome::Ok;
    switch (hr)
    {
    case 0x80090036u: return WebAuthnOutcome::Cancelled;            // NTE_USER_CANCELLED
    case 0x800705B4u: return WebAuthnOutcome::TimedOut;             // ERROR_TIMEOUT
    case 0x80090011u: return WebAuthnOutcome::KeyNotRegistered;     // NTE_NOT_FOUND
    case 0x80090035u: return WebAuthnOutcome::KeyRemoved;           // NTE_DEVICE_NOT_FOUND
    case 0x80090023u: return WebAuthnOutcome::KeyFull;              // NTE_TOKEN_KEYSET_STORAGE_FULL
    case 0x8009000Fu: return WebAuthnOutcome::KeyAlreadyRegistered; // NTE_EXISTS
    case 0x80090029u:                                               // NTE_NOT_SUPPORTED
    case 0x80070032u: return WebAuthnOutcome::KeyLacksFeature;      // ERROR_NOT_SUPPORTED
    case 0x8000401Au: return WebAuthnOutcome::BrokerNotReady;       // CO_E_RUNAS_LOGON_FAILURE
    default: break;
    }
    if ((hr & 0xFFFFu) == 1223u) // ERROR_CANCELLED under any facility
        return WebAuthnOutcome::Cancelled;
    return WebAuthnOutcome::Other;
}

inline UserMsg DescribeWebAuthnOutcome(WebAuthnOutcome o)
{
    switch (o)
    {
    case WebAuthnOutcome::Cancelled:            return UserMsg::Cancelled;
    case WebAuthnOutcome::TimedOut:             return UserMsg::TouchTimeout;
    case WebAuthnOutcome::KeyNotRegistered:     return UserMsg::KeyNotRegistered;
    case WebAuthnOutcome::KeyRemoved:           return UserMsg::KeyRemoved;
    case WebAuthnOutcome::KeyFull:              return UserMsg::KeyFull;
    case WebAuthnOutcome::KeyAlreadyRegistered: return UserMsg::KeyAlreadyRegistered;
    case WebAuthnOutcome::KeyLacksFeature:      return UserMsg::KeyCannotProtectPassword;
    case WebAuthnOutcome::BrokerNotReady:       return UserMsg::WindowsKeyServiceBusy;
    case WebAuthnOutcome::Ok:
    case WebAuthnOutcome::Other:                break;
    }
    return UserMsg::KeyUnusable;
}

inline UserMsg DescribeWebAuthnError(uint32_t hr)
{
    return DescribeWebAuthnOutcome(ClassifyWebAuthnError(hr));
}

// IPC code the credential provider reports for a failed WebAuthn call.
inline uint32_t WebAuthnIpcError(uint32_t hr)
{
    switch (ClassifyWebAuthnError(hr))
    {
    case WebAuthnOutcome::Cancelled:        return IPC_ERROR::USER_CANCELLED;
    case WebAuthnOutcome::TimedOut:         return IPC_ERROR::AUTH_TIMEOUT;
    case WebAuthnOutcome::KeyNotRegistered: return IPC_ERROR::NO_CREDENTIAL;
    default:                                return IPC_ERROR::AUTH_FAILED;
    }
}

// ---------------------------------------------------------------------------
// Raw CTAP fallback (sign-in right after a restart)
// ---------------------------------------------------------------------------

struct CtapFailure
{
    bool    cancelled           = false; // the person picked something else
    bool    timedOut            = false; // our own time limit
    bool    noDevice            = false; // no FIDO key is plugged in
    bool    ioError             = false; // the key stopped answering
    bool    noCredentialPresent = false; // keys answered, none is registered
    uint8_t ctapStatus          = 0;     // last CTAP2 status byte, 0 if none
};

struct FailureText
{
    uint32_t errorCode;
    UserMsg  msg;
};

inline FailureText CtapFailureToMessage(const CtapFailure& f)
{
    if (f.cancelled)
        return { IPC_ERROR::USER_CANCELLED, UserMsg::Cancelled };
    if (f.timedOut)
        return { IPC_ERROR::AUTH_TIMEOUT, UserMsg::TouchTimeout };
    if (f.noDevice)
        return { IPC_ERROR::DEVICE_NOT_FOUND, UserMsg::NoKeyFound };

    switch (f.ctapStatus)
    {
    case 0x2D: return { IPC_ERROR::USER_CANCELLED,     UserMsg::Cancelled };                 // KEEPALIVE_CANCEL
    case 0x2F:                                                                               // USER_ACTION_TIMEOUT
    case 0x3A: return { IPC_ERROR::AUTH_TIMEOUT,       UserMsg::TouchTimeout };              // ACTION_TIMEOUT
    case 0x36: return { IPC_ERROR::AUTH_FAILED,        UserMsg::KeyNeedsPinAfterRestart };   // PIN_REQUIRED
    case 0x3F: return { IPC_ERROR::FINGERPRINT_FAILED, UserMsg::FingerprintNotRecognised };  // UV_INVALID
    case 0x32:                                                                               // PIN_BLOCKED
    case 0x34:                                                                               // PIN_AUTH_BLOCKED
    case 0x3C: return { IPC_ERROR::PIN_BLOCKED,        UserMsg::KeyLocked };                 // UV_BLOCKED
    case 0x2E: return { IPC_ERROR::NO_CREDENTIAL,      UserMsg::NoInsertedKeyRegistered };   // NO_CREDENTIALS
    default: break;
    }
    if (f.noCredentialPresent)
        return { IPC_ERROR::NO_CREDENTIAL, UserMsg::NoInsertedKeyRegistered };
    if (f.ioError)
        return { IPC_ERROR::CTAP_ERROR, UserMsg::KeyRemoved };
    return { IPC_ERROR::CTAP_ERROR, UserMsg::KeyUnusable };
}

// ---------------------------------------------------------------------------
// Placeholder tile
// ---------------------------------------------------------------------------

// Second line of the tile that is shown when there is nobody to list.
// `statusText` is what the bridge sent with the empty list.
inline std::wstring PlaceholderText(bool bridgeUp, uint32_t statusCode,
                                    const std::wstring& statusText, bool keyPresent)
{
    if (!bridgeUp)
        return UserText(UserMsg::PlaceholderBridgeDown);
    if (statusCode != IPC_ERROR::SUCCESS)
    {
        if (const TileText* t = FindTileText(statusCode))
            return UserText(t->msg);
        if (!statusText.empty())
            return statusText;
        return UserText(UserMsg::SignInFailed);
    }
    if (!keyPresent)
        return UserText(UserMsg::PlaceholderInsertKey);
    return UserText(UserMsg::PlaceholderNobodyEnrolled);
}

} // namespace dds
