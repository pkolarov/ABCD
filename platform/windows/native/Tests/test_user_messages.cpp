// test_user_messages.cpp
// Every sentence a person can read at the Windows logon screen or in the tray,
// and the functions that pick one.
//
// Included by test_main.cpp and test_portable.cpp -- do NOT compile separately.

#include <string>
#include "../DdsCommon/UserMessages.h"

namespace TestUserMessages
{

static bool Has(const std::wstring& text, const wchar_t* part)
{
    return text.find(part) != std::wstring::npos;
}

static bool Is(const std::wstring& text, dds::UserMsg id)
{
    return text == dds::UserText(id);
}

static dds::NodeFailure Failure(dds::NodeCall call, unsigned status,
                                const char* code = "", const char* message = "")
{
    dds::NodeFailure f;
    f.call    = call;
    f.status  = status;
    f.code    = code;
    f.message = message;
    return f;
}

} // namespace TestUserMessages

DDS_TEST(texts_every_id_has_one_text)
{
    size_t n = 0;
    const dds::UserMsgText* t = dds::UserMsgTable(n);
    DDS_ASSERT(n == static_cast<size_t>(dds::UserMsg::Count_), "every UserMsg needs exactly one text");
    for (size_t i = 0; i < n; ++i)
        DDS_ASSERT(static_cast<size_t>(t[i].id) == i, "the table must follow the order of the enum");
}

DDS_TEST(texts_are_short_plain_and_say_what_to_do)
{
    using namespace TestUserMessages;
    // Words that tell the person what they can do next.
    static const wchar_t* const kNextStep[] = {
        L"ry again", L"Try again", L"Sign in", L"sign in", L"Ask your", L"ask your", L"Use ", L"use ",
        L"Contact your", L"Choose", L"choose", L"Plug", L"Touch", L"Open it", L"opens", L"Wait",
        L"Do this step", L"Open DDS Console", L"Open the DDS log", L"Approve people on",
        L"update DDS now", L"run Refresh", L"You do not need", L"supported on", L"only after enrollment",
    };
    size_t n = 0;
    const dds::UserMsgText* t = dds::UserMsgTable(n);
    for (size_t i = 0; i < n; ++i)
    {
        const std::wstring s = t[i].text;
        DDS_ASSERT(!s.empty() && s.size() <= 200, "a text must have 1 to 200 characters");
        DDS_ASSERT(s.back() == L'.', "a text must be a full sentence");
        DDS_ASSERT(!Has(s, L"_"),       "a text must not contain a bare error code");
        DDS_ASSERT(!Has(s, L"0x"),      "a text must not contain a hex number");
        DDS_ASSERT(!Has(s, L"status="), "a text must not contain a status dump");
        DDS_ASSERT(!Has(s, L"HRESULT") && !Has(s, L"CTAP") && !Has(s, L"HTTP"),
                   "a text must not name a protocol");
        for (wchar_t c : s)
            DDS_ASSERT(c >= 0x20 && c < 0x7F, "texts must be ASCII: the sources are built without /utf-8");
        bool next = false;
        for (const wchar_t* k : kNextStep)
            next = next || Has(s, k);
        DDS_ASSERT(next, "a text must say what to do next");
    }
}

DDS_TEST(tile_texts_cover_every_code_that_needs_a_fixed_text)
{
    size_t n = 0;
    const dds::TileText* t = dds::TileTextTable(n);
    for (size_t i = 0; i < n; ++i)
        for (size_t k = i + 1; k < n; ++k)
            DDS_ASSERT(t[i].code != t[k].code, "a code must appear once in the tile table");
    DDS_ASSERT(dds::FindTileText(IPC_ERROR::HOST_STATE_UNKNOWN) != nullptr, "code 22 needs a text");
    DDS_ASSERT(std::wstring(dds::UserText(dds::FindTileText(20)->msg)) !=
               dds::UserText(dds::FindTileText(22)->msg),
               "codes 20 and 22 must differ");
}

// ---- answers from the node ----

DDS_TEST(node_failure_old_node_not_approved)
{
    using namespace TestUserMessages;
    // Nodes up to v1.8.4 answer every trust problem with permission_denied and
    // no message.
    const std::wstring s = dds::NodeFailureText(Failure(dds::NodeCall::Assert, 403, "permission_denied"));
    DDS_ASSERT(Is(s, dds::UserMsg::NotApproved), "assert 403 means the key is not approved");
    DDS_ASSERT(Has(s, L"administrator"), "the text must say who can fix it");
}

DDS_TEST(node_failure_old_node_unknown_key)
{
    using namespace TestUserMessages;
    DDS_ASSERT(Is(dds::NodeFailureText(Failure(dds::NodeCall::Assert, 401, "auth_failed")),
                  dds::UserMsg::KeyNotRecognised), "assert 401 means the key is not known");
}

DDS_TEST(node_failure_old_node_no_account)
{
    using namespace TestUserMessages;
    DDS_ASSERT(Is(dds::NodeFailureText(Failure(dds::NodeCall::Claim, 403, "permission_denied")),
                  dds::UserMsg::NoAccountPolicy), "claim 403 means no account policy matches");
}

DDS_TEST(node_failure_new_codes_without_message)
{
    using namespace TestUserMessages;
    struct { dds::NodeCall call; unsigned status; const char* code; dds::UserMsg want; } cases[] = {
        { dds::NodeCall::Assert, 403, "not_approved",            dds::UserMsg::NotApproved },
        { dds::NodeCall::Assert, 401, "challenge_expired",       dds::UserMsg::ChallengeExpired },
        { dds::NodeCall::Claim,  403, "no_account_policy",       dds::UserMsg::NoAccountPolicy },
        { dds::NodeCall::Claim,  409, "account_policy_conflict", dds::UserMsg::AccountPolicyConflict },
        { dds::NodeCall::Enroll, 409, "already_enrolled",        dds::UserMsg::AlreadyEnrolled },
        { dds::NodeCall::Enroll, 403, "not_authorized",          dds::UserMsg::NodePermissionDenied },
        { dds::NodeCall::Vouch,  403, "not_a_domain_admin",      dds::UserMsg::NotDomainAdmin },
        { dds::NodeCall::Vouch,  403, "approval_right_missing",  dds::UserMsg::NotDomainAdmin },
        { dds::NodeCall::Vouch,  401, "pin_required",            dds::UserMsg::KeyPinNeeded },
        { dds::NodeCall::AdminSetup, 409, "admin_exists",        dds::UserMsg::AdminAlreadyExists },
        { dds::NodeCall::Challenge, 503, "busy",                 dds::UserMsg::TooManyAttempts },
        { dds::NodeCall::Vouch,  409, "admin_key_not_on_this_machine", dds::UserMsg::NoAdminKeyForTool },
        { dds::NodeCall::AdminSetup, 409, "setup_not_opened",    dds::UserMsg::AdminSetupNotOpen },
        { dds::NodeCall::AdminSetup, 409, "no_admin_yet",        dds::UserMsg::NoAdminYet },
        // The node answered and kept nothing: not "is not responding".
        { dds::NodeCall::AdminSetup, 500, "setup_not_saved",     dds::UserMsg::RequestFailed },
        // No text of their own; the node always sends one with these codes.
        { dds::NodeCall::Vouch,  404, "subject_not_found",       dds::UserMsg::RequestFailed },
        { dds::NodeCall::Vouch,  400, "unknown_purpose",         dds::UserMsg::RequestFailed },
        { dds::NodeCall::RevokeVouch, 409, "nothing_to_revoke",  dds::UserMsg::RequestFailed },
        { dds::NodeCall::Enroll, 400, "invalid_label",           dds::UserMsg::RequestFailed },
        { dds::NodeCall::Enroll, 400, "invalid_request",         dds::UserMsg::RequestFailed },
        { dds::NodeCall::Assert, 400, "invalid_request",         dds::UserMsg::SignInFailed },
        { dds::NodeCall::Vouch,  503, "network_part_down",       dds::UserMsg::ServiceNotResponding },
        { dds::NodeCall::Enroll, 500, "internal_error",          dds::UserMsg::ServiceNotResponding },
    };
    for (const auto& c : cases)
        DDS_ASSERT(Is(dds::NodeFailureText(Failure(c.call, c.status, c.code)), c.want),
                   "a known code must give its own text");
}

DDS_TEST(node_failure_message_from_the_node_wins)
{
    using namespace TestUserMessages;
    const char* sentence = "This person is not approved. Ask J\xC3\xBCrgen to approve them.";
    const std::wstring s = dds::NodeFailureText(Failure(dds::NodeCall::Assert, 403, "not_approved", sentence));
    DDS_ASSERT(s == dds::WidenUtf8(sentence), "a message from the node must be shown as it is");
}

DDS_TEST(node_failure_never_shows_a_bare_code)
{
    using namespace TestUserMessages;
    // A node that puts the code into "message" too, or sends an unknown code.
    DDS_ASSERT(Is(dds::NodeFailureText(Failure(dds::NodeCall::Assert, 403, "not_approved", "not_approved")),
                  dds::UserMsg::NotApproved), "a code in the message field is not a sentence");
    const dds::NodeCall calls[] = { dds::NodeCall::Challenge, dds::NodeCall::Assert, dds::NodeCall::Claim,
                                    dds::NodeCall::Enroll, dds::NodeCall::Vouch, dds::NodeCall::RevokeVouch,
                                    dds::NodeCall::AdminSetup, dds::NodeCall::Query };
    const unsigned statuses[] = { 400, 401, 403, 404, 409, 413, 429, 500, 503, 504 };
    for (auto call : calls)
        for (unsigned status : statuses)
        {
            const std::wstring s = dds::NodeFailureText(Failure(call, status, "some_new_code"));
            DDS_ASSERT(!s.empty() && !Has(s, L"_"), "an unknown code must give a general sentence");
        }
    DDS_ASSERT(!dds::IsDisplayableSentence("line one\nline two of a dump"), "control characters are not shown");
    DDS_ASSERT(!dds::IsDisplayableSentence(std::string(500, 'a') + " b"), "an over-long message is not shown");
}

DDS_TEST(node_failure_tells_down_from_no_permission)
{
    using namespace TestUserMessages;
    dds::NodeFailure f;
    f.call = dds::NodeCall::Challenge;
    f.link = dds::NodeLink::NotRunning;
    DDS_ASSERT(Is(dds::NodeFailureText(f), dds::UserMsg::NodeNotRunning), "nobody listens");
    f.link = dds::NodeLink::NoAnswer;
    DDS_ASSERT(Is(dds::NodeFailureText(f), dds::UserMsg::NodeNotResponding), "no usable answer");
    f.link = dds::NodeLink::AccessDenied;
    const std::wstring s = dds::NodeFailureText(f);
    DDS_ASSERT(Is(s, dds::UserMsg::NodePermissionDenied), "a refused pipe is not a stopped node");
    DDS_ASSERT(Has(s, L"DDS is running"), "the person must not be told that DDS is down");
    DDS_ASSERT(Is(dds::NodeFailureText(Failure(dds::NodeCall::Assert, 500, "internal")),
                  dds::UserMsg::NodeNotResponding), "a 5xx says what still works");
}

DDS_TEST(node_failure_in_the_tray_does_not_talk_about_the_logon_screen)
{
    using namespace TestUserMessages;
    dds::NodeFailure f;
    f.call = dds::NodeCall::Query;
    f.link = dds::NodeLink::NotRunning;
    DDS_ASSERT(Is(dds::NodeFailureText(f), dds::UserMsg::ServiceNotRunning), "the person is signed in already");
    f.link = dds::NodeLink::NoAnswer;
    DDS_ASSERT(Is(dds::NodeFailureText(f), dds::UserMsg::ServiceNotResponding), "no usable answer");
    DDS_ASSERT(Is(dds::NodeFailureText(Failure(dds::NodeCall::Enroll, 500, "internal")),
                  dds::UserMsg::ServiceNotResponding), "a 5xx");
}

// ---- Windows security-key API ----

DDS_TEST(webauthn_timeout_is_not_a_cancel)
{
    using namespace TestUserMessages;
    // Used to be reported as "cancelled", which clears the tile without a word.
    DDS_ASSERT(dds::ClassifyWebAuthnError(0x800705B4u) == dds::WebAuthnOutcome::TimedOut, "ERROR_TIMEOUT");
    DDS_ASSERT(dds::WebAuthnIpcError(0x800705B4u) == IPC_ERROR::AUTH_TIMEOUT, "must not be USER_CANCELLED");
    DDS_ASSERT(Has(dds::UserText(dds::DescribeWebAuthnError(0x800705B4u)), L"not touched in time"),
               "the text must say that the time ran out");
}

DDS_TEST(webauthn_cancel_stays_a_cancel)
{
    const uint32_t cancels[] = { 0x800704C7u, 0x80090036u, 0x800404C7u };
    for (uint32_t hr : cancels)
    {
        DDS_ASSERT(dds::ClassifyWebAuthnError(hr) == dds::WebAuthnOutcome::Cancelled, "cancel");
        DDS_ASSERT(dds::WebAuthnIpcError(hr) == IPC_ERROR::USER_CANCELLED, "cancel code");
    }
}

DDS_TEST(webauthn_other_errors_have_their_own_text)
{
    using dds::UserMsg;
    DDS_ASSERT(dds::DescribeWebAuthnError(0x80090011u) == UserMsg::KeyNotRegistered, "NTE_NOT_FOUND");
    DDS_ASSERT(dds::DescribeWebAuthnError(0x80090035u) == UserMsg::KeyRemoved, "NTE_DEVICE_NOT_FOUND");
    DDS_ASSERT(dds::DescribeWebAuthnError(0x80090029u) == UserMsg::KeyCannotProtectPassword, "NTE_NOT_SUPPORTED");
    DDS_ASSERT(dds::DescribeWebAuthnError(0x80004005u) == UserMsg::KeyUnusable, "E_FAIL");
    DDS_ASSERT(dds::ClassifyWebAuthnError(0x8000401Au) == dds::WebAuthnOutcome::BrokerNotReady,
               "0x8000401A starts the fallback");
    DDS_ASSERT(dds::ClassifyWebAuthnError(0) == dds::WebAuthnOutcome::Ok, "S_OK");
}

// ---- sign-in right after a restart ----

DDS_TEST(ctap_failures_each_say_what_to_do)
{
    using dds::UserMsg;
    struct { uint8_t status; uint32_t code; UserMsg msg; } cases[] = {
        { 0x36, IPC_ERROR::AUTH_FAILED,        UserMsg::KeyNeedsPinAfterRestart },
        { 0x3F, IPC_ERROR::FINGERPRINT_FAILED, UserMsg::FingerprintNotRecognised },
        { 0x32, IPC_ERROR::PIN_BLOCKED,        UserMsg::KeyLocked },
        { 0x34, IPC_ERROR::PIN_BLOCKED,        UserMsg::KeyLocked },
        { 0x3C, IPC_ERROR::PIN_BLOCKED,        UserMsg::KeyLocked },
        { 0x2F, IPC_ERROR::AUTH_TIMEOUT,       UserMsg::TouchTimeout },
        { 0x2E, IPC_ERROR::NO_CREDENTIAL,      UserMsg::NoInsertedKeyRegistered },
        { 0x7F, IPC_ERROR::CTAP_ERROR,         UserMsg::KeyUnusable },
    };
    for (const auto& c : cases)
    {
        dds::CtapFailure f;
        f.ctapStatus = c.status;
        const dds::FailureText t = dds::CtapFailureToMessage(f);
        DDS_ASSERT(t.errorCode == c.code, "IPC code for the CTAP status");
        DDS_ASSERT(t.msg == c.msg, "text for the CTAP status");
    }
}

DDS_TEST(ctap_flags_come_before_the_status_byte)
{
    using dds::UserMsg;
    dds::CtapFailure f;
    f.noDevice = true;
    DDS_ASSERT(dds::CtapFailureToMessage(f).msg == UserMsg::NoKeyFound, "no key plugged in");
    f = dds::CtapFailure();
    f.ioError = true;
    DDS_ASSERT(dds::CtapFailureToMessage(f).msg == UserMsg::KeyRemoved, "key pulled out");
    f.timedOut = true;
    DDS_ASSERT(dds::CtapFailureToMessage(f).msg == UserMsg::TouchTimeout, "our own time limit");
    f.cancelled = true;
    DDS_ASSERT(dds::CtapFailureToMessage(f).errorCode == IPC_ERROR::USER_CANCELLED, "cancel wins");
}

// ---- placeholder tile ----

DDS_TEST(placeholder_gives_the_real_reason)
{
    using namespace TestUserMessages;
    using dds::PlaceholderText;
    using dds::UserMsg;
    DDS_ASSERT(Is(PlaceholderText(false, 0, L"", true), UserMsg::PlaceholderBridgeDown),
               "bridge down must not be reported as a missing key");
    DDS_ASSERT(Is(PlaceholderText(false, 0, L"", false), UserMsg::PlaceholderBridgeDown),
               "bridge down comes first: plugging in a key would not help");
    DDS_ASSERT(Is(PlaceholderText(true, IPC_ERROR::UNSUPPORTED_HOST, L"x", true), UserMsg::UnsupportedHost),
               "unsupported host");
    DDS_ASSERT(Is(PlaceholderText(true, IPC_ERROR::HOST_STATE_UNKNOWN, L"", true), UserMsg::HostStateUnknown),
               "host still being checked");
    DDS_ASSERT(PlaceholderText(true, IPC_ERROR::VAULT_ERROR, L"DDS could not read its data.", true)
               == L"DDS could not read its data.", "a text from the bridge is used for other codes");
    DDS_ASSERT(Is(PlaceholderText(true, 0, L"", false), UserMsg::PlaceholderInsertKey), "no key");
    DDS_ASSERT(Is(PlaceholderText(true, 0, L"", true), UserMsg::PlaceholderNobodyEnrolled),
               "key present, nobody enrolled");
}
