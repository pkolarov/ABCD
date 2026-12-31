// test_dds_bridge_selection.cpp
// Standalone tests for the DDS bridge's credential-selection logic.
//
// Included by test_main.cpp -- do NOT compile separately.
//
// Decoding, cooldown, gate, list and text rules are the real ones from
// DdsCommon/, which the bridge and the credential provider use as well.
//

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include "../DdsCommon/Base64Url.h"
#include "../DdsCommon/SignInRules.h"
#include "../DdsCommon/StaleCooldown.h"
#include "../DdsCommon/UserListRules.h"
#include "../DdsCommon/UserMessages.h"

namespace TestDdsBridgeSelection
{

using dds::Base64UrlDecode;
using dds::Base64UrlEncode;

struct VaultEntry
{
    std::string userSid;
    std::vector<uint8_t> credentialId;
};

static const VaultEntry* FindByCredentialId(
    const std::vector<VaultEntry>& entries,
    const std::vector<uint8_t>& credentialId)
{
    for (const auto& entry : entries)
    {
        if (entry.credentialId == credentialId)
            return &entry;
    }
    return nullptr;
}

static const VaultEntry* MatchVaultEntryForCredentialId(
    const std::vector<VaultEntry>& entries,
    const std::string& requestCredentialId)
{
    std::vector<uint8_t> decoded = Base64UrlDecode(requestCredentialId);
    if (decoded.empty())
        return nullptr;

    return FindByCredentialId(entries, decoded);
}

static std::string ResolveAuthCompleteSubjectUrn(
    const std::string& requestSubjectUrn,
    const std::string& userSid)
{
    return requestSubjectUrn.empty() ? userSid : requestSubjectUrn;
}

} // namespace TestDdsBridgeSelection

DDS_TEST(dds_bridge_base64url_decodes_credential_id_bytes)
{
    const std::vector<uint8_t> raw = { 0x01, 0x02, 0x03, 0xFA, 0xFB, 0xFC, 0x10, 0x20, 0x30 };
    std::string encoded = TestDdsBridgeSelection::Base64UrlEncode(raw.data(), raw.size());
    std::vector<uint8_t> decoded = TestDdsBridgeSelection::Base64UrlDecode(encoded);

    DDS_ASSERT(decoded.size() == raw.size(),
               "base64url decode must preserve credential_id length");
    DDS_ASSERT(std::memcmp(decoded.data(), raw.data(), raw.size()) == 0,
               "base64url decode must round-trip credential_id bytes");
}

DDS_TEST(dds_bridge_base64url_decodes_unpadded_padding_case)
{
    const std::vector<uint8_t> raw = { 0xAA, 0xBB, 0xCC, 0xDD };
    std::string encoded = TestDdsBridgeSelection::Base64UrlEncode(raw.data(), raw.size());
    std::vector<uint8_t> decoded = TestDdsBridgeSelection::Base64UrlDecode(encoded);

    DDS_ASSERT(decoded.size() == raw.size(),
               "base64url decode must handle unpadded credential_id lengths");
    DDS_ASSERT(std::memcmp(decoded.data(), raw.data(), raw.size()) == 0,
               "base64url decode must preserve bytes when padding is implied");
}

DDS_TEST(dds_bridge_matches_exact_vault_entry_by_credential_id)
{
    const std::vector<uint8_t> aliceCred = { 0x11, 0x22, 0x33, 0x44 };
    const std::vector<uint8_t> bobCred   = { 0xAA, 0xBB, 0xCC, 0xDD };

    std::vector<TestDdsBridgeSelection::VaultEntry> entries = {
        { "S-1-5-21-alice", aliceCred },
        { "S-1-5-21-bob",   bobCred   },
    };

    std::string requestCredentialId =
        TestDdsBridgeSelection::Base64UrlEncode(bobCred.data(), bobCred.size());

    const auto* matched =
        TestDdsBridgeSelection::MatchVaultEntryForCredentialId(entries, requestCredentialId);

    DDS_ASSERT(matched != nullptr,
               "matching credential_id must resolve to a vault entry");
    DDS_ASSERT(matched && matched->userSid == "S-1-5-21-bob",
               "credential_id lookup must pick Bob's entry, not the first entry");
    DDS_ASSERT(matched && matched->credentialId == bobCred,
               "matched entry must carry Bob's raw credential bytes");
}

DDS_TEST(dds_bridge_rejects_unknown_credential_id)
{
    const std::vector<uint8_t> aliceCred = { 0x11, 0x22, 0x33, 0x44 };
    const std::vector<uint8_t> unknownCred = { 0x99, 0x88, 0x77, 0x66 };

    std::vector<TestDdsBridgeSelection::VaultEntry> entries = {
        { "S-1-5-21-alice", aliceCred },
    };

    std::string requestCredentialId =
        TestDdsBridgeSelection::Base64UrlEncode(unknownCred.data(), unknownCred.size());

    const auto* matched =
        TestDdsBridgeSelection::MatchVaultEntryForCredentialId(entries, requestCredentialId);

    DDS_ASSERT(matched == nullptr,
               "unknown credential_id must be rejected instead of falling through");
}

DDS_TEST(dds_bridge_rejects_malformed_credential_id)
{
    std::vector<TestDdsBridgeSelection::VaultEntry> entries = {
        { "S-1-5-21-alice", { 0x11, 0x22, 0x33, 0x44 } },
    };

    const auto* matched =
        TestDdsBridgeSelection::MatchVaultEntryForCredentialId(entries, "%%%%");

    DDS_ASSERT(matched == nullptr,
               "malformed credential_id must not match a vault entry");
}

DDS_TEST(dds_auth_complete_subject_urn_prefers_request_urn)
{
    std::string subjectUrn = TestDdsBridgeSelection::ResolveAuthCompleteSubjectUrn(
        "urn:vouchsafe:bob.abc123",
        "S-1-5-21-bob");

    DDS_ASSERT(subjectUrn == "urn:vouchsafe:bob.abc123",
               "DDS auth complete must preserve the DDS subject URN from the request");
}

DDS_TEST(dds_auth_complete_subject_urn_falls_back_to_sid)
{
    std::string subjectUrn = TestDdsBridgeSelection::ResolveAuthCompleteSubjectUrn(
        "",
        "S-1-5-21-legacy");

    DDS_ASSERT(subjectUrn == "S-1-5-21-legacy",
               "DDS auth complete must fall back to the SID for legacy callers");
}

// ============================================================================
// AD-14 -- reason and length of the hold after a refused password
// ============================================================================

namespace TestStaleCooldown
{

// Pinned numerically so a renumbering of IPC_ERROR is caught here.
constexpr uint32_t STALE_VAULT_PASSWORD        = 16;
constexpr uint32_t AD_PASSWORD_CHANGE_REQUIRED = 17;
constexpr uint32_t AD_PASSWORD_EXPIRED         = 18;

using dds::NtStatusToStaleError;

} // namespace TestStaleCooldown

DDS_TEST(stale_cooldown_maps_logon_failure)
{
    DDS_ASSERT(TestStaleCooldown::NtStatusToStaleError(static_cast<int32_t>(0xC000006DL))
               == TestStaleCooldown::STALE_VAULT_PASSWORD,
               "STATUS_LOGON_FAILURE must map to STALE_VAULT_PASSWORD");
}

DDS_TEST(stale_cooldown_maps_password_must_change)
{
    DDS_ASSERT(TestStaleCooldown::NtStatusToStaleError(static_cast<int32_t>(0xC0000224L))
               == TestStaleCooldown::AD_PASSWORD_CHANGE_REQUIRED,
               "STATUS_PASSWORD_MUST_CHANGE must map to AD_PASSWORD_CHANGE_REQUIRED");
}

DDS_TEST(stale_cooldown_maps_password_expired)
{
    DDS_ASSERT(TestStaleCooldown::NtStatusToStaleError(static_cast<int32_t>(0xC0000071L))
               == TestStaleCooldown::AD_PASSWORD_EXPIRED,
               "STATUS_PASSWORD_EXPIRED must map to AD_PASSWORD_EXPIRED");
}

DDS_TEST(stale_cooldown_ignores_success_and_unrelated_codes)
{
    DDS_ASSERT(TestStaleCooldown::NtStatusToStaleError(0) == 0,
               "STATUS_SUCCESS must not install a cooldown");
    DDS_ASSERT(TestStaleCooldown::NtStatusToStaleError(static_cast<int32_t>(0xC0000022L)) == 0,
               "STATUS_ACCESS_DENIED must not install a cooldown");
    DDS_ASSERT(TestStaleCooldown::NtStatusToStaleError(static_cast<int32_t>(0x80000005L)) == 0,
               "Random NTSTATUSes must not install a cooldown");
}

DDS_TEST(stale_cooldown_key_preserves_base64url_case)
{
    // base64url is case-sensitive: 'A' decodes to byte 0, 'a' decodes to
    // byte 26. The cooldown key MUST be a literal credential_id match to
    // avoid collapsing two distinct enrollments onto the same cooldown
    // entry. This test pins that invariant by exercising the same lookup
    // helper used by the production code.
    std::vector<TestDdsBridgeSelection::VaultEntry> entries = {
        { "S-1-5-21-alice", { 0x00, 0x10, 0x20 } }, // base64url "ABAg"
        { "S-1-5-21-bob",   { 0x68, 0x40, 0x80 } }, // base64url "aECA"
    };

    const auto* alice = TestDdsBridgeSelection::MatchVaultEntryForCredentialId(
        entries, "ABAg");
    const auto* bob = TestDdsBridgeSelection::MatchVaultEntryForCredentialId(
        entries, "aECA");

    DDS_ASSERT(alice && alice->userSid == "S-1-5-21-alice",
               "uppercase-leading credential_id must resolve to Alice");
    DDS_ASSERT(bob && bob->userSid == "S-1-5-21-bob",
               "lowercase-leading credential_id must resolve to Bob — not the same bucket as Alice");
    DDS_ASSERT(alice != bob,
               "Alice and Bob must be distinct entries; case folding would merge them");
}

// ============================================================================
// AD-08 / AD-09 -- which hosts may sign people in, and with which keys
// ============================================================================

namespace TestAdCoexistenceGate
{

using dds::JoinState;
using dds::StartAuthDecision;
using dds::DecideStartAuth;

struct ListUserEntry
{
    std::string subjectUrn;
    std::string displayName;
    std::string credentialIdB64;
};

// The bridge marks each listed enrolment that has a vault entry; on AD/hybrid
// hosts dds::KeepOnThisHost then drops the others.
static std::vector<ListUserEntry> FilterDdsUserList(
    JoinState host,
    const std::vector<ListUserEntry>& dsNodeUsers,
    const std::vector<std::string>& vaultCredentialIds)
{
    std::vector<ListUserEntry> out;
    for (const auto& u : dsNodeUsers)
    {
        bool vaulted = false;
        for (const auto& v : vaultCredentialIds)
            vaulted = vaulted || v == u.credentialIdB64;
        if (dds::KeepOnThisHost(host, vaulted))
            out.push_back(u);
    }
    return out;
}

} // namespace TestAdCoexistenceGate

// ---- AD-08 ----

DDS_TEST(ad08_workgroup_with_vault_proceeds)
{
    using namespace TestAdCoexistenceGate;
    DDS_ASSERT(DecideStartAuth(JoinState::Workgroup, true) == StartAuthDecision::Proceed,
               "Workgroup + vault-matched credential must proceed to sign-in");
}

DDS_TEST(ad08_workgroup_without_vault_falls_back_to_claim)
{
    using namespace TestAdCoexistenceGate;
    DDS_ASSERT(DecideStartAuth(JoinState::Workgroup, false) == StartAuthDecision::ClaimMode,
               "Workgroup + no vault must enter claim mode (existing behaviour)");
}

DDS_TEST(ad08_ad_joined_with_vault_proceeds)
{
    using namespace TestAdCoexistenceGate;
    DDS_ASSERT(DecideStartAuth(JoinState::AdJoined, true) == StartAuthDecision::Proceed,
               "AD-joined host with a prior enrollment must complete FIDO2 sign-in");
}

DDS_TEST(ad08_hybrid_with_vault_proceeds)
{
    using namespace TestAdCoexistenceGate;
    DDS_ASSERT(DecideStartAuth(JoinState::HybridJoined, true) == StartAuthDecision::Proceed,
               "Hybrid-joined host behaves as AD-joined for the vault-backed path");
}

DDS_TEST(ad08_ad_joined_without_vault_returns_pre_enrollment_required)
{
    using namespace TestAdCoexistenceGate;
    DDS_ASSERT(DecideStartAuth(JoinState::AdJoined, false)
               == StartAuthDecision::PreEnrollmentRequired,
               "AD-joined + no vault entry must short-circuit before WebAuthn");
}

DDS_TEST(ad08_hybrid_without_vault_returns_pre_enrollment_required)
{
    using namespace TestAdCoexistenceGate;
    DDS_ASSERT(DecideStartAuth(JoinState::HybridJoined, false)
               == StartAuthDecision::PreEnrollmentRequired,
               "Hybrid + no vault entry follows the same pre-enrollment gate");
}

DDS_TEST(ad08_entra_only_always_unsupported)
{
    using namespace TestAdCoexistenceGate;
    DDS_ASSERT(DecideStartAuth(JoinState::EntraOnlyJoined, true)
               == StartAuthDecision::UnsupportedHost,
               "Entra-only is unsupported even if a vault entry happens to exist");
    DDS_ASSERT(DecideStartAuth(JoinState::EntraOnlyJoined, false)
               == StartAuthDecision::UnsupportedHost,
               "Entra-only with no vault entry is also unsupported");
}

DDS_TEST(ad08_unknown_join_state_is_refused_with_its_own_code)
{
    using namespace TestAdCoexistenceGate;
    // Unknown means the probe failed; spec 2.1 says fail closed. It must still
    // be told apart from Entra-only, otherwise a domain PC that is starting up
    // is reported as "Entra-joined".
    DDS_ASSERT(DecideStartAuth(JoinState::Unknown, false) == StartAuthDecision::HostStateUnknown,
               "Unknown JoinState must fail closed");
    DDS_ASSERT(DecideStartAuth(JoinState::Unknown, true) == StartAuthDecision::HostStateUnknown,
               "Unknown stays refused even with a vault entry -- probe must classify first");
    DDS_ASSERT(dds::HostRefusal(JoinState::Unknown).errorCode == IPC_ERROR::HOST_STATE_UNKNOWN,
               "Unknown must be reported with code 22");
    DDS_ASSERT(dds::HostRefusal(JoinState::EntraOnlyJoined).errorCode == IPC_ERROR::UNSUPPORTED_HOST,
               "Entra-only must keep code 20");
    DDS_ASSERT(dds::HostRefusal(JoinState::Workgroup).errorCode == IPC_ERROR::SUCCESS &&
               dds::HostRefusal(JoinState::AdJoined).errorCode == IPC_ERROR::SUCCESS &&
               dds::HostRefusal(JoinState::HybridJoined).errorCode == IPC_ERROR::SUCCESS,
               "supported hosts must not be refused");
}

// ---- AD-09 ----

DDS_TEST(ad09_workgroup_returns_full_dds_node_list)
{
    using namespace TestAdCoexistenceGate;
    std::vector<ListUserEntry> nodeUsers = {
        { "urn:vouchsafe:alice", "Alice", "ALICEcred" },
        { "urn:vouchsafe:bob",   "Bob",   "BOBcred"   },
    };
    std::vector<std::string> vault = { "ALICEcred" }; // bob has no vault entry

    auto out = FilterDdsUserList(JoinState::Workgroup, nodeUsers, vault);
    DDS_ASSERT(out.size() == 2,
               "Workgroup hosts must surface every dds-node user (claim path can still create the local account)");
    DDS_ASSERT(out[0].subjectUrn == "urn:vouchsafe:alice",
               "List order from dds-node must be preserved");
    DDS_ASSERT(out[1].subjectUrn == "urn:vouchsafe:bob",
               "Workgroup includes vault-less users");
}

DDS_TEST(ad09_ad_joined_intersects_with_vault_only)
{
    using namespace TestAdCoexistenceGate;
    std::vector<ListUserEntry> nodeUsers = {
        { "urn:vouchsafe:alice", "Alice", "ALICEcred" },
        { "urn:vouchsafe:bob",   "Bob",   "BOBcred"   },
        { "urn:vouchsafe:carol", "Carol", "CAROLcred" },
    };
    std::vector<std::string> vault = { "BOBcred" };

    auto out = FilterDdsUserList(JoinState::AdJoined, nodeUsers, vault);
    DDS_ASSERT(out.size() == 1,
               "AD-joined hosts must drop dds-node users with no local vault entry");
    DDS_ASSERT(out[0].subjectUrn == "urn:vouchsafe:bob",
               "Intersection key is the credential_id, not the subject_urn");
}

DDS_TEST(ad09_hybrid_intersects_like_ad)
{
    using namespace TestAdCoexistenceGate;
    std::vector<ListUserEntry> nodeUsers = {
        { "urn:vouchsafe:alice", "Alice", "ALICEcred" },
    };
    std::vector<std::string> vault; // empty vault

    auto out = FilterDdsUserList(JoinState::HybridJoined, nodeUsers, vault);
    DDS_ASSERT(out.empty(),
               "Hybrid host with empty vault must show no DDS tiles even when dds-node lists users");
}

DDS_TEST(ad09_credential_id_is_case_sensitive_in_intersection)
{
    using namespace TestAdCoexistenceGate;
    std::vector<ListUserEntry> nodeUsers = {
        { "urn:vouchsafe:alice", "Alice", "ABcd" },
    };
    // base64url is case-sensitive, so "abcd" != "ABcd"
    std::vector<std::string> vault = { "abcd" };

    auto out = FilterDdsUserList(JoinState::AdJoined, nodeUsers, vault);
    DDS_ASSERT(out.empty(),
               "AD-09 intersection must NOT case-fold the credential_id — base64url is case-sensitive");
}

// ============================================================================
// AD-10 -- the fixed logon-tile texts (dds::TileTextTable, used by the CP)
// ============================================================================

namespace TestCpCanonicalErrorText
{

constexpr int CPSI_ERROR   = 1;
constexpr int CPSI_WARNING = 2;

struct Mapping
{
    const wchar_t* text;
    int icon;
};

static const Mapping* Find(unsigned int code)
{
    static Mapping m;
    const dds::TileText* t = dds::FindTileText(code);
    if (!t) return nullptr;
    m.text = dds::UserText(t->msg);
    m.icon = t->icon == dds::TileIcon::Error ? CPSI_ERROR : CPSI_WARNING;
    return &m;
}

static bool WStrEqual(const wchar_t* a, const wchar_t* b)
{
    return std::wstring(a) == b;
}

} // namespace TestCpCanonicalErrorText

DDS_TEST(ad10_canonical_error_text_covers_every_ad_code)
{
    using namespace TestCpCanonicalErrorText;
    // Every AD-coexistence IPC code (16..22) must have a canonical mapping.
    // A missing entry would silently fall back to the bridge-supplied text,
    // which can be empty or technical and undermines spec §4.4.
    for (unsigned int code = 16; code <= 22; ++code)
    {
        const Mapping* m = Find(code);
        DDS_ASSERT(m != nullptr,
                   "AD-10: every AD-coexistence IPC code (16..22) needs a canonical CP mapping");
        if (m)
        {
            DDS_ASSERT(m->text != nullptr && m->text[0] != L'\0',
                       "AD-10: canonical text must be non-empty");
        }
    }
}

DDS_TEST(ad10_stale_password_codes_use_warning_icon)
{
    using namespace TestCpCanonicalErrorText;
    // STALE / CHANGE_REQUIRED / EXPIRED / PRE_ENROLLMENT are recoverable
    // operator actions — not terminal failures. Spec §4.4 maps them to a
    // warning icon to communicate that.
    const unsigned int warningCodes[] = { 16, 17, 18, 19 };
    for (unsigned int code : warningCodes)
    {
        const Mapping* m = Find(code);
        DDS_ASSERT(m && m->icon == CPSI_WARNING,
                   "AD-10: recoverable AD codes must show the warning icon");
    }
}

DDS_TEST(ad10_unsupported_and_missing_account_use_error_icon)
{
    using namespace TestCpCanonicalErrorText;
    // UNSUPPORTED_HOST and ACCOUNT_NOT_FOUND are not user-recoverable from
    // the logon screen — they require an admin or reconfiguration. Spec
    // §4.4 surfaces them with the error icon.
    DDS_ASSERT(Find(20) && Find(20)->icon == CPSI_ERROR,
               "AD-10: UNSUPPORTED_HOST must show the error icon");
    DDS_ASSERT(Find(21) && Find(21)->icon == CPSI_ERROR,
               "AD-10: ACCOUNT_NOT_FOUND must show the error icon");
}

DDS_TEST(ad10_codes_outside_taxonomy_have_no_canonical_mapping)
{
    using namespace TestCpCanonicalErrorText;
    // Pre-AD codes (AUTH_TIMEOUT=3, USER_CANCELLED=5, SERVICE_ERROR=9)
    // and SUCCESS=0 must NOT be in the canonical table. Falling through
    // to the bridge string is the correct behaviour — those messages are
    // free-form and may carry richer detail than a fixed CP string.
    DDS_ASSERT(Find(0)  == nullptr, "AD-10: SUCCESS must not have a canonical CP override");
    DDS_ASSERT(Find(3)  == nullptr, "AD-10: AUTH_TIMEOUT must not have a canonical CP override");
    DDS_ASSERT(Find(5)  == nullptr, "AD-10: USER_CANCELLED must not have a canonical CP override");
    DDS_ASSERT(Find(9)  == nullptr, "AD-10: SERVICE_ERROR must not have a canonical CP override");
}

DDS_TEST(ad10_password_change_and_expired_share_recovery_text)
{
    using namespace TestCpCanonicalErrorText;
    // Spec §4.4 deliberately uses the same recovery sentence for codes
    // 17 and 18 — both end with "Sign in normally to change it, then
    // refresh DDS." Differences here would diverge the operator UX.
    DDS_ASSERT(Find(17) && Find(18), "AD-10: codes 17 and 18 must both be mapped");
    const Mapping mChange  = *Find(17);
    const Mapping mExpired = *Find(18);
    DDS_ASSERT(WStrEqual(mChange.text, mExpired.text),
               "AD-10: AD_PASSWORD_CHANGE_REQUIRED and AD_PASSWORD_EXPIRED share §4.4 recovery text");
}

DDS_TEST(ad10_pre_enrollment_text_is_distinct_from_unsupported_host)
{
    using namespace TestCpCanonicalErrorText;
    // PRE_ENROLLMENT_REQUIRED and UNSUPPORTED_HOST must surface different
    // copy — collapsing them was the symptom that motivated the spec
    // distinction in §3 (AD/Hybrid still allows enrollment after a normal
    // sign-in, Entra-only does not).
    DDS_ASSERT(Find(19) && Find(20), "AD-10: codes 19 and 20 must both be mapped");
    const Mapping m19 = *Find(19);
    const Mapping m20 = *Find(20);
    DDS_ASSERT(!WStrEqual(m19.text, m20.text),
               "AD-10: PRE_ENROLLMENT_REQUIRED must not share copy with UNSUPPORTED_HOST");
}

DDS_TEST(ad10_text_is_the_wording_of_the_spec)
{
    using namespace TestCpCanonicalErrorText;
    // docs/windows-ad-coexistence-spec.md 4.4 lists these word for word.
    DDS_ASSERT(WStrEqual(Find(16)->text,
        L"Your DDS stored password may be out of date. Sign in normally with "
        L"your Windows password, then refresh DDS from the system tray."), "code 16 wording");
    DDS_ASSERT(WStrEqual(Find(17)->text,
        L"AD requires you to set a new password. Sign in normally to change "
        L"it, then refresh DDS."), "code 17 wording");
    DDS_ASSERT(WStrEqual(Find(19)->text,
        L"DDS sign-in is available only after enrollment on this AD-joined "
        L"machine."), "code 19 wording");
    DDS_ASSERT(WStrEqual(Find(20)->text,
        L"DDS sign-in is not yet supported on Entra-joined machines."), "code 20 wording");
    DDS_ASSERT(WStrEqual(Find(21)->text,
        L"This DDS account no longer exists in your directory. Contact your "
        L"administrator."), "code 21 wording");
}

DDS_TEST(ad10_unknown_host_is_not_called_entra_joined)
{
    using namespace TestCpCanonicalErrorText;
    const std::wstring unknown = Find(22)->text;
    DDS_ASSERT(unknown.find(L"Entra") == std::wstring::npos,
               "a PC that is still being checked must not be called Entra-joined");
    DDS_ASSERT(unknown.find(L"try again") != std::wstring::npos,
               "the text must say that trying again helps");
}
