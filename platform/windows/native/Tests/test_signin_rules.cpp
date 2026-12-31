// test_signin_rules.cpp
// Sign-in decisions of the bridge and the credential provider.
//
// Included by test_main.cpp and test_portable.cpp -- do NOT compile separately.

#include <cstdint>
#include <deque>
#include <string>
#include <vector>
#include "../DdsCommon/Base64Url.h"
#include "../DdsCommon/KeyRules.h"
#include "../DdsCommon/SignInRules.h"
#include "../DdsCommon/StaleCooldown.h"
#include "../DdsCommon/UserListRules.h"
#include "../DdsCommon/VaultRules.h"

// ---- hold after a refused password ----

DDS_TEST(cooldown_ends_when_the_password_was_refreshed)
{
    dds::StaleCooldownMap map;
    const std::vector<uint8_t> oldIv = { 1, 2, 3 }, newIv = { 9, 9, 9 };
    map.Mark(L"keyA", IPC_ERROR::STALE_VAULT_PASSWORD, oldIv, 1000, 900000);
    DDS_ASSERT(map.Check(L"keyA", oldIv, 2000) == IPC_ERROR::STALE_VAULT_PASSWORD,
               "the same stored password must stay held back");
    DDS_ASSERT(map.Check(L"keyA", newIv, 2000) == IPC_ERROR::SUCCESS,
               "a refreshed entry must work at once");
    DDS_ASSERT(map.Size() == 0, "a mark that no longer applies must be dropped");
}

DDS_TEST(cooldown_ends_by_time)
{
    dds::StaleCooldownMap map;
    const std::vector<uint8_t> iv = { 1 };
    map.Mark(L"k", IPC_ERROR::STALE_VAULT_PASSWORD, iv, 1000, 500);
    DDS_ASSERT(map.Check(L"k", iv, 1499) == IPC_ERROR::STALE_VAULT_PASSWORD, "still held");
    DDS_ASSERT(map.Check(L"k", iv, 1500) == IPC_ERROR::SUCCESS, "over");
}

DDS_TEST(cooldown_holds_back_only_the_failing_key_and_keeps_the_reason)
{
    dds::StaleCooldownMap map;
    const std::vector<uint8_t> ivA = { 1 }, ivB = { 2 };
    map.Mark(L"keyA", dds::NtStatusToStaleError(static_cast<int32_t>(0xC0000224)), ivA, 0, 1000);
    DDS_ASSERT(map.Check(L"keyB", ivB, 10) == IPC_ERROR::SUCCESS, "the other key must stay usable");
    DDS_ASSERT(map.Check(L"keyA", ivA, 10) == IPC_ERROR::AD_PASSWORD_CHANGE_REQUIRED,
               "the second attempt must give the same reason as the first");
    DDS_ASSERT(map.Check(L"KEYA", ivA, 10) == IPC_ERROR::SUCCESS, "credential ids are case-sensitive");
}

DDS_TEST(cooldown_ignores_results_that_are_not_about_the_password)
{
    dds::StaleCooldownMap map;
    map.Mark(L"k", dds::NtStatusToStaleError(0), {}, 0, 1000);
    map.Mark(L"",  IPC_ERROR::STALE_VAULT_PASSWORD, {}, 0, 1000);
    DDS_ASSERT(map.Size() == 0, "success or an empty id must not create a mark");
    map.Mark(L"k", IPC_ERROR::STALE_VAULT_PASSWORD, {}, 0, 1000);
    DDS_ASSERT(map.Check(L"k", { 5 }, 10) == IPC_ERROR::STALE_VAULT_PASSWORD,
               "without a fingerprint the hold only ends by time");
}

// ---- tile list ----

namespace TestUserList
{
static dds::StagedUserEntry E(const wchar_t* urn, const wchar_t* cred, bool vaulted, bool vouched)
{
    dds::StagedUserEntry e;
    e.subjectUrn = urn; e.displayName = urn; e.credentialId = cred;
    e.vaulted = vaulted; e.vouched = vouched;
    return e;
}
}

DDS_TEST(user_list_vaulted_enrolment_represents_the_person)
{
    using TestUserList::E;
    auto out = dds::CollapseByUser({
        E(L"urn:vouchsafe:S-1-5-21-1-2-3-1001.aaa", L"lost",    false, true),
        E(L"urn:vouchsafe:S-1-5-21-1-2-3-1001.bbb", L"working", true,  true),
    });
    DDS_ASSERT(out.size() == 1, "one person, one tile");
    DDS_ASSERT(out[0].credentialId == L"working", "the key with a stored password must win");
}

DDS_TEST(user_list_vouched_enrolment_beats_pending)
{
    using TestUserList::E;
    auto out = dds::CollapseByUser({
        E(L"urn:vouchsafe:S-1-5-21-1-2-3-1001.aaa", L"pending",  false, false),
        E(L"urn:vouchsafe:S-1-5-21-1-2-3-1001.bbb", L"approved", false, true),
    });
    DDS_ASSERT(out.size() == 1 && out[0].credentialId == L"approved", "the approved enrolment must win");
}

DDS_TEST(user_list_same_label_is_not_the_same_person)
{
    using TestUserList::E;
    auto out = dds::CollapseByUser({
        E(L"urn:vouchsafe:jsmith.aaa", L"c1", false, true),
        E(L"urn:vouchsafe:jsmith.bbb", L"c2", false, true),
    });
    DDS_ASSERT(out.size() == 2, "two people who share a label must both get a tile");
    DDS_ASSERT(out[0].credentialId == L"c1", "within a rank the node's order is kept");
}

DDS_TEST(user_list_vault_fallback_groups_by_sid)
{
    using TestUserList::E;
    auto out = dds::CollapseByUser({
        E(L"S-1-5-21-1-2-3-1001", L"c1", true, false),
        E(L"S-1-5-21-1-2-3-1001", L"c2", true, false),
        E(L"S-1-5-21-1-2-3-1002", L"c3", true, false),
    });
    DDS_ASSERT(out.size() == 2, "bare SIDs from the vault must group as well");
}

DDS_TEST(user_list_admins_do_not_use_up_tiles)
{
    using TestUserList::E;
    std::vector<dds::StagedUserEntry> in;
    in.push_back(E(L"urn:vouchsafe:admin.root", L"a", false, true));
    for (int i = 0; i < 16; ++i)
        in.push_back(E((L"urn:vouchsafe:p" + std::to_wstring(i) + L".x").c_str(), L"c", false, true));
    size_t dropped = 99;
    auto out = dds::PrepareUserList(in, 16, dropped);
    DDS_ASSERT(out.size() == 16 && dropped == 0, "sixteen people must fit next to an administrator");
    in.push_back(E(L"urn:vouchsafe:late.x", L"late", true, true));
    out = dds::PrepareUserList(in, 16, dropped);
    DDS_ASSERT(out.size() == 16 && dropped == 1, "the number of people left out must be reported");
    DDS_ASSERT(out[0].credentialId == L"late", "people who can sign in here come first");
}

DDS_TEST(user_list_capacity_counts_the_frame_header)
{
    DDS_ASSERT(dds::UserListCapacity(8192, 10, 1032, 1536, 16) == 4,
               "the old buffer held four people");
    DDS_ASSERT(dds::UserListCapacity(32768, 10, 1032, 1536, 16) == 16,
               "the new buffer holds the documented sixteen");
    DDS_ASSERT(dds::UserListCapacity(1032, 10, 1032, 1536, 16) == 0, "no room at all");
}

DDS_TEST(sid_text_check)
{
    DDS_ASSERT(dds::IsSidText(L"S-1-5-21-1-2-3-1001"), "a SID");
    DDS_ASSERT(dds::IsSidText(L"S-1-5-18"), "LocalSystem");
    DDS_ASSERT(!dds::IsSidText(L"S-1-5-21-"), "ends in a dash");
    DDS_ASSERT(!dds::IsSidText(L"S-1-5-21-1 --action=x"), "extra words");
    DDS_ASSERT(!dds::IsSidText(L"S-1-Smith"), "a name");
    DDS_ASSERT(!dds::IsSidText(L""), "empty");
}

// ---- small decisions ----

DDS_TEST(rp_id_comes_from_the_vault_or_the_configuration)
{
    DDS_ASSERT(dds::EffectiveRpId("", "corp.example") == "corp.example", "first sign-in uses the setting");
    DDS_ASSERT(dds::EffectiveRpId("old.example", "corp.example") == "old.example",
               "a registered key keeps the ID it was made for");
}

DDS_TEST(sign_in_messages_belong_to_one_sign_in)
{
    const int slotA = 0, slotB = 0;
    const dds::SignInKey running = { &slotA, 7, 41 };
    DDS_ASSERT(dds::SameSignIn(running, { &slotA, 7, 41 }), "its own answer");
    DDS_ASSERT(!dds::SameSignIn(running, { &slotA, 7, 40 }),
               "the late answer to the attempt before it");
    DDS_ASSERT(!dds::SameSignIn(running, { &slotA, 8, 41 }),
               "another client that got the same slot");
    DDS_ASSERT(!dds::SameSignIn(running, { &slotB, 9, 41 }),
               "another connection that counts to the same number");
    DDS_ASSERT(!dds::SameSignIn({ nullptr, 0, 0 }, { nullptr, 0, 0 }),
               "no client is never a match");
}

DDS_TEST(sign_in_worker_stops_when_replaced)
{
    DDS_ASSERT(!dds::SignInOver(5, 5, false), "runs on");
    DDS_ASSERT(dds::SignInOver(5, 5, true), "cancelled");
    DDS_ASSERT(dds::SignInOver(6, 5, false), "a newer sign-in has the slot");
    DDS_ASSERT(dds::SignInOver(0, 5, false), "the slot was cleared");
}

DDS_TEST(account_lookup_tells_deleted_from_offline)
{
    using dds::AccountLookup;
    DDS_ASSERT(dds::AccountLookupOutcome(true, 0, false, true) == AccountLookup::Use, "found");
    DDS_ASSERT(dds::AccountLookupOutcome(false, 1332, false, true) == AccountLookup::AccountGone, "ERROR_NONE_MAPPED");
    DDS_ASSERT(dds::AccountLookupOutcome(false, 1332, false, false) == AccountLookup::TryLater,
               "Windows also says NONE_MAPPED when no domain controller answers");
    DDS_ASSERT(dds::AccountLookupOutcome(false, 1722, false, true) == AccountLookup::TryLater, "RPC unavailable");
    DDS_ASSERT(dds::AccountLookupOutcome(false, 1332, true, true) == AccountLookup::UseClaimedName,
               "a just-created account has a known name");
    DDS_ASSERT(dds::AccountLookupFailure(AccountLookup::AccountGone).errorCode == IPC_ERROR::ACCOUNT_NOT_FOUND,
               "a deleted account needs code 21");
    DDS_ASSERT(dds::AccountLookupFailure(AccountLookup::TryLater).errorCode == IPC_ERROR::SERVICE_ERROR,
               "a failed lookup must not claim that the account is gone");
}

DDS_TEST(tile_list_reloads_while_empty)
{
    DDS_ASSERT(dds::ShouldReload(true, false, 0, 0), "key plugged in");
    DDS_ASSERT(dds::ShouldReload(true, false, 3, 0), "key plugged in, list already there");
    DDS_ASSERT(!dds::ShouldReload(true, true, 0, 4999), "not yet");
    DDS_ASSERT(dds::ShouldReload(true, true, 0, 5000), "connected, empty, 5 s passed");
    DDS_ASSERT(!dds::ShouldReload(true, true, 2, 60000), "people are listed");
    DDS_ASSERT(!dds::ShouldReload(false, true, 0, 60000), "no key");
}

DDS_TEST(listed_people_survive_a_restarting_bridge)
{
    DDS_ASSERT(dds::KeepListedPeople(2, 0, false, IPC_ERROR::SUCCESS), "bridge not running");
    DDS_ASSERT(dds::KeepListedPeople(2, 0, true, IPC_ERROR::SERVICE_ERROR), "bridge cannot reach the node");
    DDS_ASSERT(!dds::KeepListedPeople(2, 0, true, IPC_ERROR::SUCCESS), "the bridge says that nobody is left");
    DDS_ASSERT(!dds::KeepListedPeople(2, 0, true, IPC_ERROR::UNSUPPORTED_HOST), "a gate must clear the tiles");
    DDS_ASSERT(!dds::KeepListedPeople(2, 1, true, IPC_ERROR::SUCCESS), "a real answer always wins");
    DDS_ASSERT(!dds::KeepListedPeople(0, 0, false, IPC_ERROR::SUCCESS), "nothing to keep");
}

DDS_TEST(a_late_touch_still_gets_its_check)
{
    DDS_ASSERT(dds::DeadlineAfterTouch(60000, 59000) == 59000 + dds::kCheckAfterTouchMs, "touched at the last moment");
    DDS_ASSERT(dds::DeadlineAfterTouch(60000, 1000) == 60000, "an early touch does not shorten the wait");
}

// ---- waiting for a reply ----

namespace TestPipeWait
{

struct Step { uint64_t takesMs; dds::PipeRead result; uint32_t seq; };

// A pipe that plays back a script; its clock only moves when it is read.
struct FakePipe
{
    std::deque<Step> steps;
    uint64_t clock = 0;
    int      reads = 0;

    dds::PipeRead Read(uint32_t sliceMs, uint32_t& seq)
    {
        ++reads;
        if (steps.empty() || steps.front().takesMs > sliceMs)
        {
            if (!steps.empty()) steps.front().takesMs -= sliceMs;
            clock += sliceMs;
            return dds::PipeRead::Timeout;
        }
        const Step s = steps.front();
        steps.pop_front();
        clock += s.takesMs;
        seq = s.seq;
        return s.result;
    }

    dds::PipeRead Wait(uint32_t wantSeq, bool broadcast, uint32_t limitMs, uint32_t sliceMs)
    {
        return dds::ReadReplyFor(wantSeq, broadcast, clock + limitMs, sliceMs,
            [this](uint32_t ms, uint32_t& seq) { return Read(ms, seq); },
            [this] { return clock; });
    }
};

} // namespace TestPipeWait

DDS_TEST(pipe_wait_ends_at_once_when_the_bridge_dies)
{
    TestPipeWait::FakePipe p;
    p.steps = { { 5, dds::PipeRead::Disconnected, 0 } };
    DDS_ASSERT(p.Wait(7, true, 60000, 2000) == dds::PipeRead::Disconnected, "must report the broken pipe");
    DDS_ASSERT(p.clock < 1000, "must not use up the 60 second limit");
    DDS_ASSERT(p.reads == 1, "must not spin on a broken pipe");
}

DDS_TEST(pipe_wait_drops_the_late_reply_to_an_earlier_request)
{
    TestPipeWait::FakePipe p;
    // Reply 1 needs 2.5 s, but the first request gives up after 2 s.
    p.steps = { { 2500, dds::PipeRead::Message, 1 }, { 10, dds::PipeRead::Message, 2 } };
    DDS_ASSERT(p.Wait(1, false, 2000, 2000) == dds::PipeRead::Timeout, "request 1 times out");
    DDS_ASSERT(p.Wait(2, false, 2000, 2000) == dds::PipeRead::Message, "request 2 gets an answer");
    DDS_ASSERT(p.steps.empty(), "the late reply was dropped and reply 2 was taken");
}

DDS_TEST(pipe_wait_keeps_the_overall_limit)
{
    TestPipeWait::FakePipe p;
    for (int i = 0; i < 100; ++i)
        p.steps.push_back({ 900, dds::PipeRead::Message, 1 }); // never the wanted one
    DDS_ASSERT(p.Wait(2, false, 5000, 5000) == dds::PipeRead::Timeout, "stale replies must not extend the wait");
    DDS_ASSERT(p.clock == 5000, "the limit is the limit");
}

DDS_TEST(pipe_wait_broadcast_only_when_asked)
{
    TestPipeWait::FakePipe p;
    p.steps = { { 1, dds::PipeRead::Message, 0 }, { 1, dds::PipeRead::Message, 5 } };
    DDS_ASSERT(p.Wait(5, false, 100, 100) == dds::PipeRead::Message && p.steps.empty(),
               "a request takes only its own reply");
    p.steps = { { 1, dds::PipeRead::Message, 0 } };
    DDS_ASSERT(p.Wait(5, true, 100, 100) == dds::PipeRead::Message, "a sign-in also takes seq id 0");
}

DDS_TEST(pipe_errors_that_need_a_new_connection)
{
    DDS_ASSERT(dds::PipeNeedsReconnect(109) && dds::PipeNeedsReconnect(232) &&
               dds::PipeNeedsReconnect(233) && dds::PipeNeedsReconnect(234), "dead or out-of-step pipe");
    DDS_ASSERT(!dds::PipeNeedsReconnect(0) && !dds::PipeNeedsReconnect(997) &&
               !dds::PipeNeedsReconnect(995), "pending or cancelled I/O keeps the pipe");
}

DDS_TEST(send_reconnects_once_after_a_bridge_restart)
{
    bool open = true; // looks connected, but the bridge behind it is gone
    bool alive = false;
    int connects = 0, sends = 0;
    auto connect   = [&] { if (!open) { ++connects; open = true; alive = true; } return true; };
    auto send      = [&] { ++sends; if (!alive) { open = false; return false; } return true; };
    auto connected = [&] { return open; };
    DDS_ASSERT(dds::SendWithReconnect(connect, send, connected), "the second try must succeed");
    DDS_ASSERT(connects == 1 && sends == 2, "exactly one reconnect");
}

DDS_TEST(send_does_not_repeat_on_a_live_pipe)
{
    int sends = 0;
    DDS_ASSERT(!dds::SendWithReconnect([] { return true; }, [&] { ++sends; return false; }, [] { return true; }),
               "a refused request is an error");
    DDS_ASSERT(sends == 1, "it must not be sent twice");
    sends = 0;
    DDS_ASSERT(!dds::SendWithReconnect([] { return false; }, [&] { ++sends; return true; }, [] { return false; }),
               "no bridge");
    DDS_ASSERT(sends == 0, "nothing is sent without a connection");
}

// ---- several keys plugged in ----

namespace TestKeys
{
struct Attempt
{
    bool success = false, cancelled = false, timedOut = false, noCredentialPresent = false;
    int  key = -1;
};
}

DDS_TEST(keys_the_registered_one_is_found_in_any_slot)
{
    using dds::KeyProbe;
    std::vector<size_t> touched;
    const auto order = dds::KeysToTry({ KeyProbe::NoMatch, KeyProbe::Unknown, KeyProbe::Match });
    DDS_ASSERT(order.size() == 2 && order[0] == 2 && order[1] == 1,
               "the matching key comes first; a key that said no is never asked for a touch");
    const auto r = dds::TryKeysInOrder<TestKeys::Attempt>(order, [&](size_t i) {
        touched.push_back(i);
        TestKeys::Attempt a; a.success = true; a.key = static_cast<int>(i); return a; });
    DDS_ASSERT(r.success && r.key == 2 && touched.size() == 1, "only the matching key may blink");
}

DDS_TEST(keys_none_registered)
{
    using dds::KeyProbe;
    int tries = 0;
    const auto r = dds::TryKeysInOrder<TestKeys::Attempt>(
        dds::KeysToTry({ KeyProbe::NoMatch, KeyProbe::NoMatch }),
        [&](size_t) { ++tries; return TestKeys::Attempt(); });
    DDS_ASSERT(tries == 0 && !r.success && r.noCredentialPresent, "no key matches: say so without a touch");
}

DDS_TEST(keys_a_real_failure_is_kept_and_the_next_key_is_tried)
{
    const auto r = dds::TryKeysInOrder<TestKeys::Attempt>({ 0, 1, 2 }, [](size_t i) {
        TestKeys::Attempt a; a.key = static_cast<int>(i);
        a.noCredentialPresent = i != 1; return a; });
    DDS_ASSERT(r.key == 1 && !r.noCredentialPresent, "the locked key explains more than 'not registered'");
    int tries = 0;
    const auto c = dds::TryKeysInOrder<TestKeys::Attempt>({ 0, 1 }, [&](size_t) {
        ++tries; TestKeys::Attempt a; a.cancelled = true; return a; });
    DDS_ASSERT(c.cancelled && tries == 1, "a cancel ends the search");
}

DDS_TEST(keys_probe_status)
{
    using dds::KeyProbe;
    DDS_ASSERT(dds::ProbeFromCtapStatus(0x00) == KeyProbe::Match, "assertion returned");
    DDS_ASSERT(dds::ProbeFromCtapStatus(0x2E) == KeyProbe::NoMatch, "NO_CREDENTIALS");
    DDS_ASSERT(dds::ProbeFromCtapStatus(0x36) == KeyProbe::Unknown, "PIN needed: may still be the right key");
}

// ---- stored passwords ----

namespace TestVaultRules
{
struct Entry { std::wstring userSid; std::vector<uint8_t> credentialId; int version; };
}

DDS_TEST(vault_only_a_missing_file_is_empty)
{
    DDS_ASSERT(dds::VaultFileMissing(2) && dds::VaultFileMissing(3), "not there yet");
    // 5 = access denied, 32 = sharing violation (virus scanner, backup).
    DDS_ASSERT(!dds::VaultFileMissing(5) && !dds::VaultFileMissing(32) && !dds::VaultFileMissing(33),
               "a file that cannot be opened must never count as empty: the next save would erase it");
}

DDS_TEST(vault_a_new_claim_replaces_every_old_key_of_that_person)
{
    using TestVaultRules::Entry;
    std::vector<Entry> v = { { L"S-1", { 1 }, 1 }, { L"S-1", { 2 }, 1 }, { L"S-2", { 3 }, 1 } };
    dds::PutOnlyEntry(v, Entry{ L"S-1", { 9 }, 2 });
    DDS_ASSERT(v.size() == 2, "the old keys hold a password that no longer works");
    DDS_ASSERT(v[0].userSid == L"S-2" && v[1].credentialId[0] == 9, "other people stay");
}

DDS_TEST(vault_put_replaces_the_same_key_only)
{
    using TestVaultRules::Entry;
    std::vector<Entry> v = { { L"S-1", { 1 }, 1 }, { L"S-1", { 2 }, 1 } };
    dds::PutEntry(v, Entry{ L"S-1", { 2 }, 2 });
    DDS_ASSERT(v.size() == 2 && v[0].version == 1 && v[1].version == 2, "the other key is untouched");
}

// ---- credential ids ----

DDS_TEST(base64url_keeps_the_exact_length)
{
    // The tray's and the enrol tool's own decoders added zero bytes for each
    // '=' of padding, so an administrator key whose id is not a multiple of
    // three bytes long was never recognised for approvals.
    for (size_t len = 1; len <= 70; ++len)
    {
        std::vector<uint8_t> raw(len);
        for (size_t i = 0; i < len; ++i) raw[i] = static_cast<uint8_t>(i * 37 + 1);
        const std::string enc = dds::Base64UrlEncode(raw.data(), raw.size());
        DDS_ASSERT(dds::Base64UrlDecode(enc) == raw, "round trip must give the same bytes");
        std::string padded = enc;
        while (padded.size() % 4) padded.push_back('=');
        DDS_ASSERT(dds::Base64UrlDecode(padded) == raw, "padding must not add bytes");
    }
}

DDS_TEST(base64url_rejects_garbage)
{
    DDS_ASSERT(dds::Base64UrlDecode("ab\xC3\xA9").empty(), "bytes outside the alphabet");
    DDS_ASSERT(dds::Base64UrlDecode("abcde").empty(), "impossible length");
    DDS_ASSERT(dds::Base64UrlDecode("").empty(), "empty");
}
