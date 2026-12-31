// test_tray_rules.cpp
// Decisions of the tray agent and the enrol tool.
//
// Included by test_main.cpp and test_portable.cpp -- do NOT compile separately.

#include <string>
#include <vector>
#include "../DdsCommon/JsonLite.h"
#include "../DdsCommon/TrayRules.h"

DDS_TEST(tray_preflight_asks_for_administrator_first)
{
    using dds::TrayPreflight;
    using dds::TrayStep;
    // Normal session: the data folder and the node's pipe are closed to it.
    DDS_ASSERT(TrayPreflight(false, 5, 5) == TrayStep::NeedElevation, "access denied on both");
    DDS_ASSERT(TrayPreflight(false, 5, 0) == TrayStep::NeedElevation, "vault closed");
    DDS_ASSERT(TrayPreflight(false, 2, 5) == TrayStep::NeedElevation, "no vault yet, pipe closed");
    DDS_ASSERT(TrayPreflight(false, 5, 2) == TrayStep::NeedElevation,
               "without rights it is not known whether the node is really down");
    DDS_ASSERT(TrayPreflight(false, 0, 0) == TrayStep::Proceed, "a PC that opened both to this person");
}

DDS_TEST(tray_preflight_elevated)
{
    using dds::TrayPreflight;
    using dds::TrayStep;
    DDS_ASSERT(TrayPreflight(true, 0, 0) == TrayStep::Proceed, "all fine");
    DDS_ASSERT(TrayPreflight(true, 2, 0) == TrayStep::Proceed, "first enrolment: no vault file yet");
    DDS_ASSERT(TrayPreflight(true, 0, 2) == TrayStep::NodeDown, "node not running");
    DDS_ASSERT(TrayPreflight(true, 0, 2, false) == TrayStep::Proceed, "a refresh does not need the node");
    DDS_ASSERT(TrayPreflight(true, 0, 5) == TrayStep::Proceed,
               "elevated but refused: the node's own answer explains it");
}

DDS_TEST(tray_args_round_trip)
{
    const dds::TrayAction all[] = { dds::TrayAction::Enroll, dds::TrayAction::Refresh, dds::TrayAction::Approve,
                                    dds::TrayAction::Setup, dds::TrayAction::Status };
    for (dds::TrayAction a : all)
    {
        dds::TrayArgs in;
        in.action  = a;
        in.userSid = L"S-1-5-21-1-2-3-1001";
        const std::wstring line = dds::BuildTrayArgs(in);
        const size_t sp = line.find(L' ');
        DDS_ASSERT(sp != std::wstring::npos, "two words");
        const dds::TrayArgs out = dds::ParseTrayArgs({ line.substr(0, sp), line.substr(sp + 1) });
        DDS_ASSERT(out.action == a && out.userSid == in.userSid,
                   "the elevated copy must do the same step for the same person");
    }
}

DDS_TEST(tray_args_refuse_what_they_do_not_know)
{
    dds::TrayArgs out = dds::ParseTrayArgs({ L"--minimized" });
    DDS_ASSERT(!out.refused && out.action == dds::TrayAction::None && out.userSid.empty(), "autostart entry");
    DDS_ASSERT(out.minimized, "Windows started it, so a second copy ends without a message");
    DDS_ASSERT(!dds::ParseTrayArgs({}).refused, "started from the Start menu");

    const std::wstring sid = L"--user-sid=S-1-5-21-1-2-3-1001";
    const std::vector<std::vector<std::wstring>> wrong = {
        { L"--action=format" }, { L"--user-sid=bob" }, { L"--user-sid=" }, { L"--action=" }, { L"" },
        { L"--action=status", L"--action=setup" }, { sid, sid }, { L"--minimized", L"--minimized" },
        { L"--action=status", L"--purpose" }, { L"--action=status", L"setup" },
    };
    for (const auto& line : wrong)
    {
        out = dds::ParseTrayArgs(line);
        DDS_ASSERT(out.refused, "never guess");
        DDS_ASSERT(out.action == dds::TrayAction::None && out.userSid.empty(), "nothing is left to run");
    }

    dds::TrayArgs bad;
    bad.action  = dds::TrayAction::Enroll;
    bad.userSid = L"S-1-5-21-1 --action=setup";
    DDS_ASSERT(dds::BuildTrayArgs(bad) == L"--action=enroll", "a malformed SID must not reach the command line");
}

DDS_TEST(admin_grant_request_keeps_an_id_inside_its_quotes)
{
    dds::AdminGrantRequest r;
    r.subjectUrn   = "urn:vouchsafe:a b.c\",\"purpose\":\"dds:admin";
    r.purpose      = "dds:session";
    r.credentialId = "Y3JlZA";
    r.signature    = "c2ln";
    std::string json = dds::AdminGrantJson(r);
    DDS_ASSERT(dds::JsonStringField(json, "subject_urn") == r.subjectUrn, "the ID arrives as it is");
    DDS_ASSERT(dds::JsonStringField(json, "purpose") == "dds:session", "and adds nothing");
    DDS_ASSERT(json.find("\"purpose\":\"dds:admin") == std::string::npos, "no second purpose");
    DDS_ASSERT(json.front() == '{' && json.back() == '}' && json.find(",}") == std::string::npos, "well formed");

    r.purpose = "";
    json = dds::AdminGrantJson(r);
    DDS_ASSERT(json.find("\"purpose\":null}") != std::string::npos, "revoke everything");
    DDS_ASSERT(dds::EscapeJson("a\\b\n\x1f\"") == "a\\\\b\\u000a\\u001f\\\"", "backslash, controls, quote");
    size_t pos = 0;
    const std::string odd = "t\t\"\\ \xC3\xA9";
    DDS_ASSERT(dds::ReadJsonString(dds::EscapeJson(odd) + "\"", pos) == odd, "read back");
}

DDS_TEST(admin_renew_request_carries_the_touch_and_nothing_else)
{
    dds::AdminGrantRequest r;
    r.subjectUrn        = "urn:vouchsafe:not.sent";
    r.credentialId      = "Y3JlZA";
    r.challengeId       = "chall";
    r.authenticatorData = "YXV0aA";
    r.clientDataHash    = "aGFzaA";
    r.signature         = "c2ln";
    const std::string json = dds::AdminRenewJson(r);
    DDS_ASSERT(json == "{\"credential_id\":\"Y3JlZA\",\"challenge_id\":\"chall\","
                       "\"authenticator_data\":\"YXV0aA\",\"client_data_hash\":\"aGFzaA\","
                       "\"signature\":\"c2ln\"}",
               "the node refuses any other field");
}

DDS_TEST(approval_list_says_what_it_left_out)
{
    DDS_ASSERT(dds::ApprovalLeftOutText(0).empty(), "nothing to say");
    DDS_ASSERT(dds::ApprovalLeftOutText(1).find(L"1 entry is not shown") == 0, "one");
    DDS_ASSERT(dds::ApprovalLeftOutText(3).find(L"3 entries are not shown") == 0, "several");
}

DDS_TEST(password_change_unreadable_vault_is_never_recorded_as_handled)
{
    using dds::PasswordChangeDecision;
    using dds::VaultKnowledge;
    auto d = PasswordChangeDecision(1000, 5000, 300, VaultKnowledge::Unreadable);
    DDS_ASSERT(d.prompt, "the person must be told");
    DDS_ASSERT(!d.storeBaseline, "the change must not be marked as handled");
    d = PasswordChangeDecision(0, 5000, 300, VaultKnowledge::Unreadable);
    DDS_ASSERT(!d.prompt && !d.storeBaseline, "first run: nothing to compare with, nothing recorded");
}

DDS_TEST(password_change_decision_cases)
{
    using dds::PasswordChangeDecision;
    using dds::VaultKnowledge;
    auto d = PasswordChangeDecision(1000, 5000, 300, VaultKnowledge::Has);
    DDS_ASSERT(d.prompt && !d.storeBaseline, "enrolled: prompt, record only after the refresh");
    d = PasswordChangeDecision(1000, 5000, 300, VaultKnowledge::None);
    DDS_ASSERT(!d.prompt && d.storeBaseline, "not enrolled: silent");
    d = PasswordChangeDecision(1000, 1300, 300, VaultKnowledge::Has);
    DDS_ASSERT(!d.prompt && !d.storeBaseline, "rounding is not a change");
    d = PasswordChangeDecision(0, 5000, 300, VaultKnowledge::Has);
    DDS_ASSERT(!d.prompt && d.storeBaseline, "first run records the start value");
    d = PasswordChangeDecision(1000, 0, 300, VaultKnowledge::Has);
    DDS_ASSERT(!d.prompt && !d.storeBaseline, "unknown time");
}

DDS_TEST(password_change_asks_once_per_change)
{
    using dds::AlreadyAsked;
    using dds::VaultKnowledge;
    DDS_ASSERT(!AlreadyAsked(0, 5000, 300, true, VaultKnowledge::Has), "never asked");
    DDS_ASSERT(AlreadyAsked(5000, 5010, 300, true, VaultKnowledge::Has), "not every minute");
    DDS_ASSERT(!AlreadyAsked(5000, 5010, 300, false, VaultKnowledge::Has), "again at the next unlock");
    DDS_ASSERT(AlreadyAsked(5000, 5010, 300, false, VaultKnowledge::Unreadable),
               "people without a key must not be asked at every unlock");
    DDS_ASSERT(!AlreadyAsked(5000, 9000, 300, true, VaultKnowledge::Unreadable), "changed once more");
}

DDS_TEST(enrolled_accounts_list_round_trip)
{
    using dds::KnowledgeFromList;
    using dds::VaultKnowledge;
    const std::wstring a = L"S-1-5-21-1-2-3-1001", b = L"S-1-5-21-1-2-3-1002";
    const std::wstring data = dds::JoinMultiSz({ b, a, b, L"" });
    DDS_ASSERT(data == a + std::wstring(1, L'\0') + b + std::wstring(2, L'\0'),
               "sorted, no duplicates, ended with two NULs");
    const auto sids = dds::SplitMultiSz(data);
    DDS_ASSERT(sids.size() == 2 && sids[0] == a && sids[1] == b, "read back");
    DDS_ASSERT(dds::JoinMultiSz(sids) == data, "an unchanged list is not written again");
    DDS_ASSERT(dds::SplitMultiSz(dds::JoinMultiSz({})).empty(), "nobody enrolled");
    DDS_ASSERT(dds::SplitMultiSz(L"").empty(), "empty value");

    DDS_ASSERT(KnowledgeFromList(true, sids, a) == VaultKnowledge::Has, "listed");
    DDS_ASSERT(KnowledgeFromList(true, sids, L"S-1-5-21-1-2-3-100") == VaultKnowledge::None, "not listed");
    DDS_ASSERT(KnowledgeFromList(true, {}, a) == VaultKnowledge::None, "known to be empty");
    DDS_ASSERT(KnowledgeFromList(false, {}, a) == VaultKnowledge::Unreadable, "not published is not 'none'");
    DDS_ASSERT(KnowledgeFromList(true, sids, L"") == VaultKnowledge::Unreadable, "own SID unknown");
}

DDS_TEST(password_check_outcomes)
{
    using dds::PasswordCheck;
    using dds::PasswordCheckOutcome;
    DDS_ASSERT(PasswordCheckOutcome(0) == PasswordCheck::Ok, "accepted");
    DDS_ASSERT(PasswordCheckOutcome(1326) == PasswordCheck::Wrong, "ERROR_LOGON_FAILURE");
    DDS_ASSERT(PasswordCheckOutcome(1311) == PasswordCheck::CannotVerify, "no logon servers");
    DDS_ASSERT(PasswordCheckOutcome(1909) == PasswordCheck::CannotVerify, "account locked");
    DDS_ASSERT(PasswordCheckOutcome(1385) == PasswordCheck::Ok,
               "hardened PCs refuse network logon after they checked the password");
}

DDS_TEST(refresh_updates_the_key_that_was_used)
{
    const std::vector<uint8_t> oldKey = { 1 }, newKey = { 2 }, stranger = { 3 };
    auto t = dds::SelectRefreshTargets({ oldKey }, oldKey);
    DDS_ASSERT(t.found && t.index == 0 && t.others == 0, "one key");
    t = dds::SelectRefreshTargets({ oldKey, newKey }, newKey);
    DDS_ASSERT(t.found && t.index == 1 && t.others == 1, "the newer of two keys");
    t = dds::SelectRefreshTargets({ oldKey, newKey }, stranger);
    DDS_ASSERT(!t.found && t.others == 2, "an unknown key updates nothing");
}

DDS_TEST(refresh_text_names_the_keys_that_are_left)
{
    DDS_ASSERT(dds::RefreshDoneText(0).find(L"other key") == std::wstring::npos, "one key: nothing left to do");
    DDS_ASSERT(dds::RefreshDoneText(1).find(L"1 other key ") != std::wstring::npos, "one other key");
    DDS_ASSERT(dds::RefreshDoneText(3).find(L"3 other keys") != std::wstring::npos, "several other keys");
}

DDS_TEST(admin_texts_do_not_send_people_in_a_circle)
{
    using dds::AdminState;
    DDS_ASSERT(dds::DetermineAdminState(true, false, 1) == AdminState::AdminOnThisPc, "key known here");
    DDS_ASSERT(dds::DetermineAdminState(false, true, 0) == AdminState::NoAdminYet, "setup open");
    DDS_ASSERT(dds::DetermineAdminState(true, true, 0) == AdminState::NoAdminYet,
               "the key of an earlier domain cannot approve anybody");
    DDS_ASSERT(dds::DetermineAdminState(false, false, 1) == AdminState::AdminElsewhere, "second PC");
    DDS_ASSERT(dds::DetermineAdminState(false, false, -1) == AdminState::AdminElsewhere, "node did not say");
    DDS_ASSERT(dds::DetermineAdminState(false, false, 0) == AdminState::NoAdminSetupClosed,
               "no administrator, and none can be created here");

    DDS_ASSERT(dds::ApproveBlockedText(AdminState::AdminOnThisPc) == nullptr, "approval can run");
    DDS_ASSERT(dds::AdminSetupBlockedText(AdminState::NoAdminYet) == nullptr, "setup can run");

    const std::wstring approve = dds::ApproveBlockedText(AdminState::AdminElsewhere);
    const std::wstring setup   = dds::AdminSetupBlockedText(AdminState::AdminElsewhere);
    DDS_ASSERT(approve.find(L"Admin Setup") == std::wstring::npos, "must not point to a step that is closed");
    DDS_ASSERT(setup.find(L"Approve Enrollments") == std::wstring::npos, "approving does not make an admin");
    // The console approves with the same remembered key, so on this PC it fails too.
    DDS_ASSERT(approve.find(L"Console") == std::wstring::npos &&
               approve.find(L"on the PC where the administrator was created") != std::wstring::npos,
               "approving works on the administrator's PC only");
    // Making a person an admin gives them no signing key: the second PC has
    // to ask first. The words of the console button.
    DDS_ASSERT(setup.find(L"Make this person an admin") == std::wstring::npos, "that alone does not help");
    DDS_ASSERT(setup.find(L"DDS Console on that PC") != std::wstring::npos &&
               setup.find(L"Make THIS PC able to approve") != std::wstring::npos, "how to add another");
    DDS_ASSERT(std::wstring(dds::ApproveBlockedText(AdminState::NoAdminYet)).find(L"Admin Setup")
               != std::wstring::npos, "with no admin yet, setup is the right step");

    const std::wstring closed = dds::AdminSetupBlockedText(AdminState::NoAdminSetupClosed);
    DDS_ASSERT(closed.find(L"already has") == std::wstring::npos, "must not claim that an administrator exists");
    DDS_ASSERT(closed == dds::ApproveBlockedText(AdminState::NoAdminSetupClosed), "the same way out for both");
    // DDS Console offers this step only at the end of its New Domain wizard; the
    // tray of that PC offers it until there is an administrator.
    DDS_ASSERT(closed.find(L"PC where the domain was created") != std::wstring::npos &&
               closed.find(L"Admin Setup") != std::wstring::npos &&
               closed.find(L"Console") == std::wstring::npos, "a way that exists");
}

DDS_TEST(trusted_root_count_from_status)
{
    DDS_ASSERT(dds::TrustedRootCount(200, "{\"peer_id\":\"x\",\"trusted_roots\":2}") == 2, "two");
    DDS_ASSERT(dds::TrustedRootCount(200, "{\"trusted_roots\": 0}") == 0, "none");
    DDS_ASSERT(dds::TrustedRootCount(200, "{\"peer_id\":\"x\"}") == -1, "field missing");
    DDS_ASSERT(dds::TrustedRootCount(200, "{\"trusted_roots\":null}") == -1, "not a number");
    DDS_ASSERT(dds::TrustedRootCount(503, "{\"trusted_roots\":0}") == -1, "failed request");
    DDS_ASSERT(dds::TrustedRootCount(0, "") == -1, "no answer");
}

DDS_TEST(approval_list_shows_name_and_state_first)
{
    const std::wstring waiting = dds::ApprovalListItem(L"Jane Smith", L"urn:vouchsafe:x.y", false);
    DDS_ASSERT(waiting.find(L"Jane Smith") == 0, "name first");
    DDS_ASSERT(waiting.find(L"Waiting for approval") < waiting.find(L"urn:"), "state before the identity");
    DDS_ASSERT(dds::ApprovalListItem(L"Jane", L"u", true).find(L"Approved") != std::wstring::npos, "approved");
    DDS_ASSERT(dds::ApprovalListItem(L"", L"u", true).find(L"(no name)") == 0, "never an empty line");
}

// ---- enrolment ----

DDS_TEST(node_problem_is_found_before_the_password)
{
    using dds::NodeLink;
    using dds::NodeProblem;
    using dds::UserMsg;
    using dds::UserText;
    DDS_ASSERT(NodeProblem(true, NodeLink::Answered, UserMsg::EnrollNotReady, 200, "").empty(), "ready");
    DDS_ASSERT(NodeProblem(false, NodeLink::NotRunning, UserMsg::EnrollNotReady, 0, "")
               == UserText(UserMsg::EnrollNotReady), "node down");
    DDS_ASSERT(NodeProblem(false, NodeLink::AccessDenied, UserMsg::EnrollNotReady, 0, "")
               == UserText(UserMsg::NodePermissionDenied), "closed pipe is not 'not running'");
    DDS_ASSERT(NodeProblem(true, NodeLink::Answered, UserMsg::EnrollNotReady, 403, "Ask your administrator.")
               == L"Ask your administrator.", "refused: the node's own sentence");
    DDS_ASSERT(NodeProblem(true, NodeLink::Answered, UserMsg::EnrollNotReady, 403, "")
               == UserText(UserMsg::NodePermissionDenied), "refused without a sentence");
    DDS_ASSERT(NodeProblem(true, NodeLink::Answered, UserMsg::EnrollNotReady, 400, "Bad device").empty(),
               "an older node rejects the question itself; that says nothing about the enrolment");
}

DDS_TEST(refused_enrolment_leaves_nothing_behind)
{
    using dds::EnrollSave;
    std::vector<int> vault = { 1 };
    const auto store  = [&] { vault.push_back(2); return true; };
    const auto remove = [&] { vault.pop_back(); return true; };

    DDS_ASSERT(dds::StoreAndRegister(store, [] { return false; }, remove) == EnrollSave::NotRegistered, "refused");
    DDS_ASSERT(vault == std::vector<int>{ 1 }, "the vault is as it was before");

    DDS_ASSERT(dds::StoreAndRegister(store, [] { return true; }, remove) == EnrollSave::Registered, "accepted");
    DDS_ASSERT(vault.size() == 2, "the new key stays");

    bool asked = false;
    DDS_ASSERT(dds::StoreAndRegister([] { return false; }, [&] { asked = true; return true; }, remove)
               == EnrollSave::NotStored, "vault not writable");
    DDS_ASSERT(!asked, "a key without a stored password must not be sent to the node");

    DDS_ASSERT(dds::StoreAndRegister(store, [] { return false; }, [] { return false; })
               == EnrollSave::LeftOnThisPcOnly, "a failed clean-up is not reported as 'nothing was saved'");
}

DDS_TEST(enrol_texts_name_the_next_step)
{
    const std::wstring done = dds::EnrollDoneText(L"Jane");
    DDS_ASSERT(done.find(L"Jane") != std::wstring::npos, "who");
    DDS_ASSERT(done.find(L"administrator to approve") != std::wstring::npos, "the approval is still missing");
    DDS_ASSERT(done.find(L"urn:") == std::wstring::npos, "no internal identity");
    DDS_ASSERT(dds::EnrollNotSavedText(L"").find(L"Nothing was saved") != std::wstring::npos, "no reason known");
    DDS_ASSERT(dds::EnrollNotSavedText(L"DDS is busy.").find(L"DDS is busy.") != std::wstring::npos, "with a reason");
}

// ---- status ----

DDS_TEST(status_is_honest_without_administrator_rights)
{
    dds::TrayStatus s;
    s.version     = L"1.8.5";
    s.provisioned = true;
    s.myKey       = dds::VaultKnowledge::Has;
    std::wstring t = dds::StatusText(s);
    DDS_ASSERT(t.find(L"1.8.5") != std::wstring::npos, "version");
    DDS_ASSERT(t.find(L"DDS service: running") != std::wstring::npos, "a closed pipe still means running");
    DDS_ASSERT(t.find(L"registered on this PC") != std::wstring::npos, "own key");
    DDS_ASSERT(t.find(L"Registered people") == std::wstring::npos, "a number that is not known is not shown");

    s.serviceProblem = dds::UserText(dds::UserMsg::ServiceNotRunning);
    s.provisioned    = false;
    s.myKey          = dds::VaultKnowledge::None;
    s.peopleKnown    = true;
    s.people         = 3;
    t = dds::StatusText(s);
    DDS_ASSERT(t.find(L"is not running") != std::wstring::npos, "problem");
    DDS_ASSERT(t.find(L"not part of a DDS domain") != std::wstring::npos, "not set up");
    DDS_ASSERT(t.find(L"not registered on this PC") != std::wstring::npos, "no key");
    DDS_ASSERT(t.find(L"Registered people: 3") != std::wstring::npos, "number");
}
