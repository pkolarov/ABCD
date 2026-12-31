// test_malformed_input.cpp
// Damaged and hostile input for every parser in DdsCommon/. The build with
// sanitizers and a checked standard library (build_portable_tests.sh) turns a
// read outside the input into a failure.
//
// Included by test_main.cpp and test_portable.cpp -- do NOT compile separately.

#include <cstdint>
#include <string>
#include <vector>
#include "../DdsCommon/Base64Url.h"
#include "../DdsCommon/JsonLite.h"
#include "../DdsCommon/NodeAddress.h"
#include "../DdsCommon/TextUtil.h"
#include "../DdsCommon/TrayRules.h"
#include "../DdsCommon/UserListRules.h"
#include "../DdsCommon/UserMessages.h"

namespace TestMalformed
{

// The same numbers in every run, so a failure can be repeated.
struct Dice
{
    uint32_t state = 20260907u;
    uint32_t Roll(uint32_t n)
    {
        state = state * 1664525u + 1013904223u;
        return (state >> 8) % n;
    }
};

static const char* const kReply =
    "{\"users\":[{\"subject_urn\":\"urn:vouchsafe:S-1-5-21-1.ab\",\"display_name\":\"J\\u00fcrgen "
    "\\ud83d\\udd11 \\\"X\\\"\",\"vouched\":true},{\"display_name\":\"\\\\\",\"groups\":[\"Users\",\"a\"]}],"
    "\"groups\":[\"Users\",\"Remote \\\"X\\\"\"],\"expires_at\": 1712957100,\"vouched\" : false,"
    "\"message\":\"Zo\xC3\xAB is not approved. Ask your administrator.\"}";

// Reads the text with every reader. True when the results are usable.
static bool ReadAll(const std::string& json)
{
    bool ok = true;
    for (const char* key : { "users", "groups", "expires_at", "vouched", "message", "display_name", "" })
    {
        const std::string text = dds::JsonStringField(json, key);
        ok = ok && text.size() <= json.size();
        const std::string narrow = dds::NarrowUtf8(dds::WidenUtf8(text));
        ok = ok && dds::NarrowUtf8(dds::WidenUtf8(narrow)) == narrow;
        dds::JsonUint64Field(json, key);
        dds::JsonBoolField(json, key, true);
        for (const std::string& e : dds::JsonObjectArrayField(json, key))
        {
            ok = ok && e.size() >= 2 && e.front() == '{' && e.back() == '}';
            dds::JsonStringField(e, "display_name");
        }
        for (const std::string& e : dds::JsonStringArrayField(json, key))
            ok = ok && e.size() <= json.size();
    }
    dds::TrustedRootCount(200, json);

    dds::NodeFailure f;
    f.call    = dds::NodeCall::Enroll;
    f.status  = 400;
    f.code    = dds::JsonStringField(json, "error");
    f.message = dds::JsonStringField(json, "message");
    const std::wstring shown = dds::NodeFailureText(f);
    ok = ok && !shown.empty();
    for (wchar_t c : shown)
        ok = ok && c >= 0x20 && c != 0x7F;
    return ok;
}

} // namespace TestMalformed

DDS_TEST(malformed_json_cut_off_anywhere)
{
    const std::string reply = TestMalformed::kReply;
    DDS_ASSERT(dds::JsonObjectArrayField(reply, "users").size() == 2, "setup: the whole reply is readable");
    for (size_t n = 0; n <= reply.size(); ++n)
        DDS_ASSERT(TestMalformed::ReadAll(reply.substr(0, n)), "a cut-off reply gives usable values or none");
}

DDS_TEST(malformed_json_with_changed_bytes)
{
    static const char kSpecial[] = "\"\\{}[]:,u0 \n\x00\x80\xE2\xF4\xFF";
    TestMalformed::Dice dice;
    bool ok = true;
    for (int round = 0; round < 20000; ++round)
    {
        std::string s = TestMalformed::kReply;
        for (uint32_t k = 1 + dice.Roll(6); k > 0; --k)
        {
            const size_t at = dice.Roll(static_cast<uint32_t>(s.size()));
            switch (dice.Roll(3))
            {
            case 0:  s[at] = kSpecial[dice.Roll(sizeof(kSpecial) - 1)]; break;
            case 1:  s.erase(at, 1 + dice.Roll(4)); break;
            default: s.insert(at, 1, kSpecial[dice.Roll(sizeof(kSpecial) - 1)]); break;
            }
        }
        ok = ok && TestMalformed::ReadAll(s);
    }
    DDS_ASSERT(ok, "a damaged reply gives usable values or none");
}

DDS_TEST(json_value_that_reads_like_a_key)
{
    // People and groups may be called anything.
    const std::string user =
        "{\"display_name\":\"vouched\",\"subject_urn\":\"credential_id\",\"credential_id\":\"AQ\",\"vouched\":true}";
    DDS_ASSERT(dds::JsonBoolField(user, "vouched", false), "a person called 'vouched' stays approved");
    DDS_ASSERT(dds::JsonStringField(user, "credential_id") == "AQ", "the key, not the value before it");

    const std::string claim =
        "{\"full_name\":\"groups\",\"description\" : \"username\",\"username\"\t:\"jane\",\"groups\":[\"Users\"]}";
    DDS_ASSERT(dds::JsonStringField(claim, "username") == "jane", "account name");
    DDS_ASSERT(dds::JsonStringArrayField(claim, "groups").size() == 1, "groups");
    DDS_ASSERT(dds::JsonStringField("{\"a\":\"message\"}", "message").empty(), "a value is never a key");
    DDS_ASSERT(dds::JsonStringField("{\"a\":[\"message\",\"b:c\"]}", "message").empty(), "nor in an array");
}

DDS_TEST(malformed_json_escapes)
{
    using dds::JsonStringField;
    DDS_ASSERT(JsonStringField("{\"m\":\"a\\", "m") == "a\\", "a backslash at the end");
    for (const char* s : { "{\"m\":\"\\u", "{\"m\":\"\\u1", "{\"m\":\"\\u123" })
        DDS_ASSERT(JsonStringField(s, "m").compare(0, 1, "?") == 0, "an escape that is cut off");
    DDS_ASSERT(JsonStringField("{\"m\":\"\\ud83d\"}", "m") == "?", "half a pair");
    DDS_ASSERT(JsonStringField("{\"m\":\"\\ud83d\\u0041\"}", "m") == "?A", "half a pair, then a letter");
    DDS_ASSERT(JsonStringField("{\"m\":\"\\udd11\\ud83d\"}", "m") == "??", "a pair the wrong way round");
    DDS_ASSERT(dds::JsonUint64Field("{\"n\":99999999999999999999999}", "n") == UINT64_MAX, "too large a number");
    DDS_ASSERT(dds::JsonUint64Field("{\"n\":-1}", "n") == 0, "a negative number");
}

DDS_TEST(malformed_utf8)
{
    using dds::WidenUtf8;
    DDS_ASSERT(WidenUtf8("\xC3") == L"?" && WidenUtf8("\xE2\x82") == L"??" &&
               WidenUtf8("\xF0\x9F\x94") == L"???", "cut off");
    DDS_ASSERT(WidenUtf8("\x80" "a") == L"?a", "a continuation byte on its own");
    DDS_ASSERT(WidenUtf8("\xED\xA0\x80") == L"???", "a surrogate");
    DDS_ASSERT(WidenUtf8("\xF4\x90\x80\x80") == L"????", "beyond the last character");
    DDS_ASSERT(WidenUtf8("\xC0\xAF") == L"??" && WidenUtf8("\xE0\x80\xAF") == L"???" &&
               WidenUtf8("\xF0\x80\x80\xAF") == L"????", "a '/' written too long is not a '/'");
    DDS_ASSERT(WidenUtf8(std::string("a\0b", 3)) == std::wstring(L"a\0b", 3), "a NUL does not end the text");

    std::wstring lone(1, static_cast<wchar_t>(0xD83D));
    DDS_ASSERT(dds::NarrowUtf8(lone) == "?", "half a pair at the end");
    DDS_ASSERT(dds::NarrowUtf8(lone + L"A") == "?A", "half a pair before a letter");
}

DDS_TEST(malformed_base64url)
{
    using dds::Base64UrlDecode;
    DDS_ASSERT(Base64UrlDecode("").empty() && Base64UrlDecode("=").empty() && Base64UrlDecode("====").empty(),
               "nothing in it");
    DDS_ASSERT(Base64UrlDecode("A").empty() && Base64UrlDecode("AAAAA").empty(), "an impossible length");
    DDS_ASSERT(Base64UrlDecode("AA=A").empty() && Base64UrlDecode("AA\nA").empty(), "rubbish in the middle");
    DDS_ASSERT(Base64UrlDecode(std::string("AA\0A", 4)).empty(), "a NUL in the middle");
    TestMalformed::Dice dice;
    bool ok = true;
    for (int round = 0; round < 5000; ++round)
    {
        std::string s(dice.Roll(40), 'A');
        for (char& c : s)
            c = static_cast<char>(dice.Roll(256));
        ok = ok && Base64UrlDecode(s).size() <= s.size() * 3 / 4;
    }
    DDS_ASSERT(ok, "never more bytes than the text can hold");
}

DDS_TEST(malformed_sid_text)
{
    for (const wchar_t* s : { L"", L"S-1-", L"S-1-5-", L"S-1--5", L"S-1-5-21-", L"s-1-5-18", L"S-2-5-18",
                              L"S-1-5-18 ", L" S-1-5-18", L"S-1-5-18\n", L"S-1-5-1\x0661", L"S-1-5-18;x",
                              L"S-1-5-18 --action=setup", L"S-1-5-18\" --action=setup" })
        DDS_ASSERT(!dds::IsSidText(s), "not an account");
    DDS_ASSERT(!dds::IsSidText(std::wstring(L"S-1-5-18\0x", 10)), "a NUL is no end");
    DDS_ASSERT(!dds::IsSidText(L"S-1-5-" + std::wstring(500, L'1')), "too long");
}

DDS_TEST(malformed_tray_command_line)
{
    // The elevated copy of the tray acts for the account named here.
    using dds::TrayAction;
    const dds::TrayArgs bad = dds::ParseTrayArgs(
        { L"--user-sid=", L"--action=", L"--action=ENROLL", L"--action=enroll ", L"--user-sid=jane",
          L"--user-sid=S-1-5-18 --action=setup", L"", std::wstring(70000, L'x') });
    DDS_ASSERT(bad.action == TrayAction::None && bad.userSid.empty(), "nothing is guessed");

    dds::TrayArgs hostile;
    hostile.action  = TrayAction::Enroll;
    hostile.userSid = L"S-1-5-18 --action=setup";
    DDS_ASSERT(dds::BuildTrayArgs(hostile) == L"--action=enroll", "no second argument can be smuggled in");
}

DDS_TEST(malformed_account_list)
{
    using dds::SplitMultiSz;
    DDS_ASSERT(SplitMultiSz(L"").empty() && SplitMultiSz(std::wstring(3, L'\0')).empty(), "an empty list");
    DDS_ASSERT(SplitMultiSz(L"S-1-5-18").size() == 1, "no NUL at the end");
    const std::wstring gap(L"a\0\0b\0\0", 6);
    DDS_ASSERT(SplitMultiSz(gap).size() == 1, "the list ends at the double NUL");
}

DDS_TEST(malformed_node_address)
{
    using dds::ParseNodeAddress;
    DDS_ASSERT(ParseNodeAddress("pipe:").isPipe && ParseNodeAddress("pipe:").pipeName.empty(), "no pipe name");
    DDS_ASSERT(ParseNodeAddress("pipe").host == "pipe", "no pipe prefix");
    DDS_ASSERT(ParseNodeAddress("").host.empty() && ParseNodeAddress("http://").host.empty(), "no host");
    DDS_ASSERT(ParseNodeAddress(":").host.empty() && ParseNodeAddress(":").port == 0, "only a colon");
    DDS_ASSERT(ParseNodeAddress("http://127.0.0.1:x").port == 0, "no number: no connection, no crash");
}
