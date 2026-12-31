// test_enroll_args.cpp
// The command line of dds-enroll-user.exe. An ID in it comes from another
// machine and decides what an administrator signs.
//
// Included by test_main.cpp and test_portable.cpp -- do NOT compile separately.

#include <string>
#include <vector>
#include "../DdsCommon/EnrollArgs.h"

namespace {

// Splits a command line the way the Microsoft C runtime does for wmain.
std::vector<std::wstring> SplitCommandLine(const std::wstring& c)
{
    const auto blank = [](wchar_t w) { return w == L' ' || w == L'\t'; };
    std::vector<std::wstring> out;
    size_t i = 0;
    for (;;)
    {
        while (i < c.size() && blank(c[i])) ++i;
        if (i >= c.size()) return out;
        std::wstring word;
        bool quoted = false;
        while (i < c.size() && (quoted || !blank(c[i])))
        {
            size_t slashes = 0;
            while (i < c.size() && c[i] == L'\\') { ++slashes; ++i; }
            if (i < c.size() && c[i] == L'"')
            {
                word.append(slashes / 2, L'\\');
                if (slashes % 2)                                         { word += L'"'; ++i; }
                else if (quoted && i + 1 < c.size() && c[i + 1] == L'"') { word += L'"'; i += 2; }
                else                                                     { quoted = !quoted; ++i; }
                continue;
            }
            word.append(slashes, L'\\');
            if (i < c.size() && (quoted || !blank(c[i])))
                word += c[i++];
        }
        out.push_back(word);
    }
}

dds::EnrollArgs ParseLine(const std::wstring& line)
{
    return dds::ParseEnrollArgs(SplitCommandLine(line));
}

} // namespace

DDS_TEST(enroll_args_accept_what_the_console_sends)
{
    using dds::EnrollMode;
    DDS_ASSERT(ParseLine(L"--password-stdin").mode == EnrollMode::PasswordStdin, "sign-in for this account");
    dds::EnrollArgs a = ParseLine(L"--new-user --label jsmith --display-name \"Jane \\\"JJ\\\" Smith\"");
    DDS_ASSERT(a.error.empty() && a.mode == EnrollMode::NewUser, "new person");
    DDS_ASSERT(a.label == L"jsmith" && a.displayName == L"Jane \"JJ\" Smith", "a nickname in quotes stays");
    a = ParseLine(L"--vouch --subject-urn \"urn:vouchsafe:old laptop.abc\" --purpose dds:session");
    DDS_ASSERT(a.error.empty() && a.mode == EnrollMode::Vouch, "approve");
    DDS_ASSERT(a.subjectUrn == L"urn:vouchsafe:old laptop.abc", "an ID with a blank from 1.8.4 still works");
    DDS_ASSERT(a.purpose == L"dds:session", "purpose");
    a = ParseLine(L"--revoke-vouch --subject-urn urn:vouchsafe:jane.abc");
    DDS_ASSERT(a.error.empty() && a.mode == EnrollMode::RevokeVouch && a.purpose.empty(), "remove access");
    a = ParseLine(L"--admin-setup --label \"Jane Smith\"");
    DDS_ASSERT(a.error.empty() && a.mode == EnrollMode::AdminSetup && a.label == L"Jane Smith", "first administrator");
    DDS_ASSERT(ParseLine(L"--admin-setup").error.empty(), "the name is optional");
    a = ParseLine(L"--admin-request --label \"Sam Second\"");
    DDS_ASSERT(a.error.empty() && a.mode == EnrollMode::AdminRequest && a.label == L"Sam Second",
               "another administrator");
    DDS_ASSERT(ParseLine(L"--admin-request").error.empty(), "also without a name");
    DDS_ASSERT(!ParseLine(L"--admin-request --admin-setup").error.empty(), "one step at a time");
    DDS_ASSERT(!ParseLine(L"--admin-request --purpose dds:admin").error.empty(),
               "asking cannot carry a permission");
    a = ParseLine(L"--admin-renew");
    DDS_ASSERT(a.error.empty() && a.mode == EnrollMode::AdminRenew, "another year");
    DDS_ASSERT(ParseLine(L"--admin-renew --credential-id Y3JlZA").error.empty(), "with a named key");
    DDS_ASSERT(!ParseLine(L"--admin-renew --subject-urn urn:vouchsafe:x.abc").error.empty(),
               "renewing is for oneself only");
    DDS_ASSERT(!ParseLine(L"--admin-renew --label x").error.empty(), "it has no name to give");
    DDS_ASSERT(!ParseLine(L"--admin-renew --vouch").error.empty(), "one step at a time");
    DDS_ASSERT(ParseLine(L"--vouch --help").mode == EnrollMode::Help, "help never does anything");
}

DDS_TEST(enroll_args_refuse_an_id_that_breaks_out_of_its_quotes)
{
    // What the console of 1.8.4 built for the label
    //   printer.<other identity>" --purpose dds:admin --label z
    dds::EnrollArgs a = ParseLine(
        L"--vouch --subject-urn \"urn:vouchsafe:printer.evil\" --purpose dds:admin --label z.abc\" "
        L"--purpose \"dds:session\"");
    DDS_ASSERT(!a.error.empty(), "the administrator would have signed dds:admin");
    a = ParseLine(L"--vouch --subject-urn \"urn:vouchsafe:x.evil\" --purpose dds:admin --credential-id \"\" "
                  L"--purpose \"dds:session\"");
    DDS_ASSERT(!a.error.empty(), "the key id must not swallow the real purpose either");
    a = ParseLine(L"--vouch --subject-urn \"urn:vouchsafe:x.evil\" --purpose dds:admin\" --purpose \"dds:session\"");
    DDS_ASSERT(!a.error.empty(), "and neither must the purpose itself");
    a = ParseLine(L"--revoke-vouch --subject-urn \"urn:vouchsafe:x.evil\" --subject-urn \"urn:vouchsafe:victim.abc\"");
    DDS_ASSERT(!a.error.empty(), "somebody else would have lost access");
    a = ParseLine(L"--vouch --subject-urn \"urn:vouchsafe:x.evil\" --purpose dds:admin --rest \"--purpose dds:session\"");
    DDS_ASSERT(!a.error.empty(), "an unknown option cannot hide the rest");
}

DDS_TEST(enroll_args_refuse_repeated_unknown_and_unsafe)
{
    const std::vector<std::vector<std::wstring>> wrong = {
        {},
        { L"" },
        { L"--vouch" },
        { L"--vouch", L"--subject-urn", L"urn:x" },
        { L"--vouch", L"--subject-urn", L"", L"--purpose", L"dds:session" },
        { L"--vouch", L"--subject-urn", L"urn:x", L"--purpose" },
        { L"--vouch", L"--vouch", L"--subject-urn", L"urn:x", L"--purpose", L"dds:session" },
        { L"--vouch", L"--revoke-vouch", L"--subject-urn", L"urn:x", L"--purpose", L"dds:session" },
        { L"--vouch", L"--subject-urn", L"urn:x", L"--purpose", L"dds:session", L"extra" },
        { L"--revoke-vouch" },
        { L"--revoke-vouch", L"--subject-urn", L"urn:x", L"--purpose", L"" },
        { L"--new-user", L"--label", L"jane" },
        { L"--admin-setup", L"--Label", L"jane" },
        { L"--password-stdin", L"--password-stdin" },
        { L"--password-stdin", L"--purpose", L"dds:admin" },
        { L"--admin-setup", L"--display-name", L"Jane" },
        { L"--vouch", L"--subject-urn", L"urn:x", L"--purpose", L"dds:session", L"--label", L"z" },
        { L"--vouch", L"--subject-urn", L"urn:x", L"--purpose", L"dds:session", L"--credential-id", L"a b" },
        { L"--vouch", L"--subject-urn", L"urn:x\" y", L"--purpose", L"dds:session" },
        { L"--vouch", L"--subject-urn", L"urn:x\ty", L"--purpose", L"dds:session" },
        { L"--vouch", L"--subject-urn", L"urn:x\ny", L"--purpose", L"dds:session" },
        { L"--vouch", L"--subject-urn", std::wstring(L"urn:x") + wchar_t(0x202E), L"--purpose", L"dds:session" },
        { L"--vouch", L"--subject-urn", L"urn:x", L"--purpose", L"dds:\"admin" },
    };
    for (const auto& line : wrong)
    {
        const std::wstring why = dds::ParseEnrollArgs(line).error;
        DDS_ASSERT(!why.empty(), "must be refused");
        DDS_ASSERT(why.find(L"Nothing was done.") != std::wstring::npos, "a sentence that says so");
    }
    const std::wstring odd = dds::ParseEnrollArgs({ std::wstring(L"--x\x1b[2J") }).error;
    DDS_ASSERT(odd.find(L"\x1b") == std::wstring::npos, "an odd word is not repeated in the message");
}

DDS_TEST(unsafe_id_characters)
{
    using dds::HasUnsafeIdCharacter;
    DDS_ASSERT(!HasUnsafeIdCharacter(L"urn:vouchsafe:old laptop.abc-123_x"), "blank, dot, dash");
    DDS_ASSERT(!HasUnsafeIdCharacter(L"urn:vouchsafe:Zo\u00EB's PC.abc"), "accent and apostrophe");
    for (const unsigned c : { 0x00u, 0x09u, 0x0Au, 0x1Fu, 0x22u, 0x7Fu, 0x85u, 0x9Fu, 0x061Cu, 0x200Eu, 0x200Fu,
                              0x2028u, 0x2029u, 0x202Au, 0x202Eu, 0x2066u, 0x2069u })
        DDS_ASSERT(HasUnsafeIdCharacter(L"a" + std::wstring(1, static_cast<wchar_t>(c)) + L"b"), "refused");
    for (const unsigned c : { 0x20u, 0x21u, 0x7Eu, 0xA0u, 0x2027u, 0x202Fu, 0x2065u, 0x206Au })
        DDS_ASSERT(!HasUnsafeIdCharacter(L"a" + std::wstring(1, static_cast<wchar_t>(c)) + L"b"), "a neighbour is fine");
}

DDS_TEST(admin_display_name)
{
    using dds::AdminDisplayName;
    DDS_ASSERT(AdminDisplayName(L"") == L"DDS Administrator", "no name");
    DDS_ASSERT(AdminDisplayName(L"admin") == L"DDS Administrator", "the default label says nothing");
    DDS_ASSERT(AdminDisplayName(L" \t ") == L"DDS Administrator", "blank");
    DDS_ASSERT(AdminDisplayName(L" Jane Smith ") == L"Jane Smith (DDS Administrator)", "a person");
    DDS_ASSERT(AdminDisplayName(L"Jane\n\"JJ\"") == L"JaneJJ (DDS Administrator)", "stays on one line");
    DDS_ASSERT(AdminDisplayName(std::wstring(500, L'x')).size() < 100, "the node takes 256 characters");
}
