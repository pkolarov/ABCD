// test_user_account.cpp
// The Windows calls behind the tray's password check and account lookup.
//
// Included by test_main.cpp -- do NOT compile separately.

#include "../DdsCommon/TrayRules.h"
#include "../DdsTrayAgent/UserAccount.h"

DDS_TEST(own_account_has_a_sid_and_a_name)
{
    UserAccount self;
    DDS_ASSERT(ResolveUserAccount(L"", self), "the account of this process");
    DDS_ASSERT(dds::IsSidText(self.sid), "a SID the command line accepts");
    DDS_ASSERT(!self.name.empty(), "a name to show");

    UserAccount bySid;
    DDS_ASSERT(ResolveUserAccount(self.sid, bySid) && bySid.name == self.name, "the same account by its SID");
}

DDS_TEST(unknown_accounts_are_refused)
{
    UserAccount none;
    DDS_ASSERT(!ResolveUserAccount(L"S-1-5-21-1-2-3-4", none), "no such account");
    DDS_ASSERT(!ResolveUserAccount(L"bob", none), "not a SID");
    DDS_ASSERT(!ResolveUserAccount(L"S-1-5-32-544", none), "a group is not a person");
}

DDS_TEST(wrong_password_is_noticed)
{
    UserAccount nobody;
    nobody.domain = L".";
    nobody.name   = L"dds-no-such-user";
    DDS_ASSERT(dds::PasswordCheckOutcome(CheckWindowsPassword(nobody, L"wrong")) == dds::PasswordCheck::Wrong,
               "Windows answers ERROR_LOGON_FAILURE for a wrong name or password");
}
