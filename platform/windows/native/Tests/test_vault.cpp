// test_vault.cpp
// The vault file on disk: what must survive a locked file, a claim and a
// refused enrolment. Uses its own file through DDS_VAULT_PATH, never the one of
// this PC. Windows only (DPAPI).
//
// Included by test_main.cpp -- do NOT compile separately.

#include <windows.h>
#include <string>
#include <vector>
#include "../DdsAuthBridge/CredentialVault.h"

namespace TestVault
{

class TempVault
{
public:
    TempVault()
    {
        wchar_t dir[MAX_PATH] = {};
        GetTempPathW(MAX_PATH, dir);
        path = std::wstring(dir) + L"dds-test-vault-" + std::to_wstring(GetCurrentProcessId()) + L".dat";
        DeleteFileW(path.c_str());
        SetEnvironmentVariableW(L"DDS_VAULT_PATH", path.c_str());
    }
    ~TempVault()
    {
        DeleteFileW(path.c_str());
        SetEnvironmentVariableW(L"DDS_VAULT_PATH", NULL);
    }
    std::wstring path;
};

static VaultEntry Entry(const wchar_t* sid, uint8_t credId)
{
    VaultEntry e = {};
    e.userSid           = sid;
    e.displayName       = L"Test";
    e.credentialId      = { credId, 2, 3 };
    e.rpId              = "dds.local";
    e.salt.assign(32, 0x11);
    e.iv.assign(12, 0x22);
    e.authTag.assign(16, 0x33);
    e.encryptedPassword = { 1, 2, 3, 4 };
    e.authMethod        = 1;
    return e;
}

static const wchar_t* const kAlice = L"S-1-5-21-1-2-3-1001";
static const wchar_t* const kBob   = L"S-1-5-21-1-2-3-1002";

} // namespace TestVault

DDS_TEST(vault_missing_file_is_empty_not_an_error)
{
    TestVault::TempVault file;
    CCredentialVault vault;
    DDS_ASSERT(vault.Load(), "a PC without enrolments");
    DDS_ASSERT(vault.GetUserCount() == 0, "nobody");
}

DDS_TEST(vault_locked_file_keeps_every_entry)
{
    using namespace TestVault;
    TempVault file;
    CCredentialVault vault;
    DDS_ASSERT(vault.EnrollUser(Entry(kAlice, 1)) && vault.EnrollUser(Entry(kBob, 2)), "setup");

    HANDLE h = CreateFileW(file.path.c_str(), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    DDS_ASSERT(h != INVALID_HANDLE_VALUE, "lock the file");
    DDS_ASSERT(!vault.Load(), "a file that cannot be read is an error, not an empty vault");
    DDS_ASSERT(vault.GetUserCount() == 2, "the entries in memory stay");
    CCredentialVault other;
    DDS_ASSERT(!other.Load(), "the same for a program that starts now");
    CloseHandle(h);

    CCredentialVault again;
    DDS_ASSERT(again.Load() && again.GetUserCount() == 2, "nobody lost their key");
}

DDS_TEST(vault_damaged_file_is_an_error)
{
    using namespace TestVault;
    TempVault file;
    HANDLE h = CreateFileW(file.path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD written = 0;
    WriteFile(h, "not a vault", 11, &written, NULL);
    CloseHandle(h);
    CCredentialVault vault;
    DDS_ASSERT(!vault.Load(), "must not be taken for an empty vault and overwritten");
}

DDS_TEST(vault_second_key_does_not_replace_the_first)
{
    using namespace TestVault;
    TempVault file;
    CCredentialVault vault;
    DDS_ASSERT(vault.EnrollUser(Entry(kAlice, 1)) && vault.EnrollUser(Entry(kAlice, 2)), "two keys");
    DDS_ASSERT(vault.FindByUserSid(kAlice).size() == 2, "both are kept");
    DDS_ASSERT(vault.EnrollUser(Entry(kAlice, 2)) && vault.FindByUserSid(kAlice).size() == 2,
               "the same key again is an update");
}

DDS_TEST(vault_claim_leaves_only_the_new_key)
{
    using namespace TestVault;
    TempVault file;
    CCredentialVault vault;
    vault.EnrollUser(Entry(kAlice, 1));
    vault.EnrollUser(Entry(kBob, 2));
    DDS_ASSERT(vault.EnrollUserExclusive(Entry(kAlice, 3)), "claim resets the password");
    const auto alice = vault.FindByUserSid(kAlice);
    DDS_ASSERT(alice.size() == 1 && alice[0].credentialId[0] == 3, "old keys hold a dead password");
    DDS_ASSERT(vault.FindByUserSid(kBob).size() == 1, "other people are not touched");
}

DDS_TEST(vault_refused_enrolment_is_taken_back)
{
    using namespace TestVault;
    TempVault file;
    CCredentialVault vault;
    vault.EnrollUser(Entry(kAlice, 1));
    const VaultEntry added = Entry(kAlice, 2);
    vault.EnrollUser(added);
    DDS_ASSERT(vault.RemoveCredential(kAlice, added.credentialId), "remove the new key");

    CCredentialVault onDisk;
    DDS_ASSERT(onDisk.Load(), "read the file");
    const auto alice = onDisk.FindByUserSid(kAlice);
    DDS_ASSERT(alice.size() == 1 && alice[0].credentialId[0] == 1, "only the working key is left on disk");
}
