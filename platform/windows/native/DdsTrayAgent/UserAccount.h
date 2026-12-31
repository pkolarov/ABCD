// UserAccount.h
// The Windows account a tray step is for. It is not always the account this
// process runs as: when an administrator answers the Windows prompt with their
// own password, the elevated copy runs as that administrator, while the step is
// still for the person who is signed in.

#pragma once

#include <windows.h>
#include <sddl.h>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")

struct UserAccount
{
    std::wstring sid;
    std::wstring domain;
    std::wstring name;

    std::wstring Label() const { return domain.empty() ? name : domain + L"\\" + name; }
};

inline bool GetCurrentUserSid(std::wstring& outSid)
{
    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
        return false;

    DWORD len = 0;
    GetTokenInformation(hToken, TokenUser, NULL, 0, &len);
    std::vector<BYTE> buf(len);
    const BOOL ok = len > 0 && GetTokenInformation(hToken, TokenUser, buf.data(), len, &len);
    CloseHandle(hToken);
    if (!ok)
        return false;

    LPWSTR pSidStr = NULL;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid, &pSidStr))
        return false;
    outSid = pSidStr;
    LocalFree(pSidStr);
    return true;
}

// Fills `out` from a SID; an empty SID means the account of this process.
inline bool ResolveUserAccount(const std::wstring& sid, UserAccount& out)
{
    out = UserAccount{};
    if (sid.empty())
    {
        if (!GetCurrentUserSid(out.sid))
            return false;
    }
    else
    {
        out.sid = sid;
    }

    PSID pSid = NULL;
    if (!ConvertStringSidToSidW(out.sid.c_str(), &pSid))
        return false;

    WCHAR name[256]   = {};
    WCHAR domain[256] = {};
    DWORD nameLen     = ARRAYSIZE(name);
    DWORD domainLen   = ARRAYSIZE(domain);
    SID_NAME_USE use  = SidTypeUnknown;
    const BOOL ok = LookupAccountSidW(NULL, pSid, name, &nameLen, domain, &domainLen, &use);
    LocalFree(pSid);
    if (!ok || use != SidTypeUser)
    {
        // No domain controller answers. The person's own session still knows
        // its name; for anybody else the account cannot be named.
        std::wstring own;
        nameLen = ARRAYSIZE(name);
        if (!GetCurrentUserSid(own) || own != out.sid || !GetUserNameW(name, &nameLen))
            return false;
        domain[0] = L'\0';
        GetEnvironmentVariableW(L"USERDOMAIN", domain, ARRAYSIZE(domain));
    }

    out.name   = name;
    out.domain = domain;
    return true;
}

inline bool IsProcessElevated()
{
    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
        return false;
    TOKEN_ELEVATION elevation = {};
    DWORD len = 0;
    const BOOL ok = GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &len);
    CloseHandle(hToken);
    return ok && elevation.TokenIsElevated != 0;
}

// Asks Windows whether this is the account's password. Returns 0 when it is,
// otherwise the Win32 error; see dds::PasswordCheckOutcome.
inline DWORD CheckWindowsPassword(const UserAccount& account, const std::wstring& password)
{
    HANDLE hToken = NULL;
    if (LogonUserW(account.name.c_str(), account.domain.c_str(), password.c_str(),
                   LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &hToken))
    {
        CloseHandle(hToken);
        return ERROR_SUCCESS;
    }
    return GetLastError();
}
