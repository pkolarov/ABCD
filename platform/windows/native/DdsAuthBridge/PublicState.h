// PublicState.h
// Two facts the tray agent needs in a normal session, where it cannot open the
// DDS data folder: whether this PC is set up, and which accounts have a stored
// password. Written by whoever writes the vault (the bridge, or an elevated
// tray or enrol tool) to HKLM\SOFTWARE\DDS\State, which every user can read and
// only administrators can change. Holds no secret: SIDs only.

#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include "../DdsCommon/TrayRules.h"

#pragma comment(lib, "advapi32.lib")

namespace dds {

constexpr wchar_t kPublicStateKey[]   = L"SOFTWARE\\DDS\\State";
constexpr wchar_t kEnrolledSids[]     = L"EnrolledSids";
constexpr wchar_t kProvisionedValue[] = L"Provisioned";

// False when nothing was published yet, or not readably.
inline bool ReadEnrolledSids(std::vector<std::wstring>& outSids)
{
    DWORD cb = 0;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kPublicStateKey, kEnrolledSids,
                     RRF_RT_REG_MULTI_SZ, NULL, NULL, &cb) != ERROR_SUCCESS)
        return false;
    std::wstring data(cb / sizeof(wchar_t) + 1, L'\0');
    cb = static_cast<DWORD>(data.size() * sizeof(wchar_t));
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kPublicStateKey, kEnrolledSids,
                     RRF_RT_REG_MULTI_SZ, NULL, data.data(), &cb) != ERROR_SUCCESS)
        return false;
    data.resize(cb / sizeof(wchar_t));
    outSids = SplitMultiSz(data);
    return true;
}

inline bool PublishEnrolledSids(const std::vector<std::wstring>& sids)
{
    const std::wstring data = JoinMultiSz(sids);
    std::vector<std::wstring> current;
    if (ReadEnrolledSids(current) && JoinMultiSz(current) == data)
        return true;
    return RegSetKeyValueW(HKEY_LOCAL_MACHINE, kPublicStateKey, kEnrolledSids, REG_MULTI_SZ,
                           data.data(), static_cast<DWORD>(data.size() * sizeof(wchar_t)))
           == ERROR_SUCCESS;
}

inline bool ReadProvisioned()
{
    DWORD value = 0;
    DWORD cb = sizeof(value);
    return RegGetValueW(HKEY_LOCAL_MACHINE, kPublicStateKey, kProvisionedValue,
                        RRF_RT_REG_DWORD, NULL, &value, &cb) == ERROR_SUCCESS && value != 0;
}

inline bool PublishProvisioned(bool provisioned)
{
    if (provisioned == ReadProvisioned())
        return true;
    const DWORD value = provisioned ? 1 : 0;
    return RegSetKeyValueW(HKEY_LOCAL_MACHINE, kPublicStateKey, kProvisionedValue, REG_DWORD,
                           &value, sizeof(value)) == ERROR_SUCCESS;
}

// True when %ProgramData%\DDS\node-data\domain.toml can be seen by this process.
inline bool DomainFileVisible()
{
    wchar_t programData[MAX_PATH] = {};
    if (!GetEnvironmentVariableW(L"ProgramData", programData, MAX_PATH))
        return false;
    const std::wstring path = std::wstring(programData) + L"\\DDS\\node-data\\domain.toml";
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

} // namespace dds
