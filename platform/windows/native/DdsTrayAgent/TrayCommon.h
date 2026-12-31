// TrayCommon.h
// Small helpers shared by the tray steps and the enrol tool.

#pragma once

#include <windows.h>
#include <shlobj.h>      // SHGetFolderPathW, CSIDL_COMMON_APPDATA
#include <string>
#include <vector>
#include "Configuration.h"
#include "CredentialVault.h"
#include "DdsNodeHttpClient.h"
#include "PublicState.h"
#include "UserAccount.h"
#include "../DdsCommon/NodeAddress.h"
#include "../DdsCommon/TrayRules.h"

#pragma comment(lib, "shell32.lib")

// The tray's own window is hidden, so without MB_SETFOREGROUND a box can open
// behind the person's other windows.
inline int ShowTrayMessage(HWND owner, const wchar_t* title, const std::wstring& text, UINT flags)
{
    return MessageBoxW(owner, text.c_str(), title, flags | MB_SETFOREGROUND);
}

inline void ConnectToNode(const CDdsConfiguration& config, CDdsNodeHttpClient& client)
{
    // A-2: ApiAddr carries the pipe:<name> form; a node set up by Bootstrap has
    // no TCP listener, so the port alone does not reach it.
    if (!config.ApiAddr().empty()) client.SetBaseUrl(config.ApiAddr());
    else                           client.SetPort(config.DdsNodePort());
    // A-3 fail-closed: without the secret every reply is dropped.
    if (!config.HmacSecretPath().empty()) client.LoadHmacSecret(config.HmacSecretPath());
}

inline DWORD OpenErrorOf(const std::wstring& path, DWORD access)
{
    HANDLE h = CreateFileW(path.c_str(), access,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return GetLastError();
    CloseHandle(h);
    return ERROR_SUCCESS;
}

inline DWORD VaultOpenError()
{
    wchar_t base[MAX_PATH] = {};
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_COMMON_APPDATA, NULL, 0, base)))
        return ERROR_PATH_NOT_FOUND;
    return OpenErrorOf(std::wstring(base) + L"\\DDS\\vault.dat", GENERIC_READ);
}

// Whether this process may talk to the node: the pipe, and the secret that the
// replies are checked with. A node on TCP answers for itself.
inline DWORD NodeOpenError(const CDdsConfiguration& config)
{
    if (!config.HmacSecretPath().empty() &&
        OpenErrorOf(config.HmacSecretPath(), GENERIC_READ) == ERROR_ACCESS_DENIED)
        return ERROR_ACCESS_DENIED;
    if (config.ApiAddr().empty())
        return ERROR_SUCCESS;
    const dds::NodeAddress addr = dds::ParseNodeAddress(config.ApiAddr());
    if (!addr.isPipe)
        return ERROR_SUCCESS;
    return OpenErrorOf(L"\\\\.\\pipe\\" + dds::WidenUtf8(addr.pipeName), GENERIC_READ | GENERIC_WRITE);
}

// Why the node will not take this step, or empty. Asked before the person does
// any work. `outInfo` receives the node's description of itself.
inline std::wstring CheckNodeReady(CDdsNodeHttpClient& client, const CDdsConfiguration& config,
                                   dds::UserMsg notReady, DdsNodeInfoResult& outInfo)
{
    outInfo = client.GetNodeInfo();
    DdsEnrolledUsersResult gated = {};
    if (outInfo.success)
        gated = client.GetEnrolledUsers(config.DeviceUrn());
    return dds::NodeProblem(outInfo.success, outInfo.link, notReady,
                            gated.httpStatus, gated.errorMessage);
}

// Whether the person who is signed in has a stored password on this PC.
inline dds::VaultKnowledge CurrentUserVaultKnowledge()
{
    std::wstring sid;
    if (!GetCurrentUserSid(sid))
        return dds::VaultKnowledge::Unreadable;

    std::vector<std::wstring> sids;
    if (dds::ReadEnrolledSids(sids))
        return dds::KnowledgeFromList(true, sids, sid);

    // Not published yet: only an elevated tray can look for itself.
    CCredentialVault vault;
    if (VaultOpenError() != ERROR_SUCCESS || !vault.Load())
        return dds::VaultKnowledge::Unreadable;
    return vault.FindByUserSid(sid).empty() ? dds::VaultKnowledge::None : dds::VaultKnowledge::Has;
}
