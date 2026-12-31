// AdminFlow.cpp
// Admin setup (one-time) and approval (vouch) flows.

#include "AdminFlow.h"
#include "FileLog.h"
#include "TrayCommon.h"
#include "WebAuthnHelper.h"
#include "../DdsCommon/Base64Url.h"
#include "../DdsCommon/EnrollArgs.h"

#include <windows.h>
#include <algorithm>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")

static const wchar_t* const kSetupTitle   = L"DDS Admin Setup";
static const wchar_t* const kApproveTitle = L"DDS - Approve Enrollments";

static bool Fail(HWND hwnd, const wchar_t* title, const std::wstring& text)
{
    FileLog::Writef("AdminFlow: %ls: %ls\n", title, text.c_str());
    ShowTrayMessage(hwnd, title, text, MB_OK | MB_ICONERROR);
    return false;
}

// ---------------------------------------------------------------------------
// Registry helpers for admin credential ID
// ---------------------------------------------------------------------------

static const wchar_t* REG_KEY_PATH = L"SOFTWARE\\DDS\\AuthBridge";

static bool SaveAdminCredentialIdToRegistry(const std::vector<uint8_t>& credId)
{
    HKEY hKey = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_KEY_PATH, 0, NULL,
                        0, KEY_SET_VALUE, NULL, &hKey, NULL) != ERROR_SUCCESS)
        return false;

    std::string b64 = dds::Base64UrlEncode(credId.data(), credId.size());
    LONG ret = RegSetValueExA(hKey, "AdminCredentialId", 0, REG_SZ,
        reinterpret_cast<const BYTE*>(b64.c_str()), (DWORD)(b64.size() + 1));
    RegCloseKey(hKey);
    return ret == ERROR_SUCCESS;
}

static bool LoadAdminCredentialIdFromRegistry(std::vector<uint8_t>& outCredId)
{
    HKEY hKey = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_KEY_PATH, 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return false;

    char buf[512] = {};
    DWORD bufLen = sizeof(buf);
    DWORD type = 0;
    LONG ret = RegQueryValueExA(hKey, "AdminCredentialId", NULL, &type,
        reinterpret_cast<LPBYTE>(buf), &bufLen);
    RegCloseKey(hKey);

    if (ret != ERROR_SUCCESS || type != REG_SZ || bufLen == 0)
        return false;

    outCredId = dds::Base64UrlDecode(std::string(buf));
    return !outCredId.empty();
}

// ---------------------------------------------------------------------------
// Admin Setup Flow
// ---------------------------------------------------------------------------

bool RunAdminSetupFlow(HWND hwnd, const std::wstring& userSid)
{
    FileLog::Write("AdminSetup: begin\n");

    CDdsConfiguration config;
    config.Load();
    std::string rpId = config.RpId();

    // Pre-flight: ask dds-node whether admin_setup is currently
    // accepted (C-2 gate: trusted_roots empty AND .bootstrap sentinel
    // present). Refuse here so we don't burn a FIDO2 credential slot
    // on a request guaranteed to return HTTP 403.
    CDdsNodeHttpClient httpClient;
    ConnectToNode(config, httpClient);
    DdsNodeInfoResult info;
    const std::wstring problem =
        CheckNodeReady(httpClient, config, dds::UserMsg::ServiceNotRunning, info);
    if (!problem.empty())
        return Fail(hwnd, kSetupTitle, problem);
    if (!info.adminSetupAvailable)
    {
        const dds::AdminState state =
            dds::DetermineAdminState(false, false, httpClient.GetTrustedRootCount());
        return Fail(hwnd, kSetupTitle, dds::AdminSetupBlockedText(state));
    }

    // Build a userId for the admin (use "admin" as the label)
    std::string adminLabel = "admin";
    std::vector<uint8_t> userId(adminLabel.begin(), adminLabel.end());
    UserAccount account;
    ResolveUserAccount(userSid, account); // when it fails, the name is empty
    const std::wstring displayName = dds::AdminDisplayName(account.name);

    if (ShowTrayMessage(hwnd, kSetupTitle,
            L"This registers the administrator's security key. It approves the people who "
            L"may sign in with DDS.\n\nChoose OK, follow the Windows prompt, and touch the "
            L"key when it blinks. The key asks for its PIN or fingerprint.",
            MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
        return false;

    // AUDIT-2026-06-11 #22a: register the admin key with UV=REQUIRED so the
    // admin-vouch assertion path (which also requires UV) can succeed and
    // privileged admin actions always demand PIN/biometric, not just touch.
    auto makeResult = CWebAuthnHelper::MakeCredential(
        hwnd, rpId, userId, displayName,
        false /*no hmac-secret*/, true /*requireUserVerification*/);

    if (!makeResult.success)
    {
        if (makeResult.outcome == dds::WebAuthnOutcome::Cancelled)
            return false;
        return Fail(hwnd, kSetupTitle, dds::WidenUtf8(makeResult.errorMessage));
    }

    // POST /v1/admin/setup
    std::string setupJson = "{";
    setupJson += "\"label\":\"admin\",";
    setupJson += "\"credential_id\":\"" + dds::Base64UrlEncode(
        makeResult.credentialId.data(), makeResult.credentialId.size()) + "\",";
    setupJson += "\"attestation_object_b64\":\"" + dds::Base64UrlEncode(
        makeResult.attestationObject.data(), makeResult.attestationObject.size()) + "\",";
    setupJson += "\"client_data_hash_b64\":\"" + dds::Base64UrlEncode(
        makeResult.clientDataHash.data(), makeResult.clientDataHash.size()) + "\",";
    setupJson += "\"rp_id\":\"" + dds::EscapeJson(rpId) + "\",";
    setupJson += "\"display_name\":\"" + dds::EscapeJson(dds::NarrowUtf8(displayName)) + "\",";
    setupJson += "\"authenticator_type\":\"cross-platform\"";
    setupJson += "}";

    DdsAdminSetupResult setupResult = httpClient.PostAdminSetup(setupJson);
    if (!setupResult.success)
        return Fail(hwnd, kSetupTitle, dds::WidenUtf8(setupResult.errorMessage));

    FileLog::Writef("AdminSetup: OK adminUrn='%s'\n", setupResult.adminUrn.c_str());

    // Save admin credential ID to registry for later vouch operations
    if (!SaveAdminCredentialIdToRegistry(makeResult.credentialId))
    {
        FileLog::Writef("AdminSetup: the admin key could not be saved. To correct it, set "
                        "HKLM\\SOFTWARE\\DDS\\AuthBridge\\AdminCredentialId (REG_SZ) to '%s'\n",
                        dds::Base64UrlEncode(makeResult.credentialId.data(),
                                             makeResult.credentialId.size()).c_str());
        ShowTrayMessage(hwnd, kSetupTitle, dds::UserText(dds::UserMsg::AdminKeyNotRemembered),
                        MB_OK | MB_ICONWARNING);
        return true;
    }

    ShowTrayMessage(hwnd, kSetupTitle,
        L"The administrator key is registered.\n\nThis PC can approve people now: when "
        L"somebody has registered their key, choose Approve Enrollments in the DDS tray menu.",
        MB_OK | MB_ICONINFORMATION);
    return true;
}

// ---------------------------------------------------------------------------
// User selection dialog for approval
// ---------------------------------------------------------------------------

struct ApprovalDlgParam
{
    std::vector<DdsEnrolledUser> users;
    size_t leftOut;
    int selectedIndex;
    bool ok;
};

static INT_PTR CALLBACK ApprovalDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_INITDIALOG:
    {
        SetWindowLongPtrW(hDlg, GWLP_USERDATA, lParam);
        SetWindowTextW(hDlg, kApproveTitle);

        auto* p = reinterpret_cast<ApprovalDlgParam*>(lParam);

        // Create label
        CreateWindowW(L"STATIC", L"Select the person to approve:",
            WS_CHILD | WS_VISIBLE, 10, 10, 440, 20, hDlg,
            NULL, NULL, NULL);

        // Create listbox
        HWND hList = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_BORDER | WS_TABSTOP | LBS_NOTIFY,
            10, 35, 440, 180, hDlg,
            (HMENU)201, NULL, NULL);

        for (size_t i = 0; i < p->users.size(); i++)
        {
            const auto& u = p->users[i];
            const std::wstring item = dds::ApprovalListItem(
                dds::WidenUtf8(u.displayName), dds::WidenUtf8(u.subjectUrn), u.vouched);
            SendMessageW(hList, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item.c_str()));
        }

        CreateWindowW(L"STATIC", dds::ApprovalLeftOutText(p->leftOut).c_str(),
            WS_CHILD | WS_VISIBLE, 10, 222, 270, 50, hDlg,
            NULL, NULL, NULL);

        // Buttons
        CreateWindowW(L"BUTTON", L"Approve",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
            290, 225, 75, 28, hDlg, (HMENU)IDOK, NULL, NULL);
        CreateWindowW(L"BUTTON", L"Close",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            375, 225, 75, 28, hDlg, (HMENU)IDCANCEL, NULL, NULL);

        SetForegroundWindow(hDlg);
        return TRUE;
    }
    case WM_COMMAND:
        if (LOWORD(wParam) == IDOK)
        {
            auto* p = reinterpret_cast<ApprovalDlgParam*>(GetWindowLongPtrW(hDlg, GWLP_USERDATA));
            HWND hList = GetDlgItem(hDlg, 201);
            int sel = (int)SendMessageW(hList, LB_GETCURSEL, 0, 0);
            if (sel == LB_ERR)
            {
                ShowTrayMessage(hDlg, kApproveTitle, L"Select a person in the list first.",
                                MB_OK | MB_ICONWARNING);
                return TRUE;
            }
            p->selectedIndex = sel;
            p->ok = true;
            EndDialog(hDlg, IDOK);
            return TRUE;
        }
        else if (LOWORD(wParam) == IDCANCEL)
        {
            EndDialog(hDlg, IDCANCEL);
            return TRUE;
        }
        break;
    case WM_CLOSE:
        EndDialog(hDlg, IDCANCEL);
        return TRUE;
    }
    return FALSE;
}

// ---------------------------------------------------------------------------
// Admin Approval (Vouch) Flow
// ---------------------------------------------------------------------------

bool RunAdminApproveFlow(HWND hwnd)
{
    FileLog::Write("AdminApprove: begin\n");

    CDdsConfiguration config;
    config.Load();
    std::string rpId = config.RpId();

    CDdsNodeHttpClient httpClient;
    ConnectToNode(config, httpClient);
    DdsNodeInfoResult info;
    const std::wstring problem =
        CheckNodeReady(httpClient, config, dds::UserMsg::ServiceNotRunning, info);
    if (!problem.empty())
        return Fail(hwnd, kApproveTitle, problem);

    // Load admin credential ID from registry
    std::vector<uint8_t> adminCredId;
    const bool keyKnownHere = LoadAdminCredentialIdFromRegistry(adminCredId);
    const wchar_t* blocked = dds::ApproveBlockedText(dds::DetermineAdminState(
        keyKnownHere, info.adminSetupAvailable, httpClient.GetTrustedRootCount()));
    if (blocked != nullptr)
        return Fail(hwnd, kApproveTitle, blocked);

    // Fetch enrolled users from dds-node
    DdsEnrolledUsersResult usersResult = httpClient.GetEnrolledUsers(config.DeviceUrn());
    if (!usersResult.success)
        return Fail(hwnd, kApproveTitle, dds::WidenUtf8(usersResult.errorMessage));

    auto& users = usersResult.users;
    const size_t received = users.size();
    users.erase(std::remove_if(users.begin(), users.end(), [](const DdsEnrolledUser& u) {
                    return dds::HasUnsafeIdCharacter(dds::WidenUtf8(u.subjectUrn));
                }), users.end());
    const size_t leftOut = received - users.size();
    if (users.empty() && leftOut > 0)
        return Fail(hwnd, kApproveTitle, dds::ApprovalLeftOutText(leftOut));

    if (users.empty())
    {
        ShowTrayMessage(hwnd, kApproveTitle,
            L"Nobody has registered a security key yet. When somebody registers their key, "
            L"they appear here. A key registered on another PC can take a minute to arrive.",
            MB_OK | MB_ICONINFORMATION);
        return false;
    }
    std::stable_partition(users.begin(), users.end(),
                          [](const DdsEnrolledUser& u) { return !u.vouched; });

    // Show user selection dialog
    ApprovalDlgParam dlgParam;
    dlgParam.users = users;
    dlgParam.leftOut = leftOut;
    dlgParam.selectedIndex = -1;
    dlgParam.ok = false;

    // Build in-memory dialog template
#pragma pack(push, 4)
    struct
    {
        DLGTEMPLATE tmpl;
        WORD menu;
        WORD cls;
        WORD title;
    } dlg = {};
#pragma pack(pop)

    dlg.tmpl.style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | DS_CENTER;
    dlg.tmpl.cx = 310;
    dlg.tmpl.cy = 170;

    INT_PTR ret = DialogBoxIndirectParamW(
        GetModuleHandle(NULL),
        &dlg.tmpl,
        hwnd,
        ApprovalDlgProc,
        reinterpret_cast<LPARAM>(&dlgParam));

    if (ret != IDOK || !dlgParam.ok || dlgParam.selectedIndex < 0)
    {
        FileLog::Write("AdminApprove: user cancelled selection\n");
        return false;
    }

    const DdsEnrolledUser& subject = dlgParam.users[dlgParam.selectedIndex];

    FileLog::Writef("AdminApprove: approving user urn='%s' credId='%s'\n",
                    subject.subjectUrn.c_str(), subject.credentialId.c_str());

    // Fetch a server-issued admin challenge before touching the authenticator.
    // The server stores the nonce and will consume it in /v1/admin/vouch to
    // enforce freshness and single-use; the assertion's clientDataJSON must
    // bind to this nonce for the hash check to pass.
    DdsChallengeResult adminChallenge = httpClient.GetAdminChallenge();
    if (!adminChallenge.success)
        return Fail(hwnd, kApproveTitle, dds::WidenUtf8(adminChallenge.errorMessage));

    // Admin touches authenticator for proof-of-presence
    const std::wstring name = dds::WidenUtf8(
        subject.displayName.empty() ? subject.subjectUrn : subject.displayName);
    if (ShowTrayMessage(hwnd, kApproveTitle,
            L"Approve " + name + L"?\n\nID: " + dds::WidenUtf8(subject.subjectUrn) +
            L"\n\nChoose OK, follow the Windows prompt, and touch the "
            L"ADMINISTRATOR key when it blinks.",
            MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
        return false;

    auto assertResult = CWebAuthnHelper::GetAssertionProof(
        hwnd, rpId, adminCredId, adminChallenge.challengeB64url);

    if (!assertResult.success)
    {
        if (assertResult.outcome == dds::WebAuthnOutcome::Cancelled)
            return false;
        return Fail(hwnd, kApproveTitle, dds::WidenUtf8(assertResult.errorMessage));
    }

    // POST /v1/admin/vouch
    dds::AdminGrantRequest grant;
    grant.subjectUrn        = subject.subjectUrn;
    grant.purpose           = "dds:session"; // sign-in, and nothing else
    grant.credentialId      = dds::Base64UrlEncode(adminCredId.data(), adminCredId.size());
    grant.challengeId       = adminChallenge.challengeId;
    grant.authenticatorData = dds::Base64UrlEncode(
        assertResult.authenticatorData.data(), assertResult.authenticatorData.size());
    grant.clientDataHash    = dds::Base64UrlEncode(
        assertResult.clientDataHash.data(), assertResult.clientDataHash.size());
    grant.signature         = dds::Base64UrlEncode(
        assertResult.signature.data(), assertResult.signature.size());

    DdsAdminVouchResult vouchResult = httpClient.PostAdminVouch(dds::AdminGrantJson(grant));

    if (!vouchResult.success)
        return Fail(hwnd, kApproveTitle, dds::WidenUtf8(vouchResult.errorMessage));

    FileLog::Writef("AdminApprove: vouch OK jti='%s' subjectUrn='%s' adminUrn='%s'\n",
                    vouchResult.vouchJti.c_str(),
                    vouchResult.subjectUrn.c_str(),
                    vouchResult.adminUrn.c_str());

    ShowTrayMessage(hwnd, kApproveTitle, dds::ApproveDoneText(name), MB_OK | MB_ICONINFORMATION);
    return true;
}
