// PasswordPrompt.cpp
//
// Without the check a mistyped password, or the Windows Hello PIN, was stored
// and reported as saved; the mistake only showed at the next sign-in, which
// then failed and held the key back for 15 minutes.

#include "PasswordPrompt.h"
#include "FileLog.h"
#include "../DdsCommon/TrayRules.h"

#pragma comment(lib, "user32.lib")

namespace {

constexpr int IDC_PASSWORD = 101;
constexpr int IDC_PROBLEM  = 102;

struct PromptState
{
    const wchar_t*     title   = nullptr;
    const UserAccount* account = nullptr;
    std::wstring       password;
    int                wrongTries = 0;
    bool               checked    = false;
};

void OnOk(HWND hDlg, PromptState& state)
{
    WCHAR buf[260] = {};
    GetDlgItemTextW(hDlg, IDC_PASSWORD, buf, ARRAYSIZE(buf));
    state.password = buf;
    SecureZeroMemory(buf, sizeof(buf));
    if (state.password.empty())
    {
        SetDlgItemTextW(hDlg, IDC_PROBLEM, L"Type your Windows password, then choose OK.");
        return;
    }

    // Asking a domain controller can take a few seconds.
    SetDlgItemTextW(hDlg, IDC_PROBLEM, L"Checking...");
    UpdateWindow(GetDlgItem(hDlg, IDC_PROBLEM));
    const HCURSOR previous = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    const DWORD err = CheckWindowsPassword(*state.account, state.password);
    SetCursor(previous);

    const dds::PasswordCheck outcome = dds::PasswordCheckOutcome(err);
    FileLog::Writef("PasswordPrompt: check result=%lu\n", err);
    if (outcome != dds::PasswordCheck::Wrong)
    {
        state.checked = (outcome == dds::PasswordCheck::Ok);
        EndDialog(hDlg, IDOK);
        return;
    }

    SecureZeroMemory(state.password.data(), state.password.size() * sizeof(wchar_t));
    state.password.clear();
    SetDlgItemTextW(hDlg, IDC_PASSWORD, L"");
    // Stop before the account's own limit for wrong passwords locks it.
    if (++state.wrongTries >= dds::kMaxPasswordTries)
    {
        EndDialog(hDlg, IDABORT);
        return;
    }
    SetDlgItemTextW(hDlg, IDC_PROBLEM, dds::UserText(dds::UserMsg::PasswordWrong));
    SetFocus(GetDlgItem(hDlg, IDC_PASSWORD));
}

INT_PTR CALLBACK PromptDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_INITDIALOG:
    {
        SetWindowLongPtrW(hDlg, GWLP_USERDATA, lParam);
        const auto* state = reinterpret_cast<const PromptState*>(lParam);
        SetWindowTextW(hDlg, state->title);

        const std::wstring label = L"Type the current Windows password of " +
                                   state->account->Label() + L":";
        CreateWindowW(L"STATIC", label.c_str(),
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
            10, 10, 420, 36, hDlg, NULL, NULL, NULL);

        HWND hEdit = CreateWindowExW(0, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
            10, 50, 420, 24, hDlg,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PASSWORD)), NULL, NULL);
        SendMessageW(hEdit, EM_SETLIMITTEXT, 256, 0);

        CreateWindowW(L"STATIC", L"",
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
            10, 80, 420, 40, hDlg,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PROBLEM)), NULL, NULL);

        CreateWindowW(L"BUTTON", L"OK",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
            270, 126, 75, 28, hDlg,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDOK)), NULL, NULL);
        CreateWindowW(L"BUTTON", L"Cancel",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            355, 126, 75, 28, hDlg,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDCANCEL)), NULL, NULL);

        SetForegroundWindow(hDlg);
        SetFocus(hEdit);
        return FALSE;
    }
    case WM_COMMAND:
        if (LOWORD(wParam) == IDOK)
        {
            OnOk(hDlg, *reinterpret_cast<PromptState*>(GetWindowLongPtrW(hDlg, GWLP_USERDATA)));
            return TRUE;
        }
        if (LOWORD(wParam) == IDCANCEL)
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

} // namespace

bool PromptForWindowsPassword(HWND owner, const wchar_t* title,
                              const UserAccount& account, std::wstring& outPassword)
{
    PromptState state;
    state.title   = title;
    state.account = &account;

    // Minimal in-memory template; the controls are created in WM_INITDIALOG.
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
    dlg.tmpl.cx = 222; // dialog units
    dlg.tmpl.cy = 84;

    const INT_PTR ret = DialogBoxIndirectParamW(
        GetModuleHandle(NULL), &dlg.tmpl, owner, PromptDlgProc,
        reinterpret_cast<LPARAM>(&state));

    bool ok = (ret == IDOK && !state.password.empty());
    if (ret == IDABORT)
    {
        MessageBoxW(owner, dds::UserText(dds::UserMsg::PasswordWrongTooOften), title,
                    MB_OK | MB_ICONWARNING);
    }
    else if (ok && !state.checked)
    {
        ok = MessageBoxW(owner, dds::UserText(dds::UserMsg::PasswordNotChecked), title,
                         MB_OKCANCEL | MB_ICONWARNING) == IDOK;
    }

    if (ok)
        outPassword = state.password;
    if (!state.password.empty())
        SecureZeroMemory(state.password.data(), state.password.size() * sizeof(wchar_t));
    return ok;
}
