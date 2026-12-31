// DdsTrayAgent.cpp
// System tray application for DDS FIDO2 enrollment and admin approval.
//
// Runs as a hidden window with a Shell_NotifyIconW tray icon.
// Context menu provides: Enroll FIDO2 Key, Admin Setup, Approve Enrollments, Exit.
//
// Windows starts it at sign-in without administrator rights, and the vault and
// the node's pipe only admit SYSTEM and elevated administrators. A step that
// needs them runs in a second, elevated copy: --action=<step> --user-sid=<SID>.
// That copy has no tray icon, does the one step and ends; exit code 0 = done.

#include "resource.h"
#include "EnrollmentFlow.h"
#include "AdminFlow.h"
#include "RefreshVaultFlow.h"
#include "PasswordChangeMonitor.h"
#include "TrayCommon.h"
#include "FileLog.h"

#include <windows.h>
#include <shellapi.h>
#include <commctrl.h>
#include <wtsapi32.h>
#include <strsafe.h>
#include <vector>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")

// ---------------------------------------------------------------------------
// Globals
// ---------------------------------------------------------------------------

static HINSTANCE g_hInstance = NULL;
static HWND      g_hWnd = NULL;
static NOTIFYICONDATAW g_nid = {};
static const wchar_t* WINDOW_CLASS = L"DdsTrayAgentWndClass";
static const wchar_t* WINDOW_TITLE = L"DDS Tray Agent";

// The person the step is for, in an elevated copy; empty in the normal tray.
static std::wstring g_forUserSid;
static bool         g_stepOpen = false; // one step at a time

// ---------------------------------------------------------------------------
// Installed product version — stamped by the MSI at HKLM\SOFTWARE\DDS\Version.
// Falls back to "dev" when running out of a build tree before install.
// ---------------------------------------------------------------------------
static void GetInstalledVersion(wchar_t* buf, DWORD bufWchars)
{
    HKEY hKey = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\DDS", 0, KEY_READ, &hKey)
            == ERROR_SUCCESS)
    {
        DWORD type = 0;
        DWORD cb   = bufWchars * sizeof(wchar_t);
        LONG  rc   = RegQueryValueExW(hKey, L"Version", NULL, &type,
                                      reinterpret_cast<LPBYTE>(buf), &cb);
        RegCloseKey(hKey);
        if (rc == ERROR_SUCCESS && type == REG_SZ && bufWchars > 0)
        {
            buf[bufWchars - 1] = L'\0'; // defensive: registry strings may not be NUL-terminated
            return;
        }
    }
    wcscpy_s(buf, bufWchars, L"dev");
}

// ---------------------------------------------------------------------------
// Tray icon management
// ---------------------------------------------------------------------------

static void AddTrayIcon(HWND hwnd)
{
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = hwnd;
    g_nid.uID = IDI_TRAYICON;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAYICON;
    g_nid.hIcon = LoadIconW(g_hInstance, MAKEINTRESOURCEW(IDI_TRAYICON));
    if (g_nid.hIcon == NULL)
    {
        // Fall back to a standard application icon if custom icon not found
        g_nid.hIcon = LoadIconW(NULL, IDI_APPLICATION);
    }
    wchar_t ver[64];
    GetInstalledVersion(ver, ARRAYSIZE(ver));
    // szTip is bounded to 128 wchars in NOTIFYICONDATAW; StringCchPrintf
    // truncates safely if the version string is unexpectedly long.
    StringCchPrintfW(g_nid.szTip, ARRAYSIZE(g_nid.szTip),
                     L"DDS Enrollment Agent  v%s", ver);
    Shell_NotifyIconW(NIM_ADD, &g_nid);
}

static void RemoveTrayIcon()
{
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
}

// ---------------------------------------------------------------------------
// Context menu
// ---------------------------------------------------------------------------

static void ShowTrayMenu(HWND hwnd)
{
    HMENU hMenu = CreatePopupMenu();
    if (hMenu == NULL) return;

    AppendMenuW(hMenu, MF_STRING, IDM_ENROLL,          L"Enroll FIDO2 Key...");
    AppendMenuW(hMenu, MF_STRING, IDM_REFRESH_VAULT,   L"Refresh Stored Password...");
    AppendMenuW(hMenu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hMenu, MF_STRING, IDM_ADMIN_SETUP,     L"Admin Setup...");
    AppendMenuW(hMenu, MF_STRING, IDM_ADMIN_APPROVE,   L"Approve Enrollments...");
    AppendMenuW(hMenu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hMenu, MF_STRING, IDM_STATUS,         L"Status");
    AppendMenuW(hMenu, MF_STRING, IDM_ABOUT,           L"About DDS...");
    AppendMenuW(hMenu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hMenu, MF_STRING, IDM_EXIT,            L"Exit");

    // Required for the menu to dismiss when clicking outside
    SetForegroundWindow(hwnd);

    POINT pt;
    GetCursorPos(&pt);
    TrackPopupMenu(hMenu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, NULL);

    // Required after TrackPopupMenu
    PostMessage(hwnd, WM_NULL, 0, 0);

    DestroyMenu(hMenu);
}

// ---------------------------------------------------------------------------
// Status display
// ---------------------------------------------------------------------------

static bool IsMachineProvisioned()
{
    // The file is only visible to administrators; the published value is for
    // everybody else.
    return dds::ReadProvisioned() || dds::DomainFileVisible();
}

static void ShowStatus(HWND hwnd)
{
    CDdsConfiguration config;
    config.Load();
    CDdsNodeHttpClient httpClient;
    ConnectToNode(config, httpClient);

    wchar_t ver[64];
    GetInstalledVersion(ver, ARRAYSIZE(ver));

    dds::TrayStatus status;
    status.version     = ver;
    status.provisioned = IsMachineProvisioned();
    status.myKey       = CurrentUserVaultKnowledge();

    // Being refused at the pipe still proves that the service runs. Only the
    // number of people needs administrator rights, and it is not worth a prompt.
    const DdsNodeInfoResult info = httpClient.GetNodeInfo();
    if (info.success)
    {
        const DdsEnrolledUsersResult users = httpClient.GetEnrolledUsers(config.DeviceUrn());
        status.peopleKnown = users.success;
        status.people      = users.users.size();
    }
    else if (info.link == dds::NodeLink::NotRunning || NodeOpenError(config) != ERROR_ACCESS_DENIED)
    {
        status.serviceProblem = dds::WidenUtf8(info.errorMessage);
    }

    ShowTrayMessage(hwnd, L"DDS Status", dds::StatusText(status),
                    MB_OK | (status.serviceProblem.empty() ? MB_ICONINFORMATION : MB_ICONWARNING));
}

// ---------------------------------------------------------------------------
// Menu steps
// ---------------------------------------------------------------------------

static bool RunStepHere(HWND hwnd, dds::TrayAction action)
{
    switch (action)
    {
    case dds::TrayAction::Enroll:  return RunEnrollmentFlow(hwnd, g_forUserSid);
    case dds::TrayAction::Refresh: return RunRefreshVaultFlow(hwnd, g_forUserSid);
    case dds::TrayAction::Approve: return RunAdminApproveFlow(hwnd);
    case dds::TrayAction::Setup:   return RunAdminSetupFlow(hwnd, g_forUserSid);
    case dds::TrayAction::Status:  ShowStatus(hwnd); return true;
    case dds::TrayAction::None:    break;
    }
    return false;
}

// Starts this program again as administrator for one step and waits for it,
// while the tray icon stays alive. True when the step was finished.
static bool RunStepElevated(HWND hwnd, dds::TrayAction action)
{
    static const wchar_t* const kTitle = L"DDS";

    dds::TrayArgs args;
    args.action = action;
    wchar_t exePath[MAX_PATH] = {};
    const DWORD len = GetModuleFileNameW(NULL, exePath, MAX_PATH);
    if (!GetCurrentUserSid(args.userSid) || len == 0 || len >= MAX_PATH)
    {
        ShowTrayMessage(hwnd, kTitle, dds::UserText(dds::UserMsg::RequestFailed), MB_OK | MB_ICONERROR);
        return false;
    }

    if (ShowTrayMessage(hwnd, kTitle, dds::UserText(dds::UserMsg::NeedsAdministrator),
                        MB_OKCANCEL | MB_ICONINFORMATION) != IDOK)
        return false;

    const std::wstring params = dds::BuildTrayArgs(args);
    SHELLEXECUTEINFOW sei = {};
    sei.cbSize       = sizeof(sei);
    sei.fMask        = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb       = L"runas";
    sei.lpFile       = exePath;
    sei.lpParameters = params.c_str();
    sei.nShow        = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei))
    {
        const DWORD err = GetLastError();
        FileLog::Writef("DdsTrayAgent: elevated start failed, error %lu\n", err);
        ShowTrayMessage(hwnd, kTitle,
            dds::UserText(err == ERROR_CANCELLED ? dds::UserMsg::ElevationDeclined
                                                 : dds::UserMsg::RequestFailed),
            MB_OK | MB_ICONWARNING);
        return false;
    }
    if (sei.hProcess == NULL)
        return false;

    DWORD exitCode = 1;
    for (;;)
    {
        const DWORD w = MsgWaitForMultipleObjects(1, &sei.hProcess, FALSE, INFINITE, QS_ALLINPUT);
        if (w != WAIT_OBJECT_0 + 1)
        {
            GetExitCodeProcess(sei.hProcess, &exitCode);
            break;
        }
        MSG msg;
        bool quit = false;
        while (!quit && PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
        {
            if (msg.message == WM_QUIT)
            {
                PostQuitMessage(static_cast<int>(msg.wParam)); // for the main loop
                quit = true;
                break;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (quit)
            break;
    }
    CloseHandle(sei.hProcess);
    return exitCode == 0;
}

// Runs one menu step. What it needs is checked before the person types a
// password or touches a key.
static bool RunTrayStep(HWND hwnd, dds::TrayAction action)
{
    if (g_stepOpen)
    {
        ShowTrayMessage(hwnd, L"DDS", dds::UserText(dds::UserMsg::StepAlreadyOpen),
                        MB_OK | MB_ICONINFORMATION);
        return false;
    }
    g_stepOpen = true;

    CDdsConfiguration config;
    config.Load();
    const bool elevated  = IsProcessElevated();
    const bool needsNode = action != dds::TrayAction::Refresh && action != dds::TrayAction::Status;
    DWORD vaultError = ERROR_SUCCESS;
    if (action == dds::TrayAction::Enroll || action == dds::TrayAction::Refresh)
        vaultError = VaultOpenError();
    else if (action == dds::TrayAction::Setup && !elevated)
        vaultError = ERROR_ACCESS_DENIED; // remembers the new key under HKLM

    bool done = false;
    switch (dds::TrayPreflight(elevated, vaultError,
                               needsNode ? NodeOpenError(config) : ERROR_SUCCESS, needsNode))
    {
    case dds::TrayStep::Proceed:
        done = RunStepHere(hwnd, action);
        break;
    case dds::TrayStep::NodeDown:
        ShowTrayMessage(hwnd, L"DDS",
            dds::UserText(action == dds::TrayAction::Enroll ? dds::UserMsg::EnrollNotReady
                                                            : dds::UserMsg::ServiceNotRunning),
            MB_OK | MB_ICONWARNING);
        break;
    case dds::TrayStep::NeedElevation:
        if (g_forUserSid.empty())
            done = RunStepElevated(hwnd, action);
        else // this is the elevated copy, and Windows gave it no more rights
            ShowTrayMessage(hwnd, L"DDS", dds::UserText(dds::UserMsg::ElevationDeclined),
                            MB_OK | MB_ICONWARNING);
        break;
    }
    g_stepOpen = false;

    // Not in the elevated copy: it may run as somebody else.
    if (done && g_forUserSid.empty() &&
        (action == dds::TrayAction::Enroll || action == dds::TrayAction::Refresh))
        PasswordChangeMonitor::PasswordSaved();
    return done;
}

static void RefreshForMonitor(HWND hwnd)
{
    RunTrayStep(hwnd, dds::TrayAction::Refresh);
}

// ---------------------------------------------------------------------------
// Onboarding nudge — if this machine is provisioned but the current user
// has no vault entry, show a balloon notification at most once per day so
// the user discovers security-key sign-in. Click → "Enroll FIDO2 Key". (Not
// the console: it needs the person themselves to be an administrator.)
//
// Triggered once shortly after tray startup. The PasswordChangeMonitor's
// existing 60s poll loop is *not* re-used here — we only want to fire
// the nudge once per session, not every 60s.
// ---------------------------------------------------------------------------

static UINT_PTR g_nudgeTimerId = 0;
static const UINT NUDGE_TIMER_ID = 0x4444;

static bool ShouldShowNudgeToday()
{
    // Persist a yyyymmdd stamp under HKCU\Software\DDS\LastEnrollNudge.
    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t today[16];
    StringCchPrintfW(today, ARRAYSIZE(today), L"%04u%02u%02u",
                     st.wYear, st.wMonth, st.wDay);

    HKEY hKey = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\DDS", 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_READ | KEY_WRITE,
                        NULL, &hKey, NULL) != ERROR_SUCCESS)
    {
        return true; // can't read — fail open to nudging once
    }
    wchar_t buf[16] = {};
    DWORD type = 0, cb = sizeof(buf);
    LONG rc = RegQueryValueExW(hKey, L"LastEnrollNudge", NULL, &type,
                               reinterpret_cast<LPBYTE>(buf), &cb);
    bool show = true;
    if (rc == ERROR_SUCCESS && type == REG_SZ && wcscmp(buf, today) == 0)
    {
        show = false;
    }
    if (show)
    {
        RegSetValueExW(hKey, L"LastEnrollNudge", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(today),
                       static_cast<DWORD>((wcslen(today) + 1) * sizeof(wchar_t)));
    }
    RegCloseKey(hKey);
    return show;
}

static void ShowEnrollNudgeBalloon(HWND hwnd)
{
    NOTIFYICONDATAW nid = g_nid;
    nid.uFlags |= NIF_INFO;
    StringCchCopyW(nid.szInfoTitle, ARRAYSIZE(nid.szInfoTitle),
                   L"Set up passwordless sign-in");
    StringCchCopyW(nid.szInfo, ARRAYSIZE(nid.szInfo),
                   L"Click here to register a security key for your account.");
    nid.dwInfoFlags = NIIF_INFO;
    Shell_NotifyIconW(NIM_MODIFY, &nid);
    FileLog::Write("DdsTrayAgent: nudge balloon shown\n");
}

static void CheckAndShowEnrollNudge(HWND hwnd)
{
    if (!IsMachineProvisioned()) return;

    // Only when it is certain: a person who has a key must not be told to
    // register one.
    if (CurrentUserVaultKnowledge() != dds::VaultKnowledge::None) return;

    if (!ShouldShowNudgeToday()) return;

    ShowEnrollNudgeBalloon(hwnd);
}

// ---------------------------------------------------------------------------
// Window procedure
// ---------------------------------------------------------------------------

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_TRAYICON:
        if (LOWORD(lParam) == WM_RBUTTONUP || LOWORD(lParam) == WM_CONTEXTMENU)
        {
            ShowTrayMenu(hwnd);
        }
        else if (LOWORD(lParam) == WM_LBUTTONDBLCLK)
        {
            RunTrayStep(hwnd, dds::TrayAction::Status);
        }
        else if (LOWORD(lParam) == /*NIN_BALLOONUSERCLICK*/ (WM_USER + 5))
        {
            // Click on the "Set up passwordless sign-in" balloon.
            RunTrayStep(hwnd, dds::TrayAction::Enroll);
        }
        return 0;

    case WM_COMMAND:
        switch (LOWORD(wParam))
        {
        case IDM_ENROLL:
            RunTrayStep(hwnd, dds::TrayAction::Enroll);
            break;
        case IDM_REFRESH_VAULT:
            RunTrayStep(hwnd, dds::TrayAction::Refresh);
            break;
        case IDM_ADMIN_SETUP:
            RunTrayStep(hwnd, dds::TrayAction::Setup);
            break;
        case IDM_ADMIN_APPROVE:
            RunTrayStep(hwnd, dds::TrayAction::Approve);
            break;
        case IDM_STATUS:
            RunTrayStep(hwnd, dds::TrayAction::Status);
            break;
        case IDM_ABOUT: {
            wchar_t ver[64];
            GetInstalledVersion(ver, ARRAYSIZE(ver));
            wchar_t aboutMsg[256];
            StringCchPrintfW(aboutMsg, ARRAYSIZE(aboutMsg),
                             L"DDS Windows Platform\n\n"
                             L"Installed version: %s\n\n"
                             L"Source of truth: HKLM\\SOFTWARE\\DDS\\Version",
                             ver);
            MessageBoxW(hwnd, aboutMsg, L"About DDS",
                        MB_OK | MB_ICONINFORMATION);
            break;
        }
        case IDM_EXIT:
            RemoveTrayIcon();
            PostQuitMessage(0);
            break;
        }
        return 0;

    case WM_WTSSESSION_CHANGE:
        if (!g_stepOpen) // the next check asks
            PasswordChangeMonitor::HandleSessionChange(hwnd, wParam, lParam);
        return 0;

    case WM_TIMER:
        if (wParam == NUDGE_TIMER_ID)
        {
            // One-shot: kill the timer immediately, then probe.
            KillTimer(hwnd, NUDGE_TIMER_ID);
            g_nudgeTimerId = 0;
            CheckAndShowEnrollNudge(hwnd);
            return 0;
        }
        if (g_stepOpen || PasswordChangeMonitor::HandleTimer(hwnd, wParam))
            return 0;
        break;

    case WM_DESTROY:
        PasswordChangeMonitor::Stop(hwnd);
        RemoveTrayIcon();
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// ---------------------------------------------------------------------------
// WinMain
// ---------------------------------------------------------------------------

static dds::TrayArgs ReadCommandLine()
{
    std::vector<std::wstring> args;
    int argc = 0;
    if (LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc))
    {
        for (int i = 1; i < argc; ++i)
            args.push_back(argv[i]);
        LocalFree(argv);
    }
    return dds::ParseTrayArgs(args);
}

// The elevated copy, or a shortcut to one step: no tray icon, exit code 0 when
// the step was finished.
static int RunSingleStep(const dds::TrayArgs& args)
{
    FileLog::Writef("DdsTrayAgent: single step '%ls'\n", dds::TrayActionName(args.action));
    g_forUserSid = args.userSid;

    // A hidden window to own the boxes and the Windows security-key prompt.
    HWND hwnd = CreateWindowExW(0, L"STATIC", WINDOW_TITLE, WS_OVERLAPPED,
                                CW_USEDEFAULT, CW_USEDEFAULT, 0, 0,
                                NULL, NULL, g_hInstance, NULL);
    const bool done = RunTrayStep(hwnd, args.action);
    if (hwnd) DestroyWindow(hwnd);
    return done ? 0 : 1;
}

int APIENTRY wWinMain(
    _In_ HINSTANCE hInstance,
    _In_opt_ HINSTANCE /*hPrevInstance*/,
    _In_ LPWSTR /*lpCmdLine*/,
    _In_ int /*nCmdShow*/)
{
    g_hInstance = hInstance;

    const dds::TrayArgs args = ReadCommandLine();

    // Initialize common controls (for listbox, etc.)
    INITCOMMONCONTROLSEX icex = {};
    icex.dwSize = sizeof(icex);
    icex.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icex);

    // Initialize logger
    FileLog::Init();
    FileLog::Write("DdsTrayAgent: starting\n");

    if (args.refused)
    {
        FileLog::Writef("DdsTrayAgent: refused the command line: %ls\n", GetCommandLineW());
        ShowTrayMessage(NULL, L"DDS", dds::UserText(dds::UserMsg::UnknownCommandLine),
                        MB_OK | MB_ICONERROR);
        return 2;
    }

    if (args.action != dds::TrayAction::None)
        return RunSingleStep(args);

    // One tray icon per signed-in person. (Local, not Global: with fast user
    // switching the second person got no tray at all.) An elevated tray's mutex
    // cannot be opened from a normal session, which means the same.
    HANDLE hMutex = CreateMutexW(NULL, TRUE, L"Local\\DdsTrayAgentMutex");
    const DWORD mutexError = GetLastError();
    if (mutexError == ERROR_ALREADY_EXISTS || (hMutex == NULL && mutexError == ERROR_ACCESS_DENIED))
    {
        if (hMutex) CloseHandle(hMutex);
        FileLog::Write("DdsTrayAgent: already running\n");
        if (!args.minimized) // somebody started it by hand and waits for something to happen
            ShowTrayMessage(NULL, L"DDS", dds::UserText(dds::UserMsg::AlreadyRunning),
                            MB_OK | MB_ICONINFORMATION);
        return 0;
    }

    // Register window class
    WNDCLASSEXW wcx = {};
    wcx.cbSize = sizeof(wcx);
    wcx.lpfnWndProc = WndProc;
    wcx.hInstance = hInstance;
    wcx.lpszClassName = WINDOW_CLASS;
    wcx.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDI_TRAYICON));
    if (wcx.hIcon == NULL)
        wcx.hIcon = LoadIconW(NULL, IDI_APPLICATION);

    if (!RegisterClassExW(&wcx))
    {
        FileLog::Write("DdsTrayAgent: RegisterClassExW failed\n");
        return 1;
    }

    // Create hidden message-only window
    g_hWnd = CreateWindowExW(
        0,
        WINDOW_CLASS,
        WINDOW_TITLE,
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
        HWND_MESSAGE, // Message-only window
        NULL,
        hInstance,
        NULL);

    if (g_hWnd == NULL)
    {
        FileLog::Write("DdsTrayAgent: CreateWindowExW failed\n");
        return 1;
    }

    // Add tray icon
    AddTrayIcon(g_hWnd);

    // Start password-change monitor (WTS session events + 60s poll).
    // The autostart Run-key launches us with --minimized at logon; either
    // way the monitor is what we need running in the background.
    PasswordChangeMonitor::Start(g_hWnd, RefreshForMonitor);

    // Arm the one-shot onboarding-nudge probe ~30s after startup. The delay
    // is intentional: at logon the dds-node service may still be coming up
    // and the user is likely focused on something else — we wait until the
    // session has settled before showing the balloon.
    g_nudgeTimerId = SetTimer(g_hWnd, NUDGE_TIMER_ID, 30 * 1000, NULL);

    FileLog::Write("DdsTrayAgent: tray icon added, entering message loop\n");

    // Message loop
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0))
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    FileLog::Write("DdsTrayAgent: exiting\n");

    if (hMutex) CloseHandle(hMutex);
    return (int)msg.wParam;
}
