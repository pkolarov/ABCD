// DdsEnrollUser.cpp
// Console wrapper around RunEnrollmentFlowEx. Reads the Windows password
// from stdin (UTF-8, single line, trailing CRLF/LF stripped), drives the
// existing FIDO2 enrollment ceremony, and emits NDJSON status lines on
// stdout so the PowerShell wizard (DdsConsole.ps1) can render progress
// and error pages.
//
// The Windows WebAuthn API still shows the OS-level "Touch your security
// key" prompt — that part is mandatory and out of our control. What we
// suppress are the legacy MessageBox dialogs that the tray agent uses;
// the wizard provides those instead, on its own pages.
//
// Exit codes:
//   0 — vault saved, enrollment posted to dds-node successfully
//   1 — POST /v1/enroll/user failed, and the vault entry could not be removed
//       again (it cannot sign anybody in; retry the enrollment)
//   2 — error; nothing was kept on this PC
//   3 — user cancelled
//
// CLI:
//   dds-enroll-user.exe --password-stdin   (only mode supported in v1)

#include "EnrollmentFlow.h"
#include "TrayCommon.h"
#include "WebAuthnHelper.h"
#include "FileLog.h"
#include "../DdsCommon/Base64Url.h"
#include "../DdsCommon/EnrollArgs.h"

#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <stdio.h>
#include <random>
#include <string>
#include <vector>
#include <iostream>
#include <atomic>

#pragma comment(lib, "advapi32.lib")   // registry (admin credential id)

// ---------------------------------------------------------------------------
// Hidden message-only window for the WebAuthn API to anchor its dialogs.
// ---------------------------------------------------------------------------
static HWND CreateHiddenOwner()
{
    static const wchar_t* kClass = L"DdsEnrollUserHiddenWnd";
    WNDCLASSEXW wcx = {};
    wcx.cbSize        = sizeof(wcx);
    wcx.lpfnWndProc   = DefWindowProcW;
    wcx.hInstance     = GetModuleHandleW(NULL);
    wcx.lpszClassName = kClass;
    RegisterClassExW(&wcx); // OK if it fails because already registered

    return CreateWindowExW(
        0, kClass, L"DDS Enroll User",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
        NULL, NULL, GetModuleHandleW(NULL), NULL);
}

// ---------------------------------------------------------------------------
// Read one line of UTF-8 from stdin, strip trailing newline(s), return as
// std::wstring (UTF-16LE).
// ---------------------------------------------------------------------------
static bool ReadPasswordLineFromStdin(std::wstring& out)
{
    // Lock to byte mode so we can read raw UTF-8.
    _setmode(_fileno(stdin), _O_BINARY);

    std::string line;
    line.reserve(256);
    int c;
    while ((c = fgetc(stdin)) != EOF)
    {
        if (c == '\n') break;
        line.push_back(static_cast<char>(c));
    }
    if (line.empty() && c == EOF) return false;
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n'))
        line.pop_back();

    int wlen = MultiByteToWideChar(CP_UTF8, 0, line.c_str(),
                                   static_cast<int>(line.size()),
                                   nullptr, 0);
    if (wlen <= 0)
    {
        out.clear();
        // Wipe the byte buffer ASAP.
        SecureZeroMemory(line.data(), line.size());
        return true; // empty password is technically allowed; caller decides
    }
    out.resize(static_cast<size_t>(wlen));
    MultiByteToWideChar(CP_UTF8, 0, line.c_str(),
                        static_cast<int>(line.size()),
                        out.data(), wlen);
    SecureZeroMemory(line.data(), line.size());
    return true;
}

// ---------------------------------------------------------------------------
// Emit a NDJSON line on stdout. We flush after every line so the wizard
// can render in real time.
// ---------------------------------------------------------------------------
static void EmitNdjson(const std::string& line)
{
    std::cout << line << "\n";
    std::cout.flush();
}

// ---------------------------------------------------------------------------
// Admin-vouch ceremony helpers (mirrors DdsTrayAgent/AdminFlow.cpp; the units
// they call — CWebAuthnHelper, CDdsNodeHttpClient, CDdsConfiguration — are
// already linked into this exe via WebAuthnHelper.cpp + DdsCommon).
// ---------------------------------------------------------------------------

// Save the admin credential id so later --vouch / --revoke-vouch calls
// (and the tray agent's Approve Enrollments) can find it. Mirrors
// SaveAdminCredentialIdToRegistry in DdsTrayAgent/AdminFlow.cpp — same
// key/value names so either tool can write it and the other can read it.
static bool SaveAdminCredentialIdToRegistry(const std::vector<uint8_t>& credId)
{
    HKEY hKey = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\DDS\\AuthBridge", 0, NULL,
                        0, KEY_SET_VALUE, NULL, &hKey, NULL) != ERROR_SUCCESS)
        return false;
    std::string b64 = dds::Base64UrlEncode(credId.data(), credId.size());
    LONG ret = RegSetValueExA(hKey, "AdminCredentialId", 0, REG_SZ,
        reinterpret_cast<const BYTE*>(b64.c_str()), (DWORD)(b64.size() + 1));
    RegCloseKey(hKey);
    return ret == ERROR_SUCCESS;
}

// Load the admin credential id written by Admin Setup
// (HKLM\SOFTWARE\DDS\AuthBridge\AdminCredentialId, base64url).
static bool LoadAdminCredentialIdFromRegistry(std::vector<uint8_t>& outCredId)
{
    HKEY hKey = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\DDS\\AuthBridge", 0, KEY_READ, &hKey) != ERROR_SUCCESS)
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

// Emits the error line of a failed step and returns the exit code for it.
static int FailStep(const char* at, const std::string& message, bool cancelled = false)
{
    FileLog::Writef("DdsEnrollUser: failed at %s: %s\n", at, message.c_str());
    EmitNdjson(std::string("{\"phase\":\"error\",\"at\":\"") + at + "\",\"message\":\""
        + dds::EscapeJson(message) + "\"}");
    return cancelled ? 3 : 2;
}

static int FailStep(const char* at, dds::UserMsg msg)
{
    return FailStep(at, dds::NarrowUtf8(dds::UserText(msg)));
}

// The administrator of this PC touches their key for one decision. Fills
// everything of `grant` that comes from the touch. Returns 0, or the exit code
// after the error line.
static int AdminTouch(HWND hwnd, CDdsConfiguration& config, CDdsNodeHttpClient& httpClient,
                      const std::wstring& credentialIdW, dds::AdminGrantRequest& grant)
{
    std::vector<uint8_t> adminCredId;
    if (!credentialIdW.empty())
    {
        adminCredId = dds::Base64UrlDecode(dds::NarrowUtf8(credentialIdW));
        if (adminCredId.empty())
            return FailStep("admin_cred", "The value of --credential-id is not a key id. "
                                          "Leave it out to use the admin key of this PC.");
    }
    else if (!LoadAdminCredentialIdFromRegistry(adminCredId))
    {
        // No domain administrator at all needs a different next step.
        const bool noAdminYet = httpClient.GetTrustedRootCount() == 0;
        return FailStep("admin_cred", noAdminYet ? dds::UserMsg::NoAdminYet
                                                 : dds::UserMsg::NoAdminKeyForTool);
    }

    DdsChallengeResult challenge = httpClient.GetAdminChallenge();
    if (!challenge.success)
        return FailStep("challenge", challenge.errorMessage);
    EmitNdjson("{\"phase\":\"challenge\"}");

    EmitNdjson("{\"phase\":\"touch_prompt\"}");
    auto assertResult = CWebAuthnHelper::GetAssertionProof(
        hwnd, config.RpId(), adminCredId, challenge.challengeB64url);
    if (!assertResult.success)
        return FailStep("assertion", assertResult.errorMessage,
                        assertResult.outcome == dds::WebAuthnOutcome::Cancelled);
    EmitNdjson("{\"phase\":\"asserted\"}");

    grant.credentialId      = dds::Base64UrlEncode(adminCredId.data(), adminCredId.size());
    grant.challengeId       = challenge.challengeId;
    grant.authenticatorData = dds::Base64UrlEncode(assertResult.authenticatorData.data(), assertResult.authenticatorData.size());
    grant.clientDataHash    = dds::Base64UrlEncode(assertResult.clientDataHash.data(), assertResult.clientDataHash.size());
    grant.signature         = dds::Base64UrlEncode(assertResult.signature.data(), assertResult.signature.size());
    return 0;
}

// Another year for the administrator whose key is on this PC.
// NDJSON phases: start, challenge, touch_prompt, asserted,
//   renewed{body} | error{at,message}. `body` is the answer of the node, which
//   the console reads: the new end date and what another admin has to do.
static int RunAdminRenewNdjson(HWND hwnd, const std::wstring& credentialIdW)
{
    FileLog::Write("DdsEnrollUser: admin-renew begin\n");
    EmitNdjson("{\"phase\":\"start\"}");

    CDdsConfiguration config;
    config.Load();
    CDdsNodeHttpClient httpClient;
    ConnectToNode(config, httpClient);

    dds::AdminGrantRequest grant;
    if (const int rc = AdminTouch(hwnd, config, httpClient, credentialIdW, grant))
        return rc;
    DdsAdminRenewResult r = httpClient.PostAdminRenew(dds::AdminRenewJson(grant));
    if (!r.success)
        return FailStep("renew", r.errorMessage);
    FileLog::Write("DdsEnrollUser: admin-renew OK\n");
    EmitNdjson("{\"phase\":\"renewed\",\"body\":\"" + dds::EscapeJson(r.responseBody) + "\"}");
    return 0;
}

// Admin-vouch a subject URN for a purpose, using the admin key on THIS
// machine. Argv-driven, purpose-carrying, headless (NDJSON) equivalent of
// RunAdminApproveFlow — used by the console's "Authorize this machine to
// publish" button (subject = node URN, purpose = dds:policy-publisher-*).
// NDJSON phases: start, challenge, touch_prompt, asserted,
//   vouched{subject_urn,admin_urn,jti} | error{at,message}.
// Returns 0 on success, 2 on error, 3 when the person cancelled.
static int RunAdminVouchNdjson(HWND hwnd,
                               const std::wstring& subjectUrnW,
                               const std::wstring& purposeW,
                               const std::wstring& credentialIdW,
                               bool revoke)
{
    std::string subjectUrn = dds::NarrowUtf8(subjectUrnW);
    std::string purpose    = dds::NarrowUtf8(purposeW);

    FileLog::Writef("DdsEnrollUser: %s subject='%s' purpose='%s'\n",
                    revoke ? "revoke-vouch" : "vouch",
                    subjectUrn.c_str(), purpose.c_str());
    EmitNdjson("{\"phase\":\"start\"}");

    CDdsConfiguration config;
    config.Load();
    CDdsNodeHttpClient httpClient;
    ConnectToNode(config, httpClient);

    dds::AdminGrantRequest grant;
    grant.subjectUrn = subjectUrn;
    grant.purpose    = purpose;
    if (const int rc = AdminTouch(hwnd, config, httpClient, credentialIdW, grant))
        return rc;
    const std::string vouchJson = dds::AdminGrantJson(grant);

    if (revoke)
    {
        DdsAdminRevokeVouchResult r = httpClient.PostAdminRevokeVouch(vouchJson);
        if (!r.success)
            return FailStep("revoke", r.errorMessage);
        FileLog::Writef("DdsEnrollUser: revoke-vouch OK subject='%s'\n", subjectUrn.c_str());
        // Forward the raw response (revoked[], foreign[], demoted, published)
        // as an escaped string field the console re-parses with ConvertFrom-Json.
        EmitNdjson("{\"phase\":\"revoked\",\"body\":\"" + dds::EscapeJson(r.responseBody) + "\"}");
        return 0;
    }

    DdsAdminVouchResult vouchResult = httpClient.PostAdminVouch(vouchJson);
    if (!vouchResult.success)
        return FailStep("vouch", vouchResult.errorMessage);

    FileLog::Writef("DdsEnrollUser: vouch OK jti='%s' subject='%s' admin='%s'\n",
                    vouchResult.vouchJti.c_str(), vouchResult.subjectUrn.c_str(),
                    vouchResult.adminUrn.c_str());
    EmitNdjson("{\"phase\":\"vouched\",\"subject_urn\":\"" + dds::EscapeJson(vouchResult.subjectUrn)
        + "\",\"admin_urn\":\"" + dds::EscapeJson(vouchResult.adminUrn)
        + "\",\"jti\":\"" + dds::EscapeJson(vouchResult.vouchJti) + "\"}");
    return 0;
}

// Bootstrap the very first admin for a freshly-created domain. Headless
// NDJSON equivalent of DdsTrayAgent/AdminFlow.cpp's RunAdminSetupFlow —
// used by DdsConsole.ps1 immediately after a successful New Domain
// bootstrap so admin creation isn't left as a separate, easy-to-forget
// manual step (AUDIT-2026-07-19: Bootstrap-DdsDomain.ps1 used to finish
// "successfully" without ever creating the .bootstrap sentinel dds-node's
// C-2 gate requires, so Admin Setup silently refused no matter how it was
// invoked; the sentinel is now created as bootstrap's last step).
// NDJSON phases: start, preflight_ok, touch_prompt, credential_created,
//   admin_created{urn} | error{at,message}. When the key was accepted but could
//   not be remembered on this PC, warning{at,message} comes before
//   admin_created.
// `label` is the administrator's name, for the lists people see. The label sent
// to the node stays "admin": see IsAdminUrn.
// Returns 0 on success, 2 on error (gate refused / MakeCredential failed /
// POST failed), 3 when the person cancelled.
// `anotherAdmin` (--admin-request): the domain has an administrator already.
// The key is kept here like the first one, but it gives no rights until that
// administrator approves the ID.
static int RunAdminSetupNdjson(HWND hwnd, const std::wstring& label, bool anotherAdmin)
{
    const std::wstring displayName = dds::AdminDisplayName(label);
    FileLog::Writef("DdsEnrollUser: admin-%s begin\n", anotherAdmin ? "request" : "setup");
    EmitNdjson("{\"phase\":\"start\"}");

    CDdsConfiguration config;
    config.Load();
    std::string rpId = config.RpId();

    CDdsNodeHttpClient httpClient;
    ConnectToNode(config, httpClient);

    // Pre-flight, same as AdminFlow.cpp: refuse client-side rather than
    // burn a FIDO2 credential slot on a request guaranteed to be a 403.
    DdsNodeInfoResult info;
    const std::wstring problem =
        CheckNodeReady(httpClient, config, dds::UserMsg::ServiceNotRunning, info);
    if (!problem.empty())
        return FailStep("node_info", dds::NarrowUtf8(problem));
    if (anotherAdmin)
    {
        // The node checks the rest; this spares a touch that leads nowhere.
        if (httpClient.GetTrustedRootCount() == 0)
            return FailStep("preflight", dds::UserMsg::NoAdminYet);
    }
    else if (!info.adminSetupAvailable)
    {
        const dds::AdminState state =
            dds::DetermineAdminState(false, false, httpClient.GetTrustedRootCount());
        return FailStep("preflight", dds::NarrowUtf8(dds::AdminSetupBlockedText(state)));
    }
    EmitNdjson("{\"phase\":\"preflight_ok\"}");

    std::string adminLabel = "admin";
    std::vector<uint8_t> userId(adminLabel.begin(), adminLabel.end());
    if (anotherAdmin)
    {
        // Its own user ID. With the one of the first administrator, the same
        // security key or Windows Hello could replace that registration.
        std::random_device random;
        for (int i = 0; i < 16; ++i)
            userId.push_back(static_cast<uint8_t>(random()));
    }

    EmitNdjson("{\"phase\":\"touch_prompt\"}");
    // AUDIT-2026-06-11 #22a: register with UV=REQUIRED (mirrors
    // AdminFlow.cpp) so the admin-vouch assertion path can later succeed.
    auto makeResult = CWebAuthnHelper::MakeCredential(
        hwnd, rpId, userId, displayName,
        false /*no hmac-secret*/, true /*requireUserVerification*/);
    if (!makeResult.success)
        return FailStep("make_credential", makeResult.errorMessage,
                        makeResult.outcome == dds::WebAuthnOutcome::Cancelled);
    EmitNdjson("{\"phase\":\"credential_created\"}");

    std::string credIdB64 = dds::Base64UrlEncode(makeResult.credentialId.data(), makeResult.credentialId.size());
    std::string attestB64 = dds::Base64UrlEncode(makeResult.attestationObject.data(), makeResult.attestationObject.size());
    std::string cdhB64    = dds::Base64UrlEncode(makeResult.clientDataHash.data(), makeResult.clientDataHash.size());

    std::string setupJson = "{";
    setupJson += "\"label\":\"admin\",";
    setupJson += "\"credential_id\":\"" + credIdB64 + "\",";
    setupJson += "\"attestation_object_b64\":\"" + attestB64 + "\",";
    setupJson += "\"client_data_hash_b64\":\"" + cdhB64 + "\",";
    setupJson += "\"rp_id\":\"" + dds::EscapeJson(rpId) + "\",";
    setupJson += "\"display_name\":\"" + dds::EscapeJson(dds::NarrowUtf8(displayName)) + "\",";
    setupJson += "\"authenticator_type\":\"cross-platform\"";
    setupJson += "}";

    DdsAdminSetupResult setupResult = httpClient.PostAdminSetup(setupJson, anotherAdmin);
    if (!setupResult.success)
        return FailStep("admin_setup", setupResult.errorMessage);

    if (!SaveAdminCredentialIdToRegistry(makeResult.credentialId))
    {
        FileLog::Writef("DdsEnrollUser: the admin key could not be saved. To correct it, set "
                        "HKLM\\SOFTWARE\\DDS\\AuthBridge\\AdminCredentialId (REG_SZ) to '%s'\n",
                        dds::Base64UrlEncode(makeResult.credentialId.data(),
                                             makeResult.credentialId.size()).c_str());
        EmitNdjson("{\"phase\":\"warning\",\"at\":\"admin_key\",\"message\":\""
            + dds::EscapeJson(dds::NarrowUtf8(dds::UserText(dds::UserMsg::AdminKeyNotRemembered))) + "\"}");
    }

    FileLog::Writef("DdsEnrollUser: admin-setup OK adminUrn='%s'\n", setupResult.adminUrn.c_str());
    EmitNdjson("{\"phase\":\"admin_created\",\"urn\":\"" + dds::EscapeJson(setupResult.adminUrn) + "\"}");
    return 0;
}

static void PrintHelp()
{
    std::cerr <<
        "DdsEnrollUser — non-interactive FIDO2 enrollment helper\n"
        "\n"
        "  Runs the FIDO2 enrollment ceremony and emits NDJSON status to\n"
        "  stdout (instead of modal dialogs) for DdsConsole.ps1. Two modes:\n"
        "\n"
        "  --password-stdin\n"
        "      Passwordless sign-in for the CURRENT Windows account. Reads\n"
        "      that account's password from stdin (one UTF-8 line), does the\n"
        "      two-touch ceremony, and wraps the password into the vault.\n"
        "\n"
        "  --new-user --label <username> --display-name \"<Full Name>\"\n"
        "      Register a BRAND-NEW person's key from an admin session (their\n"
        "      key, their touch). No existing Windows account or password is\n"
        "      needed: does MakeCredential + POST /v1/enroll/user only. The\n"
        "      DDS user is named <Full Name>; its Windows account is created\n"
        "      later by the first-logon claim. One touch.\n"
        "\n"
        "  --vouch --subject-urn <urn> --purpose <dds:...> [--credential-id <b64url>]\n"
        "      Admin-vouch a subject for a purpose using the admin key on THIS\n"
        "      machine (admin's touch, UV required). Used to authorize this\n"
        "      node to publish policy (subject = node URN, purpose =\n"
        "      dds:policy-publisher-windows). The admin credential id is read\n"
        "      from the registry unless --credential-id is given.\n"
        "\n"
        "  --revoke-vouch --subject-urn <urn> [--purpose <dds:...>] [--credential-id <b64url>]\n"
        "      Offboard a subject: revoke the vouches THIS admin issued for it\n"
        "      (admin's touch, UV required). Omit --purpose to revoke every\n"
        "      vouch this admin issued for the subject (full offboarding);\n"
        "      pass --purpose dds:admin to demote a sub-admin. Emits a\n"
        "      'revoked' NDJSON line whose 'body' field is the server's JSON\n"
        "      response (revoked[], foreign[], demoted, published).\n"
        "\n"
        "  --admin-setup [--label <name>]\n"
        "      Bootstrap the very first admin for a freshly-created domain\n"
        "      (POST /v1/admin/setup, one touch, no existing admin needed).\n"
        "      Only succeeds once, and only while dds-node's C-2 sentinel\n"
        "      file is present; run this right after domain bootstrap.\n"
        "      Subsequent admins go through --vouch --purpose dds:admin.\n"
        "      <name> is shown in the lists as \"<name> (DDS Administrator)\".\n"
        "\n"
        "  --admin-request [--label <name>]\n"
        "      Another administrator, on a PC that has none (POST\n"
        "      /v1/admin/request, one touch). Needs the sentinel file, like\n"
        "      --admin-setup. It gives no rights until an administrator of the\n"
        "      domain runs --vouch --purpose dds:admin for the ID printed here.\n"
        "\n"
        "  --admin-renew [--credential-id <b64url>]\n"
        "      Another year for the administrator whose key is on this PC (POST\n"
        "      /v1/admin/renew, one touch with PIN). Only before the registration\n"
        "      ends. Emits a 'renewed' NDJSON line whose 'body' field is the\n"
        "      server's JSON response.\n"
        "\n"
        "  An option that is not known or given twice stops the program before\n"
        "  anything is done, and so does an ID with a quote or a control character.\n"
        "\n"
        "Usage:\n"
        "  dds-enroll-user.exe --password-stdin\n"
        "  dds-enroll-user.exe --new-user --label jsmith --display-name \"Jane Smith\"\n"
        "  dds-enroll-user.exe --vouch --subject-urn urn:vouchsafe:dds-node.abc --purpose dds:policy-publisher-windows\n"
        "  dds-enroll-user.exe --revoke-vouch --subject-urn urn:vouchsafe:jane.abc\n"
        "  dds-enroll-user.exe --admin-setup --label \"Jane Smith\"\n"
        "  dds-enroll-user.exe --admin-request --label \"Sam Second\"\n"
        "  dds-enroll-user.exe --admin-renew\n"
        "\n"
        "Exit codes:\n"
        "  0  success (enrollment posted / vouch accepted)\n"
        "  1  (password-stdin only) the key was not registered, and its entry could\n"
        "     not be removed from this PC again (run the enrollment again)\n"
        "  2  error; nothing was changed\n"
        "  3  user cancelled\n";
}

// ---------------------------------------------------------------------------
// wmain
// ---------------------------------------------------------------------------
int wmain(int argc, wchar_t** argv)
{
    const dds::EnrollArgs args =
        dds::ParseEnrollArgs(std::vector<std::wstring>(argv + (argc > 0 ? 1 : 0), argv + argc));
    if (args.mode == dds::EnrollMode::Help)
    {
        PrintHelp();
        return 0;
    }

    FileLog::Init();
    FileLog::Write("DdsEnrollUser: starting\n");

    // On stdout too: the console shows what it reads there.
    if (!args.error.empty())
    {
        std::cerr << "error: " << dds::NarrowUtf8(args.error) << " See --help.\n";
        return FailStep("arguments", dds::NarrowUtf8(args.error));
    }

    HWND hwnd = CreateHiddenOwner();
    // hwnd may be NULL on rare failures; the WebAuthn API handles NULL by
    // anchoring on the foreground window, which is acceptable here.

    // Admin-vouch / revoke-vouch modes are self-contained (no
    // EnrollmentFlow machinery) — same FIDO2 UV ceremony, different
    // endpoint + response.
    if (args.mode == dds::EnrollMode::Vouch || args.mode == dds::EnrollMode::RevokeVouch)
    {
        int rc = RunAdminVouchNdjson(hwnd, args.subjectUrn, args.purpose,
                                     args.credentialId, args.mode == dds::EnrollMode::RevokeVouch);
        if (hwnd) DestroyWindow(hwnd);
        return rc;
    }

    if (args.mode == dds::EnrollMode::AdminRenew)
    {
        int rc = RunAdminRenewNdjson(hwnd, args.credentialId);
        if (hwnd) DestroyWindow(hwnd);
        return rc;
    }

    if (args.mode == dds::EnrollMode::AdminSetup || args.mode == dds::EnrollMode::AdminRequest)
    {
        int rc = RunAdminSetupNdjson(hwnd, args.label,
                                     args.mode == dds::EnrollMode::AdminRequest);
        if (hwnd) DestroyWindow(hwnd);
        return rc;
    }

    EnrollmentFlowOptions opts;
    opts.hwnd        = hwnd;
    opts.interactive = false;
    opts.onPhase     = [](const std::string& json) { EmitNdjson(json); };

    if (args.mode == dds::EnrollMode::NewUser)
    {
        // Bare enrollment: a brand-new person, no existing account/password.
        opts.bareEnroll          = true;
        opts.label               = args.label;
        opts.displayNameOverride = args.displayName;
    }
    else
    {
        if (!ReadPasswordLineFromStdin(opts.presetPassword) || opts.presetPassword.empty())
        {
            if (hwnd) DestroyWindow(hwnd);
            return FailStep("password", "No Windows password was given. Type your password and try again.");
        }
    }

    EnrollmentFlowResult r = RunEnrollmentFlowEx(opts);

    // Wipe sensitive material from our local copy (empty in --new-user mode).
    if (!opts.presetPassword.empty())
        SecureZeroMemory(opts.presetPassword.data(),
                         opts.presetPassword.size() * sizeof(wchar_t));

    if (hwnd) DestroyWindow(hwnd);

    if (r.success && r.serverPosted) return 0;
    if (r.success)                   return 1; // see EnrollmentFlowResult
    if (r.cancelled)                 return 3;
    return 2;
}
