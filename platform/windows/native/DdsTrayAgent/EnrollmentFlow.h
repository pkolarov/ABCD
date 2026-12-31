// EnrollmentFlow.h
// User enrollment logic: FIDO2 MakeCredential -> GetAssertion for hmac-secret
// -> encrypt Windows password -> save to vault -> POST /v1/enroll/user.
//
// Two entry points:
//   * RunEnrollmentFlow(HWND, sid)         — interactive flow used by
//                                            DdsTrayAgent (modal dialogs).
//   * RunEnrollmentFlowEx(opts)            — generalized flow with optional
//                                            preset password and a phase
//                                            callback for NDJSON status —
//                                            used by DdsEnrollUser.exe to
//                                            drive the wizard from PowerShell.

#pragma once

#include <windows.h>
#include <functional>
#include <string>

// Result of RunEnrollmentFlowEx. `success` with `serverPosted` is the normal
// case. When the node refuses the key, the vault entry is removed again and
// `success` is false. `success` without `serverPosted` is left for the rare case
// that this removal failed too: the entry is on this PC but no administrator
// can see it.
struct EnrollmentFlowResult
{
    bool        success      = false;
    bool        serverPosted = false;   // POST /v1/enroll/user succeeded
    bool        cancelled    = false;   // the person cancelled a prompt
    std::string urn;                    // Enrolled user URN (server response)
    std::string jti;                    // Enrollment JTI (server response)
    std::string errorPhase;             // Phase that failed: "password" |
                                        //   "args" | "account" | "not_ready" |
                                        //   "vault_read" | "make_credential" |
                                        //   "get_assertion" | "encrypt" |
                                        //   "vault_save" | "post_enroll"
    std::string errorMessage;           // Sentence for the person (UTF-8)
};

// Phases emitted to onPhase as JSON one-liners (NDJSON). Stable strings.
//   {"phase":"start"}
//   {"phase":"touch1_prompt"}
//   {"phase":"key_made"}
//   {"phase":"touch2_prompt"}
//   {"phase":"hmac_done"}
//   {"phase":"vault_written"}
//   {"phase":"enroll_posted","urn":"...","jti":"..."}
//   {"phase":"error","at":"<phase>","message":"..."}          // nothing was kept
//   {"phase":"enroll_failed_local_only","message":"..."}      // POST failed, and the
//                                                             // vault entry could not be
//                                                             // removed again
//   {"phase":"cancelled"}                                     // user cancelled
//                                                             // (new-person mode sends
//                                                             // "error" instead)
struct EnrollmentFlowOptions
{
    HWND hwnd = NULL;                                  // Owner window for the
                                                       // Windows WebAuthn UI.
                                                       // HWND_DESKTOP is OK
                                                       // for a CLI process.
    bool interactive = true;                           // If true, show the
                                                       // legacy MessageBoxes
                                                       // and password prompt.
                                                       // If false, the caller
                                                       // is responsible for UI
                                                       // and MUST set
                                                       // presetPassword.
    std::wstring userSid;                              // Whose account the key
                                                       // is for. Empty = the
                                                       // account this process
                                                       // runs as. Not used in
                                                       // new-person mode.
    std::wstring presetPassword;                       // If non-empty, skip
                                                       // the password prompt
                                                       // and use this value.
    std::function<void(const std::string&)> onPhase;   // Called once per
                                                       // phase boundary with
                                                       // a JSON line (no
                                                       // trailing newline).

    // New-person ("bare") enrollment: register a BRAND-NEW user's key from an
    // admin's session — the person has no Windows account here yet. When true,
    // the identity comes from `label`/`displayNameOverride` (NOT the current
    // Windows account), and the flow does MakeCredential + POST /v1/enroll/user
    // ONLY: no Windows password, no touch-2 hmac assertion, no local vault
    // write. The Windows account + its password are materialized later by the
    // first-logon claim, which creates its own vault entry. Fixes the
    // "borrowed account gets stamped as the DDS user's name" problem.
    bool bareEnroll = false;
    std::wstring label;                // enroll label / username (bare mode)
    std::wstring displayNameOverride;  // DDS display name for the new user (bare)
};

// Interactive entry point (used by DdsTrayAgent). Shows MessageBox dialogs for
// status and asks for the Windows password of `userSid` (empty: the account
// this process runs as). Must be called from a UI thread.
//
// Returns true when the key was registered.
bool RunEnrollmentFlow(HWND hwnd, const std::wstring& userSid);

// Generalized entry point. Honors `interactive` and `presetPassword`.
// `onPhase` is optional (may be null). Returns a structured result.
EnrollmentFlowResult RunEnrollmentFlowEx(const EnrollmentFlowOptions& opts);
