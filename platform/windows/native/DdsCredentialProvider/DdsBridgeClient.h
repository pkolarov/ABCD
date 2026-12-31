// DdsBridgeClient.h
// High-level DDS Auth Bridge client for the Credential Provider DLL.
// Forked from Crayonic BridgeClient; PIV path removed, DDS auth path added.

#pragma once

#include <windows.h>
#include <webauthn.h>
#include <string>
#include <vector>
#include <functional>
#include "../DdsBridgeIPC/ipc_pipe_client.h"
#include "../DdsBridgeIPC/ipc_messages.h"
#include "../DdsCommon/SignInRules.h"
#include "../DdsCommon/UserMessages.h"

// ============================================================================
// User tile info — built from IPC DDS_USER_LIST response
// ============================================================================
struct DdsBridgeUser
{
    std::wstring subjectUrn;      // Vouchsafe URN
    std::wstring displayName;
    std::wstring credentialId;    // FIDO2 credential ID (base64url)

    bool operator==(const DdsBridgeUser& o) const
    {
        return subjectUrn == o.subjectUrn && displayName == o.displayName &&
               credentialId == o.credentialId;
    }
};

// The bridge's answer to a user list request. When `users` is empty the other
// fields say why, for the placeholder tile.
struct DdsBridgeUserList
{
    bool   bridgeUp{ false };                       // the bridge service was reached
    UINT32 statusCode{ IPC_ERROR::SUCCESS };
    std::wstring statusText;
    std::vector<DdsBridgeUser> users;
};

// ============================================================================
// Auth result returned to GetSerialization
// ============================================================================
struct DdsBridgeAuthResult
{
    bool    success{ false };
    std::wstring domain;
    std::wstring username;
    std::wstring password;          // cleared after use with SecureZeroMemory
    std::string  sessionTokenB64;   // DDS session token (CBOR base64)
    std::wstring subjectUrn;        // authenticated Vouchsafe URN
    std::wstring credentialId;      // key that was used (base64url); empty from older bridges
    UINT64  expiresAt{ 0 };         // session expiry (Unix seconds)
    UINT32  errorCode{ 0 };
    std::wstring errorMessage;
};

// ============================================================================
// CDdsBridgeClient
// ============================================================================
class CDdsBridgeClient
{
public:
    CDdsBridgeClient();
    ~CDdsBridgeClient();

    // ---- Status ----
    BOOL GetStatus(_Out_opt_ IPC_RESP_STATUS* pStatus = nullptr);
    BOOL GetStatusShort(DWORD connectTimeoutMs = 200,
                        _Out_opt_ IPC_RESP_STATUS* pStatus = nullptr);

    // ---- User enumeration ----
    DdsBridgeUserList ListDdsUsers(PCWSTR deviceUrn, DWORD connectTimeoutMs, DWORD replyTimeoutMs);

    // Ends the call that another thread is waiting in; see CIpcPipeClient.
    void Abort() { m_client.Abort(); }

    // ---- Authentication ----

    // DDS FIDO2 auth: sends DDS_START_AUTH and waits for DDS_AUTH_COMPLETE.
    DdsBridgeAuthResult AuthenticateDds(
        _In_ PCWSTR pszDeviceUrn,
        _In_ PCWSTR pszCredentialId,
        _In_ PCWSTR pszRpId = L"dds.local",
        _In_ DWORD  timeoutMs = 60000,
        _In_opt_ std::function<void(UINT32 state, PCWSTR message)> progressCallback = nullptr
    );

    // Legacy Crayonic FIDO2 auth (for BLE badge path — kept but deferred).
    DdsBridgeAuthResult AuthenticateFido(
        _In_ PCWSTR pszSid,
        _In_ PCWSTR pszRpId,
        _In_ DWORD  timeoutMs = 60000,
        _In_opt_ std::function<void(UINT32 state, PCWSTR message)> progressCallback = nullptr
    );

    // AD-14 — fire-and-forget post-logon NTSTATUS report.
    // Sends DDS_REPORT_LOGON_RESULT to the bridge so it can install a
    // stale-vault cooldown for `pszCredentialId`. Returns FALSE only if the
    // pipe could not be reached; the bridge response (if any) is ignored.
    BOOL ReportLogonResult(
        _In_ PCWSTR pszCredentialId,
        _In_ INT32  ntStatus
    );

    // Cross-thread cancel for an in-flight WebAuthNAuthenticatorGetAssertion.
    // Safe to call from any thread (e.g. CDdsCredential::SetDeselected,
    // ::UnAdvise) — looks up the cancellation GUID we registered with the
    // platform, calls WebAuthNCancelCurrentOperation, and unblocks the CP
    // thread that's spinning inside the WebAuthn API. No-op if no call is
    // in flight.
    void CancelCurrentWebAuthn();

    // Cancels the sign-in that is running, whether it waits in the Windows
    // dialog or for the bridge (raw key access right after a restart). Safe to
    // call from any thread and does not wait for the bridge.
    void CancelCurrentAuth();

    // Pre-flight check: returns TRUE if at least one USB-HID FIDO2
    // authenticator (HID usage page 0xF1D0) is currently enumerated.
    // Used to fail fast before entering the blocking WebAuthn API when
    // no security key is plugged in — Windows' WebAuthn UI otherwise
    // stalls on "Insert your security key" for up to 60s with no way
    // for our CP thread to break out.
    static BOOL AnyFidoHidDevicePresent();

private:
    DdsBridgeAuthResult WaitForDdsAuthComplete(UINT32 seqId, DWORD timeoutMs,
        std::function<void(UINT32, PCWSTR)> progressCallback);

    DdsBridgeAuthResult WaitForAuthComplete(UINT32 seqId, DWORD timeoutMs,
        std::function<void(UINT32, PCWSTR)> progressCallback);

    // Call Windows WebAuthn API to get assertion + hmac-secret, then send response to Bridge.
    // Returns false and fills result.error* on failure. Sets bridgeReadsKey when
    // Windows could not run and the bridge talks to the key itself.
    bool HandleWebAuthnChallenge(
        UINT32 seqId,
        const IPC_RESP_DDS_AUTH_CHALLENGE* pChallenge,
        DdsBridgeAuthResult& result,
        bool& bridgeReadsKey);

    // Fills result.error* and tells the bridge to stop waiting for our answer.
    bool FailChallenge(UINT32 seqId, DdsBridgeAuthResult& result,
                       UINT32 errorCode, dds::UserMsg msg);

    // Waits for the next message of this sign-in. `buf` is cleared first, so
    // fields that an older bridge does not send read as zero.
    dds::PipeRead ReadAuthMessage(UINT32 seqId, ULONGLONG deadline,
                                  std::vector<BYTE>& buf, IPC_MESSAGE_HEADER& hdr,
                                  const BYTE*& payload, DWORD& payloadLen);

    void SetCurrentAuth(UINT32 seqId);

    CIpcPipeClient m_client;
    BOOL EnsureConnected(DWORD timeoutMs = IPC_PIPE::PIPE_CONNECT_MS);

    // Cancellation state guarded by m_csWebAuthn. Set when we enter the
    // WebAuthn API, cleared on return. CancelCurrentWebAuthn() inspects
    // this from another thread to decide whether a cancel is meaningful.
    CRITICAL_SECTION m_csWebAuthn;
    GUID  m_currentCancelId{};
    BOOL  m_webauthnInProgress{ FALSE };
    UINT32 m_currentWebauthnSeqId{ 0 };
    UINT32 m_currentAuthSeqId{ 0 };    // sign-in that is running, 0 if none
};
