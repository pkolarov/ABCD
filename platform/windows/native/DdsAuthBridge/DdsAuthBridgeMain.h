// DdsAuthBridgeMain.h
// Main coordinator for the DDS Auth Bridge Service.
// Manages the IPC pipe server, credential vault, CTAP2 engine,
// and dds-node HTTP client.
//
// Forked from Crayonic BridgeServiceMain.h with BLE removed and
// dds-node HTTP client added.
//

#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include "../DdsBridgeIPC/ipc_pipe_server.h"
#include "../DdsBridgeIPC/ipc_messages.h"
#include "Configuration.h"
#include "CredentialVault.h"
#include "DdsNodeHttpClient.h"
#include "JoinState.h"
#include "../DdsCommon/StaleCooldown.h"
#include "../DdsCommon/UserMessages.h"
#include "ctap2/ctap2_protocol.h"
#include "ctap2/ctap2_pin_protocol.h"

// Tracks an in-progress authentication operation.
struct AuthOperation
{
    IPC_CLIENT_CONTEXT* pClientCtx; // Client that initiated the auth
    // AUDIT-2026-06-11 #17: a stable identity for the initiating client. The
    // pClientCtx pointer aliases a slot in the server's reusable m_clients[]
    // array; if the original client disconnects during the ~60s wait the slot
    // is zeroed and can be handed to a DIFFERENT client. Capturing the unique
    // clientId lets every send validate the slot still belongs to the same
    // client before delivering the decrypted password, so a recycled slot can
    // never receive another client's secrets.
    DWORD               clientId;   // Unique id of the initiating client (server-assigned)
    UINT32              seqId;      // IPC sequence ID for correlating progress/result
    UINT32              authMethod; // IPC_AUTH_METHOD::FIDO2
    std::string         deviceUrn;  // DDS device URN for this endpoint
    std::wstring        userSid;    // Target user SID (for vault lookup)
    std::wstring        subjectUrn; // DDS subject URN (for auth complete response)
    std::wstring        credentialId; // FIDO2 credential ID from DDS_START_AUTH
    std::string         rpId;       // FIDO2 relying party ID
    BOOL                claimMode;  // TRUE when no vault entry exists yet
    BYTE                claimSalt[IPC_MAX_SALT_LEN]; // hmac-secret salt for first claim
    DWORD               claimSaltLen; // Actual claimSalt length
    HANDLE              hThread;    // Worker thread handle
    UINT64              opToken;    // Unique per-spawn id; a worker only tears down
                                    // m_activeAuth if it still carries this token
                                    // (a superseded worker must not recycle the slot)
    volatile BOOL       cancelled;  // Set to TRUE to cancel

    // Two-phase challenge/response: set by HandleDdsAuthResponse
    HANDLE              hResponseEvent; // Signaled when CP sends DDS_AUTH_RESPONSE
    IPC_REQ_DDS_AUTH_RESPONSE responseData; // Filled by HandleDdsAuthResponse
    BOOL                responseReceived;   // TRUE once responseData is valid
    volatile BOOL       ctapFallback;   // TRUE when the CP asked the bridge to run
                                         // raw-CTAP getAssertion itself (WebAuthn
                                         // 0x8000401A pre-first-logon fallback)
};

class CDdsAuthBridgeMain
{
public:
    CDdsAuthBridgeMain();
    ~CDdsAuthBridgeMain();

    // Initialize all subsystems. Must be called before Start().
    // hStopEvent: signaled when the service should shut down.
    BOOL Initialize(_In_ HANDLE hStopEvent);

    // Start the IPC server.
    BOOL Start();

    // Stop all subsystems and clean up.
    void Shutdown();

    // --- Vault access (for enrollment) ---

    CCredentialVault* GetVault() { return &m_vault; }

private:
    HANDLE              m_hStopEvent;
    CIpcPipeServer      m_pipeServer;
    CDdsConfiguration   m_config;
    CCredentialVault    m_vault;
    CDdsNodeHttpClient  m_httpClient;
    BOOL                m_bInitialized;

    // Active auth operation (one at a time)
    AuthOperation       m_activeAuth;
    CRITICAL_SECTION    m_csAuth;
    UINT64              m_nextOpToken;  // monotonic; stamped into each spawned op
    HANDLE              m_hCtapCancel;  // manual-reset; signaled to abort an in-flight
                                        // raw-CTAP getAssertion (cancel/supersede/shutdown)

    // IPC request handler callback
    static BOOL CALLBACK OnIpcRequest(
        _In_ IPC_CLIENT_CONTEXT* pClientCtx,
        _In_ const IPC_MESSAGE_HEADER* pHeader,
        _In_reads_bytes_opt_(payloadLen) const BYTE* pPayload,
        _In_ DWORD payloadLen,
        _In_opt_ void* pUserContext
    );

    // Handle individual message types

    // --- DDS-specific handlers ---
    BOOL HandleDdsStartAuth(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId,
        _In_ const BYTE* pPayload, _In_ DWORD payloadLen);
    BOOL HandleDdsAuthResponse(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId,
        _In_ const BYTE* pPayload, _In_ DWORD payloadLen);
    // WebAuthn 0x8000401A pre-first-logon fallback: the CP asks the bridge to run
    // the getAssertion itself via raw CTAP (no UI broker). Flags the active auth
    // and wakes the worker, which performs the assertion in ExecuteDdsAuth.
    BOOL HandleDdsCtapFallback(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId);
    BOOL HandleDdsListUsers(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId,
        _In_reads_bytes_opt_(payloadLen) const BYTE* pPayload, _In_ DWORD payloadLen);

    // AD-14 — fire-and-forget post-logon NTSTATUS report from CP::ReportResult.
    BOOL HandleDdsReportLogonResult(_In_ const BYTE* pPayload, _In_ DWORD payloadLen);

    // AD-13 — fire-and-forget cooldown clear. The tray cannot reach the
    // SYSTEM-only pipe; its refresh ends the hold through the new vault entry.
    BOOL HandleDdsClearStale(_In_ const BYTE* pPayload, _In_ DWORD payloadLen);

    // --- Legacy Crayonic handlers (kept for backwards compat) ---
    BOOL HandleGetStatus(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId);
    BOOL HandleListUsers(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId);
    BOOL HandleStartAuthFido(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId, _In_ const IPC_REQ_START_AUTH_FIDO* pReq);
    BOOL HandleCancelAuth(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId, _In_ const IPC_REQ_CANCEL_AUTH* pReq);
    BOOL HandleEnrollUser(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId, _In_ const IPC_REQ_ENROLL_USER* pReq);
    BOOL HandleUnenrollUser(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId, _In_ const IPC_REQ_UNENROLL_USER* pReq);

    bool IsActiveSignIn(_In_opt_ const IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId) const;
    bool EndIfSignInIsOver(_In_ const AuthOperation* pOp);

    // DDS auth worker thread
    static DWORD WINAPI DdsAuthWorkerThread(_In_ LPVOID pParam);
    void ExecuteDdsAuth(_In_ AuthOperation* pOp);

    // Raw-CTAP fallback: perform the getAssertion over HID (no webauthn.dll) and
    // fill pOp->responseData exactly as a CP DDS_AUTH_RESPONSE would. Sends a
    // specific IPC error and returns false on failure. `pChallenge` supplies the
    // credential(s), rpId, salt(s) and server challenge the worker already built.
    bool RunCtapFallbackFill(_In_ AuthOperation* pOp,
                             _In_ const IPC_RESP_DDS_AUTH_CHALLENGE* pChallenge);

    // From the worker, to the client that began the sign-in; nothing is sent when
    // that client is gone. `logReason` goes to the log only.
    BOOL SendToSignIn(_In_ const AuthOperation& op, _In_ UINT16 msgType,
        _In_reads_bytes_(payloadLen) const BYTE* pPayload, _In_ DWORD payloadLen);
    void SendAuthProgress(_In_ const AuthOperation& op, _In_ UINT32 state, _In_ PCWSTR message);
    void SendAuthError(_In_ const AuthOperation& op, _In_ UINT32 errorCode, _In_ PCWSTR message);
    void SendAuthError(_In_ const AuthOperation& op, _In_ UINT32 errorCode,
        _In_ dds::UserMsg message, _In_ const char* logReason);

    // From a request handler, to the client that sent the request.
    void SendAuthError(_In_ IPC_CLIENT_CONTEXT* pClientCtx, _In_ UINT32 seqId,
        _In_ UINT32 errorCode, _In_ dds::UserMsg message, _In_ const char* logReason);

    // Determine the host's directory join classification.
    // See docs/windows-ad-coexistence-spec.md §2 for the contract.
    static dds::JoinState GetJoinState();

    // --- AD-14: stale-vault cooldown ---
    //
    // Default cooldown duration. Spec §4.5 calls for 15 minutes (900 s) so the
    // bridge cools off well before the AD lockout reset window. Configurable
    // via the AuthBridge registry value `StaleVaultCooldownMs` for hardened
    // deployments that need a different value; loaded at startup.
    static constexpr ULONGLONG STALE_COOLDOWN_DEFAULT_MS = 15ULL * 60ULL * 1000ULL;

    CRITICAL_SECTION                      m_csCooldown;
    dds::StaleCooldownMap                 m_staleCooldown; // guarded by m_csCooldown
    ULONGLONG                             m_staleCooldownMs;

    // Why this key must not be used now (IPC error code), or SUCCESS.
    UINT32 HeldBackReason(_In_ const std::wstring& credentialId,
                          _In_ const std::vector<uint8_t>& entryIv);

    std::vector<VaultEntry> UsableEntries(_In_ const VaultEntry& tileEntry,
                                          _Out_ UINT32& heldBack);
};
