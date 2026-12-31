// ipc_protocol.h
// DDS Bridge IPC Protocol - shared between CP DLL and Bridge Service
//
// TLV message envelope and type definitions for Named Pipe communication.
// Forked from CrayonicBridgeIPC -- retains all Crayonic message types for BLE
// badge compatibility and adds DDS-specific message types (0x0060-0x007F).
//

#pragma once

#include <windows.h>
#include <cstdint>
#include "../DdsCommon/IpcErrorCodes.h"   // namespace IPC_ERROR

#pragma pack(push, 1)

// ============================================================================
// TLV Message Envelope
// ============================================================================
//
// All IPC messages use this envelope:
//
//  +----------+----------+----------+-------------------------+
//  | MSG_TYPE  | SEQ_ID   | LENGTH   | PAYLOAD (JSON or binary)|
//  | 2 bytes   | 4 bytes  | 4 bytes  | LENGTH bytes            |
//  +----------+----------+----------+-------------------------+
//

struct IPC_MESSAGE_HEADER
{
    UINT16 msgType;     // Message type code (see IPC_MSG_TYPE)
    UINT32 seqId;       // Sequence ID for request/response correlation
    UINT32 length;      // Payload length in bytes (0 if no payload)
};

static_assert(sizeof(IPC_MESSAGE_HEADER) == 10, "IPC_MESSAGE_HEADER must be 10 bytes packed");

// ============================================================================
// Message Type Codes
// ============================================================================

namespace IPC_MSG
{
    // --- Requests (CP -> Service) : Crayonic BLE badge path ---

    constexpr UINT16 GET_STATUS         = 0x0001;  // Query service and device status
    constexpr UINT16 LIST_USERS         = 0x0002;  // List enrolled users for tile enumeration
    constexpr UINT16 START_AUTH_FIDO    = 0x0010;  // Begin FIDO2 GetAssertion
    constexpr UINT16 START_AUTH_PIV     = 0x0011;  // Begin PIV authentication
    constexpr UINT16 CANCEL_AUTH        = 0x001F;  // Cancel an in-progress authentication
    constexpr UINT16 GET_CERT           = 0x0020;  // Retrieve PIV certificate
    constexpr UINT16 GET_SERIALIZATION  = 0x0030;  // Get serialized credential blob for LSA
    constexpr UINT16 ENROLL_USER        = 0x0040;  // Enroll badge + store encrypted password
    constexpr UINT16 UNENROLL_USER      = 0x0041;  // Remove enrollment for a user

    // --- Responses (Service -> CP) : Crayonic BLE badge path ---

    constexpr UINT16 STATUS             = 0x8001;  // Device status response
    constexpr UINT16 USER_LIST          = 0x8002;  // Enrolled user list
    constexpr UINT16 AUTH_PROGRESS      = 0x8010;  // Auth progress (processing, touch sensor, etc.)
    constexpr UINT16 AUTH_COMPLETE      = 0x8011;  // Auth result with serialized credential
    constexpr UINT16 AUTH_ERROR         = 0x801F;  // Authentication failed
    constexpr UINT16 CERT_DATA          = 0x8020;  // PIV certificate data
    constexpr UINT16 ENROLL_PROGRESS    = 0x8040;  // Enrollment step notification
    constexpr UINT16 ENROLL_RESULT      = 0x8041;  // Enrollment success/failure

    // --- Requests (CP -> Auth Bridge) : DDS cloud auth path (0x0060-0x007F) ---

    constexpr UINT16 DDS_START_AUTH         = 0x0060;  // Begin DDS FIDO2 authentication via cloud
    constexpr UINT16 DDS_AUTH_RESPONSE      = 0x0061;  // CP sends WebAuthn assertion result to Bridge
    constexpr UINT16 DDS_LIST_USERS         = 0x0062;  // List DDS-enrolled users for a device
    constexpr UINT16 DDS_REPORT_LOGON_RESULT = 0x0064; // CP reports post-logon NTSTATUS (AD-14, fire-and-forget)
    constexpr UINT16 DDS_CLEAR_STALE        = 0x0065;  // Tray clears stale-vault cooldown after refresh (AD-13, fire-and-forget)
    constexpr UINT16 DDS_CTAP_FALLBACK      = 0x0066;  // CP asks Bridge to run getAssertion via raw CTAP (WebAuthn 0x8000401A pre-first-logon)

    // --- Responses (Auth Bridge -> CP) : DDS cloud auth path ---

    constexpr UINT16 DDS_AUTH_PROGRESS  = 0x8060;  // DDS auth progress update
    constexpr UINT16 DDS_AUTH_CHALLENGE = 0x8063;  // Bridge sends credential info for CP to call WebAuthn
    constexpr UINT16 DDS_AUTH_COMPLETE  = 0x8061;  // DDS auth result with credentials + session
    constexpr UINT16 DDS_AUTH_ERROR     = 0x806F;  // DDS authentication error
    constexpr UINT16 DDS_USER_LIST      = 0x8062;  // DDS enrolled user list

    // --- Helpers ---

    inline bool IsResponse(UINT16 type) { return (type & 0x8000) != 0; }
    inline bool IsRequest(UINT16 type) { return (type & 0x8000) == 0; }
}

// ============================================================================
// Auth Progress States
// ============================================================================

namespace IPC_AUTH_STATE
{
    constexpr UINT32 PROCESSING         = 1;    // Device is processing
    constexpr UINT32 USER_PRESENCE      = 2;    // User needs to touch fingerprint sensor
    constexpr UINT32 PIN_REQUIRED       = 3;    // PIN entry required
    constexpr UINT32 PIN_INVALID        = 4;    // PIN was incorrect
}

// ============================================================================
// Auth Method Identifiers
// ============================================================================

namespace IPC_AUTH_METHOD
{
    constexpr UINT32 FIDO2              = 1;
    constexpr UINT32 PIV                = 2;
    constexpr UINT32 DDS                = 3;
}

// ============================================================================
// Named Pipe Configuration
// ============================================================================

namespace IPC_PIPE
{
    // NOTE: Avoid names that collide with Windows NTSTATUS / WinSock macros
    // (STATUS_TIMEOUT = 0x102, CONNECT_TIMEOUT, etc.)
    constexpr const wchar_t* PIPE_NAME              = L"\\\\.\\pipe\\DdsBridge";
    constexpr DWORD          BUFFER_SIZE            = 8192;    // requests, and every reply except user lists
    // User lists: 16 people need 25618 bytes. With 8192 only four fit and the
    // fifth person got no logon tile.
    constexpr DWORD          RESPONSE_BUFFER_SIZE   = 32768;
    constexpr DWORD          MAX_INSTANCES          = 10;
    constexpr DWORD          PIPE_CONNECT_MS        = 5000;    // 5 seconds
    constexpr DWORD          PIPE_STATUS_MS         = 2000;    // 2 seconds
    // The bridge may spend 3 seconds looking for the node before it answers a
    // user-list request from the vault. Only for callers that are not on a
    // LogonUI thread.
    constexpr DWORD          PIPE_LIST_MS           = 5000;    // 5 seconds
    constexpr DWORD          AUTH_TIMEOUT_MS        = 60000;   // 60 seconds
    constexpr DWORD          KEEPALIVE_TIMEOUT_MS   = 30000;   // 30 seconds
    // Raw-CTAP fallback getAssertion window. Strictly shorter than AUTH_TIMEOUT_MS
    // so the bridge finishes (and reports success/timeout) before the CP's own
    // 60 s budget — which has already been partly spent on the failed WebAuthn
    // attempt — expires. Leaves headroom for the POST + vault decrypt afterward.
    constexpr DWORD          CTAP_FALLBACK_TIMEOUT_MS = 45000; // 45 seconds
}

#pragma pack(pop)

// ============================================================================
// Serialization Functions
// ============================================================================

// Serialize a message header + payload into a buffer for pipe transmission.
// Returns the total number of bytes written, or 0 on failure.
// The caller must ensure pOutBuffer has at least sizeof(IPC_MESSAGE_HEADER) + payloadLen bytes.
DWORD IpcSerializeMessage(
    _Out_writes_bytes_(outBufferSize) BYTE* pOutBuffer,
    _In_ DWORD outBufferSize,
    _In_ UINT16 msgType,
    _In_ UINT32 seqId,
    _In_reads_bytes_opt_(payloadLen) const BYTE* pPayload,
    _In_ DWORD payloadLen
);

// Deserialize a message header from a buffer received from a pipe.
// On success, returns TRUE, fills pHeader, and sets ppPayload to point
// within pBuffer at the payload start (or NULL if length is 0).
BOOL IpcDeserializeHeader(
    _In_reads_bytes_(bufferLen) const BYTE* pBuffer,
    _In_ DWORD bufferLen,
    _Out_ IPC_MESSAGE_HEADER* pHeader,
    _Outptr_result_maybenull_ const BYTE** ppPayload
);

// Generate a unique sequence ID (thread-safe, monotonically increasing).
UINT32 IpcNextSeqId();
