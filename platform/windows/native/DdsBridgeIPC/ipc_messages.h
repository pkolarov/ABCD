// ipc_messages.h
// DDS Bridge IPC - Concrete message payload structures.
//
// These structures define the binary payload format for each IPC message type.
// All strings are null-terminated wide strings (UTF-16LE) with fixed max length.
//
// Retains all Crayonic BLE badge message structs and adds DDS-specific structs.
//

#pragma once

#include "ipc_protocol.h"

// Maximum string field lengths (in characters, including null terminator)
constexpr DWORD IPC_MAX_SID_LEN          = 128;
constexpr DWORD IPC_MAX_DISPLAY_NAME_LEN = 256;
constexpr DWORD IPC_MAX_DOMAIN_LEN       = 256;
constexpr DWORD IPC_MAX_USERNAME_LEN     = 256;
constexpr DWORD IPC_MAX_PASSWORD_LEN     = 256;
constexpr DWORD IPC_MAX_RPID_LEN         = 256;
constexpr DWORD IPC_MAX_STATUS_MSG_LEN   = 512;
constexpr DWORD IPC_MAX_DEVICE_NAME_LEN  = 128;
constexpr DWORD IPC_MAX_ERROR_MSG_LEN    = 512;
constexpr DWORD IPC_MAX_CERT_DER_LEN     = 4096;
constexpr DWORD IPC_MAX_SUBJECT_LEN      = 256;
constexpr DWORD IPC_MAX_USERS            = 16;

// DDS-specific field lengths
constexpr DWORD IPC_MAX_URN_LEN          = 256;
constexpr DWORD IPC_MAX_CREDENTIAL_ID_LEN = 256;
constexpr DWORD IPC_MAX_SESSION_TOKEN_LEN = 4096;

// WebAuthn assertion field lengths
constexpr DWORD IPC_MAX_AUTH_DATA_LEN    = 512;   // authenticatorData (typically ~37 bytes, up to ~512 with extensions)
constexpr DWORD IPC_MAX_SIGNATURE_LEN    = 256;   // ECDSA/EdDSA signature
constexpr DWORD IPC_MAX_HMAC_SECRET_LEN  = 32;    // hmac-secret output is always 32 bytes
constexpr DWORD IPC_MAX_SALT_LEN         = 32;    // hmac-secret salt is 32 bytes

// Multi-credential auto-select: a single Windows user may have several FIDO2
// credentials enrolled (backup keys, or re-enrollments — each WebAuthn
// create() mints a fresh credential_id). The auth challenge offers all of
// them to WebAuthNAuthenticatorGetAssertion at once and the authenticator
// uses whichever one it physically holds. This caps how many are offered in
// one ceremony.
constexpr DWORD IPC_MAX_DDS_AUTH_CREDS   = 8;

#pragma pack(push, 1)

// ============================================================================
// Request Payloads (CP -> Service) : Crayonic BLE badge path
// ============================================================================

// GET_STATUS (0x0001) - No payload required.

// LIST_USERS (0x0002) - No payload required.

// START_AUTH_FIDO (0x0010)
struct IPC_REQ_START_AUTH_FIDO
{
    WCHAR sid[IPC_MAX_SID_LEN];         // Windows user SID (e.g., "S-1-5-21-...")
    WCHAR rpId[IPC_MAX_RPID_LEN];      // Relying party ID (e.g., "crayonic.local.login")
};

// START_AUTH_PIV (0x0011)
struct IPC_REQ_START_AUTH_PIV
{
    WCHAR sid[IPC_MAX_SID_LEN];         // Windows user SID
    BYTE  challenge[32];                // Challenge nonce for signing
    DWORD challengeLen;                 // Actual challenge length (up to 32)
};

// CANCEL_AUTH (0x001F)
struct IPC_REQ_CANCEL_AUTH
{
    UINT32 targetSeqId;                 // SeqId of the auth request to cancel
};

// GET_CERT (0x0020)
struct IPC_REQ_GET_CERT
{
    WCHAR sid[IPC_MAX_SID_LEN];         // Windows user SID
    BYTE  slot;                         // PIV slot (0x9A = Authentication)
};

// GET_SERIALIZATION (0x0030)
struct IPC_REQ_GET_SERIALIZATION
{
    WCHAR sid[IPC_MAX_SID_LEN];         // Windows user SID
};

// ============================================================================
// Response Payloads (Service -> CP) : Crayonic BLE badge path
// ============================================================================

// STATUS (0x8001)
struct IPC_RESP_STATUS
{
    BOOL  serviceRunning;               // TRUE if service is operational
    BOOL  deviceConnected;              // TRUE if a KeyVault device is connected
    WCHAR deviceName[IPC_MAX_DEVICE_NAME_LEN]; // Connected device name (e.g., "KeyVault-A1B2")
    INT32 batteryLevel;                 // Battery percentage (0-100), or -1 if unknown
    UINT32 transport;                   // 0 = none, 1 = BLE, 2 = USB
};

// USER_LIST (0x8002)
// Variable-length: header + N user entries
struct IPC_USER_ENTRY
{
    WCHAR sid[IPC_MAX_SID_LEN];                   // Windows user SID
    WCHAR displayName[IPC_MAX_DISPLAY_NAME_LEN];  // Display name for tile
    UINT32 authMethod;                             // IPC_AUTH_METHOD::FIDO2 or PIV
};

struct IPC_RESP_USER_LIST
{
    UINT32 userCount;                   // Number of IPC_USER_ENTRY following this header
    // Followed by userCount * IPC_USER_ENTRY structs
};

// AUTH_PROGRESS (0x8010)
struct IPC_RESP_AUTH_PROGRESS
{
    UINT32 state;                       // IPC_AUTH_STATE value
    WCHAR  message[IPC_MAX_STATUS_MSG_LEN]; // Status message for UI display
};

// AUTH_COMPLETE (0x8011) - FIDO2 result (password derivation model)
struct IPC_RESP_AUTH_COMPLETE_FIDO
{
    BOOL   success;
    WCHAR  domain[IPC_MAX_DOMAIN_LEN];       // Domain or computer name
    WCHAR  username[IPC_MAX_USERNAME_LEN];   // Username
    WCHAR  password[IPC_MAX_PASSWORD_LEN];   // Decrypted password (plaintext, zeroed after use)
    BOOL   isDomainJoined;                   // TRUE if machine is domain-joined
};

// AUTH_COMPLETE (0x8011) - PIV result (certificate model)
struct IPC_RESP_AUTH_COMPLETE_PIV
{
    BOOL   success;
    DWORD  certDerLen;                       // Length of DER-encoded certificate
    BYTE   certDer[IPC_MAX_CERT_DER_LEN];   // X.509 certificate (DER)
    DWORD  signatureLen;                     // Length of signature
    BYTE   signature[512];                   // Signature over challenge
    WCHAR  subject[IPC_MAX_SUBJECT_LEN];     // Certificate subject
};

// AUTH_ERROR (0x801F)
struct IPC_RESP_AUTH_ERROR
{
    UINT32 errorCode;                        // IPC_ERROR code
    WCHAR  message[IPC_MAX_ERROR_MSG_LEN];   // Error description for UI/logging
};

// CERT_DATA (0x8020)
struct IPC_RESP_CERT_DATA
{
    DWORD  certDerLen;                       // Length of DER-encoded certificate
    BYTE   certDer[IPC_MAX_CERT_DER_LEN];   // X.509 certificate (DER)
    WCHAR  subject[IPC_MAX_SUBJECT_LEN];     // Certificate subject (CN)
    WCHAR  issuer[IPC_MAX_SUBJECT_LEN];      // Certificate issuer (CN)
};

// ENROLL_USER (0x0040)
// Sent by the Enrollment Tray App to create a new FIDO2 credential and store
// the Windows password encrypted with the badge's hmac-secret output.
// The password field is transmitted over the local named pipe (ACL'd to
// SYSTEM + current user only) and SecureZeroMemory'd immediately after use.
struct IPC_REQ_ENROLL_USER
{
    WCHAR sid[IPC_MAX_SID_LEN];                   // Windows user SID
    WCHAR displayName[IPC_MAX_DISPLAY_NAME_LEN];  // "DOMAIN\username" or "username"
    WCHAR password[IPC_MAX_PASSWORD_LEN];         // Windows password (plaintext, ephemeral)
    WCHAR rpId[IPC_MAX_RPID_LEN];                 // e.g. "crayonic.local.login"
};

// UNENROLL_USER (0x0041)
struct IPC_REQ_UNENROLL_USER
{
    WCHAR sid[IPC_MAX_SID_LEN];
};

// ENROLL_PROGRESS (0x8040)
struct IPC_RESP_ENROLL_PROGRESS
{
    UINT32 step;                                  // 1=scanning, 2=touch sensor, 3=processing
    WCHAR  message[IPC_MAX_STATUS_MSG_LEN];
};

// ENROLL_RESULT (0x8041)
struct IPC_RESP_ENROLL_RESULT
{
    BOOL  success;
    WCHAR displayName[IPC_MAX_DISPLAY_NAME_LEN];  // enrolled user on success
    WCHAR message[IPC_MAX_STATUS_MSG_LEN];         // success/error description
};

namespace IPC_ENROLL_STEP
{
    constexpr UINT32 SCANNING       = 1;
    constexpr UINT32 TOUCH_SENSOR   = 2;
    constexpr UINT32 PROCESSING     = 3;
}

// ============================================================================
// DDS Request Payloads (CP -> Auth Bridge)
// ============================================================================

// DDS_START_AUTH (0x0060)
// Begin DDS cloud-mediated FIDO2 authentication for a specific credential.
struct IPC_REQ_DDS_START_AUTH
{
    WCHAR device_urn[IPC_MAX_URN_LEN];       // DDS device URN (e.g., "urn:dds:device:xxx")
    WCHAR credential_id[IPC_MAX_CREDENTIAL_ID_LEN]; // FIDO2 credential ID to authenticate with
    WCHAR rp_id[IPC_MAX_RPID_LEN];                  // Relying party ID
};

// DDS_LIST_USERS (0x0062)
// Request the list of DDS-enrolled users for a given device.
struct IPC_REQ_DDS_LIST_USERS
{
    WCHAR device_urn[IPC_MAX_URN_LEN];       // DDS device URN to query
    // Largest reply the caller can read, frame header included. Callers built
    // before this field send only the URN and read at most BUFFER_SIZE bytes.
    UINT32 max_response_bytes;
};

// ============================================================================
// DDS Response Payloads (Auth Bridge -> CP)
// ============================================================================

// One (credential_id, hmac-secret salt) pair offered in an auth ceremony.
// Each enrolled credential for a user has its own salt; the password blob in
// the vault is sealed under the hmac-secret output derived from that salt, so
// the salt MUST travel with its credential_id.
struct IPC_DDS_AUTH_CRED
{
    BYTE   credential_id[IPC_MAX_CREDENTIAL_ID_LEN]; // Raw FIDO2 credential ID bytes
    DWORD  credential_id_len;                         // Actual length of credential ID
    BYTE   salt[IPC_MAX_SALT_LEN];                    // hmac-secret salt from vault
    DWORD  salt_len;                                  // Actual salt length (32)
};

// DDS_AUTH_CHALLENGE (0x8063)
// Sent by Bridge to CP after DDS_START_AUTH. Contains the credential info
// the CP needs to call WebAuthNAuthenticatorGetAssertion locally.
struct IPC_RESP_DDS_AUTH_CHALLENGE
{
    // Legacy single-credential fields. Mirror creds[0] so existing logging,
    // and the first-claim path (which has exactly one synthetic credential),
    // keep working unchanged. CP readers prefer `creds`/`cred_count` when
    // cred_count > 0 and fall back to these otherwise.
    BYTE   credential_id[IPC_MAX_CREDENTIAL_ID_LEN]; // Raw FIDO2 credential ID bytes
    DWORD  credential_id_len;                         // Actual length of credential ID
    char   rp_id[IPC_MAX_RPID_LEN];                  // RP ID (UTF-8, null-terminated)
    BYTE   salt[IPC_MAX_SALT_LEN];                    // hmac-secret salt from vault
    DWORD  salt_len;                                  // Actual salt length (32)
    // Server-issued challenge fields (added for replay protection).
    // The Bridge fetches these from GET /v1/session/challenge before forwarding
    // the challenge to the CP. The CP passes challenge_b64url directly to
    // BuildClientData and echoes challenge_id back in IPC_REQ_DDS_AUTH_RESPONSE.
    char   challenge_id[64];      // Server challenge ID (null-terminated, max 63 chars)
    char   challenge_b64url[48];  // Base64url challenge nonce (44 chars + NUL) for clientDataJSON
    // Multi-credential auto-select: every FIDO2 credential enrolled for THIS
    // Windows user. The CP passes them all to WebAuthn (allowCredentials +
    // per-credential hmac-secret salt) so the authenticator silently uses
    // whichever one it holds. The assertion echoes back the credential_id it
    // used; the bridge resolves the matching vault entry from that. One shared
    // server challenge nonce covers every credential (the nonce binds into
    // clientDataHash, independent of which key signs). cred_count == 0 means
    // "use the legacy single fields above" (first-claim path).
    DWORD            cred_count;
    IPC_DDS_AUTH_CRED creds[IPC_MAX_DDS_AUTH_CREDS];
};

// DDS_AUTH_RESPONSE (0x0061)
// Sent by CP to Bridge after calling WebAuthNAuthenticatorGetAssertion.
// Contains the assertion proof and the hmac-secret output for password decryption.
struct IPC_REQ_DDS_AUTH_RESPONSE
{
    BYTE   authenticator_data[IPC_MAX_AUTH_DATA_LEN]; // Raw authenticatorData from assertion
    DWORD  authenticator_data_len;                    // Actual length
    BYTE   signature[IPC_MAX_SIGNATURE_LEN];          // Assertion signature
    DWORD  signature_len;                             // Actual length
    BYTE   credential_id[IPC_MAX_CREDENTIAL_ID_LEN];  // Credential ID from assertion
    DWORD  credential_id_len;                          // Actual length
    BYTE   hmac_secret[IPC_MAX_HMAC_SECRET_LEN];      // hmac-secret output (32 bytes)
    DWORD  hmac_secret_len;                            // Actual length (32 or 0 if not available)
    BYTE   client_data_hash[32];                       // SHA-256(clientDataJSON)
    char   challenge_id[64];                           // Echo of IPC_RESP_DDS_AUTH_CHALLENGE.challenge_id
};

// DDS_REPORT_LOGON_RESULT (0x0064)
// Sent by the Credential Provider after `ReportResult` to inform the bridge
// of the post-logon NTSTATUS for the credential it just serialized. Used by
// AD-14 to install a stale-vault cooldown so further sign-in attempts with
// the same credential are short-circuited (no FIDO2 ceremony, no
// KERB_INTERACTIVE_UNLOCK_LOGON serialization, no AD lockout exposure).
//
// Fire-and-forget: the bridge sends no response. The report is best-effort;
// the CP also keeps a per-process cooldown mirror so an immediate retry is
// blocked even if delivery fails. See spec §4.5.
struct IPC_REQ_DDS_REPORT_LOGON_RESULT
{
    WCHAR  credential_id[IPC_MAX_CREDENTIAL_ID_LEN]; // FIDO2 credential ID (base64url)
    INT32  ntStatus;                                  // NTSTATUS reported via CP::ReportResult
};

// DDS_CLEAR_STALE (0x0065)
// Sent by the Tray Agent after a successful "Refresh stored password" run
// (AD-13). Clears any active stale-vault cooldown for the supplied
// credential_id. Fire-and-forget; the bridge silently no-ops if no entry
// exists.
struct IPC_REQ_DDS_CLEAR_STALE
{
    WCHAR  credential_id[IPC_MAX_CREDENTIAL_ID_LEN]; // FIDO2 credential ID (base64url)
};

// DDS_AUTH_PROGRESS (0x8060)
struct IPC_RESP_DDS_AUTH_PROGRESS
{
    UINT32 state;                                    // Progress state code
    WCHAR  message[IPC_MAX_STATUS_MSG_LEN];          // Status message for UI display
};

// DDS_AUTH_COMPLETE (0x8061)
// Successful DDS authentication result with Windows credentials and session info.
struct IPC_RESP_DDS_AUTH_COMPLETE
{
    BOOL     success;                                // TRUE if auth succeeded
    WCHAR    domain[IPC_MAX_DOMAIN_LEN];             // Windows domain or computer name
    WCHAR    username[IPC_MAX_USERNAME_LEN];          // Windows username
    WCHAR    password[IPC_MAX_PASSWORD_LEN];          // Windows password (plaintext, zeroed after use)
    char     session_token[IPC_MAX_SESSION_TOKEN_LEN]; // DDS session/access token (UTF-8)
    WCHAR    subject_urn[IPC_MAX_URN_LEN];   // DDS subject URN of authenticated user
    UINT64   expires_at;                             // Token expiry (Unix epoch seconds, UTC)
    // The key that was used (base64url). It can differ from the tile's key, and
    // a refused password must hold back only this one. Added at the end: older
    // bridges send the struct without it, see DDS_AUTH_COMPLETE_MIN_SIZE.
    WCHAR    credential_id[IPC_MAX_CREDENTIAL_ID_LEN];
};

// Size of IPC_RESP_DDS_AUTH_COMPLETE before credential_id was added.
constexpr DWORD DDS_AUTH_COMPLETE_MIN_SIZE =
    sizeof(IPC_RESP_DDS_AUTH_COMPLETE) - IPC_MAX_CREDENTIAL_ID_LEN * sizeof(WCHAR);

// DDS_AUTH_ERROR (0x806F)
struct IPC_RESP_DDS_AUTH_ERROR
{
    UINT32 error_code;                               // IPC_ERROR code or DDS-specific error
    WCHAR  message[IPC_MAX_ERROR_MSG_LEN];           // Error description for UI/logging
};

// DDS_USER_LIST (0x8062)
// Variable-length: header + N DDS user entries.
struct IPC_DDS_USER_ENTRY
{
    WCHAR display_name[IPC_MAX_DISPLAY_NAME_LEN];    // User display name for tile
    WCHAR subject_urn[IPC_MAX_URN_LEN];      // DDS subject URN
    WCHAR credential_id[IPC_MAX_CREDENTIAL_ID_LEN];  // FIDO2 credential ID
};

// AD-09: extended with status_code + status_text so the credential provider can
// distinguish "no users yet" from "this host is unsupported" (Entra-only /
// Unknown JoinState). status_code carries an IPC_ERROR value (SUCCESS,
// UNSUPPORTED_HOST, etc.); status_text is a UI-ready wide string. Older clients
// that only read `count` continue to work — count==0 still surfaces no tiles.
// IPC_RESP_DDS_USER_LIST is fixed-size before the variable-length entry array,
// so the entry-offset calculation `sizeof(IPC_RESP_DDS_USER_LIST)` automatically
// accounts for the new fields on both bridge and CP sides.
struct IPC_RESP_DDS_USER_LIST
{
    UINT32 count;                                    // Number of IPC_DDS_USER_ENTRY following
    UINT32 status_code;                              // IPC_ERROR::SUCCESS, UNSUPPORTED_HOST, etc.
    WCHAR  status_text[IPC_MAX_STATUS_MSG_LEN];      // UI-ready status (empty when SUCCESS)
    // Followed by count * IPC_DDS_USER_ENTRY structs
};

#pragma pack(pop)

static_assert(sizeof(IPC_MESSAGE_HEADER) + sizeof(IPC_RESP_DDS_USER_LIST) +
                  IPC_MAX_USERS * sizeof(IPC_DDS_USER_ENTRY) <= IPC_PIPE::RESPONSE_BUFFER_SIZE,
              "a full user list must fit into one reply");
