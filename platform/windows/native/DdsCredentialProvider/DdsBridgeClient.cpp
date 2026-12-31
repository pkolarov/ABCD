// DdsBridgeClient.cpp
// High-level DDS Auth Bridge client for the Credential Provider DLL.
// Forked from Crayonic BridgeClient; PIV path removed, DDS auth path added.

#include "DdsBridgeClient.h"
#include <cstring>
#include <functional>
#include <vector>
#include <bcrypt.h>
#include <stdio.h>
#include <setupapi.h>
#include <hidsdi.h>
#include <winsvc.h>       // OpenSCManager / StartService for NgcSvc re-kick
#include <wtsapi32.h>     // WTSEnumerateSessions — interactive-logon probe (0x8000401A)

#pragma comment(lib, "webauthn.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "hid.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "wtsapi32.lib")

// Defined in winerror.h on current SDKs; pin a fallback so older SDKs that
// build the CP DLL still compile the UV-cancel classification below.
#ifndef NTE_USER_CANCELLED
#define NTE_USER_CANCELLED ((HRESULT)0x80090036L)
#endif

// CO_E_RUNAS_LOGON_FAILURE (0x8000401A) — returned by
// WebAuthNAuthenticatorGetAssertion on the secure desktop when WebAuthn's
// internal DCOM activation of the credential-UX broker chain
// (CredentialUIBroker.exe + shell hosts, all registered RunAs="Interactive
// User") fails because no interactive logon token exists in the session yet.
// This is the pre-first-logon cold-boot case: it is NOT a stopped service —
// NgcSvc ("Microsoft Passport") is already running at every observed failure,
// and NgcCtnrSvc ("Microsoft Passport Container") is up too. Root-cause
// analysis 2026-07-02 (see project_fido2_login_status memory). Pin a fallback
// so the classification below compiles on SDKs that don't define it.
#ifndef CO_E_RUNAS_LOGON_FAILURE
#define CO_E_RUNAS_LOGON_FAILURE ((HRESULT)0x8000401AL)
#endif

// FIDO Alliance HID usage page for CTAPHID — every USB FIDO2 authenticator
// reports this on its HID interface (per CTAP2 spec §8.1.2).
static const USHORT FIDO_USAGE_PAGE = 0xF1D0;

// File logger shared with CDdsProvider.cpp — writes to the DACL-protected
// %ProgramData%\DDS\logs\dds_cp.log (AUDIT-2026-06-11 #14). Declared here so
// every WebAuthn checkpoint reaches the on-disk log instead of only the
// debugger via OutputDebugString.
extern void CPLog(const char* fmt, ...);

// Hex-dump the first `n` bytes of a buffer into a caller-supplied string
// so CPLog lines stay single-line and grep-friendly.
static std::string HexPrefix(const uint8_t* data, size_t totalLen, size_t prefixLen)
{
    if (!data || totalLen == 0) return std::string();
    const size_t n = (totalLen < prefixLen) ? totalLen : prefixLen;
    std::string out;
    out.reserve(n * 2);
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i)
    {
        out.push_back(hex[(data[i] >> 4) & 0xF]);
        out.push_back(hex[data[i] & 0xF]);
    }
    return out;
}

// Compute SHA-256 of a buffer using BCrypt.
static bool Sha256(const uint8_t* data, size_t len, uint8_t outHash[32])
{
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(status)) return false;

    BCRYPT_HASH_HANDLE hHash = nullptr;
    status = BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0);
    if (!BCRYPT_SUCCESS(status)) { BCryptCloseAlgorithmProvider(hAlg, 0); return false; }

    status = BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0);
    if (!BCRYPT_SUCCESS(status)) { BCryptDestroyHash(hHash); BCryptCloseAlgorithmProvider(hAlg, 0); return false; }

    status = BCryptFinishHash(hHash, outHash, 32, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return BCRYPT_SUCCESS(status);
}

// Generate random bytes.
static bool GenRandom(uint8_t* buf, size_t len)
{
    return BCRYPT_SUCCESS(BCryptGenRandom(NULL, buf, static_cast<ULONG>(len),
                                          BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

// Re-kick NgcSvc ("Microsoft Passport") from the CP side and confirm it reaches
// SERVICE_RUNNING.
//
// NOTE (2026-07-02): this addresses only the WARM-session idle-stop race — on
// Hello-less Home SKUs NgcSvc idle-stops aggressively and can stop between the
// bridge's per-challenge revive and this CP's WebAuthn call. It does NOT fix the
// dominant field failure (pre-first-logon cold boot), where NgcSvc is already
// running and 0x8000401A comes from the Interactive-User UX broker having no
// logon token to activate under — see AnyInteractiveUserSessionCP() and the
// terminal-error handling in HandleWebAuthnChallenge. Kept as belt-and-suspenders
// for the warm case; harmless when NgcSvc is already up (~1ms QueryServiceStatus).
//
// The CP DLL runs inside LogonUI as SYSTEM, which has SCM start rights, so we can
// start the service ourselves right at the call site. Returns true if NgcSvc is
// RUNNING on return. The brief settle after RUNNING lets its DCOM registration
// come up before we retry.
static bool EnsureNgcSvcRunningCP(UINT32 seqId)
{
    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hScm)
    {
        CPLog("EnsureNgcSvcRunningCP: seqId=%u OpenSCManager failed gle=%lu",
              seqId, (unsigned long)GetLastError());
        return false;
    }

    SC_HANDLE hSvc = OpenServiceW(hScm, L"NgcSvc",
                                  SERVICE_QUERY_STATUS | SERVICE_START);
    if (!hSvc)
    {
        CPLog("EnsureNgcSvcRunningCP: seqId=%u OpenService NgcSvc failed gle=%lu "
              "(service not present?)", seqId, (unsigned long)GetLastError());
        CloseServiceHandle(hScm);
        return false;
    }

    SERVICE_STATUS_PROCESS ssp{};
    DWORD cbNeeded = 0;
    bool running = false;
    if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO,
                             reinterpret_cast<BYTE*>(&ssp), sizeof(ssp), &cbNeeded))
    {
        running = (ssp.dwCurrentState == SERVICE_RUNNING);
    }

    if (!running)
    {
        if (!StartServiceW(hSvc, 0, nullptr))
        {
            DWORD gle = GetLastError();
            if (gle == ERROR_SERVICE_ALREADY_RUNNING)
            {
                running = true;
            }
            else
            {
                CPLog("EnsureNgcSvcRunningCP: seqId=%u StartService NgcSvc failed gle=%lu",
                      seqId, (unsigned long)gle);
            }
        }
    }

    // Poll until RUNNING or a short deadline. Kept under 3s so a stuck SCM can't
    // push us past the bridge worker's AUTH_TIMEOUT_MS.
    const DWORD start = GetTickCount();
    const DWORD deadline = start + 3000;
    while (!running && GetTickCount() < deadline)
    {
        Sleep(75);
        if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO,
                                 reinterpret_cast<BYTE*>(&ssp), sizeof(ssp), &cbNeeded) &&
            ssp.dwCurrentState == SERVICE_RUNNING)
        {
            running = true;
        }
    }

    // Settle: NgcSvc reaching RUNNING precedes its DCOM broker registering by a
    // short beat. Without this the immediate retry can still race the broker.
    if (running)
        Sleep(250);

    CPLog("EnsureNgcSvcRunningCP: seqId=%u NgcSvc running=%d after %lu ms (state=%lu)",
          seqId, running ? 1 : 0,
          (unsigned long)(GetTickCount() - start),
          (unsigned long)ssp.dwCurrentState);

    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return running;
}

// Probe whether any interactive user session currently exists on this machine.
//
// This is the discriminator for the 0x8000401A failure. WebAuthn's secure-desktop
// UX broker (CredentialUIBroker + shell hosts) is registered RunAs="Interactive
// User", a COM identity that can only be launched once an interactive logon token
// exists in the session. Before the FIRST interactive logon of a boot, no such
// token exists, so WebAuthNAuthenticatorGetAssertion's internal DCOM activation
// fails instantly with CO_E_RUNAS_LOGON_FAILURE — no UI, key never touched.
// Field forensics (2026-07-02) confirmed: every 0x8000401A occurred in a boot
// with zero prior interactive logons; every success had a prior logon.
//
// Enumerates the session table and logs each entry (for unambiguous field
// diagnostics); returns TRUE if at least one session carries a non-empty user
// name (i.e. someone has signed in since boot). Best-effort — on any API failure
// it logs and returns FALSE, which only makes the message more conservative.
static BOOL AnyInteractiveUserSessionCP(UINT32 seqId)
{
    PWTS_SESSION_INFOW pSessions = nullptr;
    DWORD count = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &pSessions, &count))
    {
        CPLog("AnyInteractiveUserSessionCP: seqId=%u WTSEnumerateSessions failed gle=%lu",
              seqId, (unsigned long)GetLastError());
        return FALSE;
    }

    BOOL any = FALSE;
    for (DWORD i = 0; i < count; ++i)
    {
        LPWSTR pUser = nullptr;
        DWORD  cb = 0;
        std::wstring user;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE,
                pSessions[i].SessionId, WTSUserName, &pUser, &cb) && pUser)
        {
            user.assign(pUser);
            WTSFreeMemory(pUser);
        }
        if (!user.empty())
            any = TRUE;
        CPLog("AnyInteractiveUserSessionCP: seqId=%u session=%lu connectState=%d user='%ls'",
              seqId, (unsigned long)pSessions[i].SessionId,
              (int)pSessions[i].State, user.c_str());
    }
    WTSFreeMemory(pSessions);

    CPLog("AnyInteractiveUserSessionCP: seqId=%u interactiveUserPresent=%d (sessionCount=%lu)",
          seqId, any ? 1 : 0, (unsigned long)count);
    return any;
}

CDdsBridgeClient::CDdsBridgeClient()
{
    InitializeCriticalSection(&m_csWebAuthn);
}

CDdsBridgeClient::~CDdsBridgeClient()
{
    m_client.Disconnect();
    DeleteCriticalSection(&m_csWebAuthn);
}

// Cross-thread cancel for an in-flight WebAuthn call. See header for
// rationale. Safe and idempotent: called from CDdsCredential's deselect /
// UnAdvise paths so when LogonUI tears down the tile (ESC, switch tile,
// device unplug detected externally) we don't sit blocked inside the
// platform API for the full 60s timeout.
void CDdsBridgeClient::CancelCurrentWebAuthn()
{
    GUID  guidCopy = {};
    BOOL  shouldCancel = FALSE;
    UINT32 seqIdCopy = 0;

    EnterCriticalSection(&m_csWebAuthn);
    if (m_webauthnInProgress)
    {
        guidCopy     = m_currentCancelId;
        seqIdCopy    = m_currentWebauthnSeqId;
        shouldCancel = TRUE;
    }
    LeaveCriticalSection(&m_csWebAuthn);

    if (!shouldCancel)
    {
        CPLog("CancelCurrentWebAuthn: no WebAuthn call in flight — no-op");
        return;
    }

    HRESULT hr = WebAuthNCancelCurrentOperation(&guidCopy);
    CPLog("CancelCurrentWebAuthn: seqId=%u WebAuthNCancelCurrentOperation hr=0x%08lX",
          seqIdCopy, (unsigned long)hr);
}

void CDdsBridgeClient::SetCurrentAuth(UINT32 seqId)
{
    EnterCriticalSection(&m_csWebAuthn);
    m_currentAuthSeqId = seqId;
    LeaveCriticalSection(&m_csWebAuthn);
}

void CDdsBridgeClient::CancelCurrentAuth()
{
    EnterCriticalSection(&m_csWebAuthn);
    const UINT32 seqId     = m_currentAuthSeqId;
    const BOOL   inWindows = m_webauthnInProgress;
    LeaveCriticalSection(&m_csWebAuthn);

    if (inWindows)
    {
        // The Windows dialog ends, and the sign-in thread then tells the bridge.
        CancelCurrentWebAuthn();
        return;
    }
    if (seqId == 0)
        return;

    const BOOL sent = m_client.CancelAuth(seqId);
    CPLog("CancelCurrentAuth: seqId=%u CANCEL_AUTH sent=%d", seqId, (int)sent);
}

// Pre-flight: enumerate HID-class device interfaces and look for one
// whose top-level collection advertises the FIDO usage page (0xF1D0).
// Doesn't open the device for any I/O — just reads the preparsed HID
// capabilities. Returns TRUE if at least one FIDO HID authenticator is
// currently enumerated by Windows.
//
// Why not trust the WebAuthn API: when no FIDO HID is present, the API
// still enters the blocking "Insert your security key" UI and sits there
// for the full dwTimeoutMilliseconds (up to 60s) with no synchronous way
// for the caller to back out. Failing fast here gives the user immediate
// feedback and avoids a 60s lockup.
BOOL CDdsBridgeClient::AnyFidoHidDevicePresent()
{
    GUID hidGuid;
    HidD_GetHidGuid(&hidGuid);

    HDEVINFO hDev = SetupDiGetClassDevsW(
        &hidGuid, nullptr, nullptr,
        DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
    if (hDev == INVALID_HANDLE_VALUE)
    {
        CPLog("AnyFidoHidDevicePresent: SetupDiGetClassDevs failed gle=%lu — "
              "treating as 'present' to avoid false negative",
              (unsigned long)GetLastError());
        return TRUE; // fail open — don't block login on a SetupAPI hiccup
    }

    BOOL found = FALSE;
    SP_DEVICE_INTERFACE_DATA ifData{};
    ifData.cbSize = sizeof(ifData);

    for (DWORD i = 0;
         !found && SetupDiEnumDeviceInterfaces(hDev, nullptr, &hidGuid, i, &ifData);
         ++i)
    {
        DWORD reqSize = 0;
        SetupDiGetDeviceInterfaceDetailW(hDev, &ifData, nullptr, 0, &reqSize, nullptr);
        if (reqSize == 0) continue;

        std::vector<BYTE> buf(reqSize);
        auto* detail = reinterpret_cast<PSP_DEVICE_INTERFACE_DETAIL_DATA_W>(buf.data());
        detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);

        if (!SetupDiGetDeviceInterfaceDetailW(hDev, &ifData, detail, reqSize, nullptr, nullptr))
            continue;

        // Open with zero access mask — we only want to query, not read/write.
        HANDLE hHid = CreateFileW(
            detail->DevicePath, 0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, 0, nullptr);
        if (hHid == INVALID_HANDLE_VALUE)
            continue;

        PHIDP_PREPARSED_DATA pd = nullptr;
        if (HidD_GetPreparsedData(hHid, &pd))
        {
            HIDP_CAPS caps{};
            if (HidP_GetCaps(pd, &caps) == HIDP_STATUS_SUCCESS &&
                caps.UsagePage == FIDO_USAGE_PAGE)
            {
                found = TRUE;
            }
            HidD_FreePreparsedData(pd);
        }
        CloseHandle(hHid);
    }

    SetupDiDestroyDeviceInfoList(hDev);
    return found;
}

BOOL CDdsBridgeClient::EnsureConnected(DWORD timeoutMs)
{
    if (m_client.IsConnected()) return TRUE;
    return m_client.Connect(timeoutMs);
}

// ============================================================================
// Status
// ============================================================================

BOOL CDdsBridgeClient::GetStatus(_Out_opt_ IPC_RESP_STATUS* pStatus)
{
    if (!EnsureConnected()) return FALSE;

    IPC_RESP_STATUS status{};
    BOOL ok = m_client.GetStatus(&status);
    if (ok && pStatus) *pStatus = status;

    if (!ok || !status.serviceRunning)
    {
        m_client.Disconnect();
        return FALSE;
    }
    return ok;
}

// ============================================================================
// GetStatusShort — short connect timeout for background poll thread
// ============================================================================
// This variant attempts to connect with a user-supplied short timeout (default
// 200 ms) so the poll thread never blocks the 5-second EnsureConnected() call
// and can be stopped quickly by CleanupSmartCardDetection().
BOOL CDdsBridgeClient::GetStatusShort(DWORD connectTimeoutMs,
                                      _Out_opt_ IPC_RESP_STATUS* pStatus)
{
    if (!m_client.IsConnected())
    {
        if (!m_client.Connect(connectTimeoutMs))
            return FALSE;
    }

    IPC_RESP_STATUS status{};
    BOOL ok = m_client.GetStatus(&status);
    if (ok && pStatus) *pStatus = status;

    if (!ok || !status.serviceRunning)
    {
        m_client.Disconnect();
        return FALSE;
    }
    return ok;
}

// ============================================================================
// DDS user enumeration
// ============================================================================

DdsBridgeUserList CDdsBridgeClient::ListDdsUsers(
    PCWSTR deviceUrn, DWORD connectTimeoutMs, DWORD replyTimeoutMs)
{
    DdsBridgeUserList result;
    std::vector<BYTE> buf(IPC_PIPE::RESPONSE_BUFFER_SIZE);
    INT32 count = -1;

    const bool ok = dds::SendWithReconnect(
        [&] { return EnsureConnected(connectTimeoutMs) != FALSE; },
        [&] {
            count = m_client.ListDdsUsers(deviceUrn, buf.data(),
                                          static_cast<DWORD>(buf.size()), replyTimeoutMs);
            return count >= 0;
        },
        [&] { return m_client.IsConnected() != FALSE; });

    result.bridgeUp = m_client.IsConnected() != FALSE;
    if (!ok)
    {
        if (result.bridgeUp)
        {
            result.statusCode = IPC_ERROR::SERVICE_ERROR;
            result.statusText = dds::UserText(dds::UserMsg::NodeNotResponding);
        }
        return result;
    }

    // Payload starts after the 10-byte IPC_MESSAGE_HEADER.
    const BYTE* pPayload = buf.data() + sizeof(IPC_MESSAGE_HEADER);
    const IPC_RESP_DDS_USER_LIST* pList =
        reinterpret_cast<const IPC_RESP_DDS_USER_LIST*>(pPayload);
    const IPC_DDS_USER_ENTRY* pEntries =
        reinterpret_cast<const IPC_DDS_USER_ENTRY*>(pPayload + sizeof(IPC_RESP_DDS_USER_LIST));

    result.statusCode = pList->status_code;
    result.statusText = pList->status_text;
    for (INT32 i = 0; i < count; ++i)
    {
        DdsBridgeUser u;
        u.subjectUrn   = pEntries[i].subject_urn;
        u.displayName  = pEntries[i].display_name;
        u.credentialId = pEntries[i].credential_id;
        result.users.push_back(u);
    }
    return result;
}

// ============================================================================
// Waiting for sign-in messages
// ============================================================================

dds::PipeRead CDdsBridgeClient::ReadAuthMessage(
    UINT32 seqId, ULONGLONG deadline, std::vector<BYTE>& buf,
    IPC_MESSAGE_HEADER& hdr, const BYTE*& payload, DWORD& payloadLen)
{
    payload    = nullptr;
    payloadLen = 0;
    return dds::ReadReplyFor(
        seqId, true, deadline, 2000,
        [&](uint32_t sliceMs, uint32_t& replySeq) {
            DWORD bytesRead = 0;
            hdr = IPC_MESSAGE_HEADER{};
            // The previous message may have carried the password.
            SecureZeroMemory(buf.data(), buf.size());
            if (!m_client.ReadMessage(&hdr, buf.data(), static_cast<DWORD>(buf.size()),
                                      &bytesRead, sliceMs))
                return m_client.IsConnected() ? dds::PipeRead::Timeout
                                              : dds::PipeRead::Disconnected;
            // ReadMessage fills `buf` with the RAW FRAME (10-byte header +
            // payload). Casting buf itself to a response struct would read the
            // header bytes as the first fields of the struct.
            if (bytesRead >= sizeof(IPC_MESSAGE_HEADER))
            {
                payload    = buf.data() + sizeof(IPC_MESSAGE_HEADER);
                payloadLen = bytesRead - static_cast<DWORD>(sizeof(IPC_MESSAGE_HEADER));
            }
            replySeq = hdr.seqId;
            return dds::PipeRead::Message;
        },
        [] { return static_cast<uint64_t>(GetTickCount64()); });
}

// ============================================================================
// Wait for DDS auth complete helper
// ============================================================================

DdsBridgeAuthResult CDdsBridgeClient::WaitForDdsAuthComplete(
    UINT32 seqId, DWORD timeoutMs,
    std::function<void(UINT32, PCWSTR)> progressCallback)
{
    DdsBridgeAuthResult result;
    const ULONGLONG start = GetTickCount64();
    ULONGLONG deadline    = start + timeoutMs;
    bool bridgeReadsKey   = false;

    std::vector<BYTE> buf(IPC_PIPE::RESPONSE_BUFFER_SIZE);

    CPLog("WaitForDdsAuthComplete: seqId=%u timeoutMs=%lu", seqId, timeoutMs);

    while (true)
    {
        IPC_MESSAGE_HEADER hdr{};
        const BYTE* payload = nullptr;
        DWORD payloadLen    = 0;

        const dds::PipeRead read =
            ReadAuthMessage(seqId, deadline, buf, hdr, payload, payloadLen);
        if (read == dds::PipeRead::Disconnected)
        {
            CPLog("WaitForDdsAuthComplete: seqId=%u bridge went away after %lu ms",
                  seqId, (unsigned long)(GetTickCount64() - start));
            result.errorCode    = IPC_ERROR::SERVICE_ERROR;
            result.errorMessage = dds::UserText(dds::UserMsg::BridgeStopped);
            return result;
        }
        if (read == dds::PipeRead::Timeout)
        {
            CPLog("WaitForDdsAuthComplete: seqId=%u TIMEOUT after %lu ms (bridgeReadsKey=%d)",
                  seqId, (unsigned long)(GetTickCount64() - start), bridgeReadsKey ? 1 : 0);
            // Without this the bridge refuses the next try as "in progress".
            m_client.CancelAuth(seqId);
            result.errorCode    = IPC_ERROR::AUTH_TIMEOUT;
            result.errorMessage = dds::UserText(
                bridgeReadsKey ? dds::UserMsg::TouchTimeout
                               : dds::UserMsg::NodeNotResponding);
            return result;
        }

        switch (hdr.msgType)
        {
        case IPC_MSG::DDS_AUTH_PROGRESS:
            if (payloadLen >= sizeof(IPC_RESP_DDS_AUTH_PROGRESS))
            {
                const IPC_RESP_DDS_AUTH_PROGRESS* prog =
                    reinterpret_cast<const IPC_RESP_DDS_AUTH_PROGRESS*>(payload);
                // "Touch your key" is only for the case without a Windows
                // dialog; otherwise the dialog itself asks for the touch.
                if (prog->state == IPC_AUTH_STATE::USER_PRESENCE && !bridgeReadsKey)
                    break;
                if (progressCallback)
                    progressCallback(prog->state, prog->message);
            }
            break;

        case IPC_MSG::DDS_AUTH_CHALLENGE:
            if (payloadLen >= sizeof(IPC_RESP_DDS_AUTH_CHALLENGE))
            {
                const IPC_RESP_DDS_AUTH_CHALLENGE* pChallenge =
                    reinterpret_cast<const IPC_RESP_DDS_AUTH_CHALLENGE*>(payload);

                CPLog("WaitForDdsAuthComplete: seqId=%u DDS_AUTH_CHALLENGE received "
                      "(rp='%s' credIdLen=%u saltLen=%u challengeIdLen=%zu) "
                      "after %lu ms — dispatching to WebAuthn",
                      seqId,
                      pChallenge->rp_id,
                      (unsigned)pChallenge->credential_id_len,
                      (unsigned)pChallenge->salt_len,
                      strnlen(pChallenge->challenge_id, sizeof(pChallenge->challenge_id)),
                      (unsigned long)(GetTickCount64() - start));

                if (!HandleWebAuthnChallenge(seqId, pChallenge, result, bridgeReadsKey))
                {
                    // HandleWebAuthnChallenge already filled result.error*
                    CPLog("WaitForDdsAuthComplete: seqId=%u HandleWebAuthnChallenge returned FALSE "
                          "(errorCode=%d) — bailing out",
                          seqId, (int)result.errorCode);
                    return result;
                }
                // WebAuthn succeeded and DDS_AUTH_RESPONSE sent — continue waiting for AUTH_COMPLETE
                CPLog("WaitForDdsAuthComplete: seqId=%u WebAuthn done (bridgeReadsKey=%d), "
                      "waiting for DDS_AUTH_COMPLETE", seqId, bridgeReadsKey ? 1 : 0);
                // A touch in the last second must not be lost: the bridge still
                // needs time to check it.
                deadline = dds::DeadlineAfterTouch(deadline, GetTickCount64());
            }
            else
            {
                CPLog("WaitForDdsAuthComplete: seqId=%u DDS_AUTH_CHALLENGE payload too small "
                      "(got %lu, need %zu)",
                      seqId, (unsigned long)payloadLen, sizeof(IPC_RESP_DDS_AUTH_CHALLENGE));
            }
            break;

        case IPC_MSG::DDS_AUTH_COMPLETE:
            if (payloadLen >= DDS_AUTH_COMPLETE_MIN_SIZE)
            {
                const IPC_RESP_DDS_AUTH_COMPLETE* complete =
                    reinterpret_cast<const IPC_RESP_DDS_AUTH_COMPLETE*>(payload);
                if (complete->success)
                {
                    // AUDIT-2026-06-12 R4: never log password-derived data, in
                    // any form — the exact plaintext length collapses the
                    // offline-cracking space and was recorded here on every
                    // successful logon (sibling of the #12 site). tokenLen
                    // stays: the session token is server-generated random
                    // material, so its length carries no user-secret signal.
                    CPLog("WaitForDdsAuthComplete: seqId=%u DDS_AUTH_COMPLETE success=true "
                          "(tokenLen=%zu) after %lu ms",
                          seqId,
                          strnlen(complete->session_token, IPC_MAX_SESSION_TOKEN_LEN),
                          (unsigned long)(GetTickCount64() - start));
                    result.success         = true;
                    result.domain          = complete->domain;
                    result.username        = complete->username;
                    result.password        = complete->password;
                    result.sessionTokenB64 = complete->session_token;
                    result.subjectUrn      = complete->subject_urn;
                    result.expiresAt       = complete->expires_at;
                    result.credentialId    = complete->credential_id;
                }
                else
                {
                    CPLog("WaitForDdsAuthComplete: seqId=%u DDS_AUTH_COMPLETE success=false "
                          "after %lu ms",
                          seqId, (unsigned long)(GetTickCount64() - start));
                    result.errorCode    = IPC_ERROR::AUTH_FAILED;
                    result.errorMessage = dds::UserText(dds::UserMsg::SignInFailed);
                }
            }
            else
            {
                CPLog("WaitForDdsAuthComplete: seqId=%u DDS_AUTH_COMPLETE payload too small "
                      "(got %lu)", seqId, (unsigned long)payloadLen);
                result.errorCode    = IPC_ERROR::SERVICE_ERROR;
                result.errorMessage = dds::UserText(dds::UserMsg::SignInFailed);
            }
            SecureZeroMemory(buf.data(), buf.size());
            return result;

        case IPC_MSG::DDS_AUTH_ERROR:
            if (payloadLen >= sizeof(IPC_RESP_DDS_AUTH_ERROR))
            {
                const IPC_RESP_DDS_AUTH_ERROR* err =
                    reinterpret_cast<const IPC_RESP_DDS_AUTH_ERROR*>(payload);
                char msgA[256]{};
                WideCharToMultiByte(CP_UTF8, 0, err->message, -1, msgA, sizeof(msgA), NULL, NULL);
                CPLog("WaitForDdsAuthComplete: seqId=%u DDS_AUTH_ERROR errorCode=%d msg='%s' "
                      "after %lu ms",
                      seqId, (int)err->error_code, msgA,
                      (unsigned long)(GetTickCount64() - start));
                result.errorCode    = err->error_code;
                result.errorMessage = err->message;
            }
            else
            {
                CPLog("WaitForDdsAuthComplete: seqId=%u DDS_AUTH_ERROR payload too small "
                      "(got %lu) — treating as SERVICE_ERROR",
                      seqId, (unsigned long)payloadLen);
                result.errorCode    = IPC_ERROR::SERVICE_ERROR;
                result.errorMessage = dds::UserText(dds::UserMsg::SignInFailed);
            }
            return result;

        default:
            break; // ignore unrelated messages
        }
    }
}

// ============================================================================
// Wait for auth complete helper (legacy Crayonic FIDO2 path)
// ============================================================================

DdsBridgeAuthResult CDdsBridgeClient::WaitForAuthComplete(
    UINT32 seqId, DWORD timeoutMs,
    std::function<void(UINT32, PCWSTR)> progressCallback)
{
    DdsBridgeAuthResult result;
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    std::vector<BYTE> buf(IPC_PIPE::RESPONSE_BUFFER_SIZE);

    while (true)
    {
        IPC_MESSAGE_HEADER hdr{};
        const BYTE* payload = nullptr;
        DWORD payloadLen    = 0;

        const dds::PipeRead read =
            ReadAuthMessage(seqId, deadline, buf, hdr, payload, payloadLen);
        if (read == dds::PipeRead::Disconnected)
        {
            result.errorCode    = IPC_ERROR::SERVICE_ERROR;
            result.errorMessage = dds::UserText(dds::UserMsg::BridgeStopped);
            return result;
        }
        if (read == dds::PipeRead::Timeout)
        {
            m_client.CancelAuth(seqId);
            result.errorCode    = IPC_ERROR::AUTH_TIMEOUT;
            result.errorMessage = dds::UserText(dds::UserMsg::TouchTimeout);
            return result;
        }

        switch (hdr.msgType)
        {
        case IPC_MSG::AUTH_PROGRESS:
            if (payloadLen >= sizeof(IPC_RESP_AUTH_PROGRESS))
            {
                const IPC_RESP_AUTH_PROGRESS* prog =
                    reinterpret_cast<const IPC_RESP_AUTH_PROGRESS*>(payload);
                if (progressCallback)
                    progressCallback(prog->state, prog->message);
            }
            break;

        case IPC_MSG::AUTH_COMPLETE:
            if (payloadLen >= sizeof(IPC_RESP_AUTH_COMPLETE_FIDO))
            {
                const IPC_RESP_AUTH_COMPLETE_FIDO* complete =
                    reinterpret_cast<const IPC_RESP_AUTH_COMPLETE_FIDO*>(payload);
                if (complete->success)
                {
                    result.success  = true;
                    result.domain   = complete->domain;
                    result.username = complete->username;
                    result.password = complete->password;
                }
                else
                {
                    result.errorCode    = IPC_ERROR::AUTH_FAILED;
                    result.errorMessage = dds::UserText(dds::UserMsg::SignInFailed);
                }
            }
            SecureZeroMemory(buf.data(), buf.size());
            return result;

        case IPC_MSG::AUTH_ERROR:
            if (payloadLen >= sizeof(IPC_RESP_AUTH_ERROR))
            {
                const IPC_RESP_AUTH_ERROR* err =
                    reinterpret_cast<const IPC_RESP_AUTH_ERROR*>(payload);
                result.errorCode    = err->errorCode;
                result.errorMessage = err->message;
            }
            else
            {
                result.errorCode    = IPC_ERROR::SERVICE_ERROR;
                result.errorMessage = dds::UserText(dds::UserMsg::SignInFailed);
            }
            return result;

        default:
            break; // ignore unrelated messages
        }
    }
}

// ============================================================================
// WebAuthn platform API call
// ============================================================================

bool CDdsBridgeClient::FailChallenge(
    UINT32 seqId, DdsBridgeAuthResult& result, UINT32 errorCode, dds::UserMsg msg)
{
    // Wake the bridge worker so it doesn't sit on its own AUTH_TIMEOUT_MS.
    IPC_REQ_CANCEL_AUTH cancelReq = {};
    cancelReq.targetSeqId = seqId;
    const BOOL sent = m_client.SendMessageWithSeqId(
        IPC_MSG::CANCEL_AUTH, seqId,
        reinterpret_cast<const BYTE*>(&cancelReq), sizeof(cancelReq));
    CPLog("HandleWebAuthnChallenge: seqId=%u CANCEL_AUTH sent=%d", seqId, (int)sent);

    result.errorCode    = errorCode;
    result.errorMessage = dds::UserText(msg);
    return false;
}

bool CDdsBridgeClient::HandleWebAuthnChallenge(
    UINT32 seqId,
    const IPC_RESP_DDS_AUTH_CHALLENGE* pChallenge,
    DdsBridgeAuthResult& result,
    bool& bridgeReadsKey)
{
    const DWORD fnStart = GetTickCount();

    CPLog("HandleWebAuthnChallenge: seqId=%u ENTER (credIdLen=%u saltLen=%u "
          "rp='%s' challengeB64Len=%zu challengeIdLen=%zu)",
          seqId,
          (unsigned)pChallenge->credential_id_len,
          (unsigned)pChallenge->salt_len,
          pChallenge->rp_id,
          strnlen(pChallenge->challenge_b64url, sizeof(pChallenge->challenge_b64url)),
          strnlen(pChallenge->challenge_id, sizeof(pChallenge->challenge_id)));

    // Check WebAuthn API availability
    DWORD apiVersion = WebAuthNGetApiVersionNumber();
    CPLog("HandleWebAuthnChallenge: seqId=%u WebAuthNGetApiVersionNumber=%lu",
          seqId, (unsigned long)apiVersion);
    if (apiVersion < WEBAUTHN_API_VERSION_1)
    {
        CPLog("HandleWebAuthnChallenge: seqId=%u FAIL — WebAuthn API not available "
              "(version=%lu < %d)",
              seqId, (unsigned long)apiVersion, (int)WEBAUTHN_API_VERSION_1);
        return FailChallenge(seqId, result, IPC_ERROR::SERVICE_ERROR,
                             dds::UserMsg::WindowsKeyServiceBusy);
    }

    // Probe whether a platform/user-verifying platform authenticator is even
    // reachable.  Useful for diagnosing post-reboot failures where the FIDO2
    // HID driver hasn't enumerated yet — the answer can flip between calls.
    BOOL uvpaAvailable = FALSE;
    HRESULT hrProbe = WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&uvpaAvailable);
    CPLog("HandleWebAuthnChallenge: seqId=%u UVPA probe hr=0x%08lX available=%d",
          seqId, (unsigned long)hrProbe, uvpaAvailable ? 1 : 0);

    // Pre-flight: refuse to enter the blocking WebAuthn API if no FIDO HID
    // authenticator is currently enumerated by Windows. Without this check,
    // a user who selects the FIDO2 tile without their security key plugged
    // in spends 60s staring at "Insert your security key" with no working
    // ESC path (Windows' own dialog ignores ESC in that state).
    if (!AnyFidoHidDevicePresent())
    {
        CPLog("HandleWebAuthnChallenge: seqId=%u FAIL — no FIDO HID device "
              "enumerated, refusing to enter blocking WebAuthn call",
              seqId);
        return FailChallenge(seqId, result, IPC_ERROR::DEVICE_NOT_FOUND,
                             dds::UserMsg::NoKeyFound);
    }
    CPLog("HandleWebAuthnChallenge: seqId=%u pre-flight: FIDO HID device "
          "present", seqId);

    // Use the server-issued challenge forwarded by the Bridge over IPC.
    // Do NOT generate a local random challenge — the server has already stored
    // this nonce and will consume it during /v1/session/assert verification.
    std::string challengeB64(pChallenge->challenge_b64url,
        strnlen(pChallenge->challenge_b64url, sizeof(pChallenge->challenge_b64url)));
    if (challengeB64.empty())
    {
        CPLog("HandleWebAuthnChallenge: seqId=%u FAIL — empty server challenge", seqId);
        return FailChallenge(seqId, result, IPC_ERROR::SERVICE_ERROR,
                             dds::UserMsg::SignInFailed);
    }

    // Use the enrolled RP ID for the origin — must exactly match what the server
    // enrolled and what verify_assertion_common reconstructs for hash comparison.
    std::string rpIdStr(pChallenge->rp_id,
        strnlen(pChallenge->rp_id, sizeof(pChallenge->rp_id)));

    // Construct clientDataJSON.  Field order and whitespace must be identical to
    // what the server reconstructs in service.rs::verify_assertion_common:
    //   {"type":"webauthn.get","challenge":"<43-char-b64url>","origin":"https://<rpId>"}
    std::string clientDataJson = "{\"type\":\"webauthn.get\",\"challenge\":\"" +
        challengeB64 + "\",\"origin\":\"https://" + rpIdStr + "\"}";

    CPLog("HandleWebAuthnChallenge: seqId=%u clientDataJSON len=%zu json='%s'",
          seqId, clientDataJson.size(), clientDataJson.c_str());

    // Compute SHA-256 of clientDataJSON — this is what dds-node needs
    uint8_t clientDataHash[32]{};
    if (!Sha256(reinterpret_cast<const uint8_t*>(clientDataJson.data()),
                clientDataJson.size(), clientDataHash))
    {
        CPLog("HandleWebAuthnChallenge: seqId=%u FAIL — Sha256(clientDataJson) returned false",
              seqId);
        return FailChallenge(seqId, result, IPC_ERROR::SERVICE_ERROR,
                             dds::UserMsg::SignInFailed);
    }

    {
        std::string hashHex = HexPrefix(clientDataHash, 32, 32);
        CPLog("HandleWebAuthnChallenge: seqId=%u clientDataHash=%s", seqId, hashHex.c_str());
    }

    {
        // First 8 bytes of credId + salt — enough to correlate against the bridge
        // and the vault entry without dumping the full credential material.
        std::string credPrefix =
            HexPrefix(pChallenge->credential_id, pChallenge->credential_id_len, 8);
        std::string saltPrefix =
            HexPrefix(pChallenge->salt, pChallenge->salt_len, 8);
        CPLog("HandleWebAuthnChallenge: seqId=%u credId[0..8]=%s salt[0..8]=%s",
              seqId, credPrefix.c_str(), saltPrefix.c_str());
    }

    WEBAUTHN_CLIENT_DATA clientData = {};
    clientData.dwVersion = WEBAUTHN_CLIENT_DATA_CURRENT_VERSION;
    clientData.cbClientDataJSON = static_cast<DWORD>(clientDataJson.size());
    clientData.pbClientDataJSON = reinterpret_cast<PBYTE>(
        const_cast<char*>(clientDataJson.data()));
    clientData.pwszHashAlgId = WEBAUTHN_HASH_ALGORITHM_SHA_256;

    // Multi-credential auto-select: the bridge sends every FIDO2 credential
    // enrolled for this Windows user (creds[]/cred_count); we offer them all
    // to WebAuthn so the authenticator silently uses whichever one it holds.
    // cred_count == 0 is the legacy / first-claim shape — fall back to the
    // single credential_id/salt fields. Each credential carries its OWN
    // hmac-secret salt (the password blob is sealed under the hmac output of
    // that salt), so salts travel per-credential in pCredWithHmacSecretSaltList.
    //
    // Must use CredentialList (inline WEBAUTHN_CREDENTIALS) — not
    // pAllowCredentialList — to match the enrollment flow exactly. Using
    // pAllowCredentialList + different flags causes the Windows WebAuthn API to
    // produce different hmac-secret output.
    struct OfferCred { const BYTE* id; DWORD idLen; const BYTE* salt; DWORD saltLen; };
    OfferCred offers[IPC_MAX_DDS_AUTH_CREDS] = {};
    DWORD nOffers = 0;
    if (pChallenge->cred_count > 0)
    {
        DWORD n = pChallenge->cred_count;
        if (n > (DWORD)IPC_MAX_DDS_AUTH_CREDS)
            n = (DWORD)IPC_MAX_DDS_AUTH_CREDS;
        for (DWORD i = 0; i < n; ++i)
        {
            if (pChallenge->creds[i].credential_id_len == 0)
                continue;
            offers[nOffers].id      = pChallenge->creds[i].credential_id;
            offers[nOffers].idLen   = pChallenge->creds[i].credential_id_len;
            offers[nOffers].salt    = pChallenge->creds[i].salt;
            offers[nOffers].saltLen = pChallenge->creds[i].salt_len;
            nOffers++;
        }
    }
    if (nOffers == 0)
    {
        // Legacy / first-claim fallback: single credential from the flat fields.
        offers[0].id      = pChallenge->credential_id;
        offers[0].idLen   = pChallenge->credential_id_len;
        offers[0].salt    = pChallenge->salt;
        offers[0].saltLen = pChallenge->salt_len;
        nOffers = 1;
    }

    CPLog("HandleWebAuthnChallenge: seqId=%u offering %lu credential(s)",
          seqId, (unsigned long)nOffers);

    WEBAUTHN_CREDENTIAL              allowCred[IPC_MAX_DDS_AUTH_CREDS] = {};
    WEBAUTHN_HMAC_SECRET_SALT        hmacSalt[IPC_MAX_DDS_AUTH_CREDS]  = {};
    WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT credSalt[IPC_MAX_DDS_AUTH_CREDS] = {};
    for (DWORD i = 0; i < nOffers; ++i)
    {
        allowCred[i].dwVersion = WEBAUTHN_CREDENTIAL_CURRENT_VERSION;
        allowCred[i].cbId = offers[i].idLen;
        allowCred[i].pbId = const_cast<PBYTE>(offers[i].id);
        allowCred[i].pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;

        // Per-credential hmac-secret salt.
        hmacSalt[i].cbFirst  = offers[i].saltLen;
        hmacSalt[i].pbFirst  = const_cast<PBYTE>(offers[i].salt);
        hmacSalt[i].cbSecond = 0;
        hmacSalt[i].pbSecond = nullptr;

        credSalt[i].cbCredID = offers[i].idLen;
        credSalt[i].pbCredID = const_cast<PBYTE>(offers[i].id);
        credSalt[i].pHmacSecretSalt = &hmacSalt[i];
    }

    WEBAUTHN_CREDENTIALS allowList = {};
    allowList.cCredentials = nOffers;
    allowList.pCredentials = allowCred;

    // hmac-secret salts — must match enrollment's approach exactly: a global
    // salt PLUS the per-credential salt list. With one credential this is byte
    // identical to the prior single-credential path (pGlobalHmacSalt ==
    // creds[0].salt). With several, the per-credential list is authoritative
    // for whichever credential the authenticator actually signs with; the
    // global salt only ever applies to credentials absent from the list (none
    // here, since every offered credential is listed).
    WEBAUTHN_HMAC_SECRET_SALT_VALUES hmacSaltValues = {};
    hmacSaltValues.pGlobalHmacSalt = &hmacSalt[0];
    hmacSaltValues.cCredWithHmacSecretSaltList = nOffers;
    hmacSaltValues.pCredWithHmacSecretSaltList = credSalt;

    // Convert RP ID to wide string
    wchar_t rpIdW[IPC_MAX_RPID_LEN]{};
    MultiByteToWideChar(CP_UTF8, 0, pChallenge->rp_id, -1, rpIdW, IPC_MAX_RPID_LEN);

    // Build GetAssertion options — must match enrollment exactly:
    // CURRENT_VERSION, CredentialList (not pAllowCredentialList), DISCOURAGED, no dwFlags
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options = {};
    options.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_CURRENT_VERSION;
    options.dwTimeoutMilliseconds = 60000;
    options.CredentialList = allowList;
    options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED;
    options.pHmacSecretSaltValues = &hmacSaltValues;

    CPLog("HandleWebAuthnChallenge: seqId=%u options dwVersion=%lu timeoutMs=%lu "
          "cCredentials=%lu uv=%d (DISCOURAGED) hmacSalts=1/%lu rpIdW='%ls'",
          seqId,
          (unsigned long)options.dwVersion,
          (unsigned long)options.dwTimeoutMilliseconds,
          (unsigned long)options.CredentialList.cCredentials,
          (int)options.dwUserVerificationRequirement,
          (unsigned long)hmacSaltValues.cCredWithHmacSecretSaltList,
          rpIdW);

    // The CP runs inside LogonUI.exe on the secure desktop, so GetForegroundWindow()
    // gives us the correct HWND for the WebAuthn UI prompt.
    HWND hWndFg = GetForegroundWindow();
    HWND hWndDt = GetDesktopWindow();
    HWND hWnd   = hWndFg ? hWndFg : hWndDt;
    CPLog("HandleWebAuthnChallenge: seqId=%u hWnd fg=%p desktop=%p using=%p (visible=%d) "
          "session=%lu",
          seqId, (void*)hWndFg, (void*)hWndDt, (void*)hWnd,
          hWnd ? IsWindowVisible(hWnd) : 0,
          (unsigned long)GetCurrentProcessId());

    // Call WebAuthNAuthenticatorGetAssertion with a single NgcSvc-revive retry.
    //
    // CO_E_RUNAS_LOGON_FAILURE (0x8000401A) returns instantly without ever
    // contacting the key, so retrying is safe — there's no half-completed
    // authenticator interaction to unwind. There are two distinct causes:
    //   (1) WARM idle-stop race — NgcSvc stopped between the bridge's revive and
    //       this call; the re-kick below can genuinely recover it.
    //   (2) COLD pre-first-logon — the Interactive-User UX broker has no logon
    //       token to activate under; NgcSvc is already running and the re-kick is
    //       a no-op. This is the dominant field case and is handled at the
    //       terminal-error branch below (honest message via
    //       AnyInteractiveUserSessionCP), not curable here.
    // We re-kick once on the first 0x8000401A (cheap, helps case 1) and retry.
    // Any other failure (user cancel, real auth failure) falls straight through
    // to the error handling below.
    PWEBAUTHN_ASSERTION pAssertion = nullptr;
    HRESULT hr = E_FAIL;
    DWORD   callElapsed = 0;

    for (int attempt = 0; attempt < 2; ++attempt)
    {
        // Fresh cancellation GUID per attempt so cross-thread cancel targets the
        // in-flight call. Reset pCancellationId so a failed acquire on the retry
        // doesn't reuse the prior (now invalid) GUID.
        options.pCancellationId = nullptr;
        GUID cancelId = {};
        HRESULT hrCancel = WebAuthNGetCancellationId(&cancelId);
        if (SUCCEEDED(hrCancel))
        {
            options.pCancellationId = &cancelId;
            CPLog("HandleWebAuthnChallenge: seqId=%u attempt=%d cancellation GUID acquired "
                  "{%08lX-%04X-%04X-...}",
                  seqId, attempt, (unsigned long)cancelId.Data1,
                  (unsigned)cancelId.Data2, (unsigned)cancelId.Data3);

            // Publish under the lock so CancelCurrentWebAuthn() (called from
            // CDdsCredential::SetDeselected / UnAdvise on a different thread)
            // can find this GUID and call WebAuthNCancelCurrentOperation,
            // unblocking the platform API. Cleared in the post-call block
            // below regardless of success/failure.
            EnterCriticalSection(&m_csWebAuthn);
            m_currentCancelId       = cancelId;
            m_currentWebauthnSeqId  = seqId;
            m_webauthnInProgress    = TRUE;
            LeaveCriticalSection(&m_csWebAuthn);
        }
        else
        {
            CPLog("HandleWebAuthnChallenge: seqId=%u attempt=%d WebAuthNGetCancellationId "
                  "FAILED hr=0x%08lX — continuing without cancellation GUID (cross-thread "
                  "cancel will be unavailable for this attempt)",
                  seqId, attempt, (unsigned long)hrCancel);
        }

        const DWORD callStart = GetTickCount();
        CPLog("HandleWebAuthnChallenge: seqId=%u attempt=%d >>> WebAuthNAuthenticatorGetAssertion CALL",
              seqId, attempt);

        hr = WebAuthNAuthenticatorGetAssertion(
            hWnd,
            rpIdW,
            &clientData,
            &options,
            &pAssertion);

        callElapsed = GetTickCount() - callStart;
        const DWORD gleAfter = GetLastError();
        CPLog("HandleWebAuthnChallenge: seqId=%u attempt=%d <<< WebAuthNAuthenticatorGetAssertion "
              "RETURN hr=0x%08lX pAssertion=%p elapsed=%lu ms GetLastError=%lu",
              seqId, attempt, (unsigned long)hr, (void*)pAssertion,
              (unsigned long)callElapsed, (unsigned long)gleAfter);

        // Tear down the cross-thread cancel state right away — the call is done,
        // any further CancelCurrentWebAuthn() invocation should be a no-op.
        EnterCriticalSection(&m_csWebAuthn);
        m_webauthnInProgress    = FALSE;
        m_currentWebauthnSeqId  = 0;
        m_currentCancelId       = GUID{};
        LeaveCriticalSection(&m_csWebAuthn);

        // Success, or a failure that isn't the NgcSvc broker case, or we've
        // already retried once — stop here and let the code below handle it.
        if ((SUCCEEDED(hr) && pAssertion != nullptr) ||
            hr != CO_E_RUNAS_LOGON_FAILURE ||
            attempt == 1)
        {
            break;
        }

        // First attempt hit 0x8000401A. Log the interactive-session state now so
        // the field record shows which cause this is (warm idle-stop vs. cold
        // pre-first-logon), then re-kick NgcSvc for the warm case and retry —
        // without sending CANCEL_AUTH, so the bridge worker stays parked on this
        // seqId waiting for our DDS_AUTH_RESPONSE.
        BOOL interactivePresent = AnyInteractiveUserSessionCP(seqId);
        CPLog("HandleWebAuthnChallenge: seqId=%u attempt=%d CO_E_RUNAS_LOGON_FAILURE "
              "(0x8000401A) interactiveUserPresent=%d — %s; re-kicking NgcSvc and retrying",
              seqId, attempt, interactivePresent ? 1 : 0,
              interactivePresent ? "warm idle-stop race candidate"
                                 : "pre-first-logon broker-activation failure (re-kick will not help)");
        bool ngcUp = EnsureNgcSvcRunningCP(seqId);
        CPLog("HandleWebAuthnChallenge: seqId=%u NgcSvc re-kick result running=%d — retrying "
              "WebAuthn assertion", seqId, ngcUp ? 1 : 0);
    }

    if (FAILED(hr) || pAssertion == nullptr)
    {
        // Pre-first-logon broker failure: 0x8000401A means WebAuthn's
        // Interactive-User UX broker cannot activate here (no interactive logon
        // token exists yet this boot). WebAuthn simply cannot run — but the bridge
        // (LocalSystem, session 0) CAN open the FIDO HID device directly and do
        // the getAssertion via raw CTAP, with no UI broker. Hand off to it instead
        // of failing. Crucially, do NOT send CANCEL_AUTH: the bridge worker is
        // parked on this seqId and will perform the assertion itself and send
        // DDS_AUTH_COMPLETE. We keep waiting (return true).
        if (hr == CO_E_RUNAS_LOGON_FAILURE)
        {
            BOOL fbSent = m_client.SendMessageWithSeqId(
                IPC_MSG::DDS_CTAP_FALLBACK, seqId, nullptr, 0);
            CPLog("HandleWebAuthnChallenge: seqId=%u 0x8000401A — requested bridge "
                  "raw-CTAP fallback (DDS_CTAP_FALLBACK sent=%d)", seqId, (int)fbSent);
            if (fbSent)
            {
                bridgeReadsKey = true;
                return true;  // keep waiting for DDS_AUTH_COMPLETE from the bridge
            }
            CPLog("HandleWebAuthnChallenge: seqId=%u fallback request failed to send — "
                  "falling through to error handling", seqId);
        }

        // Common case: user pressed Esc / Cancel in the WebAuthn OS prompt
        // (NTE_USER_CANCELLED / WEBAUTHN_HRESULT_CANCELLED). Send an explicit
        // CANCEL_AUTH to the bridge so it wakes its worker immediately
        // instead of blocking the CP for the full AUTH_TIMEOUT_MS — that's
        // what makes the LogonUI feel frozen for ~60 seconds when the user
        // bails out of FIDO2 to try password sign-in.
        PCWSTR webauthnErrName = WebAuthNGetErrorName(hr);
        char errNameA[128]{};
        if (webauthnErrName)
            WideCharToMultiByte(CP_UTF8, 0, webauthnErrName, -1,
                                errNameA, sizeof(errNameA), NULL, NULL);
        else
            strcpy_s(errNameA, "<null>");

        CPLog("HandleWebAuthnChallenge: seqId=%u WebAuthn FAIL hr=0x%08lX (low16=0x%04lX) "
              "errName='%s' elapsed=%lu ms — sending CANCEL_AUTH to bridge",
              seqId, (unsigned long)hr,
              (unsigned long)(hr & 0x0000FFFF),
              errNameA,
              (unsigned long)callElapsed);

        // A person who gave up, a missed touch, the wrong key and a key that was
        // pulled out each need a different next step.
        const UINT32 errorCode = dds::WebAuthnIpcError(static_cast<uint32_t>(hr));
        dds::UserMsg msg       = dds::DescribeWebAuthnError(static_cast<uint32_t>(hr));

        // Survived the re-kick + retry and still 0x8000401A. If NO interactive
        // user has signed in since boot, this is the pre-first-logon broker
        // case: one password sign-in is needed, after which the
        // Interactive-User broker can activate and the key works.
        if (hr == CO_E_RUNAS_LOGON_FAILURE && !AnyInteractiveUserSessionCP(seqId))
            msg = dds::UserMsg::SignInOncePerRestart;

        CPLog("HandleWebAuthnChallenge: seqId=%u classified as errorCode=%u "
              "(elapsed<100ms=%d  pAssertion==nullptr=%d)",
              seqId, errorCode,
              callElapsed < 100 ? 1 : 0,
              pAssertion == nullptr ? 1 : 0);

        return FailChallenge(seqId, result, errorCode, msg);
    }

    CPLog("HandleWebAuthnChallenge: seqId=%u WebAuthn SUCCESS — assertion dwVersion=%lu "
          "authDataLen=%lu sigLen=%lu credIdLen=%lu hmacSecretPresent=%d elapsed=%lu ms",
          seqId,
          (unsigned long)pAssertion->dwVersion,
          (unsigned long)pAssertion->cbAuthenticatorData,
          (unsigned long)pAssertion->cbSignature,
          (unsigned long)pAssertion->Credential.cbId,
          (pAssertion->dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 &&
           pAssertion->pHmacSecret != nullptr) ? 1 : 0,
          (unsigned long)callElapsed);

    // Build DDS_AUTH_RESPONSE from the assertion
    IPC_REQ_DDS_AUTH_RESPONSE response = {};

    // Copy authenticator data
    DWORD authDataLen = min(pAssertion->cbAuthenticatorData, (DWORD)sizeof(response.authenticator_data));
    memcpy(response.authenticator_data, pAssertion->pbAuthenticatorData, authDataLen);
    response.authenticator_data_len = authDataLen;

    // Copy signature
    DWORD sigLen = min(pAssertion->cbSignature, (DWORD)sizeof(response.signature));
    memcpy(response.signature, pAssertion->pbSignature, sigLen);
    response.signature_len = sigLen;

    // Copy credential ID
    DWORD credIdLen = min(pAssertion->Credential.cbId, (DWORD)sizeof(response.credential_id));
    memcpy(response.credential_id, pAssertion->Credential.pbId, credIdLen);
    response.credential_id_len = credIdLen;

    // Copy hmac-secret output (from assertion version >= 3)
    if (pAssertion->dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 &&
        pAssertion->pHmacSecret != nullptr &&
        pAssertion->pHmacSecret->cbFirst == 32)
    {
        memcpy(response.hmac_secret, pAssertion->pHmacSecret->pbFirst, 32);
        SecureZeroMemory(pAssertion->pHmacSecret->pbFirst, 32);
        response.hmac_secret_len = 32;
        CPLog("HandleWebAuthnChallenge: seqId=%u hmac-secret received (32 bytes, "
              "cbSecond=%lu)",
              seqId, (unsigned long)pAssertion->pHmacSecret->cbSecond);
    }
    else
    {
        response.hmac_secret_len = 0;
        CPLog("HandleWebAuthnChallenge: seqId=%u WARNING — no hmac-secret in assertion "
              "(dwVersion=%lu pHmacSecret=%p cbFirst=%lu) — vault decrypt will fail",
              seqId,
              (unsigned long)pAssertion->dwVersion,
              (void*)pAssertion->pHmacSecret,
              pAssertion->pHmacSecret ? (unsigned long)pAssertion->pHmacSecret->cbFirst : 0u);
    }

    // Send the clientDataHash (SHA-256 of our clientDataJSON) — dds-node needs this
    // to verify the assertion signature (sig = sign(authenticatorData || clientDataHash))
    memcpy(response.client_data_hash, clientDataHash, 32);

    // Echo the server challenge ID back so the Bridge can include it in the
    // POST /v1/session/assert body.  The server matches it against the stored
    // nonce to enforce single-use and freshness.
    strncpy_s(response.challenge_id, sizeof(response.challenge_id),
        pChallenge->challenge_id, _TRUNCATE);

    // Free the assertion
    WebAuthNFreeAssertion(pAssertion);
    pAssertion = nullptr;

    // Send DDS_AUTH_RESPONSE to Bridge with the same seqId
    BOOL sent = m_client.SendMessageWithSeqId(
        IPC_MSG::DDS_AUTH_RESPONSE, seqId,
        reinterpret_cast<const BYTE*>(&response), sizeof(response));

    // Secure cleanup of hmac-secret from local memory
    SecureZeroMemory(response.hmac_secret, sizeof(response.hmac_secret));

    if (!sent)
    {
        CPLog("HandleWebAuthnChallenge: seqId=%u FAIL — SendMessageWithSeqId returned FALSE "
              "(payloadLen=%zu) GetLastError=%lu",
              seqId, sizeof(response), (unsigned long)GetLastError());
        result.errorCode = IPC_ERROR::SERVICE_ERROR;
        result.errorMessage = dds::UserText(dds::UserMsg::BridgeStopped);
        return false;
    }

    CPLog("HandleWebAuthnChallenge: seqId=%u DDS_AUTH_RESPONSE sent (authDataLen=%lu "
          "sigLen=%lu hmacLen=%lu) — total fn elapsed=%lu ms",
          seqId, (unsigned long)response.authenticator_data_len,
          (unsigned long)response.signature_len,
          (unsigned long)response.hmac_secret_len,
          (unsigned long)(GetTickCount() - fnStart));
    return true; // Continue waiting for DDS_AUTH_COMPLETE
}

// ============================================================================
// DDS auth
// ============================================================================

DdsBridgeAuthResult CDdsBridgeClient::AuthenticateDds(
    _In_ PCWSTR pszDeviceUrn,
    _In_ PCWSTR pszCredentialId,
    _In_ PCWSTR pszRpId,
    _In_ DWORD  timeoutMs,
    _In_opt_ std::function<void(UINT32, PCWSTR)> progressCallback)
{
    DdsBridgeAuthResult fail;
    UINT32 seqId = 0;
    const bool sent = dds::SendWithReconnect(
        [&] { return EnsureConnected() != FALSE; },
        [&] { return m_client.StartAuthDds(pszDeviceUrn, pszCredentialId, pszRpId, &seqId) != FALSE; },
        [&] { return m_client.IsConnected() != FALSE; });
    if (!sent)
    {
        CPLog("AuthenticateDds: request not sent (connected=%d)", (int)m_client.IsConnected());
        fail.errorCode    = IPC_ERROR::SERVICE_ERROR;
        fail.errorMessage = dds::UserText(m_client.IsConnected()
                                              ? dds::UserMsg::SignInFailed
                                              : dds::UserMsg::BridgeNotRunning);
        return fail;
    }

    SetCurrentAuth(seqId);
    DdsBridgeAuthResult result = WaitForDdsAuthComplete(seqId, timeoutMs, progressCallback);
    SetCurrentAuth(0);
    return result;
}

// ============================================================================
// FIDO2 auth (legacy Crayonic BLE badge path — kept but deferred)
// ============================================================================

DdsBridgeAuthResult CDdsBridgeClient::AuthenticateFido(
    _In_ PCWSTR pszSid,
    _In_ PCWSTR pszRpId,
    _In_ DWORD  timeoutMs,
    _In_opt_ std::function<void(UINT32, PCWSTR)> progressCallback)
{
    DdsBridgeAuthResult fail;
    UINT32 seqId = 0;
    const bool sent = dds::SendWithReconnect(
        [&] { return EnsureConnected() != FALSE; },
        [&] { return m_client.StartAuthFido(pszSid, pszRpId, &seqId) != FALSE; },
        [&] { return m_client.IsConnected() != FALSE; });
    if (!sent)
    {
        CPLog("AuthenticateFido: request not sent (connected=%d)", (int)m_client.IsConnected());
        fail.errorCode    = IPC_ERROR::SERVICE_ERROR;
        fail.errorMessage = dds::UserText(m_client.IsConnected()
                                              ? dds::UserMsg::SignInFailed
                                              : dds::UserMsg::BridgeNotRunning);
        return fail;
    }

    return WaitForAuthComplete(seqId, timeoutMs, progressCallback);
}

// ============================================================================
// AD-14 — fire-and-forget post-logon NTSTATUS report
// ============================================================================

BOOL CDdsBridgeClient::ReportLogonResult(
    _In_ PCWSTR pszCredentialId,
    _In_ INT32  ntStatus)
{
    if (pszCredentialId == nullptr || pszCredentialId[0] == L'\0')
        return FALSE;

    IPC_REQ_DDS_REPORT_LOGON_RESULT req{};
    wcsncpy_s(req.credential_id, pszCredentialId, _TRUNCATE);
    req.ntStatus = ntStatus;

    // Short limit: LogonUI waits for this before it shows the error text.
    return dds::SendWithReconnect(
        [&] { return EnsureConnected(500) != FALSE; },
        [&] {
            return m_client.SendRequestNoReply(
                       IPC_MSG::DDS_REPORT_LOGON_RESULT,
                       reinterpret_cast<const BYTE*>(&req),
                       sizeof(req)) != FALSE;
        },
        [&] { return m_client.IsConnected() != FALSE; });
}
