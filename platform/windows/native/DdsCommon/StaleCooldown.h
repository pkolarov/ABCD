// StaleCooldown.h
// AD-14: after Windows refuses a stored password, that key is held back for a
// while so repeated attempts cannot lock the account. Pure logic; the bridge
// supplies the clock and its own lock.
//
// The mark remembers which stored password failed (the vault entry's AES-GCM
// IV, which every encryption draws fresh). A refresh writes a new IV, so the
// hold ends exactly when the password was refreshed and needs no message from
// the tray, which cannot reach the SYSTEM-only pipe.

#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>
#include "IpcErrorCodes.h"

namespace dds {

// Maps the NTSTATUS that Windows returned for a sign-in to the reason shown on
// the next attempt. 0 means "not a password problem", so no hold.
inline uint32_t NtStatusToStaleError(int32_t ntStatus)
{
    switch (static_cast<uint32_t>(ntStatus))
    {
    case 0xC000006Du: return IPC_ERROR::STALE_VAULT_PASSWORD;        // STATUS_LOGON_FAILURE
    case 0xC0000224u: return IPC_ERROR::AD_PASSWORD_CHANGE_REQUIRED; // STATUS_PASSWORD_MUST_CHANGE
    case 0xC0000071u: return IPC_ERROR::AD_PASSWORD_EXPIRED;         // STATUS_PASSWORD_EXPIRED
    default:          return IPC_ERROR::SUCCESS;
    }
}

struct CooldownMark
{
    uint64_t             expiresAt = 0;
    uint32_t             errorCode = IPC_ERROR::STALE_VAULT_PASSWORD;
    std::vector<uint8_t> entryIv;
};

// True while the key must still be held back. A mark without an IV (the entry
// could not be read when the failure was reported) only ends by time.
inline bool CooldownApplies(const CooldownMark& mark,
                            const std::vector<uint8_t>& entryIv,
                            uint64_t nowMs)
{
    if (nowMs >= mark.expiresAt)
        return false;
    return mark.entryIv.empty() || mark.entryIv == entryIv;
}

// Keyed by the literal base64url credential id: base64url is case-sensitive,
// so folding case would merge two different keys.
class StaleCooldownMap
{
public:
    void Mark(const std::wstring& credentialId, uint32_t errorCode,
              const std::vector<uint8_t>& entryIv, uint64_t nowMs, uint64_t holdMs)
    {
        if (credentialId.empty() || errorCode == IPC_ERROR::SUCCESS)
            return;
        CooldownMark m;
        m.expiresAt = nowMs + holdMs;
        m.errorCode = errorCode;
        m.entryIv   = entryIv;
        m_marks[credentialId] = m;
    }

    // Reason to refuse this key now, or SUCCESS. A mark that no longer applies
    // is dropped, so the map cannot grow without bound.
    uint32_t Check(const std::wstring& credentialId,
                   const std::vector<uint8_t>& entryIv, uint64_t nowMs)
    {
        auto it = m_marks.find(credentialId);
        if (it == m_marks.end())
            return IPC_ERROR::SUCCESS;
        if (!CooldownApplies(it->second, entryIv, nowMs))
        {
            m_marks.erase(it);
            return IPC_ERROR::SUCCESS;
        }
        return it->second.errorCode;
    }

    void Clear(const std::wstring& credentialId) { m_marks.erase(credentialId); }

    size_t Size() const { return m_marks.size(); }

private:
    std::map<std::wstring, CooldownMark> m_marks;
};

} // namespace dds
