// IpcErrorCodes.h
// Error codes carried by AUTH_ERROR / DDS_AUTH_ERROR / DDS_USER_LIST.
//
// Portable on purpose (no windows.h): the bridge, the credential provider and
// the unit tests that run on macOS/Linux all use this one list. The numbers
// are part of the pipe protocol -- append, never renumber.

#pragma once

#include <cstdint>

namespace IPC_ERROR
{
    constexpr uint32_t SUCCESS            = 0;
    constexpr uint32_t DEVICE_NOT_FOUND   = 1;
    constexpr uint32_t DEVICE_BUSY        = 2;
    constexpr uint32_t AUTH_TIMEOUT       = 3;
    constexpr uint32_t AUTH_FAILED        = 4;
    constexpr uint32_t USER_CANCELLED     = 5;
    constexpr uint32_t PIN_BLOCKED        = 6;
    constexpr uint32_t FINGERPRINT_FAILED = 7;
    constexpr uint32_t NO_CREDENTIAL      = 8;
    constexpr uint32_t SERVICE_ERROR      = 9;
    constexpr uint32_t VAULT_ERROR        = 10;
    constexpr uint32_t CTAP_ERROR         = 11;
    constexpr uint32_t PIV_ERROR          = 12;
    constexpr uint32_t DDS_API_ERROR      = 13;
    constexpr uint32_t DDS_TOKEN_EXPIRED  = 14;
    constexpr uint32_t AUTH_CANCELLED     = 15;

    // --- AD coexistence error codes (AD-13 / AD-14, see
    //     docs/windows-ad-coexistence-spec.md §4.4) ---
    constexpr uint32_t STALE_VAULT_PASSWORD        = 16; // Stored Windows password no longer matches AD
    constexpr uint32_t AD_PASSWORD_CHANGE_REQUIRED = 17; // Domain password marked as must-change
    constexpr uint32_t AD_PASSWORD_EXPIRED         = 18; // Domain password expired
    constexpr uint32_t PRE_ENROLLMENT_REQUIRED     = 19; // AD/Hybrid host with no vault entry
    constexpr uint32_t UNSUPPORTED_HOST            = 20; // Entra-only host
    constexpr uint32_t ACCOUNT_NOT_FOUND           = 21; // SID no longer resolves to an account
    constexpr uint32_t HOST_STATE_UNKNOWN          = 22; // Join state could not be read yet; still fails closed
}
