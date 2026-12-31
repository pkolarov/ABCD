// WebAuthnHelper.h
// Wrappers around the Windows WebAuthn API (webauthn.h) for FIDO2
// MakeCredential and GetAssertion operations with hmac-secret support.

#pragma once

#include <windows.h>
#include <webauthn.h>
#include <vector>
#include <string>
#include <cstdint>
#include "../DdsCommon/UserMessages.h"

#pragma comment(lib, "webauthn.lib")

// Result of WebAuthNAuthenticatorMakeCredential
struct MakeCredentialResult
{
    bool                    success;
    std::vector<uint8_t>    credentialId;
    std::vector<uint8_t>    attestationObject;
    std::vector<uint8_t>    clientDataHash;     // SHA-256(clientDataJSON)
    dds::WebAuthnOutcome    outcome;            // what went wrong, or Ok
    std::string             errorMessage;       // sentence for the person (UTF-8)
};

// Result of WebAuthNAuthenticatorGetAssertion
struct GetAssertionResult
{
    bool                    success;
    std::vector<uint8_t>    authenticatorData;
    std::vector<uint8_t>    signature;
    std::vector<uint8_t>    clientDataHash;     // SHA-256(clientDataJSON)
    std::vector<uint8_t>    credentialId;
    std::vector<uint8_t>    hmacSecretOutput;   // 32 bytes (when hmac-secret requested)
    dds::WebAuthnOutcome    outcome;            // what went wrong, or Ok
    std::string             errorMessage;       // sentence for the person (UTF-8)
};

// One key to offer, with the salt its stored password was sealed under.
struct HmacCredential
{
    std::vector<uint8_t>    credentialId;
    std::vector<uint8_t>    salt;               // 32 bytes
};

class CWebAuthnHelper
{
public:
    // Register a new FIDO2 credential.
    //
    // hwnd:        Parent window for the WebAuthn UI prompt.
    // rpId:        Relying party identifier (e.g., "dds.local").
    // userId:      Opaque user ID bytes (e.g., UTF-16 SID).
    // displayName: Human-readable name shown in the prompt.
    // hmacSecret:  If true, request the hmac-secret extension.
    // requireUserVerification: AUDIT-2026-06-11 #22a — when true, register the
    //              credential with UV=REQUIRED so subsequent privileged
    //              assertions (admin vouch) demand PIN/biometric, not just
    //              touch. Defaults to false for the normal passwordless
    //              sign-in enrollment path (UV=DISCOURAGED preserved).
    static MakeCredentialResult MakeCredential(
        HWND hwnd,
        const std::string& rpId,
        const std::vector<uint8_t>& userId,
        const std::wstring& displayName,
        bool hmacSecret,
        bool requireUserVerification = false
    );

    // Get an assertion with hmac-secret output for password decryption.
    //
    // credentials:     The keys to offer; Windows uses the one that is plugged
    //                  in. result.credentialId says which one it was.
    // Fails when the key returns no hmac-secret output: without it nothing can
    // be sealed.
    // challengeB64url: Server-issued base64url challenge nonce. When non-empty
    //                  this is used as the clientDataJSON challenge instead of
    //                  a locally generated random value. Pass "" for the legacy
    //                  (no server challenge) path.
    static GetAssertionResult GetAssertionHmacSecret(
        HWND hwnd,
        const std::string& rpId,
        const std::vector<HmacCredential>& credentials,
        const std::string& challengeB64url = ""
    );

    // Get an assertion as a proof-of-presence (no hmac-secret).
    // Used for admin vouch operations.
    //
    // challengeB64url: Server-issued base64url challenge nonce (see above).
    static GetAssertionResult GetAssertionProof(
        HWND hwnd,
        const std::string& rpId,
        const std::vector<uint8_t>& credentialId,
        const std::string& challengeB64url = ""
    );

private:
    // The sentence for a failed call. The number itself only goes to the log.
    static std::string FormatWebAuthnError(HRESULT hr);
};
