// WebAuthnHelper.cpp
// Windows WebAuthn API wrappers for FIDO2 MakeCredential and GetAssertion.

#include "WebAuthnHelper.h"
#include "FileLog.h"
#include <bcrypt.h>
#include <string>
#include <cstring>

#pragma comment(lib, "bcrypt.lib")

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), len);
    return w;
}

// Build a minimal clientDataJSON string. The Windows WebAuthn API takes
// the raw JSON and hashes it internally, so we return the JSON bytes, not
// a hash.  We also compute and return the SHA-256 hash separately because
// dds-node needs it in its assertion/enrollment request JSON.
struct ClientData
{
    std::vector<uint8_t> json;    // raw clientDataJSON bytes
    std::vector<uint8_t> hash;    // SHA-256(json)
};

// Build clientDataJSON and compute SHA-256(clientDataJSON).
//
// When `challengeB64url` is non-empty it is used directly as the challenge
// field (server-issued path). When empty, a 32-byte random nonce is
// generated locally (enrollment / legacy path).
static ClientData BuildClientData(
    const std::string& type,
    const std::string& rpId,
    const std::string& challengeB64url = "")
{
    std::string challenge;

    if (!challengeB64url.empty())
    {
        // Use the server-issued challenge verbatim (already base64url-encoded).
        challenge = challengeB64url;
    }
    else
    {
        // Generate a local random challenge (used during enrollment/registration).
        uint8_t randomBytes[32];
        BCryptGenRandom(NULL, randomBytes, sizeof(randomBytes),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG);

        static const char table[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        challenge.reserve(43);
        for (int i = 0; i < 32; i += 3)
        {
            uint32_t n = static_cast<uint32_t>(randomBytes[i]) << 16;
            if (i + 1 < 32) n |= static_cast<uint32_t>(randomBytes[i + 1]) << 8;
            if (i + 2 < 32) n |= static_cast<uint32_t>(randomBytes[i + 2]);
            challenge.push_back(table[(n >> 18) & 0x3F]);
            challenge.push_back(table[(n >> 12) & 0x3F]);
            if (i + 1 < 32) challenge.push_back(table[(n >> 6) & 0x3F]);
            if (i + 2 < 32) challenge.push_back(table[n & 0x3F]);
        }
        SecureZeroMemory(randomBytes, sizeof(randomBytes));
    }

    std::string cdj = "{\"type\":\"" + type + "\","
                      "\"challenge\":\"" + challenge + "\","
                      "\"origin\":\"https://" + rpId + "\"}";

    ClientData cd;
    cd.json.assign(cdj.begin(), cdj.end());

    // SHA-256 the clientDataJSON for dds-node
    cd.hash.resize(32);
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0)))
    {
        if (BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0)))
        {
            BCryptHashData(hHash, cd.json.data(), (ULONG)cd.json.size(), 0);
            BCryptFinishHash(hHash, cd.hash.data(), 32, 0);
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    return cd;
}

std::string CWebAuthnHelper::FormatWebAuthnError(HRESULT hr)
{
    const uint32_t code = static_cast<uint32_t>(hr);
    // The shared text for a cancel offers another way to sign in, which only
    // makes sense at the logon screen.
    const dds::UserMsg msg = dds::ClassifyWebAuthnError(code) == dds::WebAuthnOutcome::Cancelled
                                 ? dds::UserMsg::StepCancelled
                                 : dds::DescribeWebAuthnError(code);
    return dds::NarrowUtf8(dds::UserText(msg));
}

// ---------------------------------------------------------------------------
// MakeCredential
// ---------------------------------------------------------------------------

// AUDIT-2026-06-11 #22a: requireUserVerification added so the admin-key
// registration path can mint a UV-required credential while the normal
// passwordless enrollment path keeps UV=DISCOURAGED.
MakeCredentialResult CWebAuthnHelper::MakeCredential(
    HWND hwnd,
    const std::string& rpId,
    const std::vector<uint8_t>& userId,
    const std::wstring& displayName,
    bool hmacSecret,
    bool requireUserVerification)
{
    MakeCredentialResult result = {};

    FileLog::Writef("WebAuthn.MakeCredential: rpId='%s' hmacSecret=%d uv=%d\n",
                    rpId.c_str(), hmacSecret ? 1 : 0, requireUserVerification ? 1 : 0);

    // Build client data (raw JSON + its SHA-256 hash)
    auto cd = BuildClientData("webauthn.create", rpId);
    result.clientDataHash = cd.hash;

    // RP entity
    std::wstring rpIdW = Utf8ToWide(rpId);
    WEBAUTHN_RP_ENTITY_INFORMATION rpEntity = {};
    rpEntity.dwVersion = WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION;
    rpEntity.pwszId = rpIdW.c_str();
    rpEntity.pwszName = rpIdW.c_str();

    // User entity
    WEBAUTHN_USER_ENTITY_INFORMATION userEntity = {};
    userEntity.dwVersion = WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION;
    userEntity.cbId = (DWORD)userId.size();
    userEntity.pbId = const_cast<PBYTE>(userId.data());
    userEntity.pwszName = displayName.c_str();
    userEntity.pwszDisplayName = displayName.c_str();

    // Credential parameters — prefer ES256, fall back to RS256
    WEBAUTHN_COSE_CREDENTIAL_PARAMETER coseParams[2] = {};
    coseParams[0].dwVersion = WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION;
    coseParams[0].pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;
    coseParams[0].lAlg = WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256;
    coseParams[1].dwVersion = WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION;
    coseParams[1].pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;
    coseParams[1].lAlg = WEBAUTHN_COSE_ALGORITHM_RSASSA_PKCS1_V1_5_WITH_SHA256;

    WEBAUTHN_COSE_CREDENTIAL_PARAMETERS coseParamsList = {};
    coseParamsList.cCredentialParameters = 2;
    coseParamsList.pCredentialParameters = coseParams;

    // Client data — pass the raw JSON, the API hashes it internally
    WEBAUTHN_CLIENT_DATA clientData = {};
    clientData.dwVersion = WEBAUTHN_CLIENT_DATA_CURRENT_VERSION;
    clientData.cbClientDataJSON = (DWORD)cd.json.size();
    clientData.pbClientDataJSON = cd.json.data();
    clientData.pwszHashAlgId = WEBAUTHN_HASH_ALGORITHM_SHA_256;

    // Authenticator make-credential options
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS options = {};
    options.dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_CURRENT_VERSION;
    options.dwTimeoutMilliseconds = 60000;
    options.dwAttestationConveyancePreference = WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT;
    options.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY;
    options.bRequireResidentKey = FALSE;
    // AUDIT-2026-06-11 #22a: privileged (admin) credentials are registered with
    // UV=REQUIRED so later admin assertions enforce user verification; the
    // normal passwordless enrollment path keeps UV=DISCOURAGED.
    options.dwUserVerificationRequirement = requireUserVerification
        ? WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
        : WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED;

    // hmac-secret extension
    WEBAUTHN_EXTENSION hmacExt = {};
    BOOL hmacTrue = TRUE;
    if (hmacSecret)
    {
        hmacExt.pwszExtensionIdentifier = WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET;
        hmacExt.cbExtension = sizeof(BOOL);
        hmacExt.pvExtension = &hmacTrue;

        options.Extensions.cExtensions = 1;
        options.Extensions.pExtensions = &hmacExt;
    }

    // Call the platform API
    PWEBAUTHN_CREDENTIAL_ATTESTATION pAttestation = nullptr;
    HRESULT hr = WebAuthNAuthenticatorMakeCredential(
        hwnd,
        &rpEntity,
        &userEntity,
        &coseParamsList,
        &clientData,
        &options,
        &pAttestation
    );

    if (FAILED(hr) || pAttestation == nullptr)
    {
        result.success = false;
        result.outcome = SUCCEEDED(hr) ? dds::WebAuthnOutcome::Other
                                       : dds::ClassifyWebAuthnError(static_cast<uint32_t>(hr));
        result.errorMessage = FormatWebAuthnError(hr);
        FileLog::Writef("WebAuthn.MakeCredential: FAILED hr=0x%08lX\n", (unsigned long)hr);
        return result;
    }

    // Extract credential ID
    result.credentialId.assign(
        pAttestation->pbCredentialId,
        pAttestation->pbCredentialId + pAttestation->cbCredentialId);

    // Extract attestation object
    result.attestationObject.assign(
        pAttestation->pbAttestationObject,
        pAttestation->pbAttestationObject + pAttestation->cbAttestationObject);

    result.success = true;

    FileLog::Writef("WebAuthn.MakeCredential: OK credIdLen=%zu attestLen=%zu\n",
                    result.credentialId.size(), result.attestationObject.size());

    WebAuthNFreeCredentialAttestation(pAttestation);
    return result;
}

// ---------------------------------------------------------------------------
// GetAssertion with hmac-secret
// ---------------------------------------------------------------------------

GetAssertionResult CWebAuthnHelper::GetAssertionHmacSecret(
    HWND hwnd,
    const std::string& rpId,
    const std::vector<HmacCredential>& credentials,
    const std::string& challengeB64url)
{
    GetAssertionResult result = {};

    FileLog::Writef("WebAuthn.GetAssertionHmac: rpId='%s' credentials=%zu serverChallenge=%s\n",
                    rpId.c_str(), credentials.size(),
                    challengeB64url.empty() ? "local" : "server");

    // A damaged vault entry must not stop the person's other keys.
    std::vector<const HmacCredential*> offered;
    for (const auto& c : credentials)
        if (!c.credentialId.empty() && c.salt.size() == 32)
            offered.push_back(&c);
    if (offered.empty())
    {
        FileLog::Write("WebAuthn.GetAssertionHmac: no credential with a 32-byte salt\n");
        result.success = false;
        result.outcome = dds::WebAuthnOutcome::Other;
        result.errorMessage = dds::NarrowUtf8(dds::UserText(dds::UserMsg::SignInDataUnreadable));
        return result;
    }

    auto cd = BuildClientData("webauthn.get", rpId, challengeB64url);
    result.clientDataHash = cd.hash;

    std::wstring rpIdW = Utf8ToWide(rpId);

    // Client data — pass the raw JSON
    WEBAUTHN_CLIENT_DATA clientData = {};
    clientData.dwVersion = WEBAUTHN_CLIENT_DATA_CURRENT_VERSION;
    clientData.cbClientDataJSON = (DWORD)cd.json.size();
    clientData.pbClientDataJSON = cd.json.data();
    clientData.pwszHashAlgId = WEBAUTHN_HASH_ALGORITHM_SHA_256;

    // Allow-list and one hmac-secret salt per credential, the same way the
    // logon path does it, so the output is the same for the same key.
    // pHmacSecretSaltValues is available from OPTIONS_VERSION_6+, current SDK is v9.
    const size_t n = offered.size();
    std::vector<WEBAUTHN_CREDENTIAL>                 allowCred(n);
    std::vector<WEBAUTHN_HMAC_SECRET_SALT>           hmacSalt(n);
    std::vector<WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT> credSalt(n);
    for (size_t i = 0; i < n; ++i)
    {
        const HmacCredential& c = *offered[i];
        allowCred[i].dwVersion = WEBAUTHN_CREDENTIAL_CURRENT_VERSION;
        allowCred[i].cbId = (DWORD)c.credentialId.size();
        allowCred[i].pbId = const_cast<PBYTE>(c.credentialId.data());
        allowCred[i].pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;

        hmacSalt[i].cbFirst = (DWORD)c.salt.size();
        hmacSalt[i].pbFirst = const_cast<PBYTE>(c.salt.data());

        credSalt[i].cbCredID = (DWORD)c.credentialId.size();
        credSalt[i].pbCredID = const_cast<PBYTE>(c.credentialId.data());
        credSalt[i].pHmacSecretSalt = &hmacSalt[i];
    }

    WEBAUTHN_CREDENTIALS allowList = {};
    allowList.cCredentials = (DWORD)n;
    allowList.pCredentials = allowCred.data();

    WEBAUTHN_HMAC_SECRET_SALT_VALUES saltValues = {};
    saltValues.pGlobalHmacSalt = &hmacSalt[0];
    saltValues.cCredWithHmacSecretSaltList = (DWORD)n;
    saltValues.pCredWithHmacSecretSaltList = credSalt.data();

    // Options
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options = {};
    options.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_CURRENT_VERSION;
    options.dwTimeoutMilliseconds = 60000;
    options.CredentialList = allowList;
    options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED;
    options.pHmacSecretSaltValues = &saltValues;

    PWEBAUTHN_ASSERTION pAssertion = nullptr;
    HRESULT hr = WebAuthNAuthenticatorGetAssertion(
        hwnd,
        rpIdW.c_str(),
        &clientData,
        &options,
        &pAssertion
    );

    if (FAILED(hr) || pAssertion == nullptr)
    {
        result.success = false;
        result.outcome = SUCCEEDED(hr) ? dds::WebAuthnOutcome::Other
                                       : dds::ClassifyWebAuthnError(static_cast<uint32_t>(hr));
        result.errorMessage = FormatWebAuthnError(hr);
        FileLog::Writef("WebAuthn.GetAssertionHmac: FAILED hr=0x%08lX\n", (unsigned long)hr);
        return result;
    }

    // Extract assertion fields
    result.authenticatorData.assign(
        pAssertion->pbAuthenticatorData,
        pAssertion->pbAuthenticatorData + pAssertion->cbAuthenticatorData);
    result.signature.assign(
        pAssertion->pbSignature,
        pAssertion->pbSignature + pAssertion->cbSignature);
    result.credentialId.assign(
        pAssertion->Credential.pbId,
        pAssertion->Credential.pbId + pAssertion->Credential.cbId);

    // Extract hmac-secret output from extensions
    if (pAssertion->dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 &&
        pAssertion->pHmacSecret != nullptr &&
        pAssertion->pHmacSecret->cbFirst >= 32)
    {
        result.hmacSecretOutput.assign(
            pAssertion->pHmacSecret->pbFirst,
            pAssertion->pHmacSecret->pbFirst + 32);
        SecureZeroMemory(pAssertion->pHmacSecret->pbFirst, 32);
    }
    else
    {
        FileLog::Write("WebAuthn.GetAssertionHmac: FAILED - no hmac-secret in response\n");
        WebAuthNFreeAssertion(pAssertion);
        result.success = false;
        result.outcome = dds::WebAuthnOutcome::KeyLacksFeature;
        result.errorMessage = dds::NarrowUtf8(dds::UserText(dds::UserMsg::KeyCannotProtectPassword));
        return result;
    }

    result.success = true;

    FileLog::Writef("WebAuthn.GetAssertionHmac: OK authDataLen=%zu sigLen=%zu hmacLen=%zu\n",
                    result.authenticatorData.size(), result.signature.size(),
                    result.hmacSecretOutput.size());

    WebAuthNFreeAssertion(pAssertion);
    return result;
}

// ---------------------------------------------------------------------------
// GetAssertion proof-of-presence (no hmac-secret)
// ---------------------------------------------------------------------------

GetAssertionResult CWebAuthnHelper::GetAssertionProof(
    HWND hwnd,
    const std::string& rpId,
    const std::vector<uint8_t>& credentialId,
    const std::string& challengeB64url)
{
    GetAssertionResult result = {};

    FileLog::Writef("WebAuthn.GetAssertionProof: rpId='%s' credIdLen=%zu serverChallenge=%s\n",
                    rpId.c_str(), credentialId.size(),
                    challengeB64url.empty() ? "local" : "server");

    auto cd = BuildClientData("webauthn.get", rpId, challengeB64url);
    result.clientDataHash = cd.hash;

    std::wstring rpIdW = Utf8ToWide(rpId);

    // Client data — pass the raw JSON
    WEBAUTHN_CLIENT_DATA clientData = {};
    clientData.dwVersion = WEBAUTHN_CLIENT_DATA_CURRENT_VERSION;
    clientData.cbClientDataJSON = (DWORD)cd.json.size();
    clientData.pbClientDataJSON = cd.json.data();
    clientData.pwszHashAlgId = WEBAUTHN_HASH_ALGORITHM_SHA_256;

    // Allow-list
    WEBAUTHN_CREDENTIAL allowCred = {};
    allowCred.dwVersion = WEBAUTHN_CREDENTIAL_CURRENT_VERSION;
    allowCred.cbId = (DWORD)credentialId.size();
    allowCred.pbId = const_cast<PBYTE>(credentialId.data());
    allowCred.pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;

    WEBAUTHN_CREDENTIALS allowList = {};
    allowList.cCredentials = 1;
    allowList.pCredentials = &allowCred;

    // Options — no extensions needed for proof-of-presence
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options = {};
    options.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_CURRENT_VERSION;
    options.dwTimeoutMilliseconds = 60000;
    options.CredentialList = allowList;
    // AUDIT-2026-06-11 #22a: GetAssertionProof is the admin-vouch / admin
    // assertion path (AdminFlow approving a user enrollment). Privileged admin
    // actions must require user verification (PIN/biometric), not mere touch.
    // Require UV so a stolen-but-unlocked-by-presence admin key cannot vouch.
    options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;

    PWEBAUTHN_ASSERTION pAssertion = nullptr;
    HRESULT hr = WebAuthNAuthenticatorGetAssertion(
        hwnd,
        rpIdW.c_str(),
        &clientData,
        &options,
        &pAssertion
    );

    if (FAILED(hr) || pAssertion == nullptr)
    {
        result.success = false;
        result.outcome = SUCCEEDED(hr) ? dds::WebAuthnOutcome::Other
                                       : dds::ClassifyWebAuthnError(static_cast<uint32_t>(hr));
        result.errorMessage = FormatWebAuthnError(hr);
        FileLog::Writef("WebAuthn.GetAssertionProof: FAILED hr=0x%08lX\n", (unsigned long)hr);
        return result;
    }

    result.authenticatorData.assign(
        pAssertion->pbAuthenticatorData,
        pAssertion->pbAuthenticatorData + pAssertion->cbAuthenticatorData);
    result.signature.assign(
        pAssertion->pbSignature,
        pAssertion->pbSignature + pAssertion->cbSignature);
    result.credentialId.assign(
        pAssertion->Credential.pbId,
        pAssertion->Credential.pbId + pAssertion->Credential.cbId);

    result.success = true;

    FileLog::Writef("WebAuthn.GetAssertionProof: OK authDataLen=%zu sigLen=%zu\n",
                    result.authenticatorData.size(), result.signature.size());

    WebAuthNFreeAssertion(pAssertion);
    return result;
}
