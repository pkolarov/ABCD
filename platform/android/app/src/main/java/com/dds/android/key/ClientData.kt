package com.dds.android.key

import java.security.MessageDigest
import java.util.Base64

/**
 * clientDataJSON, made by the app itself with origin https://<rp id>, as the
 * node and the Windows clients expect it. Android's passkey service cannot use
 * that origin.
 */
object ClientData {
    const val CREATE = "webauthn.create"
    const val GET = "webauthn.get"
    const val DEFAULT_RP_ID = "dds.local"

    fun isValidRpId(rpId: String): Boolean = rpId.length in 1..253 &&
        rpId.matches(Regex("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*"))

    fun json(type: String, challengeB64Url: String, rpId: String): ByteArray {
        require(isValidRpId(rpId)) { "not a relying party ID" }
        require(challengeB64Url.matches(Regex("[A-Za-z0-9_-]+"))) { "not a challenge" }
        return "{\"type\":\"$type\",\"challenge\":\"$challengeB64Url\",\"origin\":\"https://$rpId\"}"
            .toByteArray(Charsets.UTF_8)
    }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun b64Url(data: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(data)

    /** Reads base64url or standard base64, with or without padding. */
    fun fromB64(text: String): ByteArray =
        Base64.getUrlDecoder().decode(text.trim().replace('+', '-').replace('/', '_').trimEnd('='))
}
