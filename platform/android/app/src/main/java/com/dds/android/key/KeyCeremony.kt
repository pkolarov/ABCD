package com.dds.android.key

import com.yubico.yubikit.core.application.ApplicationNotAvailableException
import com.yubico.yubikit.core.application.CommandState
import com.yubico.yubikit.core.fido.CtapException
import com.yubico.yubikit.fido.Cbor
import com.yubico.yubikit.fido.ctap.ClientPin
import com.yubico.yubikit.fido.ctap.Ctap2Session
import com.yubico.yubikit.fido.ctap.PinUvAuthProtocol
import com.yubico.yubikit.fido.ctap.PinUvAuthProtocolV1
import com.yubico.yubikit.fido.ctap.PinUvAuthProtocolV2
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.io.IOException

/** A security key that is at the phone now. */
interface PresentedKey : Closeable {
    val isNfc: Boolean

    /** Blocks. May be called again for the same key. */
    fun openSession(): Ctap2Session
}

/** A key that needs no hardware, offered on screen. Debug builds only have some. */
data class ExtraKey(val id: String, val label: String)

/** Where keys come from: NFC, USB, and the extra keys of debug builds. */
interface KeySource {
    fun begin()
    fun end()

    /** Waits until a key is at the phone. */
    suspend fun next(): PresentedKey

    val extraKeys: List<ExtraKey> get() = emptyList()

    fun chooseExtra(id: String) {}
}

/** What the dialog shows while the key is used. */
sealed interface KeyPrompt {
    val title: String

    data class Wait(override val title: String, val notice: String?, val extraKeys: List<ExtraKey>) : KeyPrompt

    data class Pin(override val title: String, val retries: Int, val error: String?) : KeyPrompt

    data class Touch(override val title: String, val text: String) : KeyPrompt
}

class KeyFailed(message: String, val cancelled: Boolean = false) : Exception(message)

data class MadeCredential(
    val credentialId: ByteArray,
    val attestationObject: ByteArray,
    val userVerified: Boolean,
)

data class Assertion(val credentialId: ByteArray, val authenticatorData: ByteArray, val signature: ByteArray)

data class NewCredential(
    val title: String,
    val rpId: String,
    val userId: ByteArray,
    val userName: String,
    val displayName: String,
    val clientDataHash: ByteArray,
    /** The PIN or a fingerprint is needed, not only a touch. */
    val requireUserVerification: Boolean,
    /** Asks the key to allow the Windows password vault, as the Windows enrollment does. */
    val hmacSecret: Boolean,
)

data class AssertionRequest(
    val title: String,
    /** "Approving", "Renewing": for the sentence when the key has no PIN. */
    val action: String,
    val rpId: String,
    val credentialId: ByteArray,
    val clientDataHash: ByteArray,
)

/**
 * One use of a security key over CTAP2. The PIN is asked when the key needs it,
 * held only until it was sent once, and never stored or logged. A wrong PIN is
 * never sent again by itself.
 */
class KeyCeremony(private val source: KeySource, private val io: CoroutineDispatcher = Dispatchers.IO) {
    private val mutablePrompt = MutableStateFlow<KeyPrompt?>(null)
    val prompt: StateFlow<KeyPrompt?> = mutablePrompt

    @Volatile
    private var pinAnswer: CompletableDeferred<CharArray>? = null

    /** One ceremony at a time. */
    private val busy = Mutex()

    fun submitPin(pin: CharArray) {
        val waiting = pinAnswer
        if (waiting == null || !waiting.complete(pin)) pin.fill('\u0000')
    }

    fun chooseExtra(id: String) = source.chooseExtra(id)

    suspend fun register(request: NewCredential): MadeCredential = perform(
        title = request.title,
        rpId = request.rpId,
        clientDataHash = request.clientDataHash,
        makesCredential = true,
        requireUv = request.requireUserVerification,
        pinRequiredText = KeyTexts.pinRequired("Registering"),
    ) { session, param, protocol, state ->
        val extensions = if (request.hmacSecret && session.cachedInfo.extensions.contains("hmac-secret")) {
            mapOf("hmac-secret" to true)
        } else {
            null
        }
        val result = session.makeCredential(
            request.clientDataHash,
            mapOf("id" to request.rpId, "name" to "DDS"),
            mapOf("id" to request.userId, "name" to request.userName, "displayName" to request.displayName),
            // The node verifies ES256 and EdDSA only.
            listOf(
                mapOf("type" to "public-key", "alg" to -7),
                mapOf("type" to "public-key", "alg" to -8),
            ),
            null,
            extensions,
            null,
            param,
            protocol,
            null,
            state,
        )
        val authData = result.authenticatorData
        val attestation = Cbor.encode(
            mapOf("fmt" to result.format, "authData" to authData, "attStmt" to result.attestationStatement),
        )
        MadeCredential(credentialIdOf(authData), attestation, authData[32].toInt() and FLAG_UV != 0)
    }

    suspend fun assert(request: AssertionRequest): Assertion = perform(
        title = request.title,
        rpId = request.rpId,
        clientDataHash = request.clientDataHash,
        makesCredential = false,
        // Approving, removing and renewing always need the PIN or a fingerprint.
        requireUv = true,
        pinRequiredText = KeyTexts.pinRequired(request.action),
    ) { session, param, protocol, state ->
        val result = session.getAssertions(
            request.rpId,
            request.clientDataHash,
            listOf(mapOf("type" to "public-key", "id" to request.credentialId)),
            null,
            null,
            param,
            protocol,
            state,
        ).firstOrNull() ?: throw KeyFailed(KeyTexts.NOT_REGISTERED)
        Assertion(request.credentialId, result.authenticatorData, result.signature)
    }

    private class State {
        var pin: CharArray? = null
        var pinKind: ByteArray? = null
        var pinError: String? = null
        var builtInFailed = false
        var tokenAsked = false

        fun forgetPin() {
            pin?.fill('\u0000')
            pin = null
        }
    }

    private suspend fun <T> perform(
        title: String,
        rpId: String,
        clientDataHash: ByteArray,
        makesCredential: Boolean,
        requireUv: Boolean,
        pinRequiredText: String,
        command: (Ctap2Session, ByteArray?, Int?, CommandState) -> T,
    ): T = busy.withLock {
        val memory = State()
        var key: PresentedKey? = null
        var notice: String? = null
        source.begin()
        try {
            while (true) {
                val current = key ?: run {
                    mutablePrompt.value = KeyPrompt.Wait(title, notice, source.extraKeys)
                    source.next()
                }
                key = current
                try {
                    return@withLock attempt(
                        current, title, rpId, clientDataHash, makesCredential, requireUv, pinRequiredText,
                        memory, command,
                    )
                } catch (e: CtapException) {
                    handle(e, memory, pinRequiredText)
                } catch (e: NeedsFido2) {
                    notice = KeyTexts.NEEDS_FIDO2
                    current.close()
                    key = null
                } catch (e: ApplicationNotAvailableException) {
                    notice = KeyTexts.NOT_A_KEY
                    current.close()
                    key = null
                } catch (e: IOException) {
                    notice = KeyTexts.REMOVED
                    current.close()
                    key = null
                }
            }
            @Suppress("UNREACHABLE_CODE")
            error("not reached")
        } catch (e: CancellationException) {
            throw e
        } catch (e: KeyFailed) {
            throw e
        } catch (e: Exception) {
            throw KeyFailed(KeyTexts.COULD_NOT)
        } finally {
            memory.forgetPin()
            pinAnswer = null
            key?.let { runCatching { it.close() } }
            source.end()
            mutablePrompt.value = null
        }
    }

    /** Returns to try again, or throws [KeyFailed]. */
    private fun handle(e: CtapException, memory: State, pinRequiredText: String) {
        when (e.ctapError) {
            CtapException.ERR_PIN_INVALID -> memory.pinError = KeyTexts.WRONG_PIN
            CtapException.ERR_PUAT_REQUIRED -> {
                // The key wants the PIN although it did not say so: ask for it, once.
                if (memory.tokenAsked) throw KeyFailed(KeyTexts.PIN_OR_FINGERPRINT)
                memory.tokenAsked = true
            }
            CtapException.ERR_UV_INVALID, CtapException.ERR_UV_BLOCKED -> {
                if (memory.builtInFailed) {
                    throw KeyFailed(
                        if (e.ctapError == CtapException.ERR_UV_BLOCKED) KeyTexts.LOCKED else KeyTexts.FINGERPRINT,
                    )
                }
                memory.builtInFailed = true
            }
            CtapException.ERR_PIN_BLOCKED -> throw KeyFailed(KeyTexts.LOCKED)
            CtapException.ERR_PIN_AUTH_BLOCKED -> throw KeyFailed(KeyTexts.PIN_BLOCKED_FOR_NOW)
            CtapException.ERR_PIN_NOT_SET -> throw KeyFailed(pinRequiredText)
            CtapException.ERR_OPERATION_DENIED, CtapException.ERR_KEEPALIVE_CANCEL ->
                throw KeyFailed(KeyTexts.CANCELLED, cancelled = true)
            CtapException.ERR_NO_CREDENTIALS -> throw KeyFailed(KeyTexts.NOT_REGISTERED)
            CtapException.ERR_USER_ACTION_TIMEOUT, CtapException.ERR_ACTION_TIMEOUT ->
                throw KeyFailed(KeyTexts.NOT_TOUCHED)
            CtapException.ERR_CREDENTIAL_EXCLUDED -> throw KeyFailed(KeyTexts.ALREADY_REGISTERED)
            CtapException.ERR_KEY_STORE_FULL -> throw KeyFailed(KeyTexts.NO_ROOM)
            else -> throw KeyFailed(KeyTexts.COULD_NOT)
        }
    }

    private suspend fun <T> attempt(
        key: PresentedKey,
        title: String,
        rpId: String,
        clientDataHash: ByteArray,
        makesCredential: Boolean,
        requireUv: Boolean,
        pinRequiredText: String,
        memory: State,
        command: (Ctap2Session, ByteArray?, Int?, CommandState) -> T,
    ): T {
        val session = withContext(io) { key.openSession() }
        val info = session.cachedInfo
        val options = info.options
        val pinSet = options["clientPin"] == true
        val builtIn = options["uv"] == true && options["pinUvAuthToken"] == true && !memory.builtInFailed
        val needsToken = requireUv || memory.tokenAsked ||
            (makesCredential && pinSet && options["makeCredUvNotRqd"] != true)
        val state = CommandState()
        var token: ByteArray? = null
        var protocol: PinUvAuthProtocol? = null
        try {
            if (needsToken) {
                if (!pinSet && !builtIn) {
                    throw KeyFailed(if (memory.builtInFailed) KeyTexts.FINGERPRINT else pinRequiredText)
                }
                protocol = if (info.pinUvAuthProtocols.contains(2)) PinUvAuthProtocolV2() else PinUvAuthProtocolV1()
                val clientPin = ClientPin(session, protocol)
                val permissions = if (makesCredential) ClientPin.PIN_PERMISSION_MC else ClientPin.PIN_PERMISSION_GA
                token = if (builtIn) {
                    mutablePrompt.value = KeyPrompt.Touch(title, KeyTexts.FINGERPRINT_TOUCH)
                    blocking(state) { clientPin.getUvToken(permissions, rpId, state) }
                } else {
                    pinToken(clientPin, permissions, rpId, title, info.aaguid, memory, state)
                }
            }
            val param = token?.let { protocol!!.authenticate(it, clientDataHash) }
            mutablePrompt.value = KeyPrompt.Touch(title, if (key.isNfc) KeyTexts.HOLD_NFC else KeyTexts.TOUCH)
            return blocking(state) { command(session, param, protocol?.version, state) }
        } finally {
            token?.fill(0)
        }
    }

    private suspend fun pinToken(
        clientPin: ClientPin,
        permissions: Int,
        rpId: String,
        title: String,
        kind: ByteArray,
        memory: State,
        state: CommandState,
    ): ByteArray {
        // A PIN typed for one kind of key is not sent to another one.
        if (memory.pin != null && memory.pinKind?.contentEquals(kind) != true) memory.forgetPin()
        if (memory.pin == null) {
            val retries = blocking(state) { clientPin.pinRetries.count }
            if (retries <= 0) throw KeyFailed(KeyTexts.LOCKED)
            val answer = CompletableDeferred<CharArray>()
            pinAnswer = answer
            mutablePrompt.value = KeyPrompt.Pin(title, retries, memory.pinError)
            memory.pin = answer.await()
            memory.pinKind = kind
            pinAnswer = null
        }
        // The key may have gone while the PIN was typed: this asks before the PIN is used.
        mutablePrompt.value = KeyPrompt.Touch(title, "Checking the PIN...")
        blocking(state) { clientPin.pinRetries.count }
        val pin = memory.pin ?: throw KeyFailed(KeyTexts.COULD_NOT)
        memory.pin = null
        return try {
            blocking(state) { clientPin.getPinToken(pin, permissions, rpId) }
        } finally {
            pin.fill('\u0000')
        }
    }

    /** Runs a blocking key command. Cancelling the ceremony tells the key to stop. */
    private suspend fun <T> blocking(state: CommandState, block: () -> T): T = coroutineScope {
        val work = async(io) { runCatching(block) }
        try {
            work.await().getOrThrow()
        } catch (e: CancellationException) {
            state.cancel()
            throw e
        }
    }

    private fun credentialIdOf(authData: ByteArray): ByteArray {
        // rpIdHash 32, flags 1, counter 4, aaguid 16, length 2, credential ID.
        if (authData.size < 55 || authData[32].toInt() and FLAG_AT == 0) throw KeyFailed(KeyTexts.COULD_NOT)
        val length = ((authData[53].toInt() and 0xff) shl 8) or (authData[54].toInt() and 0xff)
        if (length == 0 || authData.size < 55 + length) throw KeyFailed(KeyTexts.COULD_NOT)
        return authData.copyOfRange(55, 55 + length)
    }

    private companion object {
        const val FLAG_UV = 0x04
        const val FLAG_AT = 0x40
    }
}
