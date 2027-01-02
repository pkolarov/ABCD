package com.dds.android.key

import com.yubico.yubikit.core.fido.FidoConnection
import com.yubico.yubikit.fido.Cbor
import com.yubico.yubikit.fido.ctap.Ctap2Session
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec

class SecurityKeyTest {
    @get:Rule
    val folder = TemporaryFolder()

    /** A virtual key that can be pulled out. */
    private class Plugged(private val key: FidoConnection) : FidoConnection {
        var gone = false
        override fun send(packet: ByteArray) {
            if (gone) throw IOException("gone")
            key.send(packet)
        }

        override fun receive(packet: ByteArray) {
            if (gone) throw IOException("gone")
            key.receive(packet)
        }

        override fun close() {}
    }

    private class Held(val wire: Plugged) : PresentedKey {
        var closed = false
        override val isNfc = false
        override fun openSession() = Ctap2Session(wire)
        override fun close() {
            closed = true
        }
    }

    private class Source : KeySource {
        val keys = Channel<PresentedKey>(Channel.UNLIMITED)
        var listening = false
        override fun begin() {
            listening = true
        }

        override fun end() {
            listening = false
        }

        override suspend fun next() = keys.receive()
    }

    private val source = Source()
    private val ceremony = KeyCeremony(source)

    private fun virtual(name: String = "key", protocols: List<Int> = listOf(2, 1)) =
        VirtualKey(File(folder.root, "$name.json"), protocols)

    private fun present(key: FidoConnection): Held {
        val held = Held(Plugged(key))
        source.keys.trySend(held)
        return held
    }

    private val hash = ClientData.sha256("client data".toByteArray())

    private fun newCredential(uv: Boolean = false) = NewCredential(
        "Register", "dds.local", "jane".toByteArray(), "jane", "Jane", hash, uv, hmacSecret = true,
    )

    private fun assertionRequest(id: ByteArray) = AssertionRequest("Approve", "Approving", "dds.local", id, hash)

    private suspend fun pinPrompt(withError: Boolean = false) = withTimeout(10_000) {
        ceremony.prompt.first { it is KeyPrompt.Pin && (it.error != null) == withError } as KeyPrompt.Pin
    }

    private fun <T> answering(pin: String, step: suspend () -> T): T = runBlocking {
        val work: Deferred<T> = async { step() }
        pinPrompt()
        ceremony.submitPin(pin.toCharArray())
        withTimeout(10_000) { work.await() }
    }

    private fun publicKeyOf(made: MadeCredential): Pair<PublicKey, ByteArray> {
        val attestation = Cbor.decode(made.attestationObject) as Map<*, *>
        assertEquals("packed", attestation["fmt"])
        val authData = attestation["authData"] as ByteArray
        val start = 55 + made.credentialId.size
        val cose = Cbor.decode(authData, start, authData.size - start) as Map<*, *>
        assertEquals(-7, cose[3])
        val parameters = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        val point = ECPoint(BigInteger(1, cose[-2] as ByteArray), BigInteger(1, cose[-3] as ByteArray))
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, parameters)) to authData
    }

    private fun verifies(key: PublicKey, data: ByteArray, signature: ByteArray) =
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(data)
            verify(signature)
        }

    @Test
    fun aKeyWithAPinRegistersAndSigns() {
        for (protocols in listOf(listOf(2, 1), listOf(1))) {
            val key = virtual("p${protocols.size}", protocols)
            present(key)
            val made = answering(VirtualKey.TEST_PIN) { ceremony.register(newCredential(uv = true)) }
            assertTrue(made.userVerified)
            val (publicKey, authData) = publicKeyOf(made)
            val attestation = Cbor.decode(made.attestationObject) as Map<*, *>
            val statement = attestation["attStmt"] as Map<*, *>
            assertTrue(verifies(publicKey, authData + hash, statement["sig"] as ByteArray))
            assertArrayEquals(ClientData.sha256("dds.local".toByteArray()), authData.copyOf(32))

            present(key)
            val assertion = answering(VirtualKey.TEST_PIN) { ceremony.assert(assertionRequest(made.credentialId)) }
            assertEquals("user present and verified", 0x05, assertion.authenticatorData[32].toInt() and 0x05)
            assertTrue(verifies(publicKey, assertion.authenticatorData + hash, assertion.signature))
        }
        assertEquals(false, source.listening)
        assertNull(ceremony.prompt.value)
    }

    @Test
    fun aWrongPinShowsTheTriesLeftAndIsNotSentAgain() = runBlocking {
        present(virtual())
        val work = async { ceremony.register(newCredential()) }
        assertEquals(8, pinPrompt().retries)
        ceremony.submitPin("000000".toCharArray())
        val again = pinPrompt(withError = true)
        assertEquals(KeyTexts.WRONG_PIN, again.error)
        assertEquals(7, again.retries)
        assertTrue("it waits for the person", work.isActive)
        ceremony.submitPin(VirtualKey.TEST_PIN.toCharArray())
        withTimeout(10_000) { work.await() }
        Unit
    }

    @Test
    fun threeWrongPinsInARowNeedTheKeyToBeTakenAway() = runBlocking {
        present(virtual())
        val work = async { runCatching { ceremony.register(newCredential()) } }
        pinPrompt()
        ceremony.submitPin("000000".toCharArray())
        pinPrompt(withError = true)
        ceremony.submitPin("111111".toCharArray())
        withTimeout(10_000) { ceremony.prompt.first { it is KeyPrompt.Pin && it.retries == 6 } }
        ceremony.submitPin("222222".toCharArray())
        val result = withTimeout(10_000) { work.await() }
        assertEquals(KeyTexts.PIN_BLOCKED_FOR_NOW, result.exceptionOrNull()?.message)
    }

    @Test
    fun theSubmittedPinIsWiped() = runBlocking {
        present(virtual())
        val work = async { ceremony.register(newCredential()) }
        pinPrompt()
        val typed = VirtualKey.TEST_PIN.toCharArray()
        ceremony.submitPin(typed)
        withTimeout(10_000) { work.await() }
        assertTrue(typed.all { it == '\u0000' })
    }

    @Test
    fun aKeyThatWentWhileThePinWasTypedIsAskedForAgain() = runBlocking {
        val key = virtual()
        val first = present(key)
        val work = async { ceremony.register(newCredential()) }
        pinPrompt()
        first.wire.gone = true
        ceremony.submitPin(VirtualKey.TEST_PIN.toCharArray())
        val waiting = withTimeout(10_000) {
            ceremony.prompt.first { it is KeyPrompt.Wait && it.notice != null } as KeyPrompt.Wait
        }
        assertEquals(KeyTexts.REMOVED, waiting.notice)
        assertTrue(first.closed)
        // The PIN was not sent yet, so it is used with the key that comes back.
        present(key)
        assertTrue(withTimeout(10_000) { work.await() }.userVerified)
    }

    @Test
    fun aKeyThatDoesNotKnowTheCredentialSaysSo() = runBlocking {
        present(virtual("one"))
        val work = async { runCatching { ceremony.assert(assertionRequest(ByteArray(32))) } }
        pinPrompt()
        ceremony.submitPin(VirtualKey.TEST_PIN.toCharArray())
        assertEquals(KeyTexts.NOT_REGISTERED, withTimeout(10_000) { work.await() }.exceptionOrNull()?.message)
    }

    @Test
    fun theKeysSurviveARestartOfTheApp() {
        present(virtual("kept"))
        val made = answering(VirtualKey.TEST_PIN) { ceremony.register(newCredential(uv = true)) }
        present(virtual("kept"))
        val assertion = answering(VirtualKey.TEST_PIN) { ceremony.assert(assertionRequest(made.credentialId)) }
        assertTrue(verifies(publicKeyOf(made).first, assertion.authenticatorData + hash, assertion.signature))
    }

    @Test
    fun twoTestKeysAreOffered() {
        assertEquals(listOf("person", "admin"), ExtraKeys.list().map { it.id })
        assertNull(ExtraKeys.open(folder.root, "other"))
        ExtraKeys.open(folder.root, "admin")!!.openSession()
        assertTrue(File(folder.root, "test-keys/admin.json").isFile)
    }

    @Test
    fun cancellingStopsTheWaiting() = runBlocking {
        val work = async { ceremony.register(newCredential()) }
        withTimeout(10_000) { ceremony.prompt.first { it is KeyPrompt.Wait } }
        work.cancelAndJoin()
        assertTrue(work.isCancelled)
        assertNull(ceremony.prompt.value)
        assertEquals(false, source.listening)
    }

    @Test
    fun clientDataIsTheStringTheNodeBuildsItself() {
        assertEquals(
            "{\"type\":\"webauthn.get\",\"challenge\":\"abc\",\"origin\":\"https://dds.local\"}",
            String(ClientData.json(ClientData.GET, "abc", "dds.local")),
        )
        assertEquals(false, ClientData.isValidRpId("dds.local\"}"))
        assertEquals(false, ClientData.isValidRpId("https://dds.local"))
        assertArrayEquals(byteArrayOf(-5, -17), ClientData.fromB64("++8="))
        assertArrayEquals(byteArrayOf(-5, -17), ClientData.fromB64("--8"))
    }
}
