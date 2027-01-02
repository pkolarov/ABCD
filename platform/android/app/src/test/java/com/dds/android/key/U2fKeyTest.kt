package com.dds.android.key

import com.yubico.yubikit.core.Transport
import com.yubico.yubikit.core.fido.FidoConnection
import com.yubico.yubikit.core.smartcard.SmartCardConnection
import com.yubico.yubikit.fido.ctap.Ctap2Session
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Test
import java.nio.ByteBuffer

/** A key that speaks CTAP1 (U2F) only, as the CTAP specification says it answers. */
class U2fKeyTest {
    /** USB: CTAPHID_INIT without CAPABILITY_CBOR, and CTAPHID_ERROR "invalid command" for the rest. */
    private class U2fUsb : FidoConnection {
        private val answers = ArrayDeque<ByteArray>()

        override fun send(packet: ByteArray) {
            val request = ByteBuffer.wrap(packet)
            val channel = request.int
            val command = request.get().toInt() and 0xff
            val answer = ByteBuffer.allocate(64).putInt(channel)
            if (command == 0x86) {
                request.short
                val nonce = ByteArray(8).also { request.get(it) }
                // New channel, protocol 2, version 1.0.0, capabilities: WINK only.
                answer.put(0x86.toByte()).putShort(17).put(nonce).putInt(1)
                    .put(byteArrayOf(2, 1, 0, 0, 0x01))
            } else {
                answer.put(0xbf.toByte()).putShort(1).put(0x01)
            }
            answers.add(answer.array())
        }

        override fun receive(packet: ByteArray) {
            answers.removeFirst().copyInto(packet)
        }

        override fun close() {}
    }

    /** NFC: SELECT of the FIDO application answers U2F_V2, a CTAP2 command 6D00. */
    private class U2fNfc : SmartCardConnection {
        override fun sendAndReceive(apdu: ByteArray): ByteArray = if (apdu[1] == 0xa4.toByte()) {
            "U2F_V2".toByteArray() + byteArrayOf(0x90.toByte(), 0)
        } else {
            byteArrayOf(0x6d, 0)
        }

        override fun getTransport() = Transport.NFC
        override fun isExtendedLengthApduSupported() = false
        override fun getAtr() = ByteArray(0)
        override fun close() {}
    }

    private class Source : KeySource {
        val keys = Channel<PresentedKey>(Channel.UNLIMITED)
        override fun begin() {}
        override fun end() {}
        override suspend fun next() = keys.receive()
    }

    /** What the person reads after holding the key to the phone. */
    private fun noticeFor(nfc: Boolean, open: () -> Ctap2Session): String? = runBlocking {
        val source = Source()
        val ceremony = KeyCeremony(source)
        source.keys.trySend(
            object : PresentedKey {
                override val isNfc = nfc
                override fun openSession() = open()
                override fun close() {}
            },
        )
        val work = async {
            ceremony.register(
                NewCredential(
                    "Register", "dds.local", "jane".toByteArray(), "jane", "Jane",
                    ClientData.sha256(byteArrayOf(1)), false, hmacSecret = true,
                ),
            )
        }
        val waiting = withTimeout(10_000) {
            ceremony.prompt.first { it is KeyPrompt.Wait && it.notice != null } as KeyPrompt.Wait
        }
        work.cancelAndJoin()
        waiting.notice
    }

    @Test
    fun overUsbItIsNotSaidToBeRemoved() {
        assertEquals(KeyTexts.NEEDS_FIDO2, noticeFor(nfc = false) { ctapHidSession(U2fUsb()) })
    }

    @Test
    fun overNfcItIsSaidWhatIsWrong() {
        assertEquals(KeyTexts.NEEDS_FIDO2, noticeFor(nfc = true) { nfcSession(U2fNfc()) })
    }
}
