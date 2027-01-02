package com.dds.android.key

import android.nfc.Tag
import android.nfc.tech.IsoDep
import com.yubico.yubikit.core.Transport
import com.yubico.yubikit.core.smartcard.SmartCardConnection
import com.yubico.yubikit.fido.ctap.Ctap2Session
import java.io.IOException

/** A security key held to the phone. */
class NfcKey private constructor(private val card: IsoDep) : PresentedKey {
    override val isNfc = true

    override fun openSession(): Ctap2Session {
        if (!card.isConnected) throw IOException("the key is gone")
        return nfcSession(Connection(card))
    }

    override fun close() {
        runCatching { card.close() }
    }

    private class Connection(private val card: IsoDep) : SmartCardConnection {
        override fun sendAndReceive(apdu: ByteArray): ByteArray = try {
            card.transceive(apdu)
        } catch (e: SecurityException) {
            // Android throws this for a tag that was lost and found again.
            throw IOException("the key is gone", e)
        }

        override fun getTransport() = Transport.NFC

        override fun isExtendedLengthApduSupported() = card.isExtendedLengthApduSupported

        override fun getAtr(): ByteArray = card.historicalBytes ?: card.hiLayerResponse ?: ByteArray(0)

        override fun close() {
            card.close()
        }
    }

    companion object {
        /** Null when the tag is no smart card. Blocks. */
        fun of(tag: Tag): NfcKey? {
            val card = IsoDep.get(tag) ?: return null
            return try {
                card.connect()
                // The key makes a signature while it is held there.
                card.timeout = 20_000
                NfcKey(card)
            } catch (e: IOException) {
                null
            } catch (e: SecurityException) {
                null
            }
        }
    }
}
