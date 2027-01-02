package com.dds.android.key

import com.yubico.yubikit.core.fido.FidoConnection
import com.yubico.yubikit.core.fido.FidoProtocol
import com.yubico.yubikit.core.smartcard.ApduException
import com.yubico.yubikit.core.smartcard.SmartCardConnection
import com.yubico.yubikit.fido.ctap.Ctap2Session

// A key that speaks CTAP1 (U2F) only is told apart here: it would otherwise look
// like a key that was taken away, or like a broken one.

/** The key has no CTAP2, which DDS needs. */
class NeedsFido2 : Exception()

/** A CTAP2 session over USB. */
fun ctapHidSession(connection: FidoConnection): Ctap2Session {
    // CTAPHID_INIT says whether the key takes CTAP2 commands at all.
    if (!FidoProtocol(connection).supports(FidoProtocol.Capability.CBOR.toInt())) throw NeedsFido2()
    return Ctap2Session(connection)
}

/** A CTAP2 session over NFC, where such a key refuses the first CTAP2 command. */
fun nfcSession(connection: SmartCardConnection): Ctap2Session = try {
    Ctap2Session(connection)
} catch (e: ApduException) {
    if (e.sw.toInt() == INSTRUCTION_NOT_SUPPORTED) throw NeedsFido2()
    throw e
}

private const val INSTRUCTION_NOT_SUPPORTED = 0x6d00
