package com.dds.android.key

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import com.yubico.yubikit.core.fido.FidoConnection
import com.yubico.yubikit.fido.ctap.Ctap2Session
import java.io.IOException

/** The two interrupt endpoints of the HID interface of a security key. */
data class HidPipe(val iface: UsbInterface, val input: UsbEndpoint, val output: UsbEndpoint)

/**
 * A plugged-in security key. CTAPHID over the plain USB host API, so keys of
 * every maker work.
 */
class UsbKey(private val manager: UsbManager, private val device: UsbDevice, private val pipe: HidPipe) :
    PresentedKey {
    override val isNfc = false
    private var connection: UsbDeviceConnection? = null

    override fun openSession(): Ctap2Session {
        val open = connection ?: open().also { connection = it }
        return ctapHidSession(Connection(open, pipe))
    }

    private fun open(): UsbDeviceConnection {
        val opened = manager.openDevice(device) ?: throw IOException("the key could not be opened")
        if (!opened.claimInterface(pipe.iface, true) || !isFido(opened, pipe.iface)) {
            opened.close()
            throw IOException("the key could not be used")
        }
        return opened
    }

    override fun close() {
        connection?.let {
            runCatching { it.releaseInterface(pipe.iface) }
            runCatching { it.close() }
        }
        connection = null
    }

    private class Connection(private val usb: UsbDeviceConnection, private val pipe: HidPipe) : FidoConnection {
        override fun send(packet: ByteArray) {
            if (usb.bulkTransfer(pipe.output, packet, packet.size, TIMEOUT) != packet.size) {
                throw IOException("sending to the key failed")
            }
        }

        override fun receive(packet: ByteArray) {
            // The key sends a packet many times a second while it waits for a touch.
            repeat(3) {
                val read = usb.bulkTransfer(pipe.input, packet, packet.size, TIMEOUT)
                if (read == packet.size) return
                if (read >= 0) throw IOException("the key sent a short answer")
            }
            throw IOException("no answer from the key")
        }

        override fun close() {}
    }

    companion object {
        private const val TIMEOUT = 3000

        /** The HID interface with both directions, which a security key has and a keyboard has not. */
        fun pipeOf(device: UsbDevice): HidPipe? {
            for (i in 0 until device.interfaceCount) {
                val iface = device.getInterface(i)
                if (iface.interfaceClass != UsbConstants.USB_CLASS_HID) continue
                var input: UsbEndpoint? = null
                var output: UsbEndpoint? = null
                for (e in 0 until iface.endpointCount) {
                    val endpoint = iface.getEndpoint(e)
                    if (endpoint.type != UsbConstants.USB_ENDPOINT_XFER_INT) continue
                    if (endpoint.maxPacketSize != FidoConnection.PACKET_SIZE) continue
                    if (endpoint.direction == UsbConstants.USB_DIR_IN) input = endpoint else output = endpoint
                }
                if (input != null && output != null) return HidPipe(iface, input, output)
            }
            return null
        }

        /** Reads the report descriptor: usage page 0xF1D0 is FIDO. */
        private fun isFido(usb: UsbDeviceConnection, iface: UsbInterface): Boolean {
            val descriptor = ByteArray(256)
            // GET_DESCRIPTOR of the interface, type "report".
            val length = usb.controlTransfer(0x81, 0x06, 0x22 shl 8, iface.id, descriptor, descriptor.size, TIMEOUT)
            if (length < 0) return true // Not answered: CTAPHID_INIT will tell.
            return (0..length - 3).any {
                descriptor[it] == 0x06.toByte() && descriptor[it + 1] == 0xD0.toByte() &&
                    descriptor[it + 2] == 0xF1.toByte()
            }
        }
    }
}
