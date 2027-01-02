package com.dds.android.key

import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.nfc.NfcAdapter
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat
import androidx.core.content.IntentCompat
import kotlinx.coroutines.channels.Channel
import java.io.File
import java.lang.ref.WeakReference

/**
 * Waits for a security key: NFC while the app is in front, USB when one is
 * plugged in, and the test keys of debug builds.
 */
class KeyHub(private val context: Context, private val filesDir: File) : KeySource {
    private val found = Channel<PresentedKey>(Channel.CONFLATED) { runCatching { it.close() } }
    private val main = Handler(Looper.getMainLooper())
    private var front: WeakReference<Activity>? = null
    private var active = false
    private val asked = mutableSetOf<String>()

    private val usb: UsbManager? = context.getSystemService(UsbManager::class.java)
    private val nfc: NfcAdapter? = NfcAdapter.getDefaultAdapter(context)

    val hasNfc get() = nfc != null
    val nfcIsOff get() = nfc?.isEnabled == false

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, intent: Intent) {
            val device = IntentCompat.getParcelableExtra(intent, UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
                ?: return
            when (intent.action) {
                UsbManager.ACTION_USB_DEVICE_ATTACHED -> use(device)
                UsbManager.ACTION_USB_DEVICE_DETACHED -> asked.remove(device.deviceName)
                PERMISSION -> if (usb?.hasPermission(device) == true) use(device)
            }
        }
    }

    override val extraKeys: List<ExtraKey> get() = ExtraKeys.list()

    override fun chooseExtra(id: String) {
        ExtraKeys.open(filesDir, id)?.let { found.trySend(it) }
    }

    fun onFront(activity: Activity) {
        front = WeakReference(activity)
        if (active) listenNfc(activity)
    }

    fun onLeft(activity: Activity) {
        if (front?.get() === activity) {
            if (active) runCatching { nfc?.disableReaderMode(activity) }
            front = null
        }
    }

    override fun begin() = onMain {
        if (active) return@onMain
        active = true
        asked.clear()
        while (true) found.tryReceive().getOrNull()?.close() ?: break
        val filter = IntentFilter().apply {
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
            addAction(PERMISSION)
        }
        ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        front?.get()?.let { listenNfc(it) }
        usb?.deviceList?.values?.forEach { use(it) }
    }

    override fun end() = onMain {
        if (!active) return@onMain
        active = false
        front?.get()?.let { runCatching { nfc?.disableReaderMode(it) } }
        runCatching { context.unregisterReceiver(receiver) }
    }

    override suspend fun next(): PresentedKey = found.receive()

    private fun use(device: UsbDevice) {
        val manager = usb ?: return
        val pipe = UsbKey.pipeOf(device) ?: return
        if (manager.hasPermission(device)) {
            found.trySend(UsbKey(manager, device, pipe))
        } else if (asked.add(device.deviceName)) {
            // Android asks the person. The answer comes back to the receiver.
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
            val answer = Intent(PERMISSION).setPackage(context.packageName)
            manager.requestPermission(device, PendingIntent.getBroadcast(context, 0, answer, flags))
        }
    }

    private fun listenNfc(activity: Activity) {
        runCatching {
            nfc?.enableReaderMode(
                activity,
                { tag -> NfcKey.of(tag)?.let { found.trySend(it) } },
                NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or
                    NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
                null,
            )
        }
    }

    private fun onMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) block() else main.post(block)
    }

    private companion object {
        const val PERMISSION = "com.dds.android.USB_KEY"
    }
}
