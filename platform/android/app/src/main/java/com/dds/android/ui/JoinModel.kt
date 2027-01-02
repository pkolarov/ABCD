package com.dds.android.ui

import android.net.Uri
import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.dds.android.core.JoinFlow
import com.dds.android.core.JoinStep
import com.dds.android.core.PhoneFacts
import com.dds.android.node.JoinFileInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/** The three steps of "Join an existing DDS domain". */
class JoinModel(private val app: AppModel) {
    private val flow get() = app.graph.join

    var step by mutableStateOf(JoinStep.REQUEST)
        private set
    var deviceName by mutableStateOf("")
    var requestFile by mutableStateOf<File?>(null)
        private set

    /** The peer ID in the request file, which the computer prints when it answers. */
    var peerId by mutableStateOf("")
        private set
    var info by mutableStateOf<JoinFileInfo?>(null)
        private set
    var message by mutableStateOf("")
        private set
    var progress by mutableStateOf(listOf<String>())
        private set
    var failed by mutableStateOf(false)
        private set

    val deviceUrn: String get() = flow.deviceUrn()
    val joined: Boolean get() = app.graph.controller.isJoined()

    fun entered() {
        step = flow.step()
        requestFile = flow.requestFile()
        peerId = flow.peerId()
        if (deviceName.isBlank()) deviceName = flow.deviceName().ifBlank { defaultName() }
        when (step) {
            JoinStep.CONFIRM -> if (info == null) {
                app.step("Reading the join file", ::show, needsNode = false) {
                    try {
                        info = flow.pendingInfo()
                    } finally {
                        step = flow.step()
                    }
                }
            }
            // The start or the registration did not finish last time: "Try again" is offered.
            JoinStep.REGISTER -> if (app.busy == null && progress.isEmpty()) register()
            else -> Unit
        }
    }

    private fun show(text: String) {
        message = text
    }

    fun createRequest() {
        message = ""
        if (joined) {
            message = JoinFlow.blockedText(app.graph.nodeDir)
            return
        }
        app.step("Creating the request file", ::show, needsNode = false) {
            requestFile = flow.createRequest(deviceName)
            peerId = flow.peerId()
            deviceName = flow.deviceName()
            step = flow.step()
        }
    }

    fun requestSent() {
        flow.requestSent()
        message = ""
        step = flow.step()
    }

    fun backToRequest() {
        flow.discard()
        flow.backToRequest()
        info = null
        message = ""
        step = flow.step()
    }

    /** A .ddsjoin file chosen in the app or opened from another app. */
    fun openFile(uri: Uri) {
        message = ""
        if (joined) {
            message = JoinFlow.blockedText(app.graph.nodeDir)
            step = flow.step()
            return
        }
        app.step("Reading the join file", ::show, needsNode = false) {
            val bytes = read(uri)
            info = null
            flow.discard()
            try {
                info = flow.openJoinFile(bytes)
            } finally {
                step = flow.step()
            }
        }
    }

    private suspend fun read(uri: Uri): ByteArray = withContext(Dispatchers.IO) {
        try {
            app.graph.context.contentResolver.openInputStream(uri)?.use { input ->
                val buffer = ByteArray(JoinFlow.MAX_JOIN_FILE + 1)
                var length = 0
                while (length < buffer.size) {
                    val read = input.read(buffer, length, buffer.size - length)
                    if (read < 0) break
                    length += read
                }
                buffer.copyOf(length)
            } ?: ByteArray(0)
        } catch (e: Exception) {
            throw Stopped("The file could not be read.")
        }
    }

    fun rejectCode() {
        flow.discard()
        info = null
        step = flow.step()
        message = "The file was not used. If the codes differ, make a new join file and send it again."
    }

    fun confirmCode() {
        val shown = info?.fingerprint ?: return
        message = ""
        app.step("Joining", ::show, needsNode = false) {
            flow.apply(shown)
            info = null
            step = flow.step()
            registerNow()
        }
    }

    fun register() {
        app.step("Registering this phone", ::show, needsNode = false) { registerNow() }
    }

    private suspend fun registerNow() {
        message = ""
        failed = false
        progress = listOf("Starting services and registering this phone with the domain...")
        try {
            flow.registerDevice(PhoneFacts(defaultName(), Build.VERSION.RELEASE)) { progress = progress + it }
            progress = progress + "Services running."
            step = flow.step()
            app.graph.applyBackgroundSettings()
            app.graph.controller.holding("join") { app.graph.refreshStatus() }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            failed = true
            throw Stopped("This phone has joined the domain, but setting it up did not finish. ${e.message.orEmpty()}")
        }
    }

    /** After the domain was left: start over. */
    fun reset() {
        step = JoinStep.REQUEST
        deviceName = ""
        requestFile = null
        peerId = ""
        info = null
        message = ""
        progress = emptyList()
        failed = false
    }

    private fun defaultName(): String = JoinFlow.deviceLabel(Build.MODEL ?: "")
}
