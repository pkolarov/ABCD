package com.dds.android.ui

import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.dds.android.bg.NodeService
import com.dds.android.bg.SyncWorker
import com.dds.android.core.Health
import com.dds.android.core.Journal
import com.dds.android.core.JournalEntry
import com.dds.android.core.LeaveTexts
import com.dds.android.node.RunState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/** Status, replication check, node log, and leaving the domain. */
class StatusModel(private val app: AppModel) {
    private val store get() = app.graph.store

    var message by mutableStateOf("")
        private set
    var registeredPeople by mutableStateOf<Int?>(null)
        private set
    var keyRegistered by mutableStateOf<Boolean?>(null)
        private set
    var log by mutableStateOf(listOf<String>())
        private set
    var report by mutableStateOf("")
        private set

    var leaveConfirmed by mutableStateOf(false)
    var leaveMessage by mutableStateOf("")
        private set

    /** The peer ID this phone had, kept to show how to revoke it. */
    var leftPeerId by mutableStateOf(store.string(LEFT_PEER).orEmpty())
        private set

    fun entered() {
        message = ""
        if (!app.graph.controller.isJoined()) {
            registeredPeople = null
            keyRegistered = null
            return
        }
        app.load({ message = it }) { reload() }
        loadLog()
    }

    fun refresh() {
        message = ""
        entered()
    }

    private suspend fun reload() {
        app.graph.refreshStatus()
        val people = app.graph.api.people().items
        registeredPeople = people.size
        val urn = store.string(RegisterModel.URN)
        keyRegistered = urn != null && people.any { it.urn == urn }
    }

    fun loadLog() {
        app.load({ message = it }) {
            log = withContext(Dispatchers.IO) {
                app.graph.engine.logTail(app.graph.nodeDir.absolutePath, LOG_LINES)
            }
        }
    }

    fun start() {
        app.step("Starting", { message = it }, needsNode = false) {
            app.graph.controller.restart()
            app.graph.controller.acquire("ui")
            val state = app.graph.controller.state.value
            message = if (state is RunState.Failed) state.reason else ""
            entered()
        }
    }

    fun stop() {
        app.step("Stopping", { message = it }, needsNode = false) {
            if (app.graph.stayConnected) app.graph.setStayConnected(false)
            app.graph.controller.pause()
            message = "DDS is stopped until you tap Start or open the app again."
        }
    }

    fun checkReplication() {
        report = "Checking..."
        app.load({ report = it }) {
            val status = app.graph.api.status()
            val lines = withContext(Dispatchers.IO) {
                app.graph.engine.logTail(app.graph.nodeDir.absolutePath, 2000)
            }
            report = Health.replicationReport(status, lines)
        }
    }

    fun setStayConnected(on: Boolean) {
        app.graph.setStayConnected(on)
    }

    // ---- leave the domain ----

    fun enteredLeave() {
        leaveConfirmed = false
        leaveMessage = ""
        leftPeerId = store.string(LEFT_PEER).orEmpty()
    }

    fun leave() {
        if (!leaveConfirmed) {
            leaveMessage = "Tick the box to confirm the wipe."
            return
        }
        app.step("Leaving the domain", { leaveMessage = it }, needsNode = false) {
            app.unlock("Leave the domain")
            val graph = app.graph
            graph.journal.write(JournalEntry(JournalEntry.STARTED, Journal.LEAVE, label = "this phone"))
            val peer = graph.join.peerId()
            leaveMessage = "Stopping the node..."
            // Until the files are gone, nobody gets the node back: turning
            // "Stay connected" off schedules the sync, which asks for it at once.
            graph.controller.whileStopped {
                graph.setStayConnected(false)
                NodeService.stop(graph.context)
                SyncWorker.cancel(graph.context)
                leaveMessage = "Wiping the domain identity..."
                withContext(Dispatchers.IO) {
                    wipe(graph.nodeDir)
                    wipe(graph.join.requestDir)
                    File(graph.appDir, "pending.ddsjoin").delete()
                    graph.journal.flows().forEach { graph.journal.clear(it) }
                    graph.passphrase.destroy()
                }
            }
            store.forget("join.", "register.", "admin.", "policy.", "node.")
            store.put(LEFT_PEER, peer)
            graph.forgetDomain()
            app.join.reset()
            app.register.reset()
            app.admin.reset()
            app.policy.reset()
            app.notices = emptyList()
            registeredPeople = null
            keyRegistered = null
            log = emptyList()
            report = ""
            leftPeerId = peer
            leaveConfirmed = false
            leaveMessage = LeaveTexts.DONE
        }
    }

    private fun wipe(dir: File) {
        if (dir.exists() && !dir.deleteRecursively()) {
            throw Stopped("Some files of DDS could not be deleted. Try again.")
        }
    }

    fun revocationInstructions(): String =
        LeaveTexts.instructions(Build.MODEL ?: "phone", leftPeerId)

    private companion object {
        const val LEFT_PEER = "leave.peer"
        const val LOG_LINES = 200
    }
}
