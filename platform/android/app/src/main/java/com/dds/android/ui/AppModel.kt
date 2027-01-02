package com.dds.android.ui

import android.content.Intent
import android.provider.Settings
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import com.dds.android.BuildConfig
import com.dds.android.Graph
import com.dds.android.core.Errors
import com.dds.android.core.JournalEntry
import com.dds.android.core.Replication
import com.dds.android.key.ClientData
import com.dds.android.key.KeyFailed
import com.dds.android.key.KeyTexts
import com.dds.android.node.NodeException
import com.dds.android.node.RunState
import com.dds.android.security.Unlock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.lang.ref.WeakReference

enum class Screen { HOME, JOIN, REGISTER, APPROVE, MANAGE, POLICY, STATUS, LEAVE, SETTINGS, ABOUT }

/** A question that waits for its answer. "No" is the safe, emphasized button. */
data class Question(
    val title: String,
    val text: String,
    val yes: String,
    val no: String?,
    val answer: CompletableDeferred<Boolean>,
)

/** The person stopped a step, or it cannot go on: the message is shown as it is. */
class Stopped(message: String) : Exception(message)

/**
 * What the screens show and do. It lives as long as the process, so a step goes
 * on through a rotation and is never started a second time by one.
 */
class AppModel(val graph: Graph) {
    private val store = graph.store

    var activity: WeakReference<FragmentActivity>? = null

    var stack by mutableStateOf(loadStack())
        private set
    val screen: Screen get() = stack.last()

    /** What runs now; buttons that change something are off meanwhile. */
    var busy by mutableStateOf<String?>(null)
        private set
    var question by mutableStateOf<Question?>(null)
        private set

    /** What an earlier run left unfinished. */
    var notices by mutableStateOf(listOf<String>())

    var rpId by mutableStateOf(store.string(RP_ID) ?: ClientData.DEFAULT_RP_ID)
        private set

    val join = JoinModel(this)
    val register = RegisterModel(this)
    val admin = AdminModel(this)
    val policy = PolicyModel(this)
    val status = StatusModel(this)

    private var poll: Job? = null
    private var leaving: Job? = null
    private var resumed = false
    private var keyStep: Deferred<*>? = null
    private var loads = 0

    // ---- navigation ----

    fun go(next: Screen) {
        if (screen != next) {
            stack = if (next == Screen.HOME) listOf(Screen.HOME) else stack.filter { it != next } + next
            store.put(STACK, stack.joinToString(",") { it.name })
        }
        opened()
    }

    fun back(): Boolean {
        if (stack.size <= 1) return false
        stack = stack.dropLast(1)
        store.put(STACK, stack.joinToString(",") { it.name })
        opened()
        return true
    }

    /** The person opened this screen: a box they ticked on it before starts empty. */
    private fun opened() {
        if (screen == Screen.LEAVE) status.enteredLeave()
        entered()
    }

    private fun loadStack(): List<Screen> {
        val saved = store.string(STACK).orEmpty().split(',')
            .mapNotNull { name -> Screen.entries.firstOrNull { it.name == name } }
        return if (saved.firstOrNull() == Screen.HOME) saved else listOf(Screen.HOME)
    }

    /**
     * Loads what the screen shows. Loading changes nothing, and it leaves alone
     * what the person has typed or ticked: it also runs when the node has started.
     */
    fun entered() {
        when (screen) {
            Screen.JOIN -> join.entered()
            Screen.REGISTER -> register.entered()
            Screen.APPROVE -> admin.enteredApprove()
            Screen.MANAGE -> admin.enteredManage()
            Screen.POLICY -> policy.entered()
            Screen.STATUS -> status.entered()
            else -> Unit
        }
    }

    // ---- the life of the app ----

    fun onForeground() {
        // The activity was only made anew: nothing is loaded again.
        if (poll?.isActive == true) return
        leaving?.cancel()
        // "Stay connected" or the background job may have been ended by Android.
        graph.applyBackgroundSettings()
        poll = graph.scope.launch {
            graph.controller.acquire(UI)
            entered()
            while (isActive) {
                graph.controller.check()
                if (graph.controller.state.value is RunState.Running) {
                    graph.refreshStatus()
                    resumeJournal()
                } else if (!graph.controller.isJoined()) {
                    resumeJournal()
                }
                delay(5_000)
            }
        }
    }

    fun onBackground() {
        saveDrafts()
        graph.appLock.forget()
        poll?.cancel()
        // A short look elsewhere (the share sheet, the file picker) keeps the node.
        leaving = graph.scope.launch {
            delay(20_000)
            graph.controller.release(UI)
            // "Stop" lasts until the app is opened again.
            graph.controller.unpause()
        }
    }

    fun saveDrafts() {
        register.saveDraft()
        policy.saveDraft()
    }

    private fun resumeJournal() {
        if (resumed || busy != null) return
        resumed = true
        if (graph.journal.flows().isEmpty()) return
        step("Checking an earlier change", { notices = notices + it }, graph.controller.isJoined()) {
            notices = notices + graph.journal.resume { confirm(it) }
        }
    }

    // ---- running a step ----

    /**
     * Runs one step in the background of the app. While one runs, a second one
     * is not started. [show] gets the sentence when it did not work.
     * [needsNode]: the step talks to the node, which is kept running for it.
     */
    fun step(name: String, show: (String) -> Unit, needsNode: Boolean = true, block: suspend () -> Unit) {
        if (busy != null) return
        busy = name
        graph.scope.launch {
            try {
                if (needsNode) {
                    graph.controller.holding("step") {
                        requireNode()
                        block()
                    }
                } else {
                    block()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Stopped) {
                show(e.message.orEmpty().ifEmpty { "Cancelled. Nothing was changed." })
            } catch (e: KeyFailed) {
                show(e.message.orEmpty())
            } catch (e: Exception) {
                show(Errors.of(e))
            } finally {
                busy = null
            }
        }
    }

    /** Reads something for a screen. Several may run at once. */
    fun load(show: (String) -> Unit, block: suspend () -> Unit) {
        val holder = "load:${loads++}"
        graph.scope.launch {
            try {
                graph.controller.holding(holder) {
                    requireNode()
                    block()
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                show(Errors.of(e))
            }
        }
    }

    fun requireNode() {
        if (!graph.controller.isJoined()) throw Stopped(NOT_JOINED)
        when (val state = graph.controller.state.value) {
            is RunState.Running -> Unit
            is RunState.Failed -> throw NodeException(state.reason)
            else -> throw NodeException("DDS is not running on this phone. Open Status and tap Start.")
        }
    }

    // ---- questions ----

    suspend fun ask(title: String, text: String, yes: String = "Yes", no: String? = "No"): Boolean {
        // One question at a time.
        question?.answer?.complete(false)
        val answer = CompletableDeferred<Boolean>()
        question = Question(title, text, yes, no, answer)
        return try {
            answer.await()
        } finally {
            if (question?.answer === answer) question = null
        }
    }

    fun answer(value: Boolean) {
        question?.answer?.complete(value)
    }

    // ---- the app lock ----

    /** Before an administrator step. Throws when the person does not unlock. */
    suspend fun unlock(reason: String) {
        when (graph.appLock.unlock(activity?.get(), reason)) {
            Unlock.OK -> Unit
            Unlock.REFUSED -> throw Stopped(KeyTexts.CANCELLED)
            Unlock.NO_SCREEN_LOCK -> noScreenLock()
        }
    }

    private suspend fun noScreenLock() {
        val text = "This phone has no screen lock, so anybody who holds it could approve and remove people. " +
            "Set a screen lock in the Android settings, then try again."
        if (BuildConfig.DEBUG) {
            if (ask("No screen lock", text, "Continue without a screen lock", "Open Settings")) return
            openSecuritySettings()
        } else if (ask("No screen lock", text, "Open Settings", "Cancel")) {
            openSecuritySettings()
        }
        throw Stopped("Nothing was changed. Set a screen lock first.")
    }

    fun openSecuritySettings() = open(Settings.ACTION_SECURITY_SETTINGS)

    fun open(action: String) {
        runCatching { activity?.get()?.startActivity(Intent(action)) }
    }

    // ---- security keys and replication ----

    /** Runs a use of a security key so that "Cancel" stops it, and only it. */
    suspend fun <T> withKey(block: suspend () -> T): T = coroutineScope {
        val work = async { block() }
        keyStep = work
        try {
            work.await()
        } catch (e: CancellationException) {
            if (isActive) throw KeyFailed(KeyTexts.CANCELLED, cancelled = true)
            throw e
        } finally {
            keyStep = null
        }
    }

    fun cancelKey() {
        keyStep?.cancel()
    }

    suspend fun confirm(jtis: List<String>): String = Replication.confirm(jtis, graph.api::confirm)

    /**
     * A change signed with a key: the journal before the touch, then the
     * confirmation that another node holds it. [change] returns the sentence
     * about what was done and the IDs of the new tokens.
     */
    suspend fun changeWithJournal(
        flow: String,
        subject: String,
        label: String,
        progress: (String) -> Unit,
        change: suspend () -> Pair<String, List<String>>,
    ): Pair<String, String> {
        graph.journal.write(JournalEntry(JournalEntry.STARTED, flow, subject, label))
        val (summary, jtis) = try {
            change()
        } catch (e: Exception) {
            // The node refused or the key was not used: nothing is left to finish.
            if (e !is CancellationException) graph.journal.clear(flow)
            throw e
        }
        graph.journal.write(JournalEntry(JournalEntry.PUBLISHED, flow, subject, label, jtis, summary))
        progress("$summary  Checking that other nodes have it...")
        val confirmation = confirm(jtis)
        graph.journal.clear(flow)
        return summary to confirmation
    }

    fun updateRpId(value: String): Boolean {
        val id = value.trim().lowercase()
        if (!ClientData.isValidRpId(id)) return false
        rpId = id
        store.put(RP_ID, id)
        return true
    }

    companion object {
        private const val STACK = "ui.stack"
        private const val RP_ID = "settings.rp_id"
        private const val UI = "ui"

        const val NOT_JOINED = "This phone is not part of a DDS domain yet. Join one first."
    }
}
