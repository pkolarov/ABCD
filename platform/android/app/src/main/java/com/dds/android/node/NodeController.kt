package com.dds.android.node

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File

sealed interface RunState {
    data object Stopped : RunState
    data object Starting : RunState
    data class Running(val peerId: String) : RunState
    data class Failed(val reason: String) : RunState
}

/**
 * The one node of this process. Everybody who needs it holds it under a name
 * (the open app, "Stay connected", the background sync, a running step). It
 * starts with the first holder and stops with the last, so there is never a
 * second one.
 */
class NodeController(
    private val engine: NodeEngine,
    val dataDir: File,
    private val passphrase: () -> ByteArray,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    private val mutex = Mutex()
    private val holders = mutableSetOf<String>()

    /** "Stop" was tapped: holders do not start the node again. */
    private var paused = false
    private val mutableState = MutableStateFlow<RunState>(RunState.Stopped)
    val state: StateFlow<RunState> = mutableState

    /** The phone has joined when dds.toml exists. */
    fun isJoined(): Boolean = File(dataDir, "dds.toml").isFile

    suspend fun acquire(holder: String): RunState = mutex.withLock {
        holders.add(holder)
        startLocked()
        mutableState.value
    }

    suspend fun release(holder: String) = mutex.withLock {
        holders.remove(holder)
        if (holders.isEmpty()) stopLocked()
    }

    suspend fun <T> holding(holder: String, block: suspend () -> T): T {
        try {
            acquire(holder)
            return block()
        } finally {
            // Also when the work was cancelled: nothing else would give the node back.
            withContext(NonCancellable) { release(holder) }
        }
    }

    /**
     * "Stay connected": holds the node under [holder] and looks at it every
     * [everyMillis]. One that did not start, or ended by itself, is started again.
     */
    suspend fun keep(holder: String, everyMillis: Long, look: suspend () -> Unit) {
        while (true) {
            check()
            acquire(holder)
            look()
            delay(everyMillis)
        }
    }

    suspend fun isHeld(): Boolean = mutex.withLock { holders.isNotEmpty() }

    /** Stops and starts again, for the Start button and after a failure. */
    suspend fun restart() = mutex.withLock {
        paused = false
        stopLocked()
        if (holders.isNotEmpty()) startLocked()
    }

    /**
     * Stops the node, even when somebody holds it, and starts none until [block]
     * is done: for the wipe when a domain is left. [block] must not call the
     * suspending functions of this controller.
     */
    suspend fun <T> whileStopped(block: suspend () -> T): T = mutex.withLock {
        stopLocked()
        block()
    }

    /** "Stop": stays stopped until [restart] or [unpause], whoever asks for the node. */
    suspend fun pause() = mutex.withLock {
        paused = true
        stopLocked()
    }

    /** The app was closed after "Stop": the next holder starts the node again. */
    suspend fun unpause() = mutex.withLock { paused = false }

    /** Looks whether a running node ended by itself. */
    suspend fun check() = mutex.withLock {
        if (mutableState.value !is RunState.Running) return@withLock
        val s = withContext(io) { runCatching { engine.state() }.getOrNull() } ?: return@withLock
        if (!s.running) {
            mutableState.value = RunState.Failed(s.exitReason ?: "The node stopped.")
        }
    }

    // The calls into the node cannot be interrupted, so a cancelled caller does
    // not leave them half done: the state must say what the node does.

    private suspend fun startLocked() {
        if (paused || mutableState.value is RunState.Running || !isJoined()) return
        withContext(NonCancellable) {
            // What is left of a node that ended by itself is closed first.
            if (mutableState.value is RunState.Failed) withContext(io) { runCatching { engine.stop() } }
            mutableState.value = RunState.Starting
            mutableState.value = withContext(io) {
                try {
                    val secret = passphrase()
                    try {
                        RunState.Running(engine.start(dataDir.absolutePath, secret))
                    } finally {
                        secret.fill(0)
                    }
                } catch (e: Exception) {
                    RunState.Failed(e.message ?: "The node could not be started.")
                }
            }
        }
    }

    private suspend fun stopLocked() {
        if (mutableState.value is RunState.Stopped) return
        withContext(NonCancellable) {
            // A node that failed to start may still hold something: stop it too.
            withContext(io) { runCatching { engine.stop() } }
            mutableState.value = RunState.Stopped
        }
    }
}
