package com.dds.android.node

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

class NodeControllerTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val engine = FakeEngine()

    private fun controller(joined: Boolean): NodeController {
        val dir = folder.newFolder()
        if (joined) File(dir, "dds.toml").writeText("")
        return NodeController(engine, dir, { "secret".toByteArray() }, Dispatchers.Unconfined)
    }

    @Test
    fun noNodeBeforeJoining() = runBlocking {
        val node = controller(joined = false)
        assertEquals(RunState.Stopped, node.acquire("ui"))
        assertEquals(0, engine.starts)
    }

    @Test
    fun oneNodeForAllHolders() = runBlocking {
        val node = controller(joined = true)
        node.acquire("ui")
        node.acquire("sync")
        node.holding("step") { assertEquals(1, engine.starts) }
        node.release("ui")
        assertEquals(0, engine.stops)
        node.release("sync")
        assertEquals(1, engine.stops)
        assertEquals(RunState.Stopped, node.state.value)
    }

    @Test
    fun aFailedStartIsShownAndTriedAgain() = runBlocking {
        val node = controller(joined = true)
        engine.startFails = "The port is taken."
        assertEquals(RunState.Failed("The port is taken."), node.acquire("ui"))
        engine.startFails = null
        assertTrue(node.acquire("service") is RunState.Running)
        assertEquals("the failed one was closed first", 1, engine.stops)
    }

    @Test
    fun stopStaysUntilStartOrANewOpening() = runBlocking {
        val node = controller(joined = true)
        node.acquire("ui")
        node.pause()
        assertEquals(RunState.Stopped, node.acquire("load"))
        assertEquals(1, engine.starts)
        node.restart()
        assertTrue(node.state.value is RunState.Running)
        node.pause()
        node.unpause()
        assertTrue(node.acquire("sync") is RunState.Running)
    }

    /** A node whose next start or stop takes until the test lets it finish. */
    private class Slow(private val node: FakeEngine) : NodeEngine by node {
        @Volatile var startGate: CountDownLatch? = null
        @Volatile var stopGate: CountDownLatch? = null
        val inside = Semaphore(0)

        private fun pass(gate: CountDownLatch?) {
            if (gate == null) return
            inside.release()
            check(gate.await(10, TimeUnit.SECONDS))
        }

        override fun start(dataDir: String, passphrase: ByteArray): String {
            pass(startGate)
            return node.start(dataDir, passphrase)
        }

        override fun stop() {
            pass(stopGate)
            node.stop()
        }
    }

    private val slow = Slow(engine)

    private fun threaded(): NodeController {
        val dir = folder.newFolder()
        File(dir, "dds.toml").writeText("")
        return NodeController(slow, dir, { "secret".toByteArray() }, Dispatchers.IO)
    }

    private fun Slow.waitUntilInside() = check(inside.tryAcquire(10, TimeUnit.SECONDS))

    @Test
    fun workThatIsCancelledGivesTheNodeBack() = runBlocking {
        val node = threaded()
        val inBlock = CompletableDeferred<Unit>()
        val work = launch(Dispatchers.Default) {
            node.holding("sync") {
                inBlock.complete(Unit)
                awaitCancellation()
            }
        }
        inBlock.await()
        work.cancelAndJoin()
        assertFalse(engine.running)
        assertFalse(node.isHeld())
        assertEquals(RunState.Stopped, node.state.value)
    }

    @Test
    fun workCancelledWhileTheNodeStartsGivesItBack() = runBlocking {
        val node = threaded()
        val gate = CountDownLatch(1)
        slow.startGate = gate
        val work = launch(Dispatchers.Default) { node.holding("sync") { awaitCancellation() } }
        slow.waitUntilInside()
        work.cancel()
        gate.countDown()
        work.join()
        assertFalse(engine.running)
        assertFalse(node.isHeld())
        assertEquals(RunState.Stopped, node.state.value)
    }

    @Test
    fun aReleaseCancelledWhileTheNodeStopsLeavesNoWrongState() = runBlocking {
        val node = threaded()
        node.acquire("ui")
        val gate = CountDownLatch(1)
        slow.stopGate = gate
        val leaving = launch(Dispatchers.Default) { node.release("ui") }
        slow.waitUntilInside()
        leaving.cancel()
        gate.countDown()
        leaving.join()
        assertFalse(engine.running)
        assertEquals(RunState.Stopped, node.state.value)
    }

    /** "Leave domain" while the scheduled sync asks for the node. */
    @Test
    fun noHolderGetsTheNodeBackBeforeTheWipeIsDone() = runBlocking {
        val node = threaded()
        node.acquire("ui")
        lateinit var sync: Job
        node.whileStopped {
            sync = launch(Dispatchers.Default) { node.acquire("sync") }
            delay(200)
            assertFalse(engine.running)
            File(node.dataDir, "dds.toml").delete()
        }
        sync.join()
        assertFalse(engine.running)
        assertEquals(1, engine.starts)
        assertEquals(RunState.Stopped, node.state.value)
    }

    @Test
    fun stayConnectedStartsTheNodeAgain() = runBlocking {
        val node = controller(joined = true)
        engine.startFails = "No network."
        val kept = launch(Dispatchers.Default) { node.keep("service", everyMillis = 5) {} }
        withTimeout(10_000) { node.state.first { it is RunState.Failed } }
        engine.startFails = null
        withTimeout(10_000) { node.state.first { it is RunState.Running } }
        engine.running = false // It ended by itself.
        withTimeout(10_000) { while (engine.starts < 2 || !engine.running) delay(5) }
        kept.cancelAndJoin()
        node.release("service")
        assertFalse(engine.running)
    }

    @Test
    fun aNodeThatEndedIsNoticed() = runBlocking {
        val node = controller(joined = true)
        node.acquire("ui")
        engine.running = false
        node.check()
        assertEquals(RunState.Failed("it ended"), node.state.value)
    }
}
