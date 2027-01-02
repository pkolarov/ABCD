package com.dds.android.core

import com.dds.android.node.DdsApi
import com.dds.android.node.FakeEngine
import com.dds.android.node.HttpReply
import com.dds.android.node.NodeController
import com.dds.android.node.NodeException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class JoinFlowTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val engine = FakeEngine()
    private val nodeDir by lazy { folder.newFolder("node") }
    private val appDir by lazy { folder.newFolder("app") }

    /** As after a restart of the app: everything is read from disk again. */
    private fun flow(): JoinFlow {
        val controller = NodeController(engine, nodeDir, { "s".toByteArray() }, Dispatchers.Unconfined)
        return JoinFlow(
            engine,
            DdsApi(engine, Dispatchers.Unconfined),
            controller,
            Store(File(appDir, "state.json")),
            appDir,
            { "s".toByteArray() },
            Dispatchers.Unconfined,
        )
    }

    @Test
    fun theStepsSurviveRestarts() = runBlocking {
        assertEquals(JoinStep.REQUEST, flow().step())
        val file = flow().createRequest("My Phone")
        assertEquals("My-Phone.ddsreq", file.name)
        assertEquals("shown, to compare with the computer's", "12D3KooWTestPeer", flow().peerId())
        assertEquals("the request is shown until it was sent", JoinStep.REQUEST, flow().step())
        flow().requestSent()
        assertEquals(JoinStep.OPEN_FILE, flow().step())
        val info = flow().openJoinFile("join".toByteArray())
        assertEquals(JoinStep.CONFIRM, flow().step())
        assertNull("nothing is written before the code was compared", engine.applied)
        assertEquals(info, flow().pendingInfo())
        flow().apply(info.fingerprint)
        assertEquals("join", String(engine.applied!!))
        assertEquals(JoinStep.REGISTER, flow().step())
    }

    @Test
    fun anotherCodeThanTheOneShownIsNotApplied() = runBlocking {
        val info = flow().openJoinFile("join".toByteArray())
        engine.code = "cd".repeat(32)
        assertThrows(NodeException::class.java) { runBlocking { flow().apply(info.fingerprint) } }
        assertNull(engine.applied)
    }

    @Test
    fun aRefusedFileIsNotKept() {
        assertThrows(NodeException::class.java) { runBlocking { flow().openJoinFile("bad".toByteArray()) } }
        assertThrows(NodeException::class.java) {
            runBlocking { flow().openJoinFile(ByteArray(JoinFlow.MAX_JOIN_FILE + 1)) }
        }
        assertEquals(JoinStep.REQUEST, flow().step())
    }

    @Test
    fun aJoinedPhoneDoesNotJoinAgain() {
        File(nodeDir, "dds.toml").writeText("[domain]\nname = \"Home\"\n")
        val error = assertThrows(NodeException::class.java) { runBlocking { flow().createRequest("p") } }
        assertTrue(error.message!!.startsWith("This phone already belongs to domain 'Home'."))
        assertThrows(NodeException::class.java) { runBlocking { flow().openJoinFile("join".toByteArray()) } }
    }

    @Test
    fun thePhoneIsRegisteredOnce() = runBlocking {
        File(nodeDir, "dds.toml").writeText("")
        var known = false
        var enrolled = 0
        engine.answer = { method, path, _ ->
            when {
                path == "/v1/devices" -> HttpReply(
                    200,
                    if (known) {
                        "{\"devices\":[{\"device_urn\":\"urn:d\",\"device_id\":\"android-12D3KooWTestPeer\"}]}"
                    } else {
                        "{\"devices\":[]}"
                    },
                )
                method == "POST" -> {
                    enrolled++
                    known = true
                    HttpReply(200, "{\"urn\":\"urn:d\",\"jti\":\"j\"}")
                }
                else -> HttpReply(404, "{}")
            }
        }
        val facts = PhoneFacts("Pixel", "16")
        assertEquals("urn:d", flow().registerDevice(facts) {})
        assertEquals("urn:d", flow().registerDevice(facts) {})
        assertEquals(1, enrolled)
        assertEquals(JoinStep.DONE, flow().step())
        val body = engine.requests.first { it.first == "POST" }.third!!
        assertTrue(body.contains("\"os\":\"Android\"") && body.contains("\"label\":\"Pixel\""))
    }

    @Test
    fun namesAreMadeSafe() {
        assertEquals("Peters-Pixel-9", JoinFlow.deviceLabel("Peters Pixel 9"))
        assertEquals("android-phone", JoinFlow.deviceLabel("../\""))
        assertEquals("p.ddsreq", JoinFlow.safeFileName("../../etc/x", "p"))
        assertEquals("a.ddsreq", JoinFlow.safeFileName("a.ddsreq", "p"))
        val address = " --peer-address /ip4/COMPUTER_IP/tcp/4001/p2p/PEER_ID"
        assertEquals(
            "dds-node admit-device .\\a.ddsreq --config \"C:\\Program Files\\DDS\\config\\node.toml\" " +
                "--out .\\a.ddsjoin" + address,
            JoinFlow.admitCommand(ComputerOs.WINDOWS, "a.ddsreq"),
        )
        assertEquals(
            "sudo dds-node admit-device ./a.ddsreq --config /var/lib/dds/dds.toml --out ./a.ddsjoin" + address,
            JoinFlow.admitCommand(ComputerOs.LINUX, "a.ddsreq"),
        )
        assertTrue(
            JoinFlow.admitCommand(ComputerOs.MAC, "a.ddsreq")
                .contains(" --config \"/Library/Application Support/DDS/dds.toml\" "),
        )
        assertEquals("abcd abcd abcd abcd", JoinFlow.groupedCode("abcd".repeat(16)).lines().first())
        assertEquals(4, JoinFlow.groupedCode("abcd".repeat(16)).lines().size)
    }

    @Test
    fun valuesOfTheConfigAreRead() {
        val toml = "data_dir = \"/x/y\" # here\n[domain]\nname = \"My \\\"home\\\"\"\n[network]\nname='no'\n"
        assertEquals("/x/y", DdsToml.value(toml, "", "data_dir"))
        assertEquals("My \"home\"", DdsToml.value(toml, "domain", "name"))
        assertNull(DdsToml.value(toml, "domain", "data_dir"))
    }
}
