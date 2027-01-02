package com.dds.android.node

import com.dds.android.core.Errors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class NodeResponseTest {
    private val engine = FakeEngine()
    private val api = DdsApi(engine, Dispatchers.Unconfined)

    @Test
    fun nativeReplyWithoutOkIsAnError() {
        val error = assertThrows(NodeException::class.java) {
            NativeReplies.parse("{\"ok\":false,\"error\":\"The passphrase is wrong.\"}")
        }
        assertEquals("The passphrase is wrong.", error.message)
        assertThrows(NodeException::class.java) { NativeReplies.parse("not json") }
        assertThrows(NodeException::class.java) { NativeReplies.parse("{}") }
    }

    @Test
    fun nativeStateAndRequestAreRead() {
        val state = NativeReplies.state("{\"ok\":true,\"running\":false,\"exit_reason\":null}")
        assertEquals(false, state.running)
        assertNull(state.exitReason)
        val reply = NativeReplies.request("{\"ok\":true,\"status\":401,\"body\":\"{\\\"error\\\":\\\"pin_required\\\"}\"}")
        assertEquals(401, reply.status)
        assertEquals("{\"error\":\"pin_required\"}", reply.body)
        assertEquals(listOf("a", "b"), NativeReplies.lines("{\"ok\":true,\"lines\":[\"a\",\"b\"]}"))
    }

    @Test
    fun joinFileNeedsTheWholeCode() {
        val code = "0123456789ABCDEF".repeat(4)
        val info = NativeReplies.joinFile(
            "{\"ok\":true,\"domain_name\":\"Home\",\"domain_id\":\"x\",\"fingerprint\":\"$code\"," +
                "\"peer_addresses\":[\"/ip4/10.0.0.1/tcp/4001\"],\"expires_at\":null}",
        )
        assertEquals(code.lowercase(), info.fingerprint)
        assertNull(info.expiresAt)
        assertEquals(1, info.peerAddresses.size)
        assertThrows(NodeException::class.java) {
            NativeReplies.joinFile("{\"ok\":true,\"fingerprint\":\"abcd\"}")
        }
    }

    @Test
    fun statusIsRead() = runBlocking {
        engine.answer = { _, _, _ ->
            HttpReply(
                200,
                "{\"peer_id\":\"p\",\"connected_peers\":2,\"admitted_peers\":1,\"trusted_roots\":1," +
                    "\"admission_expires_at\":1900000000,\"warnings\":[\"soon\"]}",
            )
        }
        val status = api.status()
        assertEquals(1, status.admittedPeers)
        assertEquals(1900000000L, status.admissionExpiresAt)
        assertEquals(listOf("soon"), status.warnings)
        assertEquals("/v1/status", engine.requests.single().second)
    }

    @Test
    fun peopleWithUnsafeIdsAreLeftOut() = runBlocking {
        engine.answer = { _, _, _ ->
            HttpReply(
                200,
                "{\"users\":[{\"subject_urn\":\"urn:vouchsafe:jane.abc\",\"display_name\":\"Jane\",\"vouched\":true}," +
                    "{\"subject_urn\":\"urn:evil\\u202e\",\"display_name\":\"Eve\"}]}",
            )
        }
        val people = api.people(includeRevoked = true)
        assertEquals(listOf("Jane"), people.items.map { it.name })
        assertTrue(people.items.single().vouched)
        assertEquals("1 entry is not shown, because its ID contains characters that no DDS ID has.", people.leftOut)
        assertEquals("/v1/enrolled-users?include_revoked=1", engine.requests.single().second)
    }

    @Test
    fun aRefusalCarriesTheCodeAndASentence() {
        engine.answer = { _, _, _ -> HttpReply(403, "{\"error\":\"not_a_domain_admin\"}") }
        val error = assertThrows(DdsApiError::class.java) { runBlocking { api.adminRoots() } }
        assertEquals("not_a_domain_admin", error.code)
        assertEquals(403, error.status)
        assertEquals(Errors.friendly("not_a_domain_admin"), error.message)
    }

    @Test
    fun aListThatIsNoListIsAnError() {
        engine.answer = { _, _, _ -> HttpReply(200, "{}") }
        assertThrows(NodeException::class.java) { runBlocking { api.people() } }
    }

    @Test
    fun challengeMustBeBase64Url() {
        engine.answer = { _, _, _ ->
            HttpReply(200, "{\"challenge_id\":\"c1\",\"challenge_b64url\":\"abc\\\",\\\"origin\\\":\\\"x\"}")
        }
        assertThrows(NodeException::class.java) { runBlocking { api.adminChallenge() } }
    }

    @Test
    fun confirmAsksForTheTokenIds() = runBlocking {
        engine.answer = { _, _, _ -> HttpReply(200, "{\"admitted_connected\":1,\"confirmed_jtis\":[\"a b\"]}") }
        val answer = api.confirm(listOf("a b", "c"))
        assertEquals(1, answer.admittedConnected)
        assertEquals("/v1/replication/confirm?jtis=a+b,c", engine.requests.single().second)
    }
}
