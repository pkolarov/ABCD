package com.dds.android.core

import com.dds.android.node.AdminRoot
import com.dds.android.node.NodeStatus
import com.dds.android.node.Person
import com.dds.android.node.ReplicationAnswer
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TextsTest {
    @Test
    fun replicationIsSaidAsInTheConsole() = runBlocking {
        suspend fun confirm(vararg answers: ReplicationAnswer): String {
            var i = 0
            return Replication.confirm(listOf("j"), { answers[minOf(i++, answers.size - 1)] }, delayMillis = 0)
        }
        assertTrue(confirm(ReplicationAnswer(0, emptyList())).startsWith("No other nodes are connected"))
        assertTrue(confirm(ReplicationAnswer(2, emptyList()), ReplicationAnswer(2, listOf("j"))).startsWith("Confirmed: at least one of 2"))
        assertTrue(confirm(ReplicationAnswer(2, emptyList())).startsWith("Peers are connected but"))
        assertEquals("(nothing to confirm)", Replication.confirm(emptyList(), { error("not asked") }))
        val failed = Replication.confirm(listOf("j"), { throw IllegalStateException("no node") }, delayMillis = 0)
        assertTrue(failed.startsWith("The change is saved on this phone") && failed.endsWith("no node"))
    }

    @Test
    fun adminNamesAndRows() {
        assertEquals("DDS Administrator", AdminTexts.adminDisplayName(" "))
        assertEquals("DDS Administrator", AdminTexts.adminDisplayName("admin"))
        assertEquals("JaneJJ (DDS Administrator)", AdminTexts.adminDisplayName("Jane\n\"JJ\""))
        val person = Person("urn:a", "A", "", vouched = false, revoked = false, isAdmin = false, expiresAt = null)
        assertEquals("pending approval", AdminTexts.rowState(person))
        val founding = AdminRoot("urn:a", isBootstrap = true, name = "A", hasActiveAdminVouch = true, expiresAt = null)
        assertEquals(false, AdminTexts.canMakeAdmin(person, listOf(founding)))
        assertEquals(true, AdminTexts.canMakeAdmin(person, emptyList()))
    }

    @Test
    fun anAdminIdThatCannotApproveMayBeReplaced() {
        val now = 1_800_000_000L
        val mine = AdminRoot("u", false, "Jane", true, now + 86400)
        assertTrue(AdminTexts.canStillApprove("u", listOf(mine), now))
        // Not approved yet or removed, expired, no registration that counts.
        assertFalse(AdminTexts.canStillApprove("u", emptyList(), now))
        assertFalse(AdminTexts.canStillApprove("u", listOf(mine.copy(expiresAt = now - 1)), now))
        assertFalse(AdminTexts.canStillApprove("u", listOf(mine.copy(expiresAt = null)), now))
        assertTrue(AdminTexts.adminRequestQuestion("Jane", replaces = true).contains("replaces the admin ID"))
        assertFalse(AdminTexts.adminRequestQuestion("Jane", replaces = false).contains("replaces"))
    }

    @Test
    fun anEndThatIsNearIsMarked() {
        val now = 1_800_000_000L
        val far = AdminRoot("u", false, "Jane", true, now + 200 * 86400)
        assertEquals(false, AdminTexts.expiry(listOf(far), now).soon)
        assertEquals(true, AdminTexts.expiry(listOf(far.copy(expiresAt = now + 30 * 86400)), now).soon)
        assertTrue(AdminTexts.expiry(listOf(far), now).text.startsWith("Only one administrator"))
        assertEquals("", AdminTexts.expiry(emptyList(), now).text)
    }

    @Test
    fun aTokenThatArrivedTwiceIsNoSyncError() {
        val sync = "reconciled stored tokens err_count=1"
        val twice = "payload apply errors errors=[\"trust graph add: duplicate JTI rejected: x\"]"
        assertTrue(Health.syncErrors(listOf(sync, twice)).isEmpty())
        assertEquals(listOf(sync), Health.syncErrors(listOf(sync, "payload apply errors errors=[\"broken\"]")))
        assertTrue(Health.syncErrors(listOf("reconciled err_count=0")).isEmpty())
    }

    @Test
    fun theReplicationReportSaysTheResult() {
        val status = NodeStatus("p", 0, 0, 1, 0, 0, 0, 0, null, emptyList())
        assertTrue(Health.replicationReport(status, emptyList()).endsWith("no other machine is connected right now."))
        assertTrue(Health.replicationReport(status.copy(trustedRoots = 0), emptyList()).endsWith("PROBLEM (see above)"))
        assertTrue(
            Health.replicationReport(status.copy(connectedPeers = 2, admittedPeers = 2), emptyList())
                .endsWith("Replication: OK (2 other machine(s) connected)"),
        )
    }

    @Test
    fun theRevocationCommandHasOnlyAPeerIdInIt() {
        val id = "12D3KooWAbcdefghijkmnpqrstuvwxyz123456789"
        assertTrue(LeaveTexts.command("My Phone", id).contains("--peer-id $id --out revocation-My-Phone.cbor"))
        assertTrue(LeaveTexts.command("x", "; rm -rf /").contains("--peer-id <peer-id>"))
    }

    @Test
    fun agesAreSaidSimply() {
        assertEquals("just now", Times.ago(0, 59_000))
        assertEquals("1 minute ago", Times.ago(0, 60_000))
        assertEquals("3 hours ago", Times.ago(0, 3 * 3_600_000))
        assertEquals("2 days ago", Times.ago(0, 2 * 86_400_000))
    }
}
