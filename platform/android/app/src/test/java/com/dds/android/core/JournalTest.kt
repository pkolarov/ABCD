package com.dds.android.core

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class JournalTest {
    @get:Rule
    val folder = TemporaryFolder()

    private fun journal() = Journal(folder.root) { 1_000_000 }

    @Test
    fun writtenAndReadAgain() {
        journal().write(
            JournalEntry(JournalEntry.PUBLISHED, Journal.OFFBOARD, "urn:x", "Jane", listOf("j1", "j2"), "Revoked 2."),
        )
        val read = journal().read(Journal.OFFBOARD)!!
        assertEquals(JournalEntry.PUBLISHED, read.status)
        assertEquals(listOf("j1", "j2"), read.jtis)
        assertEquals("Jane", read.label)
        journal().clear(Journal.OFFBOARD)
        assertNull(journal().read(Journal.OFFBOARD))
    }

    @Test
    fun aPublishedChangeIsConfirmedAgainAfterARestart() = runBlocking {
        journal().write(JournalEntry(JournalEntry.PUBLISHED, Journal.APPROVE, jtis = listOf("j1")))
        val asked = mutableListOf<List<String>>()
        val messages = journal().resume {
            asked.add(it)
            "Confirmed."
        }
        assertEquals(listOf(listOf("j1")), asked)
        assertTrue(messages.last().endsWith("Confirmed."))
        assertTrue(journal().flows().isEmpty())
    }

    @Test
    fun anInterruptedStepIsReportedAndNotRunAgain() = runBlocking {
        journal().write(JournalEntry(JournalEntry.STARTED, Journal.MAKE_ADMIN, "urn:x", "Sam"))
        journal().write(JournalEntry(JournalEntry.STARTED, Journal.RENEW))
        val messages = journal().resume { error("nothing to confirm") }
        assertEquals(2, messages.size)
        assertTrue(messages.any { it.contains("'make admin' for 'Sam' was interrupted") })
        assertTrue(messages.any { it.startsWith("A renewal of administrator rights was interrupted.") })
        assertTrue(journal().flows().isEmpty())
    }

    @Test
    fun aDamagedFileIsDropped() = runBlocking {
        File(folder.root, "offboard.journal.json").writeText("{not")
        assertTrue(journal().resume { "" }.isEmpty())
        assertTrue(journal().flows().isEmpty())
    }
}
