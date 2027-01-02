package com.dds.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ErrorTextTest {
    @Test
    fun theNodesSentenceWins() {
        assertEquals("Set a PIN.", Errors.friendly("{\"error\":\"pin_required\",\"message\":\"Set a PIN.\"}"))
    }

    /** The node's own words for these are commands for a computer. */
    @Test
    fun aPhoneIsNotToldToRunComputerCommands() {
        val codes = listOf(
            "publisher_not_authorized",
            "admin_key_not_on_this_machine",
            "admin_exists",
            "no_admin_yet",
            "setup_not_opened",
        )
        for (code in codes) {
            val said = Errors.friendly("{\"error\":\"$code\",\"message\":\"On this machine run: sudo dds\"}")
            assertFalse("$code: $said", said.contains("run:"))
            assertEquals(Errors.friendly(code), said)
        }
        assertTrue(Errors.friendly("publisher_not_authorized").contains("\"Authorize this machine\""))
        assertEquals(AdminTexts.NO_ADMIN_YET, Errors.friendly("no_admin_yet"))
    }

    @Test
    fun aCodeAloneGetsTheSentenceOfTheConsole() {
        assertEquals(
            "This security key does not belong to an administrator of this domain. Use the ADMIN key.",
            Errors.friendly("{\"error\":\"not_a_domain_admin\"}"),
        )
        assertEquals(Errors.friendly("{\"error\":\"busy\"}"), Errors.friendly("busy"))
    }

    @Test
    fun anUnknownCodeIsNamed() {
        assertEquals("${Errors.FALLBACK} (new_code)", Errors.friendly("{\"error\":\"new_code\"}"))
        assertEquals(Errors.FALLBACK, Errors.friendly(""))
        assertEquals(Errors.FALLBACK, Errors.friendly("{\"x\":1}"))
    }

    @Test
    fun freeTextStaysAndControlCharactersGo() {
        assertEquals("Something else.", Errors.friendly("Something else."))
        assertEquals("a b", Errors.friendly("{\"message\":\"a\\nb\"}"))
    }

    @Test
    fun idsWithHiddenCharactersAreNotSafe() {
        assertEquals(true, Ids.isSafe("urn:vouchsafe:jane.abc"))
        for (id in listOf("", "a\"b", "a\u202eb", "a\nb", "a\u200fb")) assertEquals(false, Ids.isSafe(id))
        assertEquals("Jane", Ids.cleanName("Ja\u2066ne\""))
    }
}
