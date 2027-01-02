package com.dds.android.core

import com.dds.android.node.Device
import com.dds.android.node.parseObject
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ClaimTest {
    private fun live(owner: String, scope: String = "{}", groups: String = "[\"Users\"]") = parseObject(
        "{\"found\":true,\"version\":3,\"document\":{\"scope\":$scope,\"enforcement\":\"Enforce\"," +
            "\"windows\":{\"local_accounts\":[{\"username\":\"j\",\"claim_subject_urn\":\"$owner\"," +
            "\"groups\":$groups,\"full_name\":\"Jane\",\"password_never_expires\":true}]}}}",
    )

    private fun resolve(current: JsonObject?, device: String? = null, groups: List<String> = listOf("Users")) =
        Claim.resolve("j", "urn:jane", device, current, "the reason", groups, "Jane", true)

    @Test
    fun aNewNameIsVersionOne() {
        val plan = resolve(parseObject("{\"found\":false}"), "urn:pc1")
        assertEquals(Claim.Action.PUBLISH, plan.action)
        assertEquals(1, plan.version)
        assertEquals("{\"identity_urns\":[\"urn:pc1\"]}", plan.scope().toString())
    }

    @Test
    fun withoutAnAnswerNothingIsPublished() {
        val plan = resolve(null)
        assertEquals(Claim.Action.UNKNOWN, plan.action)
        assertTrue(plan.message.endsWith("the reason"))
    }

    @Test
    fun anotherPersonsNameIsAConflict() {
        val plan = resolve(live("urn:bob"))
        assertEquals(Claim.Action.CONFLICT, plan.action)
        assertTrue(plan.ownerEverywhere)
    }

    @Test
    fun computersThatHaveTheAccountKeepIt() {
        val plan = resolve(live("urn:jane", "{\"identity_urns\":[\"urn:pc1\"]}"), "urn:pc2")
        assertEquals(Claim.Action.PUBLISH, plan.action)
        assertEquals(4, plan.version)
        assertEquals(listOf("urn:pc1", "urn:pc2"), plan.deviceUrns)
        assertEquals(false, plan.changes)
        assertEquals("PC1, urn:pc2", Claim.reach(false, plan.deviceUrns, mapOf("urn:pc1" to "PC1")))
    }

    @Test
    fun otherSettingsThatReachOtherComputersAreAsked() {
        val plan = resolve(live("urn:jane"), "urn:pc2", listOf("Administrators"))
        assertTrue(plan.changes)
        assertTrue("it applied everywhere already", plan.allComputers)
        assertEquals(listOf("Users"), plan.currentGroups)
    }

    @Test
    fun thePolicyIsTheOneOfTheConsole() {
        val document = Claim.policy("j", "urn:jane", "Jane", listOf("Users"), true, resolve(parseObject("{\"found\":false}")).scope(), 1)
        assertEquals(
            "{\"policy_id\":\"windows/claim/j\",\"display_name\":\"New account: j\",\"version\":1,\"scope\":{}," +
                "\"settings\":[],\"enforcement\":\"Enforce\",\"windows\":{\"local_accounts\":[{\"username\":\"j\"," +
                "\"action\":\"Create\",\"claim_subject_urn\":\"urn:jane\",\"full_name\":\"Jane\"," +
                "\"groups\":[\"Users\"],\"password_never_expires\":true}]}}",
            document.toString(),
        )
    }

    @Test
    fun namesAreChecked() {
        assertTrue(Claim.isValidUsername("j.smith-1_x"))
        for (name in listOf("", "a b", "a.", "a".repeat(21), "a/b")) assertEquals(false, Claim.isValidUsername(name))
        assertEquals(listOf("Users", "Remote Desktop Users"), Claim.parseGroups(" Users , Remote Desktop Users,"))
        assertEquals(emptyList<String>(), Claim.parseGroups(""))
        assertNull(Claim.parseGroups("a\\b"))
    }

    @Test
    fun aTakenVersionIsAsked() {
        val current = parseObject("{\"found\":true,\"version\":5}")
        val document = parseObject("{\"policy_id\":\"p\",\"version\":5}")!!
        assertNotNull(Claim.staleVersionQuestion(document, current))
        assertNull(Claim.staleVersionQuestion(parseObject("{\"policy_id\":\"p\",\"version\":6}")!!, current))
        assertNull(Claim.staleVersionQuestion(parseObject("{\"version\":\"x\"}")!!, current))
    }

    @Test
    fun onlyWindowsComputersAreOffered() {
        val choices = Claim.deviceChoices(
            listOf(
                Device("urn:aaaaaa111111", "1", "PC", "Windows 11", 1_700_000_000, false),
                Device("urn:bbbbbb222222", "2", "PC", "Windows 11", 1_800_000_000, true),
                Device("urn:c", "3", "phone", "Android", 1, false),
            ),
        )
        assertEquals(2, choices.size)
        assertEquals("PC (Windows) - this PC - set up 2027-01-15, ID ends in 222222", choices[0].label)
    }

    @Test
    fun everyTemplateIsJson() {
        for ((name, text) in Templates.all) {
            if (name != "Empty") assertNotNull(name, parseObject(text)?.get("policy_id"))
        }
    }
}
