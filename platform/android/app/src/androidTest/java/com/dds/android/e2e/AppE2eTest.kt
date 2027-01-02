package com.dds.android.e2e

import android.app.ActivityManager
import android.app.Instrumentation
import android.app.Notification
import android.app.NotificationManager
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.SystemClock
import androidx.appcompat.app.AlertDialog
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.dds.android.DdsApp
import com.dds.android.MainActivity
import com.dds.android.bg.NodeService
import com.dds.android.core.JoinFlow
import com.dds.android.core.LeaveTexts
import com.dds.android.key.VirtualKey
import com.dds.android.node.RunState
import com.dds.android.ui.TestTags
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.regex.Pattern

/**
 * The app against a real domain on the computer, driven through its screens
 * with the virtual security keys. The steps are one run each, in the order of
 * their numbers: `platform/android/e2e/app-test.sh` runs them and acts on the
 * computer in between. Where a step needs the computer while it runs, it
 * writes `cache/e2e/wait-<name>` and goes on when `go-<name>` appears.
 */
@RunWith(AndroidJUnit4::class)
class AppE2eTest {
    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val arguments = InstrumentationRegistry.getArguments()
    private val device = UiDevice.getInstance(instrumentation)
    private val context get() = instrumentation.targetContext
    private val graph get() = (context.applicationContext as DdsApp).graph
    private val work get() = File(context.cacheDir, "e2e").apply { mkdirs() }

    @Before
    fun onlyFromTheScript() {
        assumeTrue("run by e2e/app-test.sh", arguments.getString("dds_e2e") != null)
    }

    // ---- the steps ----

    /**
     * Below Android 9 the app lock's fingerprint question is an AppCompat dialog
     * in the app's activity, which ends the app if the theme is not AppCompat.
     */
    @Test
    fun p00_theThemeTakesAnAppCompatDialog() {
        compose.runOnUiThread { AlertDialog.Builder(compose.activity).setMessage("theme").show().dismiss() }
    }

    @Test
    fun p01_joinRequest() {
        waitForTag(TestTags.HOME_HINT)
        assertTrue(text(TestTags.HOME_HINT).startsWith("No domain detected"))
        shot("01-home-not-joined")
        tap(TestTags.HOME_JOIN)
        waitForTag(TestTags.JOIN_DEVICE_NAME)
        compose.onNodeWithTagName(TestTags.JOIN_DEVICE_NAME).performTextReplacement("e2e-phone")
        tap(TestTags.JOIN_CREATE)
        waitForTag(TestTags.JOIN_SHARE)
        shot("02-join-step1")
        val request = requireNotNull(graph.join.requestFile())
        assertEquals("e2e-phone.ddsreq", request.name)
        request.copyTo(File(work, "request.ddsreq"), overwrite = true)
        // The peer ID to compare with the one the computer prints.
        assertEquals(JSONObject(request.readText()).getString("peer_id"), text(TestTags.JOIN_PEER_ID))
        tap(TestTags.JOIN_NEXT)
        waitForTag(TestTags.JOIN_OPEN)
        shot("03-join-step2")
    }

    @Test
    fun p02_join() {
        val file = File(work, "phone.ddsjoin")
        val code = requireNotNull(arguments.getString("code"))
        // The screen of step 2 is where the app was left.
        waitForTag(TestTags.JOIN_OPEN)

        // First through the app's own button. The system's file picker is not
        // driven: its answer is given to the app in its place.
        val picker = instrumentation.addMonitor(
            IntentFilter(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                addDataType("*/*")
            },
            Instrumentation.ActivityResult(-1, Intent().setData(Uri.fromFile(file))),
            true,
        )
        tap(TestTags.JOIN_OPEN)
        waitForTag(TestTags.JOIN_CODE)
        assertEquals("the file picker was not asked", 1, picker.hits)
        instrumentation.removeMonitor(picker)
        assertEquals(JoinFlow.groupedCode(code), text(TestTags.JOIN_CODE))
        shot("04-join-compare-code")
        tap(TestTags.JOIN_CODE_NO)
        waitForText(TestTags.JOIN_MESSAGE, "The file was not used")
        assertFalse(graph.controller.isJoined())

        // Then as a file that another app hands over.
        val activity = compose.activity
        val launched = activity.intent
        val uri = Uri.parse("content://com.dds.android.test.files/phone.ddsjoin")
        context.contentResolver.openOutputStream(uri, "wt")!!.use { it.write(file.readBytes()) }
        context.startActivity(
            Intent(Intent.ACTION_VIEW)
                .setDataAndType(uri, "application/octet-stream")
                .setPackage(context.packageName)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION),
        )
        waitForTag(TestTags.JOIN_CODE)
        assertEquals(JoinFlow.groupedCode(code), text(TestTags.JOIN_CODE))
        // The test runner knows its activity by the intent that started it.
        instrumentation.runOnMainSync { activity.intent = launched }
        tap(TestTags.JOIN_CODE_YES)
        waitForTag(TestTags.JOIN_DONE, 120_000)
        waitFor("the phone is connected", 90_000) { (graph.status.value?.admittedPeers ?: 0) > 0 }
        shot("05-join-done")
        val running = graph.controller.state.value as RunState.Running
        computer("device", "android-${running.peerId}")
    }

    @Test
    fun p03_register() {
        open(TestTags.MENU_REGISTER)
        waitForTag(TestTags.REGISTER_USERNAME)
        compose.onNodeWithTagName(TestTags.REGISTER_USERNAME).performTextReplacement("jane")
        compose.onNodeWithTagName(TestTags.REGISTER_FULL_NAME).performTextReplacement("Jane Smith")
        shot("06-register")
        tap(TestTags.REGISTER_START)
        waitForTag(TestTags.KEY_EXTRA + "person")
        shot("07-register-key-dialog")
        useKey("person")
        waitForTag(TestTags.REGISTER_URN, 60_000)
        waitForText(TestTags.REGISTER_STATUS, "Waiting for approval")
        shot("08-register-waiting")
        val urn = text(TestTags.REGISTER_URN).removePrefix("Your URN: ")
        File(work, "person.urn").writeText(urn)
        computer("person", urn)
    }

    @Test
    fun p04_adminKey() {
        open(TestTags.MENU_MANAGE)
        waitForTag(TestTags.MANAGE_NEW_ADMIN_NAME)
        compose.onNodeWithTagName(TestTags.MANAGE_NEW_ADMIN_NAME).performScrollTo().performTextReplacement("Phone")
        tap(TestTags.MANAGE_REQUEST_ADMIN)
        answer("Make this phone able to approve") { present(TestTags.KEY_EXTRA + "admin") }
        useKey("admin")
        waitForTag(TestTags.MANAGE_ADMIN_ID, 60_000)
        waitForText(TestTags.MANAGE_MESSAGE, "Registered.")
        shot("09-manage-admin-requested")
        val urn = text(TestTags.MANAGE_ADMIN_ID)
        File(work, "admin.urn").writeText(urn)
        // The computer grants dds:admin while this step waits.
        computer("admin", urn)
        waitFor("the grant of the computer has arrived", 90_000) {
            runBlocking { graph.api.adminRoots() }.first.items.any { it.urn == urn }
        }
    }

    @Test
    fun p05_approve() {
        val urn = File(work, "person.urn").readText()
        open(TestTags.MENU_APPROVE)
        val row = hasTestTag(TestTags.APPROVE_PERSON) and hasText(urn, substring = true)
        waitForNode("the person to approve", row)
        tap(row)
        shot("10-approve")
        tap(TestTags.APPROVE_BUTTON)
        answer("DDS - Approve Enrollments") { present(TestTags.KEY_EXTRA + "admin") }
        useKey("admin")
        waitForText(TestTags.APPROVE_MESSAGE, "Confirmed:", 60_000)
        assertTrue(text(TestTags.APPROVE_MESSAGE).startsWith("Jane Smith is approved."))
        shot("11-approve-done")
        computer("approved", urn)
    }

    @Test
    fun p06_publishAccount() {
        val urn = File(work, "person.urn").readText()
        open(TestTags.MENU_POLICY)
        waitForText(TestTags.POLICY_BANNER, "not yet authorized", 60_000)
        shot("12-policy-not-authorized")
        tap(TestTags.POLICY_AUTHORIZE)
        answer { present(TestTags.KEY_EXTRA + "admin") }
        useKey("admin")
        waitForText(TestTags.POLICY_BANNER, "This node is authorized", 60_000)
        waitForIdleApp()
        tap(TestTags.POLICY_PICK)
        val item = hasTestTag(TestTags.POLICY_PICK_ITEM) and hasText("Jane Smith", substring = true)
        waitForNode("Jane in the list of people", item)
        compose.onNode(item).performClick()
        waitForText(TestTags.POLICY_SUBJECT, urn)
        compose.onNodeWithTagName(TestTags.POLICY_USERNAME).performScrollTo().performTextReplacement("jane")
        tap(TestTags.POLICY_CREATE)
        answer { textOrNull(TestTags.POLICY_CREATE_MESSAGE)?.contains("Confirmed:") == true }
        assertTrue(text(TestTags.POLICY_CREATE_MESSAGE).startsWith("'jane' now applies to: all computers"))
        scrollTo(TestTags.POLICY_CREATE_MESSAGE)
        shot("13-policy-account-published")
        computer("policy", urn)
    }

    @Test
    fun p07_offboard() {
        val urn = File(work, "person.urn").readText()
        open(TestTags.MENU_MANAGE)
        val row = hasTestTag(TestTags.MANAGE_PERSON) and hasText(urn, substring = true)
        waitForNode("the person to remove", row)
        tap(row)
        waitForTag(TestTags.MANAGE_OFFBOARD)
        scrollTo(TestTags.MANAGE_OFFBOARD)
        shot("14-manage-people")
        tap(TestTags.MANAGE_OFFBOARD)
        answer("Confirm offboarding") { present(TestTags.KEY_EXTRA + "admin") }
        useKey("admin")
        waitForText(TestTags.MANAGE_MESSAGE, "Revoked 1 grant(s).", 60_000)
        waitForText(TestTags.MANAGE_MESSAGE, "Confirmed:", 60_000)
        scrollTo(TestTags.MANAGE_MESSAGE)
        shot("15-manage-offboarded")
        computer("removed", urn)
    }

    @Test
    fun p08_status() {
        open(TestTags.MENU_STATUS)
        waitForText(TestTags.STATUS_TEXT, "DDS service: running", 60_000)
        // The person this phone registered was removed in the step before.
        waitForText(TestTags.STATUS_TEXT, "Your security key: not registered on this phone", 60_000)
        waitFor("the phone is connected", 60_000) { (graph.status.value?.admittedPeers ?: 0) > 0 }
        waitForText(TestTags.BANNER, "Connected to 1 machine(s)", 30_000)
        computer("connected", "ok")
        shot("16-status")
        tap(TestTags.STATUS_REPLICATION)
        waitForText(TestTags.STATUS_REPORT, "Replication: OK (1 other machine(s) connected)", 60_000)
        scrollTo(TestTags.STATUS_REPORT)
        shot("17-status-replication")
        waitForTag(TestTags.STATUS_LOG)
        scrollTo(TestTags.STATUS_SHARE_LOG)
        shot("18-status-log")
        open(TestTags.MENU_ABOUT)
        waitForTag(TestTags.ABOUT_TEXT)
        assertTrue(text(TestTags.ABOUT_TEXT).contains("Installed version: " + arguments.getString("version")))
        shot("19-about")
        open(TestTags.MENU_SETTINGS)
        waitForTag(TestTags.SETTINGS_STAY_CONNECTED)
        shot("20-settings")
        tap(TestTags.BACK)
        tap(TestTags.MENU)
        waitForTag(TestTags.MENU_ABOUT)
        shot("21-menu")
    }

    @Test
    fun p09_stayConnected() {
        open(TestTags.MENU_SETTINGS)
        waitForTag(TestTags.SETTINGS_STAY_CONNECTED)
        tap(TestTags.SETTINGS_STAY_CONNECTED)
        // Android asks, the first time, whether DDS may show notifications. The
        // button is found by the end of its ID: Android builds name the package
        // of the dialog in two ways.
        val allow = device.wait(Until.findObject(By.res(Pattern.compile(".*:id/permission_allow_button"))), 15_000)
        if (allow == null) {
            shot("failed")
            device.dumpWindowHierarchy(File(work, "window.xml"))
        }
        requireNotNull(allow) {
            "Android did not ask about notifications. In front: ${device.currentPackageName}; " +
                "Stay connected is ${graph.stayConnected}."
        }.click()
        waitFor("Stay connected is on", 10_000) { graph.stayConnected }
        val notifications = context.getSystemService(NotificationManager::class.java)
        waitFor("the notification shows the connection", 90_000) {
            notifications.activeNotifications.any { shown ->
                val extras = shown.notification.extras
                extras.getCharSequence(Notification.EXTRA_TITLE)?.toString() == "DDS stays connected" &&
                    extras.getCharSequence(Notification.EXTRA_TEXT)?.toString() ==
                    "Connected to 1 machine(s) of the domain."
            }
        }
        waitFor("the service runs in the foreground", 10_000) { serviceInForeground() }
        shot("22-settings-stay-connected")

        // The app is left: after 20 s only the service holds the node.
        device.pressHome()
        val news = computerAnswer("background", "ok")
        waitFor("news arrived while the app was away", 90_000) {
            runBlocking { graph.api.people() }.items.any { it.urn == news && it.vouched }
        }
        assertTrue(serviceInForeground())
    }

    @Test
    fun p10_leave() {
        // Turned on in the step before; the app brings the service back.
        assertTrue(graph.stayConnected)
        waitFor("the service runs again", 30_000) { serviceInForeground() }
        val peer = graph.join.peerId()
        open(TestTags.MENU_STATUS)
        waitForTag(TestTags.STATUS_LEAVE)
        tap(TestTags.STATUS_LEAVE)
        waitForTag(TestTags.LEAVE_CONFIRM)
        // Ticked while the node may still be starting. The tick stays when it has.
        tap(TestTags.LEAVE_CONFIRM)
        waitFor("the phone is connected", 60_000) { (graph.status.value?.admittedPeers ?: 0) > 0 }
        compose.onNode(hasTestTag(TestTags.LEAVE_CONFIRM)).assertIsOn()
        shot("23-leave")
        tap(TestTags.LEAVE_BUTTON)
        answer { textOrNull(TestTags.LEAVE_MESSAGE) == LeaveTexts.DONE }
        waitForTag(TestTags.LEAVE_COPY)
        shot("24-left")

        assertFalse(graph.controller.isJoined())
        assertEquals(emptyList<String>(), graph.nodeDir.walk().filter { it.isFile }.map { it.name }.toList())
        assertFalse(File(graph.appDir, "passphrase.bin").exists())
        assertFalse(File(graph.appDir, "pending.ddsjoin").exists())
        assertEquals(emptyList<String>(), graph.join.requestDir.list().orEmpty().toList())
        assertEquals(emptyList<String>(), graph.journal.flows())
        for (key in listOf("join.device_urn", "register.urn", "admin.credential", "policy.subject")) {
            assertEquals(key, null, graph.store.string(key))
        }
        assertFalse(graph.stayConnected)
        waitFor("the service has ended", 15_000) { !serviceInForeground() }
        waitFor("the notification is gone", 15_000) {
            context.getSystemService(NotificationManager::class.java).activeNotifications.isEmpty()
        }
        assertTrue(peer.isNotEmpty() && graph.model.status.revocationInstructions().contains(peer))
        computer("left", peer)

        tap(TestTags.BACK)
        tap(TestTags.MENU)
        tap(TestTags.MENU_STATUS)
        waitForText(TestTags.STATUS_TEXT, "not part of a DDS domain yet")
        shot("25-status-after-leave")
    }

    // ---- the screens ----

    private fun androidx.compose.ui.test.junit4.ComposeTestRule.onNodeWithTagName(tag: String) = onNode(hasTestTag(tag))

    private fun present(tag: String) = compose.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty()

    private fun textOrNull(tag: String): String? {
        val config = compose.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().firstOrNull()?.config ?: return null
        return config.getOrNull(SemanticsProperties.Text)?.joinToString("\n") { it.text }.orEmpty()
    }

    private fun text(tag: String) = requireNotNull(textOrNull(tag)) { "not on the screen: $tag" }

    private fun waitFor(what: String, timeout: Long = 30_000, condition: () -> Boolean) {
        val end = SystemClock.elapsedRealtime() + timeout
        while (true) {
            compose.waitForIdle()
            if (condition()) return
            if (SystemClock.elapsedRealtime() > end) {
                shot("failed")
                throw AssertionError("not within ${timeout / 1000} s: $what. ${screen()}")
            }
            Thread.sleep(200)
        }
    }

    /** What the person reads now, for the message of a failed step. */
    private fun screen(): String {
        val tags = listOf(
            TestTags.NOTICE, TestTags.DIALOG_TITLE, TestTags.KEY_NOTICE, TestTags.JOIN_MESSAGE,
            TestTags.REGISTER_MESSAGE, TestTags.APPROVE_BLOCKED, TestTags.APPROVE_MESSAGE, TestTags.MANAGE_MESSAGE,
            TestTags.POLICY_BANNER, TestTags.POLICY_CREATE_MESSAGE, TestTags.STATUS_MESSAGE, TestTags.LEAVE_MESSAGE,
            TestTags.BANNER,
        )
        return tags.mapNotNull { tag -> textOrNull(tag)?.let { "$tag: $it" } }.joinToString("; ", "On screen: ")
    }

    private fun waitForTag(tag: String, timeout: Long = 30_000) = waitFor("$tag is shown", timeout) { present(tag) }

    private fun waitForText(tag: String, part: String, timeout: Long = 30_000) =
        waitFor("$tag says '$part'", timeout) { textOrNull(tag)?.contains(part) == true }

    private fun waitForNode(what: String, matcher: SemanticsMatcher, timeout: Long = 60_000) =
        waitFor(what, timeout) { compose.onAllNodes(matcher).fetchSemanticsNodes().isNotEmpty() }

    /** A step that runs ignores a second tap, so none is sent meanwhile. */
    private fun waitForIdleApp() = waitFor("no step is running", 60_000) { graph.model.busy == null }

    private fun SemanticsNodeInteraction.scrolled(): SemanticsNodeInteraction {
        // Dialogs and menus have nothing to scroll.
        runCatching { performScrollTo() }
        return this
    }

    private fun scrollTo(tag: String) {
        compose.onNodeWithTagName(tag).scrolled()
    }

    private fun tap(matcher: SemanticsMatcher) {
        waitForIdleApp()
        compose.onNode(matcher).scrolled().performClick()
        compose.waitForIdle()
    }

    private fun tap(tag: String) {
        waitForTag(tag)
        tap(hasTestTag(tag))
    }

    /** Opens a screen from the menu. */
    private fun open(item: String) {
        tap(TestTags.MENU)
        tap(item)
    }

    /**
     * Agrees to the questions named in [titles], and to going on without a
     * screen lock, which the emulator may not have, until [done].
     */
    private fun answer(vararg titles: String, done: () -> Boolean) {
        val asked = mutableSetOf<String>()
        waitFor("the step goes on", 60_000) {
            if (done()) return@waitFor true
            val title = textOrNull(TestTags.DIALOG_TITLE)
            if (title != null) {
                check(title == "No screen lock" || title in titles) { "an unexpected question: $title" }
                if (title == "No screen lock") assertTrue(text(TestTags.DIALOG_YES).startsWith("Continue"))
                asked.add(title)
                compose.onNodeWithTagName(TestTags.DIALOG_YES).performClick()
            }
            false
        }
        assertTrue("not asked: ${titles.toList() - asked}", asked.containsAll(titles.toList()))
    }

    private fun useKey(which: String) {
        waitForTag(TestTags.KEY_EXTRA + which)
        compose.onNodeWithTagName(TestTags.KEY_EXTRA + which).scrolled().performClick()
        waitForTag(TestTags.KEY_PIN)
        compose.onNodeWithTagName(TestTags.KEY_PIN).performTextInput(VirtualKey.TEST_PIN)
        compose.onNodeWithTagName(TestTags.KEY_PIN_OK).performClick()
        waitFor("the key is done", 60_000) { !present(TestTags.KEY_DIALOG) }
    }

    private fun serviceInForeground(): Boolean {
        @Suppress("DEPRECATION")
        val services = context.getSystemService(ActivityManager::class.java).getRunningServices(100)
        return services.any { it.service.className == NodeService::class.java.name && it.foreground }
    }

    // ---- the computer ----

    /** Waits until the computer has done its part and returns what it said. */
    private fun computerAnswer(name: String, value: String): String {
        val go = File(work, "go-$name")
        File(work, "wait-$name").writeText(value)
        val end = SystemClock.elapsedRealtime() + 180_000
        while (!go.isFile || go.readText().isBlank()) {
            if (SystemClock.elapsedRealtime() > end) throw AssertionError("the computer did not answer at $name")
            Thread.sleep(200)
        }
        val answer = go.readText().trim()
        assertFalse("the computer reports a failure at $name", answer == "failed")
        return answer
    }

    private fun computer(name: String, value: String) {
        computerAnswer(name, value)
    }

    /**
     * Asks the script for a picture of the screen, when it was told to keep
     * some. The computer takes it: on an emulator without a window, `screencap`
     * gives a black picture.
     */
    private fun shot(name: String) {
        if (arguments.getString("shots") == null) return
        compose.waitForIdle()
        Thread.sleep(700)
        val request = File(work, "shot")
        request.writeText(name)
        val end = SystemClock.elapsedRealtime() + 20_000
        while (request.exists() && SystemClock.elapsedRealtime() < end) Thread.sleep(100)
    }
}
