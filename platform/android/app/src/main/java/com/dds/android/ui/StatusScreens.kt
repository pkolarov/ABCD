package com.dds.android.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Switch
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.core.content.ContextCompat
import com.dds.android.BuildConfig
import com.dds.android.core.Health
import com.dds.android.core.Ids
import com.dds.android.core.LeaveTexts
import com.dds.android.node.RunState

/** "Service status" of the console and "Status" of the tray icon. */
@Composable
fun StatusScreen(model: AppModel) {
    val status = model.status
    val context = LocalContext.current
    val free = model.busy == null
    val joined = model.graph.controller.isJoined()
    val run by model.graph.controller.state.collectAsState()
    val answer by model.graph.status.collectAsState()

    val lines = mutableListOf(
        "DDS version ${BuildConfig.VERSION_NAME}",
        "",
        "DDS service: " + when (val state = run) {
            is RunState.Running -> "running"
            is RunState.Starting -> "starting"
            is RunState.Stopped -> "stopped"
            is RunState.Failed -> "problem: ${state.reason}"
        },
        "This phone: " + if (joined) "set up for DDS" else "not part of a DDS domain yet",
    )
    if (joined) {
        lines.add(
            "Your security key: " + when (status.keyRegistered) {
                true -> "registered on this phone"
                false -> "not registered on this phone"
                null -> "not known"
            },
        )
        status.registeredPeople?.let { if (model.admin.hasAdminKey) lines.add("Registered people: $it") }
    }
    Selectable(lines.joinToString("\n"), Modifier.testTag(TestTags.STATUS_TEXT), mono = false)
    Notices(model)

    val current = answer
    if (joined && current != null && run is RunState.Running) {
        Note(Health.summary(current, System.currentTimeMillis() / 1000), Tone.INFO)
        Note(Health.warnings(current).joinToString("\n"), Tone.WARN)
    }
    Note(status.message, Tone.WARN, TestTags.STATUS_MESSAGE)

    Secondary("Refresh", TestTags.STATUS_REFRESH) { status.refresh() }
    if (joined) {
        if (run is RunState.Running) {
            Secondary("Stop", TestTags.STATUS_STOP, free) { status.stop() }
        } else {
            Primary("Start", TestTags.STATUS_START, free) { status.start() }
        }
        Secondary("Check replication", TestTags.STATUS_REPLICATION) { status.checkReplication() }
        if (status.report.isNotEmpty()) {
            Selectable(status.report, Modifier.testTag(TestTags.STATUS_REPORT))
        }
        Secondary("Users & Policy…", TestTags.STATUS_POLICY) { model.go(Screen.POLICY) }
        Secondary("Manage people & admins…", TestTags.STATUS_MANAGE) { model.go(Screen.MANAGE) }
        Secondary("Approve enrollments…", TestTags.STATUS_APPROVE) { model.go(Screen.APPROVE) }
    } else {
        Primary("Join an existing DDS domain", TestTags.HOME_JOIN) { model.go(Screen.JOIN) }
    }
    Secondary("Leave domain…", TestTags.STATUS_LEAVE) { model.go(Screen.LEAVE) }

    if (status.log.isNotEmpty()) {
        Section("Node log")
        Secondary("Share log", TestTags.STATUS_SHARE_LOG) {
            shareText(context, "DDS node log", status.log.joinToString("\n"))
        }
        Selectable(
            status.log.joinToString("\n") { Ids.cleanText(it) },
            Modifier.testTag(TestTags.STATUS_LOG),
        )
    }
}

/** "Leave domain". */
@Composable
fun LeaveScreen(model: AppModel) {
    val status = model.status
    val context = LocalContext.current
    val free = model.busy == null
    val joined = model.graph.controller.isJoined()

    Heading(LeaveTexts.TITLE)
    if (joined || model.graph.join.requestFile() != null) {
        Body(LeaveTexts.INTRO)
        Note(LeaveTexts.NO_DOMAIN_KEY, Tone.WARN)
        CheckRow(LeaveTexts.CONFIRM, status.leaveConfirmed, TestTags.LEAVE_CONFIRM) {
            status.leaveConfirmed = it
        }
        Primary(LeaveTexts.BUTTON, TestTags.LEAVE_BUTTON, free) { status.leave() }
    } else if (status.leftPeerId.isEmpty()) {
        Hint("This phone is not part of a domain.")
    }
    Note(status.leaveMessage, Tone.WARN, TestTags.LEAVE_MESSAGE)
    if (!joined && status.leftPeerId.isNotEmpty()) {
        Section("To revoke this phone")
        val text = status.revocationInstructions()
        Selectable(text)
        Secondary("Copy", TestTags.LEAVE_COPY) { copyText(context, "DDS revocation", text) }
    }
}

@Composable
fun SettingsScreen(model: AppModel) {
    val context = LocalContext.current
    val joined = model.graph.controller.isJoined()
    var stay by remember { mutableStateOf(model.graph.stayConnected) }
    var message by remember { mutableStateOf("") }
    var rpId by remember { mutableStateOf(model.rpId) }
    var rpMessage by remember { mutableStateOf("") }

    val turnOn = {
        stay = true
        model.status.setStayConnected(true)
    }
    // Asked when "Stay connected" is turned on, for its notification.
    val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        turnOn()
        message = if (granted) {
            ""
        } else {
            "DDS stays connected, but Android will not show its notification. You can allow " +
                "notifications for DDS in the Android settings."
        }
    }

    Section("Stay connected")
    Row(
        Modifier
            .fillMaxWidth()
            .toggleable(stay, enabled = joined, role = Role.Switch) { on ->
                message = ""
                if (!on) {
                    stay = false
                    model.status.setStayConnected(false)
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                    PackageManager.PERMISSION_GRANTED
                ) {
                    notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    turnOn()
                }
            }
            .testTag(TestTags.SETTINGS_STAY_CONNECTED),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Body("Keep DDS connected while the app is closed")
        Switch(stay, onCheckedChange = null, enabled = joined)
    }
    Hint(
        if (!joined) {
            "Join a domain first."
        } else {
            "On: DDS runs with a notification. Off: the phone syncs about every 15 minutes, as Android allows."
        },
    )
    Note(message, Tone.WARN, TestTags.SETTINGS_MESSAGE)

    Section("Administrator steps")
    Body(
        if (model.graph.appLock.hasScreenLock) {
            "Approving, removing, publishing and leaving the domain ask for your screen lock or fingerprint."
        } else {
            "This phone has no screen lock. Set one: administrator steps ask for it."
        },
    )
    Secondary("Screen lock settings", TestTags.SETTINGS_LOCK) { model.openSecuritySettings() }

    Section("Security keys")
    Field(
        rpId,
        "Relying party ID",
        TestTags.SETTINGS_RP_ID,
        "Keys registered on Windows use dds.local. Change it only when your domain uses another one.",
    ) { rpId = it }
    Secondary("Save", TestTags.SETTINGS_RP_SAVE) {
        rpMessage = if (model.updateRpId(rpId)) "Saved." else "This is not a domain name."
        rpId = model.rpId
    }
    Note(rpMessage, Tone.INFO)
}

/** "About DDS". */
@Composable
fun AboutScreen() {
    Selectable(
        "DDS Android Platform\n\nInstalled version: ${BuildConfig.VERSION_NAME}",
        Modifier.testTag(TestTags.ABOUT_TEXT),
        mono = false,
    )
}
