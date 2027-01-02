package com.dds.android.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import com.dds.android.core.JoinStep
import kotlinx.coroutines.launch

/** "What would you like to do?": the welcome page of the console. */
@Composable
fun HomeScreen(model: AppModel) {
    val scope = rememberCoroutineScope()
    val joined = model.graph.controller.isJoined()
    val step = model.graph.join.step()

    Heading("What would you like to do?")
    Hint(hint(model, joined, step), Modifier.testTag(TestTags.HOME_HINT))
    Notices(model)
    if (model.register.step == 3) Note("Your registration is waiting for approval by an administrator.")

    Tile(
        "Start a new DDS domain",
        "Start a domain on a computer, not on a phone, and join it here afterwards.",
        TestTags.HOME_NEW,
    ) {
        scope.launch {
            model.ask(
                "Start a new DDS domain",
                "A phone cannot start a domain: the domain key would live on the phone, and a phone cannot " +
                    "be an always-reachable first machine. Start the domain with the DDS Console on a Windows " +
                    "PC (or the setup of Linux or macOS), then come back and join it.",
                "OK",
                null,
            )
        }
    }
    Tile(
        "Join an existing DDS domain",
        "Use this if your administrator runs a DDS domain. This phone makes a request file, and the " +
            "computer with the domain key answers it with a join file.",
        TestTags.HOME_JOIN,
    ) { model.go(Screen.JOIN) }
    Tile(
        "Set up passwordless sign-in",
        "Register a security key for a person. An administrator then approves them.",
        TestTags.HOME_REGISTER,
    ) { model.go(if (joined) Screen.REGISTER else Screen.JOIN) }
    Tile(
        "Create a user account / manage policy",
        "Admin: create a new Windows account for an enrolled DDS user (passwordless first-logon), or " +
            "publish registry / service / password policy to the domain.",
        TestTags.HOME_POLICY,
    ) { model.go(if (joined) Screen.POLICY else Screen.JOIN) }
    Tile(
        "View status",
        "Skip onboarding and jump to the service status view.",
        TestTags.HOME_STATUS,
    ) { model.go(Screen.STATUS) }
}

private fun hint(model: AppModel, joined: Boolean, step: JoinStep): String = when {
    joined && step != JoinStep.DONE ->
        "This phone has joined a domain, but its setup is not finished. Tap 'Join an existing DDS domain' " +
            "to finish it."
    joined && model.register.urn.isEmpty() && !model.admin.hasAdminKey ->
        "This phone is already part of a domain. We recommend setting up passwordless sign-in."
    joined -> "Everything looks set up. You can view the service status."
    step == JoinStep.OPEN_FILE || step == JoinStep.CONFIRM ->
        "A request file was made. Tap 'Join an existing DDS domain' to open the join file of the computer."
    else -> "No domain detected. Tap 'Join an existing DDS domain' to join one."
}

@Composable
fun Notices(model: AppModel) {
    if (model.notices.isEmpty()) return
    Note(model.notices.joinToString("\n"), Tone.WARN, TestTags.NOTICE)
    Secondary("OK", TestTags.NOTICE_OK) { model.notices = emptyList() }
}
