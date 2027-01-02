@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalComposeUiApi::class)

package com.dds.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.dds.android.core.Times
import com.dds.android.node.RunState
import kotlinx.coroutines.delay

/** Every window of the app (dialogs too) gives its test tags as resource IDs. */
fun Modifier.testable(): Modifier = this.semantics { testTagsAsResourceId = true }

private fun subtitle(screen: Screen) = when (screen) {
    Screen.HOME -> "Console"
    Screen.JOIN -> "Join an existing DDS domain"
    Screen.REGISTER -> "Set up passwordless sign-in"
    Screen.APPROVE -> "Approve enrollments"
    Screen.MANAGE -> "Manage people & admins"
    Screen.POLICY -> "Users & Policy"
    Screen.STATUS -> "Service status"
    Screen.LEAVE -> "Leave domain"
    Screen.SETTINGS -> "Settings"
    Screen.ABOUT -> "About DDS"
}

@Composable
fun DdsAppUi(model: AppModel) {
    DdsTheme {
        BackHandler(enabled = model.stack.size > 1) { model.back() }
        Scaffold(
            modifier = Modifier.fillMaxSize().testable(),
            topBar = { Header(model) },
        ) { padding ->
            // The keyboard's height includes the bar below it, which is padded already.
            Column(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) {
                ConnectionBanner(model)
                model.busy?.let {
                    LinearProgressIndicator(Modifier.fillMaxWidth().testTag(TestTags.BUSY))
                }
                // Each screen has its own place in its page.
                key(model.screen) {
                    Column(
                        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Screens(model)
                    }
                }
            }
        }
        KeyDialog(model)
        QuestionDialog(model)
    }
}

@Composable
private fun Screens(model: AppModel) {
    when (model.screen) {
        Screen.HOME -> HomeScreen(model)
        Screen.JOIN -> JoinScreen(model)
        Screen.REGISTER -> RegisterScreen(model)
        Screen.APPROVE -> ApproveScreen(model)
        Screen.MANAGE -> ManageScreen(model)
        Screen.POLICY -> PolicyScreen(model)
        Screen.STATUS -> StatusScreen(model)
        Screen.LEAVE -> LeaveScreen(model)
        Screen.SETTINGS -> SettingsScreen(model)
        Screen.ABOUT -> AboutScreen()
    }
}

@Composable
private fun Header(model: AppModel) {
    var menu by remember { mutableStateOf(false) }
    TopAppBar(
        title = {
            Column {
                Text("DDS", fontWeight = FontWeight.Bold, fontSize = 20.sp)
                Text(subtitle(model.screen), fontSize = 13.sp)
            }
        },
        colors = TopAppBarDefaults.topAppBarColors(
            containerColor = HeaderColor,
            titleContentColor = Color.White,
            navigationIconContentColor = Color.White,
            actionIconContentColor = Color.White,
        ),
        navigationIcon = {
            if (model.stack.size > 1) {
                TextButton(onClick = { model.back() }, modifier = Modifier.testTag(TestTags.BACK)) {
                    Text("Back", color = Color.White)
                }
            }
        },
        actions = {
            TextButton(onClick = { menu = true }, modifier = Modifier.testTag(TestTags.MENU)) {
                Text("Menu", color = Color.White)
            }
            DropdownMenu(menu, onDismissRequest = { menu = false }, modifier = Modifier.testable()) {
                val items = listOf(
                    Triple("Register a security key…", Screen.REGISTER, TestTags.MENU_REGISTER),
                    Triple("Approve enrollments…", Screen.APPROVE, TestTags.MENU_APPROVE),
                    Triple("Manage people & admins…", Screen.MANAGE, TestTags.MENU_MANAGE),
                    Triple("Users & Policy…", Screen.POLICY, TestTags.MENU_POLICY),
                    Triple("Status", Screen.STATUS, TestTags.MENU_STATUS),
                    Triple("Settings", Screen.SETTINGS, TestTags.MENU_SETTINGS),
                    Triple("About DDS…", Screen.ABOUT, TestTags.MENU_ABOUT),
                )
                for ((label, screen, tag) in items) {
                    DropdownMenuItem(
                        text = { Text(label) },
                        onClick = {
                            menu = false
                            model.go(screen)
                        },
                        modifier = Modifier.testTag(tag),
                    )
                }
            }
        },
    )
}

/** How old the information on screen is. */
@Composable
private fun ConnectionBanner(model: AppModel) {
    if (!model.graph.controller.isJoined()) return
    val state by model.graph.controller.state.collectAsState()
    val status by model.graph.status.collectAsState()
    val lastContact by model.graph.lastContact.collectAsState()
    val now by produceState(System.currentTimeMillis()) {
        while (true) {
            delay(15_000)
            value = System.currentTimeMillis()
        }
    }
    val connected = if (state is RunState.Running) status?.admittedPeers ?: 0 else 0
    val updated = if (lastContact > 0) {
        "What you see was last updated ${Times.ago(lastContact, maxOf(now, System.currentTimeMillis()))}."
    } else {
        "This phone has not reached another machine yet."
    }
    val (text, tone) = when {
        connected > 0 -> "Connected to $connected machine(s) of the domain." to Tone.GOOD
        state is RunState.Failed -> "DDS is not running: ${(state as RunState.Failed).reason} $updated" to Tone.BAD
        state is RunState.Starting -> "Starting DDS... $updated" to Tone.INFO
        else -> "Not connected. $updated" to Tone.WARN
    }
    Column(Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
        Note(text, tone, TestTags.BANNER)
    }
}

@Composable
private fun QuestionDialog(model: AppModel) {
    val question = model.question ?: return
    AlertDialog(
        modifier = Modifier.testable(),
        onDismissRequest = { model.answer(false) },
        title = { Text(question.title, Modifier.testTag(TestTags.DIALOG_TITLE)) },
        text = {
            Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState())) {
                Selectable(question.text, Modifier.testTag(TestTags.DIALOG_TEXT), mono = false)
            }
        },
        // The emphasized button is the one that changes nothing.
        confirmButton = {
            val no = question.no
            if (no != null) {
                Button(onClick = { model.answer(false) }, modifier = Modifier.testTag(TestTags.DIALOG_NO)) {
                    Text(no)
                }
            }
        },
        dismissButton = {
            TextButton(onClick = { model.answer(true) }, modifier = Modifier.testTag(TestTags.DIALOG_YES)) {
                Text(question.yes)
            }
        },
    )
}
