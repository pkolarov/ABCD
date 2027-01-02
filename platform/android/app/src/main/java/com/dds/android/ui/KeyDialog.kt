@file:OptIn(ExperimentalComposeUiApi::class)

package com.dds.android.ui

import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import com.dds.android.key.KeyPrompt
import com.dds.android.key.KeyTexts

/** What the security key needs: to be there, its PIN, or a touch. */
@Composable
fun KeyDialog(model: AppModel) {
    val prompt by model.graph.ceremony.prompt.collectAsState()
    when (val current = prompt) {
        null -> Unit
        is KeyPrompt.Wait -> WaitDialog(model, current)
        is KeyPrompt.Pin -> PinDialog(model, current)
        is KeyPrompt.Touch -> AlertDialog(
            modifier = Modifier.testable().testTag(TestTags.KEY_DIALOG),
            // Touching outside does not cancel a key that is blinking.
            onDismissRequest = {},
            title = { Text(current.title) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(current.text)
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
            },
            confirmButton = { CancelButton(model) },
        )
    }
}

@Composable
private fun CancelButton(model: AppModel) {
    TextButton(onClick = { model.cancelKey() }, modifier = Modifier.testTag(TestTags.KEY_CANCEL)) {
        Text("Cancel")
    }
}

@Composable
private fun WaitDialog(model: AppModel, prompt: KeyPrompt.Wait) {
    AlertDialog(
        modifier = Modifier.testable().testTag(TestTags.KEY_DIALOG),
        onDismissRequest = {},
        title = { Text(prompt.title) },
        text = {
            Column(
                Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(KeyTexts.WAIT)
                Hint("If Android asks, allow DDS to use the key.")
                prompt.notice?.let { Note(it, Tone.WARN, TestTags.KEY_NOTICE) }
                if (model.graph.keys.nfcIsOff) {
                    Note("NFC is off. Turn it on to hold a key to the phone.", Tone.WARN)
                    TextButton(onClick = { model.open(Settings.ACTION_NFC_SETTINGS) }) { Text("NFC settings") }
                }
                for (extra in prompt.extraKeys) {
                    Secondary(extra.label, TestTags.KEY_EXTRA + extra.id) {
                        model.graph.ceremony.chooseExtra(extra.id)
                    }
                }
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
        },
        confirmButton = { CancelButton(model) },
    )
}

@Composable
private fun PinDialog(model: AppModel, prompt: KeyPrompt.Pin) {
    // The PIN lives in this dialog only: it is not saved with the screen.
    val pin = remember(prompt) { TextFieldState() }
    var short by remember(prompt) { mutableStateOf(false) }
    val send = {
        if (pin.text.length < 4) {
            short = true
        } else {
            val typed = CharArray(pin.text.length) { pin.text[it] }
            pin.clearText()
            model.graph.ceremony.submitPin(typed)
        }
    }
    AlertDialog(
        modifier = Modifier.testable().testTag(TestTags.KEY_DIALOG),
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn, dismissOnClickOutside = false),
        onDismissRequest = { model.cancelKey() },
        title = { Text(prompt.title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Enter the PIN of your security key.")
                prompt.error?.let { Note(it, Tone.BAD, TestTags.KEY_NOTICE) }
                Text(KeyTexts.triesLeft(prompt.retries), Modifier.testTag(TestTags.KEY_RETRIES))
                OutlinedSecureTextField(
                    state = pin,
                    label = { Text("PIN") },
                    isError = short,
                    supportingText = if (short) ({ Text(KeyTexts.SHORT_PIN) }) else null,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Done,
                        autoCorrectEnabled = false,
                    ),
                    onKeyboardAction = { send() },
                    modifier = Modifier.fillMaxWidth().testTag(TestTags.KEY_PIN).notForAutofill(),
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { send() }, modifier = Modifier.testTag(TestTags.KEY_PIN_OK)) { Text("OK") }
        },
        dismissButton = { CancelButton(model) },
    )
}
