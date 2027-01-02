package com.dds.android.ui

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import com.dds.android.core.ComputerOs
import com.dds.android.core.Health
import com.dds.android.core.Ids
import com.dds.android.core.JoinFlow
import com.dds.android.core.JoinStep
import com.dds.android.core.Times
import androidx.compose.material3.Text
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import java.io.File

/** "Join an existing DDS domain", in three steps. */
@Composable
fun JoinScreen(model: AppModel) {
    val join = model.join
    val context = LocalContext.current
    val free = model.busy == null
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) join.openFile(uri)
    }

    // A phone that has joined is told so, whatever step was shown before.
    if (join.joined && join.step != JoinStep.REGISTER && join.step != JoinStep.DONE) {
        Note(JoinFlow.blockedText(model.graph.nodeDir), Tone.WARN, TestTags.JOIN_MESSAGE)
        return
    }

    when (join.step) {
        JoinStep.REQUEST -> {
            Heading("Step 1 of 3 — Join request")
            Body(
                "This phone makes its own keys and a request file. Send the file to the computer that has " +
                    "the domain key.",
            )
            Field(join.deviceName, "Name of this phone", TestTags.JOIN_DEVICE_NAME) { join.deviceName = it }
            Primary("Create request file", TestTags.JOIN_CREATE, free) { join.createRequest() }
            join.requestFile?.let { file ->
                Note("Request file made: ${file.name}", Tone.GOOD)
                Secondary("Share request file", TestTags.JOIN_SHARE, free) { shareRequest(context, file) }
                AdmitInstructions(context, file.name, join.peerId)
                Primary("Next", TestTags.JOIN_NEXT, free) { join.requestSent() }
            }
        }

        JoinStep.OPEN_FILE -> {
            Heading("Step 2 of 3 — Open the join file")
            Body("On the computer, make the join file from the request file and send it to this phone.")
            join.requestFile?.let { AdmitInstructions(context, it.name, join.peerId) }
            // The type of .ddsjoin is unknown to Android, so every file can be chosen.
            Primary("Open join file (.ddsjoin)", TestTags.JOIN_OPEN, free) { picker.launch(arrayOf("*/*")) }
            join.requestFile?.let { file ->
                Secondary("Share request file again", TestTags.JOIN_SHARE, free) { shareRequest(context, file) }
            }
            Secondary("Back to step 1", TestTags.JOIN_BACK, free) { join.backToRequest() }
        }

        JoinStep.CONFIRM -> {
            Heading("Step 2 of 3 — Compare the code")
            join.info?.let { info ->
                Card {
                    Body("Domain: ${Ids.cleanName(info.domainName)}")
                    Selectable("Domain ID: ${Ids.cleanText(info.domainId)}")
                    if (info.peerAddresses.isNotEmpty()) {
                        Selectable("Addresses:\n" + info.peerAddresses.joinToString("\n") { Ids.cleanName(it) })
                    }
                    info.expiresAt?.let { Body("The certificate for this phone is valid until ${Times.day(it)}.") }
                }
                Body("The computer printed a code when it made the file. This is the code of the file here:")
                Text(
                    JoinFlow.groupedCode(info.fingerprint),
                    Modifier.testTag(TestTags.JOIN_CODE),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 18.sp,
                )
                Section("Does the computer show the same code?")
                // "No" is the emphasized answer: nothing is written until the codes were compared.
                Primary("No, cancel", TestTags.JOIN_CODE_NO, free) { join.rejectCode() }
                Secondary("Yes, it matches — join", TestTags.JOIN_CODE_YES, free) { join.confirmCode() }
            }
        }

        JoinStep.REGISTER -> {
            Heading("Step 3 of 3 — Register this device")
            join.progress.forEach { Body(it) }
            if (free) Primary("Try again", TestTags.JOIN_RETRY) { join.register() }
        }

        JoinStep.DONE -> {
            Heading("Joined the domain successfully", Modifier.testTag(TestTags.JOIN_DONE))
            Selectable("Device URN: ${Ids.cleanName(join.deviceUrn)}")
            val status by model.graph.status.collectAsState()
            Note(
                Health.joinConnectionText(status?.admittedPeers ?: -1),
                if ((status?.admittedPeers ?: 0) > 0) Tone.GOOD else Tone.INFO,
            )
            Body(
                "Next, set up passwordless sign-in: register a security key here, or in 'Users & Policy' " +
                    "together with a Windows account.",
            )
            Primary("Register a security key", TestTags.JOIN_REGISTER_KEY) { model.go(Screen.REGISTER) }
            Secondary("Done", TestTags.JOIN_HOME) { model.go(Screen.HOME) }
        }
    }
    Note(join.message, if (join.failed) Tone.BAD else Tone.WARN, TestTags.JOIN_MESSAGE)
}

@Composable
private fun AdmitInstructions(context: Context, fileName: String, peerId: String) {
    var computer by rememberSaveable { mutableStateOf(ComputerOs.WINDOWS) }
    val command = JoinFlow.admitCommand(computer, fileName)
    Card {
        Body("On the computer with the domain key, first update DDS to a version newer than 1.9.0.")
        Body(
            "Then put the request file in a folder, open a terminal there (on Windows, PowerShell as " +
                "administrator) and run:",
        )
        for (os in ComputerOs.entries) {
            RadioRow(os.label, computer == os, TestTags.JOIN_COMPUTER + os.name) { computer = os }
        }
        Selectable(command)
        Hint(
            "Replace COMPUTER_IP with that computer's IP address, and PEER_ID with the Peer ID that " +
                "'dds status' shows there ('sudo dds status' on Linux and macOS). Leave --peer-address out " +
                "only if advertise_addrs is set in [network] of that config file.",
        )
        Secondary("Copy command", TestTags.JOIN_COPY_COMMAND) { copyText(context, "DDS command", command) }
        Body("The command shows a 'peer_id' and asks before it signs. Type yes only if it is this phone's:")
        Selectable(Ids.cleanName(peerId), Modifier.testTag(TestTags.JOIN_PEER_ID))
        Hint(
            "If it is another one, the request file was changed on its way: answer no. After signing, " +
                "the command prints a code: keep it at hand, you compare it in the next step.",
        )
    }
}

/** The request file has public keys only; a copy in the cache is shared. */
private fun shareRequest(context: Context, file: File) {
    val copy = File(context.cacheDir, "share/${file.name}")
    copy.parentFile?.mkdirs()
    file.copyTo(copy, overwrite = true)
    val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", copy)
    val send = Intent(Intent.ACTION_SEND)
        .setType("application/octet-stream")
        .putExtra(Intent.EXTRA_STREAM, uri)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    send.clipData = ClipData.newRawUri(file.name, uri)
    context.startActivity(Intent.createChooser(send, "Share request file"))
}
