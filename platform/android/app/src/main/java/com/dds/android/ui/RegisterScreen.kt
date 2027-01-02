package com.dds.android.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import com.dds.android.core.Ids

/** Register a security key for a person, then wait for an administrator. */
@Composable
fun RegisterScreen(model: AppModel) {
    val register = model.register
    val free = model.busy == null

    if (!model.graph.controller.isJoined()) {
        Note(AppModel.NOT_JOINED, Tone.WARN, TestTags.REGISTER_MESSAGE)
        return
    }
    when (register.step) {
        1 -> {
            Heading("Step 1 of 3 — Who is the key for?")
            Body(
                "The person holds their own security key to the phone or plugs it in. This creates their DDS " +
                    "identity. No password is needed.",
            )
            Field(
                register.username,
                "Windows username",
                TestTags.REGISTER_USERNAME,
                "e.g. jsmith — the name they sign in with",
            ) { register.username = it }
            Field(
                register.fullName,
                "Full name",
                TestTags.REGISTER_FULL_NAME,
                "e.g. Jane Smith — becomes the DDS user's name",
            ) { register.fullName = it }
            Primary("Register this person's key", TestTags.REGISTER_START, free) { register.register() }
        }

        2 -> {
            Heading("Step 2 of 3 — Touch your security key")
            Body("Follow the prompts of the security key.")
        }

        else -> {
            Heading(
                if (register.step == 4) "Approved" else "Step 3 of 3 — Waiting for admin approval",
            )
            Body("The security key of ${Ids.cleanName(register.registeredName)} is registered.")
            Selectable("Your URN: ${Ids.cleanName(register.urn)}", Modifier.testTag(TestTags.REGISTER_URN))
            if (register.step == 3) {
                Body(
                    "Your enrollment was posted. An administrator must now approve it: 'Approve " +
                        "enrollments' on the administrator's phone or PC. You can close this page.",
                )
                Hint(
                    "To sign in to Windows with the key, the person also needs an account: after the " +
                        "approval, an administrator creates it under Users & Policy.",
                )
            }
            Note(
                register.waitStatus,
                if (register.step == 4) Tone.GOOD else Tone.INFO,
                TestTags.REGISTER_STATUS,
            )
            Secondary("Register another key", TestTags.REGISTER_ANOTHER, free) { register.another() }
        }
    }
    Note(register.message, Tone.WARN, TestTags.REGISTER_MESSAGE)
}
