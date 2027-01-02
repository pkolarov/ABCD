package com.dds.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import com.dds.android.core.Ids
import com.dds.android.core.Templates

/** A button that opens a list to choose from. */
@Composable
private fun Chooser(
    text: String,
    tag: String,
    items: List<Pair<String, String>>,
    itemTag: String,
    onPick: (String) -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    Box {
        Secondary(text, tag) { open = true }
        DropdownMenu(open, onDismissRequest = { open = false }, modifier = Modifier.testable()) {
            for ((value, label) in items) {
                DropdownMenuItem(
                    text = { Text(label) },
                    onClick = {
                        open = false
                        onPick(value)
                    },
                    modifier = Modifier.testTag(itemTag),
                )
            }
        }
    }
}

/** "Users & Policy" of the console. */
@Composable
fun PolicyScreen(model: AppModel) {
    val policy = model.policy
    val free = model.busy == null
    val context = LocalContext.current
    var advanced by rememberSaveable { mutableStateOf(false) }

    if (!model.graph.controller.isJoined()) {
        Note(AppModel.NOT_JOINED, Tone.WARN, TestTags.POLICY_BANNER)
        return
    }

    // May this phone publish?
    val publisher = policy.publisher
    when {
        publisher?.canPublish == true -> Note(
            "This node is authorized to publish policy. New accounts and policies replicate to peers " +
                "within ~60 seconds.",
            Tone.GOOD,
            TestTags.POLICY_BANNER,
        )
        publisher != null -> Note(
            "This phone is not yet authorized to publish policy to the domain. If the DDS admin key is on " +
                "THIS phone, tap 'Authorize this machine' and touch it (one-time). Otherwise, copy this " +
                "machine's ID and have an admin authorize it from their device.",
            Tone.WARN,
            TestTags.POLICY_BANNER,
        )
        else -> Note(
            policy.publisherProblem.ifEmpty { "Checking publish authorization..." },
            Tone.INFO,
            TestTags.POLICY_BANNER,
        )
    }
    if (publisher != null && !publisher.canPublish) {
        Primary("Authorize this machine", TestTags.POLICY_AUTHORIZE, free) { policy.authorize() }
        Secondary("Copy machine ID", TestTags.POLICY_COPY_ID) {
            copyText(context, "DDS machine ID", Ids.cleanName(publisher.nodeUrn))
        }
    }
    Secondary("Re-check", TestTags.POLICY_RECHECK) { policy.refreshPublisher() }
    Note(policy.authorizeMessage, Tone.INFO)

    Section("Create a Windows account for a person")
    Hint(
        "Onboard anyone onto DDS with their security key — from THIS phone. No password is ever typed and " +
            "no borrowed account is used: the computers you choose create the person's Windows account by " +
            "themselves, and the person signs in there with their key.",
    )
    Section("1.  Who is the account for?")
    Field(
        policy.username,
        "Windows username",
        TestTags.POLICY_USERNAME,
        "e.g. jsmith — the name they sign in with",
    ) { policy.username = it }
    Field(
        policy.fullName,
        "Full name",
        TestTags.POLICY_FULL_NAME,
        "e.g. Jane Smith — becomes the DDS user's name",
    ) { policy.fullName = it }

    Section("2.  Their security key")
    Note(
        "New person (no key registered yet): have them hold THEIR security key to this phone or plug it " +
            "in, then tap Register. They touch their own key — this creates their DDS identity named after " +
            "the Full name above. No borrowed account, no password.",
    )
    Primary("Register this person's key", TestTags.POLICY_REGISTER, free) { policy.registerPerson() }
    Note(policy.registerMessage, Tone.INFO, TestTags.POLICY_REGISTER_MESSAGE)
    Body("Already enrolled? Pick them:")
    Chooser(
        policy.subject?.let { Ids.cleanName(it.name) } ?: "Pick a person",
        TestTags.POLICY_PICK,
        policy.people.map {
            it.urn to Ids.cleanName(it.name) + if (it.vouched) "" else "  (not yet approved)"
        },
        TestTags.POLICY_PICK_ITEM,
    ) { urn -> policy.people.firstOrNull { it.urn == urn }?.let { policy.pick(it) } }
    Secondary("Refresh", TestTags.POLICY_REFRESH) { policy.refreshPeople() }
    Body("DDS identity (filled in by Register, or by picking from the list):")
    Selectable(Ids.cleanName(policy.subjectUrn).ifEmpty { "-" }, Modifier.testTag(TestTags.POLICY_SUBJECT))
    Field(
        policy.groups,
        "Windows groups (optional)",
        TestTags.POLICY_GROUPS,
        "Separated by commas. Leave 'Users' for a normal account; add 'Administrators' to make them a " +
            "local admin on the PC.",
    ) { policy.groups = it }

    Section("3.  Which computers can this account be created on?")
    RadioRow("All computers in the domain", policy.allComputers, TestTags.POLICY_ALL_COMPUTERS) {
        policy.allComputers = true
    }
    RadioRow("Only a specific computer:", !policy.allComputers, TestTags.POLICY_ONE_COMPUTER) {
        policy.allComputers = false
    }
    if (!policy.allComputers) {
        Chooser(
            policy.devices.firstOrNull { it.urn == policy.deviceUrn }?.label ?: "Pick a computer",
            TestTags.POLICY_DEVICE,
            policy.devices.map { it.urn to it.label },
            TestTags.POLICY_DEVICE,
        ) { policy.deviceUrn = it }
    }
    Hint(
        "'All computers' is the usual choice. Pick a specific computer if this account should exist only " +
            "there; publish again to add another computer. Note: accounts are created automatically only on " +
            "workgroup PCs. PCs joined to Active Directory or Entra ID are not supported yet.",
    )
    CheckRow("Password never expires (recommended)", policy.passwordNeverExpires, TestTags.POLICY_NEVER_EXPIRES) {
        policy.passwordNeverExpires = it
    }
    Hint(
        "Keep this on. DDS manages the password and wraps it with the security key, so it never needs to be " +
            "changed.",
    )

    Section("4.  Approve this person (admin)")
    Hint(
        "An administrator approves the new user by touching the ADMIN security key (not the person's key). " +
            "It unlocks once step 2 has registered someone (or you pick an enrolled person from the list).",
    )
    Primary(
        "Approve (touch admin key)",
        TestTags.POLICY_APPROVE,
        free && policy.subjectUrn.isNotEmpty() && !policy.subjectApproved,
    ) { policy.approve() }
    Note(policy.approveMessage, Tone.INFO, TestTags.POLICY_APPROVE_MESSAGE)

    Section("5.  Create the account")
    Primary(
        "Publish — create this account",
        TestTags.POLICY_CREATE,
        free && policy.subjectApproved && policy.username.isNotBlank(),
    ) { policy.createAccount() }
    Note(policy.createMessage, Tone.INFO, TestTags.POLICY_CREATE_MESSAGE)
    Hint(
        "Unlocks once step 4 approves this person. Publishes the account to the domain. The computers you " +
            "chose create it by themselves, normally within two minutes. After that the person can sign in " +
            "there with their security key.",
    )

    Secondary(
        (if (advanced) "Hide: " else "") + "Author any policy (registry, services, password, accounts)",
        TestTags.POLICY_ADVANCED,
    ) { advanced = !advanced }
    if (advanced) {
        Body("Platform:")
        for (platform in Templates.platforms) {
            RadioRow(platform, policy.platform == platform, TestTags.POLICY_PLATFORM + platform) {
                policy.platform = platform
            }
        }
        if (policy.platform != "windows") {
            Secondary("Authorize this machine for ${policy.platform}", TestTags.POLICY_AUTHORIZE, free) {
                policy.authorize(policy.platform)
            }
        }
        Body("Template:")
        Chooser(
            policy.template,
            TestTags.POLICY_TEMPLATE,
            Templates.all.map { it.first to it.first },
            TestTags.POLICY_TEMPLATE,
        ) { policy.template = it }
        Secondary("Insert template", TestTags.POLICY_INSERT) { policy.insertTemplate() }
        Field(policy.json, "Policy (JSON)", TestTags.POLICY_JSON, singleLine = false) { policy.json = it }
        Primary("Publish policy", TestTags.POLICY_PUBLISH, free) { policy.publishJson() }
    }

    if (policy.output.isNotEmpty()) {
        Section("Output")
        Selectable(policy.output.joinToString("\n"), Modifier.testTag(TestTags.POLICY_OUTPUT))
    }
}
