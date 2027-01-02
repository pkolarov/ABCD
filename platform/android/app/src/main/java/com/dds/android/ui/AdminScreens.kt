package com.dds.android.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import com.dds.android.core.AdminTexts
import com.dds.android.core.Ids
import com.dds.android.node.Person

private fun name(person: Person) = Ids.cleanName(person.name).ifEmpty { "(unnamed)" }

/** "Approve Enrollments" of the tray icon. */
@Composable
fun ApproveScreen(model: AppModel) {
    val admin = model.admin
    val free = model.busy == null

    if (!model.graph.controller.isJoined()) {
        Note(AppModel.NOT_JOINED, Tone.WARN, TestTags.APPROVE_BLOCKED)
        return
    }
    admin.approveBlocked?.let { blocked ->
        Note(blocked, Tone.WARN, TestTags.APPROVE_BLOCKED)
        if (blocked == AdminTexts.NO_ADMIN_KEY_HERE) {
            Secondary("Manage people & admins", TestTags.STATUS_MANAGE) { model.go(Screen.MANAGE) }
        }
    }

    val rows = admin.people.filter { !it.revoked }.sortedBy { it.vouched }
    Body("Select the person to approve:")
    if (rows.isEmpty() && admin.peopleLoaded) {
        Hint(
            "Nobody has registered a security key yet. When somebody registers their key, they appear here. " +
                "A key registered on another PC can take a minute to arrive.",
        )
    }
    for (person in rows) {
        PickRow(
            "${name(person)}  -  ${if (person.vouched) "Approved" else "Waiting for approval"}",
            Ids.cleanName(person.urn),
            person.urn == admin.selectedUrn,
            TestTags.APPROVE_PERSON,
        ) { admin.selectedUrn = person.urn }
    }
    if (admin.leftOut.isNotEmpty()) Hint(admin.leftOut)
    Primary("Approve", TestTags.APPROVE_BUTTON, free && admin.approveBlocked == null) {
        val selected = admin.selected?.takeIf { !it.revoked }
        if (selected == null) {
            admin.approveMessage = "Select a person in the list first."
        } else {
            admin.approve(selected)
        }
    }
    Secondary("Refresh", TestTags.APPROVE_REFRESH) { admin.refreshApprove() }
    Note(admin.approveMessage, Tone.INFO, TestTags.APPROVE_MESSAGE)
}

/** "Manage people & administrators" of the console. */
@Composable
fun ManageScreen(model: AppModel) {
    val admin = model.admin
    val free = model.busy == null

    Heading("Manage people & administrators")
    if (!model.graph.controller.isJoined()) {
        Note(AppModel.NOT_JOINED, Tone.WARN, TestTags.MANAGE_MESSAGE)
        return
    }
    Hint(
        "Approve or remove people's access, and add or remove administrators. Every change is signed with " +
            "an ADMIN security key and then confirmed to have replicated to another node before it's " +
            "reported as done.",
    )
    Notices(model)
    // The result of the last change, close to the top where it is seen.
    Note(admin.manageMessage, Tone.INFO, TestTags.MANAGE_MESSAGE)
    Secondary("Refresh", TestTags.MANAGE_REFRESH) { admin.refresh() }

    Section("People on this domain")
    CheckRow("Show removed (offboarded) people", admin.showRemoved, TestTags.MANAGE_SHOW_REMOVED) {
        admin.showRemoved = it
        admin.refresh()
    }
    for (person in admin.people) {
        PickRow(
            "[${AdminTexts.rowState(person)}] ${name(person)}",
            Ids.cleanName(person.urn),
            person.urn == admin.selectedUrn,
            TestTags.MANAGE_PERSON,
        ) { admin.selectedUrn = person.urn }
    }
    if (admin.leftOut.isNotEmpty()) Hint(admin.leftOut)

    Section("Selected person")
    val person = admin.selected
    if (person == null) {
        Hint("(pick a person above)")
    } else {
        Card {
            Body(name(person))
            Selectable(Ids.cleanName(person.urn))
            if (!person.vouched && !person.revoked) {
                Secondary("Approve…", TestTags.APPROVE_BUTTON, free) { admin.approve(person) }
                Note(admin.approveMessage, Tone.INFO, TestTags.APPROVE_MESSAGE)
            }
            Secondary("Remove access (offboard)…", TestTags.MANAGE_OFFBOARD, free && !person.revoked) {
                admin.offboard(person)
            }
            Secondary(
                "Make this person an admin…",
                TestTags.MANAGE_MAKE_ADMIN,
                free && AdminTexts.canMakeAdmin(person, admin.admins),
            ) { admin.makeAdmin(person) }
            Hint(
                "Only for an ID that was made for approving: with 'Make THIS PC able to approve' on a " +
                    "Windows PC, 'Make THIS phone able to approve' on a phone, or 'sudo dds-user' on a Mac " +
                    "or Linux computer.",
            )
        }
    }

    Section("Administrators (trusted roots)")
    for (root in admin.admins) {
        PickRow(
            "[${if (root.isBootstrap) "founding admin" else "admin"}] ${Ids.cleanName(root.name).ifEmpty { "(unnamed)" }}",
            Ids.cleanName(root.urn),
            root.urn == admin.selectedAdminUrn,
            TestTags.MANAGE_ADMIN_ROW,
        ) { admin.selectedAdminUrn = root.urn }
    }
    Note(admin.expiry.text, if (admin.expiry.soon) Tone.WARN else Tone.INFO)

    Section("Selected admin")
    val selectedAdmin = admin.selectedAdmin
    if (selectedAdmin == null) {
        Hint("(pick an admin above)")
    } else {
        if (selectedAdmin.isBootstrap) Hint(AdminModel.FOUNDING_ADMIN)
        Secondary("Remove admin rights…", TestTags.MANAGE_REMOVE_ADMIN, free && !selectedAdmin.isBootstrap) {
            admin.removeAdmin(selectedAdmin)
        }
    }

    Section("This phone")
    if (admin.hasAdminKey) {
        Body("The admin ID made on this phone. Compare it, character by character, before it is approved:")
        Selectable(Ids.cleanName(admin.adminUrn), Modifier.testTag(TestTags.MANAGE_ADMIN_ID))
        Secondary("Renew my admin rights…", TestTags.MANAGE_RENEW, free) { admin.renew() }
    }
    if (admin.mayRequestAdmin) {
        if (admin.hasAdminKey) Hint(AdminTexts.REPLACE_ADMIN_HINT)
        Field(admin.newAdminName, "Name of the new admin:", TestTags.MANAGE_NEW_ADMIN_NAME) {
            admin.newAdminName = it
        }
        Primary("Make THIS phone able to approve…", TestTags.MANAGE_REQUEST_ADMIN, free) {
            admin.requestAdmin()
        }
    }
}
