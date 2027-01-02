package com.dds.android.core

import com.dds.android.node.AdminRoot
import com.dds.android.node.Person
import com.dds.android.node.Renewal
import com.dds.android.node.Revocation

/** The sentences of "Manage people & admins", as in the console. */
object AdminTexts {
    const val NO_ADMIN_KEY_HERE =
        "This phone does not have an admin key set up. Approve people on the PC or phone where the " +
            "administrator was created, or open 'Manage people & admins' and make this phone able to approve."

    const val NO_ADMIN_YET =
        "This phone trusts no administrator: the domain had none when the phone joined. If there is still " +
            "none, create the first one on the computer that started the domain ('Admin Setup...' in the " +
            "menu of the DDS tray icon on Windows, 'sudo dds-enroll-admin' on macOS and Linux). Then leave " +
            "the domain here (Status > Leave domain) and join again with a new join file."

    /** An administrator's name as it is listed (AdminDisplayName of the console). */
    fun adminDisplayName(label: String): String {
        val title = "DDS Administrator"
        val name = label.filter { Ids.isSafe(it.toString()) }.trimStart(' ').take(64).trimEnd(' ')
        return if (name.isEmpty() || name == "admin") title else "$name ($title)"
    }

    fun isAdminAlready(person: Person, admins: List<AdminRoot>) = admins.any { it.urn == person.urn }

    /**
     * Also for somebody who still waits for approval: that is how an admin that
     * was made on another computer appears in the list. Not for the first one.
     */
    fun canMakeAdmin(person: Person, admins: List<AdminRoot>) =
        !person.revoked && admins.none { it.urn == person.urn && it.isBootstrap }

    /** The name is free text and the end of an ID can be forged: only the whole ID counts. */
    fun makeAdminQuestion(name: String, urn: String) =
        "Give '${Ids.cleanName(name)}' admin rights? An admin can approve and remove everybody.\n\n" +
            "The ID you are about to sign:\n$urn\n\n" +
            "Compare it, from the first to the last character, with the full ID on the new admin's own " +
            "device. The name and the end of the ID are not enough: both can be forged. Is it the same ID?\n\n" +
            "This works for an ID that was made for approving: with 'Make THIS PC able to approve' on a " +
            "Windows PC, with 'Make THIS phone able to approve' on a phone, or with 'sudo dds-user', 'Make " +
            "THIS machine able to approve things', on a Mac or Linux computer. They can then approve people " +
            "on that device.\n\n" +
            "Somebody who only registered a key to sign in is then listed as an administrator, but cannot " +
            "approve anybody: no device holds an admin signing key for them."

    fun adminAgainQuestion(name: String) =
        "'${Ids.cleanName(name)}' is an administrator already. The right ends a year after it was given. " +
            "Give it for another year?"

    /**
     * The admin ID of this phone is listed as an administrator whose right has
     * not ended. Otherwise another one may be registered here: the node refuses
     * that while one that works is kept on the phone.
     */
    fun canStillApprove(urn: String, admins: List<AdminRoot>, nowSeconds: Long) =
        admins.any { it.urn == urn && (it.expiresAt ?: 0) > nowSeconds }

    const val REPLACE_ADMIN_HINT =
        "The admin ID above cannot approve now: it is not approved yet, or the right ended or was removed. " +
            "If it has the wrong name or key, or the key is lost, register again here. The new ID replaces " +
            "it on this phone."

    fun adminRequestQuestion(name: String, replaces: Boolean) =
        "Register ${Ids.cleanName(name)} as another administrator who approves on THIS phone? Their " +
            "security key is used now.\n\n" +
            (if (replaces) "This replaces the admin ID that was made on this phone before.\n\n" else "") +
            "This gives no rights yet. An administrator of the domain has to approve the ID on their own " +
            "device."

    fun adminRequested(name: String): String {
        val who = Ids.cleanName(name)
        return "Registered. $who cannot approve yet. On the device of an administrator: open 'Manage " +
            "people & admins', pick '${adminDisplayName(who)}', tap 'Make this person an admin' and compare " +
            "the ID with the one shown here."
    }

    const val RENEW_QUESTION =
        "Renew the registration of the administrator of THIS phone for another year? Their security key " +
            "is used now, with its PIN.\n\nDo it before the old registration ends: afterwards it cannot be renewed."

    fun offboardQuestion(name: String) =
        "Remove all access for '${Ids.cleanName(name)}'? Their security-key sign-in stops on new logons " +
            "across the domain. Windows accounts already created are not deleted. Already-issued sessions " +
            "remain valid until they expire (up to 24h)."

    fun removeAdminQuestion(name: String) =
        "Remove admin rights from '${Ids.cleanName(name)}'? They keep their own sign-in but can no longer " +
            "approve/offboard others or publish policy. This revokes the dds:admin grant YOU issued; if " +
            "another admin also granted it, that admin must revoke theirs too."

    const val MADE_ADMIN =
        "Admin rights granted. They can approve people on the computer where their admin ID was made. " +
            "An ID that was registered only for signing in cannot approve anybody."

    fun revoked(result: Revocation): String {
        var text = "Revoked ${result.count} grant(s)."
        if (result.demoted) text += " Admin rights removed."
        if (result.foreignIssuers.isNotEmpty()) {
            text += " NOTE: ${result.foreignIssuers.size} grant(s) were issued by a DIFFERENT admin and must " +
                "be revoked by THAT admin to fully complete removal."
        }
        if (result.sameKeyStillApproved.isNotEmpty()) {
            val names = result.sameKeyStillApproved.joinToString(", ") { Ids.cleanName(it.second).ifEmpty { it.first } }
            text += " The same security key is still approved as: $names. Remove that access too."
        }
        for (warning in result.warnings) text += " Warning: ${Ids.cleanText(warning)}"
        return text
    }

    data class Expiry(val text: String, val soon: Boolean)

    /** Until when people can still be approved, and what to do before that. */
    fun expiry(roots: List<AdminRoot>, nowSeconds: Long): Expiry {
        var soon = false
        val admins = roots.map { root ->
            val name = Ids.cleanName(root.name).ifEmpty { "(unnamed)" }
            val end = root.expiresAt ?: 0
            val until = if (end > 0) {
                if (end <= nowSeconds + 60 * 86400) soon = true
                "until ${Times.day(end)}"
            } else {
                soon = true
                "no valid registration on this phone"
            }
            "$name ($until)"
        }
        if (admins.isEmpty()) return Expiry("", false)
        val who = if (admins.size == 1) {
            "Only one administrator can approve and remove people: ${admins[0]}."
        } else {
            "Administrators: ${admins.joinToString(", ")}. Somebody who only registered a key to sign in and " +
                "was then made an administrator cannot approve anybody."
        }
        return Expiry(
            "$who Before that date, the administrator of a device taps 'Renew my admin rights' on it. " +
                "Somebody who was made an administrator by another one keeps the right for one year at most, " +
                "and only while that one has it: the other one then taps 'Make this person an admin' again. " +
                "When nobody is left who can approve, nobody can be approved, removed or made an " +
                "administrator any more, so get another administrator too.\n" + Errors.SECOND_ADMIN,
            soon,
        )
    }

    fun renewed(result: Renewal): String {
        var text = "Renewed. Your registration is valid until ${Times.day(result.expiresAt)}."
        if (result.canApproveUntil > 0 && result.canApproveUntil < result.expiresAt) {
            text += " But you can approve only until ${Times.day(result.canApproveUntil)}, when the approval " +
                "that made you an administrator ends. Before then another administrator has to pick your name " +
                "and tap 'Make this person an admin' again."
        }
        if (result.approvalsToRepeat.isNotEmpty()) {
            val list = result.approvalsToRepeat.joinToString(", ") {
                "${Ids.cleanText(it.first)} from ${Ids.cleanName(it.second)}"
            }
            text += " Your old registration had approvals that the new one does not: $list. Ask for them again."
        }
        text += shared(result.published, result.peersReached)
        return text
    }

    /** What to add when a change could not be sent on. */
    fun shared(published: Boolean, peersReached: Long?): String = when {
        !published -> " It is saved on this phone, but could not be shared with other machines."
        peersReached == 0L ->
            " It is saved on this phone. No other machine is connected right now; they get it when they reconnect."
        else -> ""
    }

    fun rowState(person: Person) = when {
        person.revoked -> "REMOVED"
        person.vouched -> "active"
        else -> "pending approval"
    }
}
