package com.dds.android.core

import com.dds.android.node.parseObject
import com.dds.android.node.string

/** The sentences of the Windows console (ConvertTo-FriendlyDdsError), said for a phone. */
object Errors {
    const val FALLBACK =
        "DDS could not do that. Try again. If it keeps failing, look at the node log under Status."

    const val SECOND_ADMIN =
        "To get another administrator who can approve: on another phone or PC of this domain, open " +
            "'Manage people & admins', type their name and make it able to approve. It shows an ID. " +
            "Then, on your own device, pick that name and tap 'Make this person an admin'."

    private val byCode = mapOf(
        "not_authorized" to "This app may not manage DDS on this phone.",
        "permission_denied" to "This admin key is not allowed to do that. Only the founding admin, or an admin who was given that right, can.",
        "auth_failed" to "The security key was not accepted. Use the ADMIN key and try again within a minute.",
        "invalid_input" to "DDS did not recognise this person or request. Refresh the list and try again.",
        "invalid_request" to "DDS did not understand this request. Refresh the list and try again.",
        "subject_not_found" to "DDS does not know this person or computer. Refresh the list. If they were just registered on another device, wait a minute first.",
        "not_a_domain_admin" to "This security key does not belong to an administrator of this domain. Use the ADMIN key.",
        "approval_right_missing" to "This administrator has not been given the right to do that. Ask the founding admin.",
        "admin_key_not_on_this_machine" to "The security key is right, but its admin signing key is not on this phone. Do this on the device where the administrator was set up.",
        "nothing_to_revoke" to "There is nothing to remove: this administrator has no active approval for this person. If another admin approved them, that admin must remove it.",
        "pin_required" to "The security key must check a PIN or a fingerprint. Try again and enter the PIN or use an enrolled finger.",
        "admin_exists" to "An administrator who can approve is already set up on this phone. Set up the next " +
            "one on another phone or PC of this domain.",
        "no_admin_yet" to AdminTexts.NO_ADMIN_YET,
        "setup_not_opened" to "Registering an administrator is not open on this phone.",
        "setup_not_saved" to "The administrator could not be saved, so nothing was changed. Check that the phone is not full, then try again.",
        "unknown_purpose" to "DDS does not know this kind of approval. Update DDS on this phone and try again.",
        "invalid_label" to "This name cannot be used. Use letters, digits, dots, dashes or underscores.",
        "already_enrolled" to "This security key is already registered. Pick the person from the list instead of registering them again.",
        "not_approved" to "This person is registered but not approved yet. Approve them first.",
        "challenge_expired" to "That took too long, so the request expired. Try again and touch the key within a minute.",
        "no_account_policy" to "No account is assigned to this person on this computer. Create one under Users & Policy.",
        "account_policy_conflict" to "More than one account is assigned to this person on this computer. Keep one and remove the others under Users & Policy.",
        "publisher_not_authorized" to "This phone is not allowed to publish this policy yet. Tap " +
            "\"Authorize this machine\" first. For macOS or Linux policy the button is \"Authorize this " +
            "machine for …\", under \"Author any policy\".",
        "unknown_field" to "The policy contains a field DDS does not know. Check the spelling.",
        "empty_policy" to "The policy has no policy_id, or nothing in it for this platform.",
        "version_not_newer" to "A newer version of this policy is already published. Use a higher version number.",
        "publish_failed" to "The change could not be sent. Try again.",
        "publish_timeout" to "DDS did not answer in time. Check the list to see whether the change was made, then try again.",
        "network_part_down" to "The network part of DDS is not running. Close the app, open it again and try again.",
        "response_too_large" to "The answer was too large. Narrow the request and try again.",
        "rate_limited" to "Too many requests at once. Wait a few seconds and try again.",
        "busy" to "DDS is busy. Wait a few seconds and try again.",
        "internal_error" to "DDS ran into an internal problem. Try again; the node log has the details.",
    )

    /**
     * For these the node says which commands to run on a computer, which a phone
     * has not: the app's own sentence is shown instead.
     */
    private val saidByTheApp = setOf(
        "publisher_not_authorized",
        "admin_key_not_on_this_machine",
        "admin_exists",
        "no_admin_yet",
        "setup_not_opened",
    )

    /**
     * A sentence a person can act on. [raw] is a reply body of the node, a bare
     * error code, or free text (returned unchanged).
     */
    fun friendly(raw: String?, fallback: String = FALLBACK): String {
        val text = raw.orEmpty().trim()
        var code = ""
        var message = ""
        val o = parseObject(text)
        if (o != null) {
            code = o.string("error")
            message = o.string("message")
        } else if (text.matches(Regex("[a-z][a-z0-9]*(_[a-z0-9]+)*"))) {
            code = text
        } else if (!text.startsWith("{")) {
            message = text
        }
        return when {
            code in saidByTheApp -> byCode.getValue(code)
            message.isNotEmpty() -> Ids.cleanText(message)
            byCode.containsKey(code) -> byCode.getValue(code)
            code.isNotEmpty() -> "$fallback (${Ids.cleanText(code)})"
            else -> fallback
        }
    }

    /** The sentence for a thrown error. */
    fun of(error: Throwable, fallback: String = FALLBACK): String =
        error.message?.takeIf { it.isNotBlank() } ?: fallback
}
