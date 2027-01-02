package com.dds.android.key

/** The sentences about security keys, as the Windows tray says them (UserMessages.h). */
object KeyTexts {
    const val TOUCH = "Touch your security key now. It is blinking."
    const val HOLD_NFC = "Keep your security key against the back of the phone."
    const val WAIT =
        "Plug in your security key, or hold it against the back of the phone."
    const val NOT_TOUCHED =
        "Your security key was not touched in time. Try again and touch the key when it blinks."
    const val CANCELLED = "Cancelled. Nothing was changed. Try again when you are ready."
    const val FINGERPRINT = "Fingerprint not recognised. Try again."
    const val FINGERPRINT_TOUCH = "Touch the fingerprint sensor of your security key."
    const val LOCKED =
        "This key is locked after too many wrong tries. Use another key or ask your administrator."
    const val PIN_BLOCKED_FOR_NOW =
        "Too many wrong tries in a row. Unplug the key or take it away from the phone, then try again."
    const val REMOVED = "The key was removed too early. Plug it back in, or hold it to the phone again."
    const val NOT_REGISTERED = "This key is not registered for you. Use your registered key."
    const val COULD_NOT =
        "The security key could not be used. Unplug it, plug it back in and try again."
    const val NO_ROOM =
        "This key has no room for another sign-in. Remove an old one with the key maker's app, or use a different key."
    const val ALREADY_REGISTERED = "This key is already registered. Use a different key."
    const val PIN_OR_FINGERPRINT =
        "DDS needs the PIN or fingerprint of your security key for this. Try again and confirm with your PIN or fingerprint."
    const val NOT_A_KEY = "That is not a security key. Use a FIDO2 security key."
    const val NEEDS_FIDO2 =
        "This security key works with U2F only, which DDS cannot use. Use a FIDO2 security key."
    const val WRONG_PIN = "That PIN is not right."
    const val SHORT_PIN = "A PIN has at least 4 characters."

    /** [action] is "Registering", "Approving" or "Renewing". */
    fun pinRequired(action: String) =
        "$action needs your PIN or fingerprint, not only a touch. Set a PIN on your security key if it " +
            "has none, then try again."

    fun triesLeft(count: Int) = if (count == 1) "1 try left before the key locks." else "$count tries left."
}
