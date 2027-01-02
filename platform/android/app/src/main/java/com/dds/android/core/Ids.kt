package com.dds.android.core

/** IDs and names come from other machines: they are checked before they are shown or signed. */
object Ids {
    private val unsafeId = Regex("[\\p{Cc}\"\\u061C\\u200E\\u200F\\u2028-\\u202E\\u2066-\\u2069]")
    private val unsafeText = Regex("[\\p{Cc}\\u061C\\u200E\\u200F\\u2028-\\u202E\\u2066-\\u2069]")

    const val UNSAFE_ID_TEXT = "This ID contains characters that no DDS ID has, so nothing was done with it."

    fun isSafe(id: String): Boolean = id.isNotEmpty() && !unsafeId.containsMatchIn(id)

    /** A name as it can be put into a sentence. */
    fun cleanName(name: String): String = unsafeId.replace(name, "")

    /** Free text of the node: control characters become spaces. */
    fun cleanText(text: String): String = unsafeText.replace(text, " ")

    fun leftOutText(count: Int): String = when {
        count <= 0 -> ""
        count == 1 -> "1 entry is not shown, because its ID contains characters that no DDS ID has."
        else -> "$count entries are not shown, because their ID contains characters that no DDS ID has."
    }
}
