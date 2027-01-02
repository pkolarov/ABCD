package com.dds.android.core

/** "Leave domain", as the console says it. */
object LeaveTexts {
    const val TITLE = "Remove DDS / leave the domain on this phone"
    const val INTRO =
        "This wipes this phone's DDS domain identity (node key, domain files, admission cert) and stops " +
            "the node, so that the app is as before joining. Windows accounts already created are NOT " +
            "deleted. Use this before uninstalling, or to re-join a different domain."
    const val NO_DOMAIN_KEY =
        "The domain key is not on this phone, so it cannot be signed here. Run 'dds-node revoke-admission' " +
            "on the machine that has the key; the peer id to use is shown here after leaving. Until then " +
            "the others keep trusting this phone, at most until its admission cert expires."
    const val CONFIRM = "I understand this wipes DDS provisioning state on this phone."
    const val BUTTON = "Leave domain / wipe state"
    const val DONE =
        "This phone has left the domain, but it was not revoked. If the domain has other " +
            "machines, they keep trusting its peer id until its admission cert expires or an admin " +
            "revokes it."

    fun fileName(phone: String): String {
        val plain = phone.replace(Regex("[^A-Za-z0-9._-]"), "-").trim('-', '.').take(40)
        return "revocation-${plain.ifEmpty { "phone" }}.cbor"
    }

    fun command(phone: String, peerId: String): String {
        val id = if (peerId.matches(Regex("[1-9A-HJ-NP-Za-km-z]{20,80}"))) peerId else "<peer-id>"
        return "dds-node revoke-admission --domain-key domain_key.bin --domain domain.toml --peer-id $id " +
            "--out ${fileName(phone)}"
    }

    fun instructions(phone: String, peerId: String): String {
        val file = fileName(phone)
        return listOf(
            "On the machine that has the domain key:",
            command(phone, peerId),
            "",
            "Then, on a machine that is still in the domain, import the file it wrote:",
            "Windows (PowerShell as administrator):",
            "& \"C:\\Program Files\\DDS\\bin\\dds-node.exe\" import-revocation --data-dir " +
                "\"C:\\ProgramData\\DDS\\node-data\" --config \"C:\\Program Files\\DDS\\config\\node.toml\" --in \".\\$file\"",
            "Linux:",
            "sudo dds-node import-revocation --data-dir /var/lib/dds/node --config /var/lib/dds/dds.toml --in ./$file",
            "macOS:",
            "sudo dds-node import-revocation --data-dir \"/Library/Application Support/DDS/node-data\" " +
                "--config \"/Library/Application Support/DDS/dds.toml\" --in ./$file",
            "",
            "Restart DDS on that machine. It reads the list only when it starts.",
        ).joinToString("\n")
    }
}
