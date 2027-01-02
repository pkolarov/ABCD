package com.dds.android.core

import java.io.File

/** The two values the app reads from dds.toml. */
object DdsToml {
    /** The value of a `key = "value"` line of [section] ("" = before the first section). */
    fun value(text: String, section: String, key: String): String? {
        var current = ""
        val header = Regex("^\\s*\\[([^\\[\\]]+)]\\s*(#.*)?$")
        val line = Regex("^\\s*" + Regex.escape(key) + "\\s*=\\s*(\"((?:[^\"\\\\]|\\\\.)*)\"|'([^']*)')")
        for (l in text.lineSequence()) {
            val h = header.find(l)
            if (h != null) {
                current = h.groupValues[1].trim()
                continue
            }
            if (current != section) continue
            val m = line.find(l) ?: continue
            return if (m.groupValues[1].startsWith("'")) {
                m.groupValues[3]
            } else {
                m.groupValues[2].replace("\\\"", "\"").replace("\\\\", "\\")
            }
        }
        return null
    }

    fun domainName(nodeDir: File): String? =
        read(nodeDir)?.let { value(it, "domain", "name") }

    /** Where the node keeps its data: data_dir of dds.toml, else the folder of the file. */
    fun dataDirectory(nodeDir: File): File {
        val configured = read(nodeDir)?.let { value(it, "", "data_dir") }
        if (configured.isNullOrBlank()) return nodeDir
        val dir = File(configured)
        return if (dir.isAbsolute) dir else File(nodeDir, configured)
    }

    private fun read(nodeDir: File): String? {
        val file = File(nodeDir, "dds.toml")
        return if (file.isFile) file.readText() else null
    }
}
