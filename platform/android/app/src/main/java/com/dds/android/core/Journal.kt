package com.dds.android.core

import com.dds.android.node.parseObject
import com.dds.android.node.string
import com.dds.android.node.strings
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File

/**
 * What was being changed, written before the security key is touched. After a
 * crash or a restart the app can say what happened, and check again that a
 * published change reached another node. It holds no key material and no PIN.
 */
data class JournalEntry(
    val status: String,
    val flow: String,
    val subjectUrn: String = "",
    val label: String = "",
    val jtis: List<String> = emptyList(),
    val summary: String = "",
    val updatedAt: Long = 0,
) {
    companion object {
        const val STARTED = "started"
        const val PUBLISHED = "published"
        const val FAILED = "failed"
    }
}

class Journal(private val directory: File, private val now: () -> Long = System::currentTimeMillis) {
    private fun file(flow: String) = File(directory, "$flow.journal.json")

    fun write(entry: JournalEntry) {
        val json = buildJsonObject {
            put("status", entry.status)
            put("flow", entry.flow)
            put("subject_urn", entry.subjectUrn)
            put("label", entry.label)
            put("jtis", JsonArray(entry.jtis.map { JsonPrimitive(it) }))
            put("summary", entry.summary)
            put("updated_at", now() / 1000)
        }
        file(entry.flow).writeAtomically(json.toString().toByteArray())
    }

    fun read(flow: String): JournalEntry? {
        val f = file(flow)
        if (!f.isFile) return null
        val o = parseObject(f.readText()) ?: return null
        return JournalEntry(
            status = o.string("status"),
            flow = flow,
            subjectUrn = o.string("subject_urn"),
            label = o.string("label"),
            jtis = o.strings("jtis"),
            summary = o.string("summary"),
        )
    }

    fun clear(flow: String) {
        file(flow).delete()
    }

    fun flows(): List<String> = directory.listFiles().orEmpty()
        .map { it.name }.filter { it.endsWith(".journal.json") }
        .map { it.removeSuffix(".journal.json") }.sorted()

    /**
     * What is left from an earlier run. [confirm] checks a published change
     * again. Returns what to tell the person.
     */
    suspend fun resume(confirm: suspend (List<String>) -> String): List<String> {
        val messages = mutableListOf<String>()
        for (flow in flows()) {
            val entry = read(flow)
            if (entry == null) {
                clear(flow)
                continue
            }
            when {
                entry.status == JournalEntry.PUBLISHED && entry.jtis.isNotEmpty() -> {
                    messages.add("A previous '${name(flow)}' completed but was not confirmed; checking again.")
                    messages.add("Recovered '${name(flow)}': ${confirm(entry.jtis)}")
                }
                entry.status == JournalEntry.STARTED && flow == RENEW ->
                    messages.add(
                        "A renewal of administrator rights was interrupted. Tap 'Renew my admin rights' " +
                            "again (it is safe to repeat).",
                    )
                entry.status == JournalEntry.STARTED ->
                    messages.add(
                        "A previous '${name(flow)}' for '${Ids.cleanName(entry.label)}' was interrupted before it " +
                            "finished. Check the status below and run it again if needed (it is safe to repeat).",
                    )
            }
            clear(flow)
        }
        return messages
    }

    private fun name(flow: String) = when (flow) {
        OFFBOARD -> "remove access"
        MAKE_ADMIN -> "make admin"
        REMOVE_ADMIN -> "remove admin rights"
        REQUEST_ADMIN -> "make this phone able to approve"
        RENEW -> "renew admin rights"
        APPROVE -> "approve"
        AUTHORIZE -> "authorize this phone"
        CREATE_ACCOUNT -> "create account"
        PUBLISH -> "publish policy"
        LEAVE -> "leave domain"
        else -> flow
    }

    companion object {
        const val OFFBOARD = "offboard"
        const val MAKE_ADMIN = "make-admin"
        const val REMOVE_ADMIN = "remove-admin"
        const val REQUEST_ADMIN = "request-admin"
        const val RENEW = "renew-admin"
        const val APPROVE = "approve"
        const val AUTHORIZE = "authorize"
        const val CREATE_ACCOUNT = "create-account"
        const val PUBLISH = "publish"
        const val LEAVE = "decommission"
    }
}
