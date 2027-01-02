package com.dds.android.core

import com.dds.android.node.parseObject
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.File
import java.io.FileOutputStream

/** Writes a file as a whole: a crash leaves the old or the new content, never half of one. */
fun File.writeAtomically(bytes: ByteArray) {
    parentFile?.mkdirs()
    val temp = File(parentFile, "$name.tmp")
    FileOutputStream(temp).use {
        it.write(bytes)
        it.fd.sync()
    }
    if (!temp.renameTo(this)) {
        delete()
        check(temp.renameTo(this)) { "could not write $name" }
    }
}

/** A few values that have to survive a restart of the app, in one JSON file. */
class Store(private val file: File) {
    private var values: JsonObject = read()

    private fun read(): JsonObject =
        if (file.isFile) parseObject(file.readText()) ?: JsonObject(emptyMap()) else JsonObject(emptyMap())

    @Synchronized
    fun string(name: String): String? = (values[name] as? JsonPrimitive)?.content

    fun long(name: String): Long = string(name)?.toLongOrNull() ?: 0

    fun bool(name: String): Boolean = string(name) == "true"

    @Synchronized
    fun put(name: String, value: Any?) = putAll(mapOf(name to value))

    @Synchronized
    fun putAll(changes: Map<String, Any?>) {
        val next = LinkedHashMap<String, JsonElement>(values)
        for ((name, value) in changes) {
            if (value == null) next.remove(name) else next[name] = JsonPrimitive(value.toString())
        }
        values = JsonObject(next)
        file.writeAtomically(values.toString().toByteArray())
    }

    /** Forgets every value whose name starts with one of [prefixes]. */
    @Synchronized
    fun forget(vararg prefixes: String) {
        values = JsonObject(values.filterKeys { name -> prefixes.none { name.startsWith(it) } })
        file.writeAtomically(values.toString().toByteArray())
    }

    @Synchronized
    fun clear() {
        values = JsonObject(emptyMap())
        file.delete()
    }
}
