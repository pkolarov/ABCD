package com.dds.android.node

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull

/** Small readers for the JSON of the node. A missing or wrong field is the default. */
fun parseObject(text: String): JsonObject? =
    runCatching { Json.parseToJsonElement(text) as? JsonObject }.getOrNull()

fun JsonObject.string(name: String): String = stringOrNull(name) ?: ""

fun JsonObject.stringOrNull(name: String): String? =
    (this[name] as? JsonPrimitive)?.takeIf { it !is JsonNull }?.content

fun JsonObject.long(name: String, default: Long = 0): Long {
    val p = this[name] as? JsonPrimitive ?: return default
    return p.longOrNull ?: p.doubleOrNull?.toLong() ?: default
}

fun JsonObject.longOrNull(name: String): Long? {
    val p = this[name] as? JsonPrimitive ?: return null
    return p.longOrNull ?: p.doubleOrNull?.toLong()
}

fun JsonObject.int(name: String, default: Int = 0): Int = long(name, default.toLong()).toInt()

fun JsonObject.bool(name: String, default: Boolean = false): Boolean =
    (this[name] as? JsonPrimitive)?.booleanOrNull ?: default

fun JsonObject.obj(name: String): JsonObject? = this[name] as? JsonObject

fun JsonObject.array(name: String): List<JsonElement> = (this[name] as? JsonArray) ?: emptyList()

fun JsonObject.objects(name: String): List<JsonObject> = array(name).mapNotNull { it as? JsonObject }

fun JsonObject.strings(name: String): List<String> =
    array(name).mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p !is JsonNull }?.content }
