package com.dds.android.core

import com.dds.android.node.Device
import com.dds.android.node.bool
import com.dds.android.node.long
import com.dds.android.node.obj
import com.dds.android.node.objects
import com.dds.android.node.string
import com.dds.android.node.stringOrNull
import com.dds.android.node.strings
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** The Windows account of a person: the policy the console publishes for it. */
object Claim {
    fun isValidUsername(name: String): Boolean =
        name.matches(Regex("[A-Za-z0-9._-]{1,20}")) && !name.endsWith(".")

    fun isValidGroupName(name: String): Boolean =
        name.isNotEmpty() && name.length <= 256 && !name.endsWith(".") && !name.endsWith(" ") &&
            name.none { it in "\"/\\[]:;|=,+*?<>@" || it.isISOControl() }

    /** "Users, Administrators" as a list; null when a name cannot be a group. */
    fun parseGroups(text: String): List<String>? {
        val groups = text.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        return if (groups.all { isValidGroupName(it) }) groups else null
    }

    fun policyId(username: String) = "windows/claim/$username"

    /** Version to publish next, from GET /v1/policy/current. 0 = not known. */
    fun nextVersion(current: JsonObject?): Long {
        if (current == null || current["found"] == null) return 0
        if (!current.bool("found")) return 1
        return current.long("version") + 1
    }

    /** What to ask when a policy has a version that is taken; null when it can go as it is. */
    fun staleVersionQuestion(document: JsonObject, current: JsonObject?): String? {
        val next = nextVersion(current)
        val given = document["version"]
        val mine = if (given == null) 0L else (given as? JsonPrimitive)?.content?.toLongOrNull()
        // Something that is no number is for the publish step to explain.
        if (mine == null || next <= 1 || mine >= next) return null
        return "Version ${next - 1} of '${Ids.cleanName(document.string("policy_id"))}' is already published, " +
            "so version $mine would be refused. Publish it as version $next?"
    }

    enum class Action { PUBLISH, CONFLICT, UNKNOWN }

    data class Plan(
        val action: Action,
        val version: Long,
        val allComputers: Boolean,
        val deviceUrns: List<String> = emptyList(),
        val tags: List<String> = emptyList(),
        val orgUnits: List<String> = emptyList(),
        /** The new settings differ and also apply to other computers. */
        val changes: Boolean = false,
        val currentGroups: List<String> = emptyList(),
        val ownerUrn: String = "",
        val ownerDevices: List<String> = emptyList(),
        val ownerEverywhere: Boolean = false,
        val message: String = "",
    ) {
        fun scope(): JsonObject = buildJsonObject {
            if (!allComputers) {
                put("identity_urns", strings(deviceUrns))
                if (tags.isNotEmpty()) put("device_tags", strings(tags))
                if (orgUnits.isNotEmpty()) put("org_units", strings(orgUnits))
            }
        }
    }

    /**
     * What to publish so that [subject] gets the account [username] on
     * [deviceUrn] (null = all computers). A policy has one live version. A new
     * version whose scope leaves out a PC takes the account away there, so the
     * PCs that already have it are kept.
     */
    fun resolve(
        username: String,
        subject: String,
        deviceUrn: String?,
        current: JsonObject?,
        currentError: String,
        groups: List<String>,
        fullName: String,
        passwordNeverExpires: Boolean,
    ): Plan {
        val version = nextVersion(current)
        val plan = Plan(
            action = Action.PUBLISH,
            version = version,
            allComputers = deviceUrn == null,
            deviceUrns = listOfNotNull(deviceUrn),
        )
        if (version < 1) {
            return plan.copy(
                action = Action.UNKNOWN,
                message = "Could not check whether '$username' is already in use, so nothing was published. " +
                    currentError.ifBlank { Errors.FALLBACK },
            )
        }

        val document = current!!.obj("document")
        val enforcement = current.stringOrNull("enforcement") ?: document?.stringOrNull("enforcement") ?: "Enforce"
        val claim = document?.obj("windows")?.objects("local_accounts")
            ?.firstOrNull { it.string("claim_subject_urn").isNotEmpty() }
        if (enforcement == "Disabled" || claim == null) return plan

        val scope = document.obj("scope")
        val devices = scope?.strings("identity_urns").orEmpty()
        val tags = scope?.strings("device_tags").orEmpty()
        val units = scope?.strings("org_units").orEmpty()
        val everywhere = devices.isEmpty() && tags.isEmpty() && units.isEmpty()

        val owner = claim.string("claim_subject_urn")
        if (owner != subject) {
            return plan.copy(
                action = Action.CONFLICT,
                ownerUrn = owner,
                ownerDevices = devices,
                ownerEverywhere = everywhere,
            )
        }

        val others = everywhere || tags.isNotEmpty() || units.isNotEmpty() || devices.any { it != deviceUrn }
        val currentGroups = claim.strings("groups")
        val was = currentGroups.map { it.lowercase() }.sorted()
        val now = groups.filter { it.isNotEmpty() }.map { it.lowercase() }.sorted()
        val changes = others && (
            was != now ||
                claim.string("full_name") != fullName ||
                claim.bool("password_never_expires") != passwordNeverExpires
            )
        val kept = plan.copy(changes = changes, currentGroups = currentGroups)

        return if (everywhere || deviceUrn == null) {
            kept.copy(allComputers = true, deviceUrns = emptyList())
        } else {
            // The three scope lists are alternatives: a PC matches when any one names it.
            kept.copy(deviceUrns = (devices + deviceUrn).distinct(), tags = tags, orgUnits = units)
        }
    }

    /** "PC1, PC2" or "all computers"; [names] maps a device URN to its host name. */
    fun reach(
        allComputers: Boolean,
        deviceUrns: List<String>,
        names: Map<String, String> = emptyMap(),
        tags: List<String> = emptyList(),
        orgUnits: List<String> = emptyList(),
    ): String {
        if (allComputers) return "all computers in the domain"
        val parts = deviceUrns.filter { it.isNotEmpty() }.map { Ids.cleanName(names[it] ?: it) }.toMutableList()
        if (tags.isNotEmpty()) parts.add("every PC tagged ${tags.joinToString(" or ") { Ids.cleanName(it) }}")
        if (orgUnits.isNotEmpty()) parts.add("every PC in ${orgUnits.joinToString(" or ") { Ids.cleanName(it) }}")
        return parts.joinToString(", ")
    }

    fun policy(
        username: String,
        subject: String,
        fullName: String,
        groups: List<String>,
        passwordNeverExpires: Boolean,
        scope: JsonObject,
        version: Long,
    ): JsonObject = buildJsonObject {
        put("policy_id", policyId(username))
        put("display_name", "New account: $username")
        put("version", version)
        put("scope", scope)
        put("settings", JsonArray(emptyList()))
        put("enforcement", "Enforce")
        put(
            "windows",
            buildJsonObject {
                put(
                    "local_accounts",
                    buildJsonArray {
                        add(
                            buildJsonObject {
                                put("username", username)
                                put("action", "Create")
                                put("claim_subject_urn", subject)
                                if (fullName.isNotEmpty()) put("full_name", fullName)
                                if (groups.isNotEmpty()) put("groups", strings(groups))
                                if (passwordNeverExpires) put("password_never_expires", true)
                            },
                        )
                    },
                )
            },
        )
    }

    data class DeviceChoice(val label: String, val name: String, val urn: String)

    /** Rows for the "which computer" list. Only Windows PCs: the account is a Windows account. */
    fun deviceChoices(devices: List<Device>): List<DeviceChoice> {
        val windows = devices
            .filter { Ids.isSafe(it.urn) && it.os.trimStart().startsWith("windows", ignoreCase = true) }
            .sortedWith(compareBy<Device> { it.hostname.lowercase() }.thenByDescending { it.enrolledAt })
        return windows.map { d ->
            val name = Ids.cleanName(d.hostname).ifEmpty { d.urn }
            var label = "$name (Windows)"
            if (d.isSelf) label += " - this PC"
            // A PC that was set up again keeps its name but is a new device.
            if (windows.count { it.hostname.equals(d.hostname, ignoreCase = true) } > 1) {
                label += " - set up ${Times.day(d.enrolledAt).ifEmpty { "unknown" }}, ID ends in ${d.urn.takeLast(6)}"
            }
            DeviceChoice(label, name, d.urn)
        }
    }

    private fun strings(values: List<String>) = JsonArray(values.map { JsonPrimitive(it) })
}
