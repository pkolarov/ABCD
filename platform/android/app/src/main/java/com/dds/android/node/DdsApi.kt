package com.dds.android.node

import com.dds.android.core.Errors
import com.dds.android.core.Ids
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.net.URLEncoder

/** The node refused a request. [code] is its error code, the message is for the person. */
class DdsApiError(val code: String, val status: Int, message: String, val facts: JsonObject) : Exception(message)

/** The HTTP API of the node, called in memory. */
class DdsApi(private val engine: NodeEngine, private val io: CoroutineDispatcher = Dispatchers.IO) {

    suspend fun call(method: String, path: String, body: String? = null): JsonObject = withContext(io) {
        val reply = engine.request(method, path, body)
        if (reply.status in 200..299) {
            parseObject(reply.body) ?: JsonObject(emptyMap())
        } else {
            val facts = parseObject(reply.body) ?: JsonObject(emptyMap())
            throw DdsApiError(facts.string("error"), reply.status, Errors.friendly(reply.body), facts)
        }
    }

    private suspend fun get(path: String) = call("GET", path)

    private suspend fun post(path: String, body: JsonObject? = null) = call("POST", path, body?.toString())

    suspend fun status() = NodeStatus.from(get("/v1/status"))

    suspend fun nodeInfo() = NodeInfo.from(get("/v1/node/info"))

    suspend fun people(includeRevoked: Boolean = false): Listed<Person> {
        val path = if (includeRevoked) "/v1/enrolled-users?include_revoked=1" else "/v1/enrolled-users"
        return list(get(path), "users", Person::from) { it.urn }
    }

    suspend fun devices(): Listed<Device> = list(get("/v1/devices"), "devices", Device::from) { it.urn }

    /** The administrators, and the URN of the first one. */
    suspend fun adminRoots(): Pair<Listed<AdminRoot>, String> {
        val o = get("/v1/admin/roots")
        return list(o, "roots", AdminRoot::from) { it.urn } to o.string("bootstrap_admin_urn")
    }

    suspend fun enrollChallenge() = Challenge.from(get("/v1/enroll/challenge"))

    suspend fun adminChallenge() = Challenge.from(get("/v1/admin/challenge"))

    suspend fun enrollUser(body: JsonObject) = Enrolled.from(post("/v1/enroll/user", body))

    /** [anotherAdmin]: the domain has an administrator already. */
    suspend fun registerAdmin(body: JsonObject, anotherAdmin: Boolean) =
        Enrolled.from(post(if (anotherAdmin) "/v1/admin/request" else "/v1/admin/setup", body))

    suspend fun enrollDevice(body: JsonObject) = Enrolled.from(post("/v1/enroll/device", body))

    suspend fun vouch(body: JsonObject) = Vouched.from(post("/v1/admin/vouch", body))

    suspend fun revokeVouch(body: JsonObject) = Revocation.from(post("/v1/admin/revoke-vouch", body))

    suspend fun renew(body: JsonObject) = Renewal.from(post("/v1/admin/renew", body))

    suspend fun confirm(jtis: List<String>) = ReplicationAnswer.from(
        get("/v1/replication/confirm?jtis=" + jtis.take(32).joinToString(",") { encode(it) }),
    )

    suspend fun publisherStatus(platform: String) =
        PublisherStatus.from(get("/v1/policy/publisher-status?platform=" + encode(platform)))

    suspend fun publisherInit(platform: String) {
        post("/v1/policy/publisher-init?platform=" + encode(platform))
    }

    suspend fun publish(platform: String, document: JsonObject, autoVersion: Boolean) = Published.from(
        post(
            "/v1/policy/publish",
            buildJsonObject {
                put("platform", platform)
                put("document", document)
                put("auto_version", autoVersion)
            },
        ),
    )

    suspend fun currentPolicy(platform: String, policyId: String): JsonObject =
        get("/v1/policy/current?platform=" + encode(platform) + "&policy_id=" + encode(policyId))

    private fun encode(value: String) = URLEncoder.encode(value, "UTF-8")

    companion object {
        fun <T> list(
            reply: JsonObject,
            name: String,
            read: (JsonObject) -> T,
            id: (T) -> String,
        ): Listed<T> {
            if (reply[name] !is JsonArray) {
                throw NodeException("DDS gave an answer the app cannot read.")
            }
            val all = reply.objects(name).map(read)
            val items = all.filter { Ids.isSafe(id(it)) }
            return Listed(items, Ids.leftOutText(all.size - items.size))
        }
    }
}

/** For request bodies: writes a field only when it has a value. */
fun JsonObjectBuilder.putIfPresent(name: String, value: String?) {
    if (value != null) put(name, JsonPrimitive(value))
}
