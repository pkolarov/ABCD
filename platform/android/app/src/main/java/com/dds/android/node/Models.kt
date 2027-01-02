package com.dds.android.node

import kotlinx.serialization.json.JsonObject

/** The answers of the node's HTTP API that the app reads. */

data class NodeStatus(
    val peerId: String,
    val connectedPeers: Int,
    val admittedPeers: Int,
    val trustedRoots: Int,
    val dagOperations: Long,
    val trustGraphTokens: Long,
    val storeTokens: Long,
    val storeRevoked: Long,
    val admissionExpiresAt: Long?,
    val warnings: List<String>,
) {
    companion object {
        fun from(o: JsonObject) = NodeStatus(
            peerId = o.string("peer_id"),
            connectedPeers = o.int("connected_peers"),
            admittedPeers = o.int("admitted_peers", -1),
            trustedRoots = o.int("trusted_roots"),
            dagOperations = o.long("dag_operations"),
            trustGraphTokens = o.long("trust_graph_tokens"),
            storeTokens = o.long("store_tokens"),
            storeRevoked = o.long("store_revoked"),
            admissionExpiresAt = o.longOrNull("admission_expires_at"),
            warnings = o.strings("warnings"),
        )
    }
}

data class NodeInfo(val nodeUrn: String, val peerId: String, val adminSetupAvailable: Boolean) {
    companion object {
        fun from(o: JsonObject) =
            NodeInfo(o.string("node_urn"), o.string("peer_id"), o.bool("admin_setup_available"))
    }
}

data class Person(
    val urn: String,
    val name: String,
    val credentialId: String,
    val vouched: Boolean,
    val revoked: Boolean,
    val isAdmin: Boolean,
    val expiresAt: Long?,
) {
    companion object {
        fun from(o: JsonObject) = Person(
            urn = o.string("subject_urn"),
            name = o.string("display_name"),
            credentialId = o.string("credential_id"),
            vouched = o.bool("vouched"),
            revoked = o.bool("revoked"),
            isAdmin = o.bool("is_admin"),
            expiresAt = o.longOrNull("expires_at"),
        )
    }
}

data class Device(
    val urn: String,
    val deviceId: String,
    val hostname: String,
    val os: String,
    val enrolledAt: Long,
    val isSelf: Boolean,
) {
    companion object {
        fun from(o: JsonObject) = Device(
            urn = o.string("device_urn"),
            deviceId = o.string("device_id"),
            hostname = o.string("hostname"),
            os = o.string("os"),
            enrolledAt = o.long("enrolled_at"),
            isSelf = o.bool("is_self"),
        )
    }
}

data class AdminRoot(
    val urn: String,
    val isBootstrap: Boolean,
    val name: String,
    val hasActiveAdminVouch: Boolean,
    val expiresAt: Long?,
) {
    companion object {
        fun from(o: JsonObject) = AdminRoot(
            urn = o.string("urn"),
            isBootstrap = o.bool("is_bootstrap"),
            name = o.string("display_name"),
            hasActiveAdminVouch = o.bool("has_active_admin_vouch"),
            expiresAt = o.longOrNull("expires_at"),
        )
    }
}

data class Challenge(val id: String, val b64Url: String) {
    companion object {
        fun from(o: JsonObject): Challenge {
            val c = Challenge(o.string("challenge_id"), o.string("challenge_b64url"))
            // It goes into clientDataJSON as it is: nothing but base64url.
            if (c.id.isEmpty() || !c.b64Url.matches(Regex("[A-Za-z0-9_-]{16,}"))) {
                throw NodeException("DDS gave no usable challenge. Try again.")
            }
            return c
        }
    }
}

data class Enrolled(val urn: String, val jti: String, val published: Boolean, val peersReached: Long?) {
    companion object {
        fun from(o: JsonObject) =
            Enrolled(o.string("urn"), o.string("jti"), o.bool("published", true), o.longOrNull("peers_reached"))
    }
}

data class Vouched(val jti: String, val published: Boolean, val peersReached: Long?) {
    companion object {
        fun from(o: JsonObject) =
            Vouched(o.string("vouch_jti"), o.bool("published", true), o.longOrNull("peers_reached"))
    }
}

data class Revocation(
    val revokeJtis: List<String>,
    val count: Int,
    val foreignIssuers: List<Pair<String, String>>,
    val demoted: Boolean,
    val sameKeyStillApproved: List<Pair<String, String>>,
    val warnings: List<String>,
) {
    companion object {
        fun from(o: JsonObject) = Revocation(
            revokeJtis = o.objects("revoked").map { it.string("revoke_jti") }.filter { it.isNotEmpty() },
            count = o.array("revoked").size,
            foreignIssuers = o.objects("foreign").map { it.string("issuer") to it.string("purpose") },
            demoted = o.bool("demoted_from_trusted_roots"),
            sameKeyStillApproved = o.objects("same_key_still_approved")
                .map { it.string("subject_urn") to it.string("display_name") },
            warnings = o.strings("warnings"),
        )
    }
}

data class Renewal(
    val adminUrn: String,
    val expiresAt: Long,
    val canApproveUntil: Long,
    val approvalsToRepeat: List<Pair<String, String>>,
    val published: Boolean,
    val peersReached: Long?,
) {
    companion object {
        fun from(o: JsonObject) = Renewal(
            adminUrn = o.string("admin_urn"),
            expiresAt = o.long("registration_expires_at"),
            canApproveUntil = o.long("can_approve_until"),
            approvalsToRepeat = o.objects("approvals_to_repeat")
                .map { it.string("purpose") to it.string("approved_by") },
            published = o.bool("published", true),
            peersReached = o.longOrNull("peers_reached"),
        )
    }
}

data class ReplicationAnswer(val admittedConnected: Int, val confirmedJtis: List<String>) {
    companion object {
        fun from(o: JsonObject) =
            ReplicationAnswer(o.int("admitted_connected"), o.strings("confirmed_jtis"))
    }
}

data class PublisherStatus(val nodeUrn: String, val purpose: String, val canPublish: Boolean) {
    companion object {
        fun from(o: JsonObject) =
            PublisherStatus(o.string("node_urn"), o.string("purpose"), o.bool("can_publish"))
    }
}

data class Published(
    val policyId: String,
    val jti: String,
    val version: Long,
    val outcome: String,
    val matchingDevices: Long?,
    val warnings: List<String>,
) {
    companion object {
        fun from(o: JsonObject) = Published(
            policyId = o.string("policy_id"),
            jti = o.string("jti"),
            version = o.long("version"),
            outcome = o.string("outcome"),
            matchingDevices = o.longOrNull("matching_devices"),
            warnings = o.strings("warnings"),
        )
    }
}

/** A list of the node. Entries whose ID is not safe to show are left out. */
data class Listed<T>(val items: List<T>, val leftOut: String)
