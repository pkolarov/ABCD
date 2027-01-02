package com.dds.android.node

import kotlinx.serialization.json.JsonObject

/** Why something failed, as a sentence for the person. */
class NodeException(message: String) : Exception(message)

data class HttpReply(val status: Int, val body: String)

data class EngineState(val running: Boolean, val exitReason: String?)

data class JoinRequestResult(val peerId: String, val request: String, val fileName: String)

data class JoinFileInfo(
    val domainName: String,
    val domainId: String,
    val fingerprint: String,
    val peerAddresses: List<String>,
    val expiresAt: Long?,
)

/** The node behind the app. The calls block: use them off the main thread. Tests use a fake. */
interface NodeEngine {
    fun start(dataDir: String, passphrase: ByteArray): String
    fun stop()
    fun state(): EngineState
    fun request(method: String, path: String, body: String?): HttpReply
    fun createJoinRequest(dataDir: String, passphrase: ByteArray, deviceName: String): JoinRequestResult
    fun inspectJoinFile(dataDir: String, passphrase: ByteArray, joinFile: ByteArray): JoinFileInfo
    fun applyJoinFile(dataDir: String, passphrase: ByteArray, joinFile: ByteArray)
    fun logTail(dataDir: String, maxLines: Int): List<String>
}

/** Reads the replies of [NativeNode]. */
object NativeReplies {
    /** The reply, or a [NodeException] with its sentence. */
    fun parse(text: String): JsonObject {
        val o = parseObject(text) ?: throw NodeException("DDS gave an answer the app cannot read.")
        if (!o.bool("ok")) {
            throw NodeException(o.string("error").ifBlank { "DDS could not do that." })
        }
        return o
    }

    fun state(text: String): EngineState {
        val o = parse(text)
        return EngineState(o.bool("running"), o.stringOrNull("exit_reason"))
    }

    fun request(text: String): HttpReply {
        val o = parse(text)
        return HttpReply(o.int("status"), o.string("body"))
    }

    fun joinRequest(text: String): JoinRequestResult {
        val o = parse(text)
        val result = JoinRequestResult(o.string("peer_id"), o.string("request"), o.string("file_name"))
        if (result.peerId.isEmpty() || result.request.isEmpty()) {
            throw NodeException("DDS did not make a request file.")
        }
        return result
    }

    fun joinFile(text: String): JoinFileInfo {
        val o = parse(text)
        val info = JoinFileInfo(
            domainName = o.string("domain_name"),
            domainId = o.string("domain_id"),
            fingerprint = o.string("fingerprint").lowercase(),
            peerAddresses = o.strings("peer_addresses"),
            expiresAt = o.longOrNull("expires_at"),
        )
        // Without the whole code the person has nothing to compare.
        if (!info.fingerprint.matches(Regex("[0-9a-f]{64}"))) {
            throw NodeException("DDS gave no code for this file, so it was not used.")
        }
        return info
    }

    fun lines(text: String): List<String> = parse(text).strings("lines")
}

class NativeEngine : NodeEngine {
    private fun library() {
        if (!NativeNode.available) {
            throw NodeException("The DDS library is not part of this build of the app.")
        }
    }

    override fun start(dataDir: String, passphrase: ByteArray): String {
        library()
        return NativeReplies.parse(NativeNode.nativeStart(dataDir, passphrase)).string("peer_id")
    }

    override fun stop() {
        library()
        NativeReplies.parse(NativeNode.nativeStop())
    }

    override fun state(): EngineState {
        library()
        return NativeReplies.state(NativeNode.nativeState())
    }

    override fun request(method: String, path: String, body: String?): HttpReply {
        library()
        return NativeReplies.request(NativeNode.nativeRequest(method, path, body))
    }

    override fun createJoinRequest(dataDir: String, passphrase: ByteArray, deviceName: String): JoinRequestResult {
        library()
        return NativeReplies.joinRequest(NativeNode.nativeCreateJoinRequest(dataDir, passphrase, deviceName))
    }

    override fun inspectJoinFile(dataDir: String, passphrase: ByteArray, joinFile: ByteArray): JoinFileInfo {
        library()
        return NativeReplies.joinFile(NativeNode.nativeInspectJoinFile(dataDir, passphrase, joinFile))
    }

    override fun applyJoinFile(dataDir: String, passphrase: ByteArray, joinFile: ByteArray) {
        library()
        NativeReplies.parse(NativeNode.nativeApplyJoinFile(dataDir, passphrase, joinFile))
    }

    override fun logTail(dataDir: String, maxLines: Int): List<String> {
        library()
        return NativeReplies.lines(NativeNode.nativeLogTail(dataDir, maxLines))
    }
}
