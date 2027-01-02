package com.dds.android.node

/** A node that answers from a script. */
class FakeEngine : NodeEngine {
    @Volatile var starts = 0
    var stops = 0
    @Volatile var running = false
    @Volatile var startFails: String? = null
    val requests = mutableListOf<Triple<String, String, String?>>()
    var answer: (String, String, String?) -> HttpReply = { _, _, _ -> HttpReply(200, "{}") }
    var code = "ab".repeat(32)
    var applied: ByteArray? = null
    var nodeDir: java.io.File? = null

    override fun start(dataDir: String, passphrase: ByteArray): String {
        startFails?.let { throw NodeException(it) }
        starts++
        running = true
        return "12D3KooWTestPeer"
    }

    override fun stop() {
        stops++
        running = false
    }

    override fun state() = EngineState(running, if (running) null else "it ended")

    override fun request(method: String, path: String, body: String?): HttpReply {
        requests.add(Triple(method, path, body))
        return answer(method, path, body)
    }

    override fun createJoinRequest(dataDir: String, passphrase: ByteArray, deviceName: String) =
        JoinRequestResult("12D3KooWTestPeer", "{\"dds_join_request\":1}", "$deviceName.ddsreq")

    override fun inspectJoinFile(dataDir: String, passphrase: ByteArray, joinFile: ByteArray): JoinFileInfo {
        if (String(joinFile).startsWith("bad")) throw NodeException("This join file is for another phone.")
        return JoinFileInfo("Home", "dds-dom:abc", code, listOf("/dns4/dds.example.com/tcp/443/wss"), null)
    }

    override fun applyJoinFile(dataDir: String, passphrase: ByteArray, joinFile: ByteArray) {
        applied = joinFile
        java.io.File(dataDir, "dds.toml").writeText("[domain]\nname = \"Home\"\n")
    }

    override fun logTail(dataDir: String, maxLines: Int) = listOf("a line")
}
