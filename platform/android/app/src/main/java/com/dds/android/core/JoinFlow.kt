package com.dds.android.core

import com.dds.android.node.DdsApi
import com.dds.android.node.JoinFileInfo
import com.dds.android.node.NodeController
import com.dds.android.node.NodeEngine
import com.dds.android.node.NodeException
import com.dds.android.node.RunState
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File

enum class JoinStep { REQUEST, OPEN_FILE, CONFIRM, REGISTER, DONE }

/** What the computer with the domain key runs. */
enum class ComputerOs(val label: String) { WINDOWS("Windows"), LINUX("Linux"), MAC("macOS") }

/** What the phone says about itself when it registers. */
data class PhoneFacts(val hostname: String, val osVersion: String)

/**
 * Joining a domain (DESIGN.md section 3). Everything it needs to go on after a
 * restart is on disk, and each step can be run again.
 */
class JoinFlow(
    private val engine: NodeEngine,
    private val api: DdsApi,
    private val controller: NodeController,
    private val store: Store,
    private val appDir: File,
    private val passphrase: () -> ByteArray,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    private val pending = File(appDir, "pending.ddsjoin")
    val requestDir = File(appDir, "share")

    fun step(): JoinStep = when {
        controller.isJoined() -> if (store.string(DEVICE_URN) != null) JoinStep.DONE else JoinStep.REGISTER
        pending.isFile -> JoinStep.CONFIRM
        store.bool(ASKED) && requestFile() != null -> JoinStep.OPEN_FILE
        else -> JoinStep.REQUEST
    }

    fun requestFile(): File? =
        store.string(REQUEST_FILE)?.let { File(requestDir, it) }?.takeIf { it.isFile }

    fun deviceName(): String = store.string(DEVICE_NAME).orEmpty()

    fun deviceUrn(): String = store.string(DEVICE_URN).orEmpty()

    /** The peer ID of this phone, as the request named it. */
    fun peerId(): String = store.string(PEER_ID).orEmpty()

    /** Makes the keys of this phone (once) and the request file to share. */
    suspend fun createRequest(deviceName: String): File {
        if (controller.isJoined()) throw NodeException(blockedText(controller.dataDir))
        val name = deviceLabel(deviceName)
        val result = withSecret { secret ->
            controller.dataDir.mkdirs()
            engine.createJoinRequest(controller.dataDir.absolutePath, secret, name)
        }
        val fileName = safeFileName(result.fileName, name)
        return withContext(io) {
            requestDir.listFiles()?.filter { it.name.endsWith(".ddsreq") }?.forEach { it.delete() }
            val file = File(requestDir, fileName)
            file.writeAtomically(result.request.toByteArray())
            store.putAll(
                mapOf(REQUEST_FILE to fileName, DEVICE_NAME to name, ASKED to false, PEER_ID to result.peerId),
            )
            file
        }
    }

    /** "Next": the request was sent, now the join file is awaited. */
    fun requestSent() {
        if (requestFile() != null) store.put(ASKED, true)
    }

    fun backToRequest() = store.put(ASKED, false)

    /** Reads the file and keeps a copy until the person has compared the code. */
    suspend fun openJoinFile(bytes: ByteArray): JoinFileInfo {
        if (controller.isJoined()) throw NodeException(blockedText(controller.dataDir))
        if (bytes.isEmpty() || bytes.size > MAX_JOIN_FILE) {
            throw NodeException("This is not a DDS join file.")
        }
        val info = withSecret { engine.inspectJoinFile(controller.dataDir.absolutePath, it, bytes) }
        withContext(io) {
            pending.writeAtomically(bytes)
            store.put(ASKED, true)
        }
        return info
    }

    /** The file that waits to be confirmed, read again (after a restart). */
    suspend fun pendingInfo(): JoinFileInfo? {
        if (!pending.isFile) return null
        return try {
            val bytes = withContext(io) { pending.readBytes() }
            withSecret { engine.inspectJoinFile(controller.dataDir.absolutePath, it, bytes) }
        } catch (e: NodeException) {
            discard()
            throw e
        }
    }

    fun discard() {
        pending.delete()
    }

    /** The person said the codes match. [shownCode] is what was on the screen. */
    suspend fun apply(shownCode: String) {
        if (controller.isJoined()) {
            discard()
            return
        }
        if (!pending.isFile) throw NodeException("Open the join file again.")
        val bytes = withContext(io) { pending.readBytes() }
        withSecret { secret ->
            val info = engine.inspectJoinFile(controller.dataDir.absolutePath, secret, bytes)
            if (info.fingerprint != shownCode) {
                throw NodeException("The file is not the one whose code you compared. Open it again.")
            }
            engine.applyJoinFile(controller.dataDir.absolutePath, secret, bytes)
        }
        discard()
    }

    /** Starts the node and registers the phone as a device of the domain. Safe to repeat. */
    suspend fun registerDevice(facts: PhoneFacts, progress: (String) -> Unit): String {
        return controller.holding("join") {
            val running = controller.state.value
            if (running !is RunState.Running) {
                throw NodeException((running as? RunState.Failed)?.reason ?: "The node could not be started.")
            }
            progress("Node service started.")
            val deviceId = "android-" + running.peerId
            val known = api.devices().items.firstOrNull { it.deviceId == deviceId }
            val urn = known?.urn ?: run {
                val label = deviceLabel(deviceName().ifEmpty { facts.hostname })
                api.enrollDevice(
                    buildJsonObject {
                        put("label", label)
                        put("device_id", deviceId)
                        put("hostname", label)
                        put("os", "Android")
                        put("os_version", facts.osVersion)
                        put("tags", JsonArray(emptyList()))
                    },
                ).urn
            }
            progress("${deviceName().ifEmpty { "This phone" }} is registered with the domain.")
            store.put(DEVICE_URN, urn)
            progress("Configuration saved.")
            urn
        }
    }

    private suspend fun <T> withSecret(block: (ByteArray) -> T): T = withContext(io) {
        val secret = passphrase()
        try {
            block(secret)
        } finally {
            secret.fill(0)
        }
    }

    companion object {
        private const val REQUEST_FILE = "join.request_file"
        private const val DEVICE_NAME = "join.device_name"
        private const val DEVICE_URN = "join.device_urn"
        private const val ASKED = "join.request_sent"
        private const val PEER_ID = "join.peer_id"
        const val MAX_JOIN_FILE = 64 * 1024

        /** A name the node takes as a label: no spaces, no control characters. */
        fun deviceLabel(name: String): String {
            val label = Ids.cleanName(name).trim()
                .replace(Regex("\\s+"), "-")
                .replace(Regex("[^\\p{L}\\p{N}._-]"), "")
                .take(63)
                .trim('-', '.')
            return label.ifEmpty { "android-phone" }
        }

        /** The name of the request file comes from the library: only a plain name is used. */
        fun safeFileName(fromLibrary: String, deviceName: String): String =
            if (fromLibrary.matches(Regex("[\\p{L}\\p{N}_-][\\p{L}\\p{N}._-]{0,100}\\.ddsreq"))) {
                fromLibrary
            } else {
                "$deviceName.ddsreq"
            }

        fun blockedText(nodeDir: File): String {
            val name = DdsToml.domainName(nodeDir)?.let { "'${Ids.cleanName(it)}'" } ?: "already"
            return "This phone already belongs to domain $name. To join a different one, open Status > " +
                "Leave domain first."
        }

        /**
         * The command for the computer that has the domain key, with the config
         * file where its installer puts it. The address is needed unless that
         * file names one (advertise_addrs); no installer writes one.
         */
        fun admitCommand(computer: ComputerOs, requestFileName: String): String {
            val (run, folder, config) = when (computer) {
                ComputerOs.WINDOWS ->
                    Triple("dds-node", ".\\", "\"C:\\Program Files\\DDS\\config\\node.toml\"")
                ComputerOs.LINUX -> Triple("sudo dds-node", "./", "/var/lib/dds/dds.toml")
                ComputerOs.MAC -> Triple("sudo dds-node", "./", "\"/Library/Application Support/DDS/dds.toml\"")
            }
            val stem = requestFileName.removeSuffix(".ddsreq")
            return "$run admit-device $folder$requestFileName --config $config --out $folder$stem.ddsjoin " +
                "--peer-address /ip4/COMPUTER_IP/tcp/4001/p2p/PEER_ID"
        }

        /** The code of a join file in groups of four, as it is easier to compare. */
        fun groupedCode(code: String): String = code.chunked(4).chunked(4).joinToString("\n") { it.joinToString(" ") }
    }
}
