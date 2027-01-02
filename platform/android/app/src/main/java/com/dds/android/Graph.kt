package com.dds.android

import android.content.Context
import com.dds.android.bg.NodeService
import com.dds.android.bg.SyncWorker
import com.dds.android.core.Journal
import com.dds.android.core.JoinFlow
import com.dds.android.core.Store
import com.dds.android.key.KeyCeremony
import com.dds.android.key.KeyHub
import com.dds.android.node.DdsApi
import com.dds.android.node.NativeEngine
import com.dds.android.node.NodeController
import com.dds.android.node.NodeEngine
import com.dds.android.node.NodeStatus
import com.dds.android.security.AppLock
import com.dds.android.security.KeystoreWrapper
import com.dds.android.security.Passphrase
import com.dds.android.ui.AppModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.File

/** The objects of the process. Steps run in [scope], so a rotation does not stop them. */
class Graph(val context: Context) {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    /** Everything of the node and of the app stays out of backups. */
    val nodeDir = File(context.noBackupFilesDir, "node")
    val appDir = File(context.noBackupFilesDir, "app")

    val store = Store(File(appDir, "state.json"))
    val passphrase = Passphrase(File(appDir, "passphrase.bin"), KeystoreWrapper(), nodeDir)
    val engine: NodeEngine = NativeEngine()
    val controller = NodeController(engine, nodeDir, passphrase::get)
    val api = DdsApi(engine)
    val join = JoinFlow(engine, api, controller, store, appDir, passphrase::get)
    val journal = Journal(appDir)
    val keys = KeyHub(context, appDir)
    val ceremony = KeyCeremony(keys)
    val appLock = AppLock(context)

    private val mutableStatus = MutableStateFlow<NodeStatus?>(null)

    /** The last answer of /v1/status, null when there is none since the node stopped. */
    val status: StateFlow<NodeStatus?> = mutableStatus

    /** When another machine of the domain was last connected (0 = never). */
    private val mutableLastContact = MutableStateFlow(store.long(LAST_CONTACT))
    val lastContact: StateFlow<Long> = mutableLastContact

    val stayConnected: Boolean get() = store.bool(STAY_CONNECTED)

    val model: AppModel by lazy { AppModel(this) }

    suspend fun refreshStatus(): NodeStatus? {
        val status = try {
            api.status()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            null
        }
        mutableStatus.value = status
        if (status != null && status.admittedPeers > 0) {
            val now = System.currentTimeMillis()
            mutableLastContact.value = now
            // The file is not written on every look.
            if (now - store.long(LAST_CONTACT) > 30_000) store.put(LAST_CONTACT, now)
        }
        return status
    }

    fun setStayConnected(on: Boolean) {
        store.put(STAY_CONNECTED, on)
        applyBackgroundSettings()
    }

    /** Starts or stops the service and the periodic sync as the settings say. */
    fun applyBackgroundSettings() {
        val joined = controller.isJoined()
        if (joined && stayConnected) {
            SyncWorker.cancel(context)
            NodeService.start(context)
        } else {
            NodeService.stop(context)
            if (joined) SyncWorker.schedule(context) else SyncWorker.cancel(context)
        }
    }

    /** Forgets what belongs to the domain that was left. */
    fun forgetDomain() {
        mutableStatus.value = null
        mutableLastContact.value = 0
    }

    private companion object {
        const val STAY_CONNECTED = "settings.stay_connected"
        const val LAST_CONTACT = "node.last_contact"
    }
}
