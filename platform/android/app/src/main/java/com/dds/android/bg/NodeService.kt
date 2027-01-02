package com.dds.android.bg

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.content.ContextCompat
import com.dds.android.DdsApp
import com.dds.android.node.RunState
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/** "Stay connected": keeps the node running while the app is not open. */
class NodeService : Service() {
    private var watch: Job? = null

    /** What the notification says. */
    private var said = "Starting..."

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val graph = (application as DdsApp).graph
        // Android wants the notification soon after the start, whatever comes next.
        // Every opening of the app starts the service again: what it said stays.
        val notification = Notifications.connected(this, said)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(Notifications.ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(Notifications.ID, notification)
        }
        if (intent?.action == TURN_OFF) graph.setStayConnected(false)
        if (!graph.stayConnected || !graph.controller.isJoined()) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (watch == null) {
            watch = graph.scope.launch {
                graph.controller.keep(HOLDER, everyMillis = 30_000) {
                    said = describe()
                    Notifications.update(this@NodeService, said)
                }
            }
        }
        return START_STICKY
    }

    private suspend fun describe(): String {
        val graph = (application as DdsApp).graph
        return when (val state = graph.controller.state.value) {
            is RunState.Running -> {
                val connected = graph.refreshStatus()?.admittedPeers
                when {
                    connected == null -> "Running."
                    connected > 0 -> "Connected to $connected machine(s) of the domain."
                    else -> "No other machine is connected right now."
                }
            }
            is RunState.Failed -> state.reason
            else -> "Starting..."
        }
    }

    override fun onDestroy() {
        watch?.cancel()
        watch = null
        val graph = (application as DdsApp).graph
        graph.scope.launch { graph.controller.release(HOLDER) }
        super.onDestroy()
    }

    companion object {
        const val TURN_OFF = "com.dds.android.TURN_OFF"
        private const val HOLDER = "service"

        fun start(context: Context) {
            // Android refuses this from the background in some states: the
            // periodic sync still runs then.
            runCatching { ContextCompat.startForegroundService(context, Intent(context, NodeService::class.java)) }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, NodeService::class.java))
        }
    }
}
