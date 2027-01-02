package com.dds.android.bg

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.dds.android.DdsApp
import com.dds.android.node.RunState
import kotlinx.coroutines.delay
import java.util.concurrent.TimeUnit

/**
 * About every 15 minutes while "Stay connected" is off: start the node, wait
 * until it met the domain and had time to sync, and stop it. When the node runs
 * already, this only waits: there is never a second one.
 */
class SyncWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        val graph = (applicationContext as DdsApp).graph
        if (!graph.controller.isJoined() || graph.stayConnected) return Result.success()
        graph.controller.holding("sync") {
            if (graph.controller.state.value !is RunState.Running) return@holding
            var tries = 0
            while (tries++ < 30 && (graph.refreshStatus()?.admittedPeers ?: 0) <= 0) delay(2_000)
            if ((graph.refreshStatus()?.admittedPeers ?: 0) > 0) {
                // The sync starts when a machine is admitted.
                delay(20_000)
                graph.refreshStatus()
            }
        }
        return Result.success()
    }

    companion object {
        private const val NAME = "dds-sync"

        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<SyncWorker>(15, TimeUnit.MINUTES)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            WorkManager.getInstance(context)
                .enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.KEEP, request)
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(NAME)
        }
    }
}
