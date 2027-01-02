package com.dds.android.bg

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.dds.android.MainActivity
import com.dds.android.R

object Notifications {
    const val ID = 1
    private const val CHANNEL = "stay_connected"

    fun connected(context: Context, text: String): Notification {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager?.createNotificationChannel(
            NotificationChannel(CHANNEL, "Stay connected", NotificationManager.IMPORTANCE_LOW),
        )
        val open = PendingIntent.getActivity(
            context,
            0,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            context,
            1,
            Intent(context, NodeService::class.java).setAction(NodeService.TURN_OFF),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_dds)
            .setContentTitle("DDS stays connected")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(0, "Turn off", stop)
            .build()
    }

    fun update(context: Context, text: String) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        // Without the permission Android drops it, which is what the person chose.
        runCatching { manager.notify(ID, connected(context, text)) }
    }
}
