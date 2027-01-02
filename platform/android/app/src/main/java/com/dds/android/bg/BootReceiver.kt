package com.dds.android.bg

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.dds.android.DdsApp

/** Brings "Stay connected" back after a restart or an update of the app. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val graph = (context.applicationContext as DdsApp).graph
        graph.applyBackgroundSettings()
    }
}
