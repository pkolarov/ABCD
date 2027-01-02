package com.dds.android

import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.core.content.IntentCompat
import androidx.fragment.app.FragmentActivity
import com.dds.android.ui.DdsAppUi
import com.dds.android.ui.Screen
import java.lang.ref.WeakReference

class MainActivity : FragmentActivity() {
    private val graph get() = (application as DdsApp).graph

    override fun onCreate(savedInstanceState: Bundle?) {
        // The app is light whatever the system theme: white icons on the dark header,
        // dark ones on the light bottom of the page.
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        graph.model.activity = WeakReference(this)
        setContent { DdsAppUi(graph.model) }
        // A file is opened once: not again after the activity was made anew.
        if (savedInstanceState == null) open(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        open(intent)
    }

    /** A .ddsjoin file opened from, or shared by, another app. */
    private fun open(intent: Intent) {
        if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return
        val uri = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
            else -> null
        } ?: return
        // Only what another app hands over, never a path and never our own files.
        if (uri.scheme != "content" || uri.authority == "$packageName.files") return
        graph.model.join.openFile(uri)
        graph.model.go(Screen.JOIN)
    }

    override fun onStart() {
        super.onStart()
        graph.model.activity = WeakReference(this)
        graph.model.onForeground()
    }

    override fun onResume() {
        super.onResume()
        graph.model.activity = WeakReference(this)
        graph.keys.onFront(this)
    }

    override fun onPause() {
        graph.keys.onLeft(this)
        super.onPause()
    }

    override fun onStop() {
        if (!isChangingConfigurations) graph.model.onBackground()
        super.onStop()
    }

    override fun onDestroy() {
        if (graph.model.activity?.get() === this) graph.model.activity = null
        super.onDestroy()
    }
}
