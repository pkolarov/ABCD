package com.dds.android.security

import android.app.KeyguardManager
import android.content.Context
import android.os.SystemClock
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

enum class Unlock { OK, REFUSED, NO_SCREEN_LOCK }

/**
 * Asks for the screen lock or a fingerprint before administrator steps. The
 * answer counts for a minute and ends when the app goes to the background.
 */
class AppLock(private val context: Context) {
    private var until = 0L

    /** True while the system asks: the app may go behind its own question. */
    var asking = false
        private set

    fun forget() {
        if (!asking) until = 0
    }

    val hasScreenLock: Boolean
        get() = context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    suspend fun unlock(activity: FragmentActivity?, reason: String): Unlock {
        if (!hasScreenLock) return Unlock.NO_SCREEN_LOCK
        if (SystemClock.elapsedRealtime() < until) return Unlock.OK
        if (activity == null) return Unlock.REFUSED
        asking = true
        try {
            val ok = suspendCancellableCoroutine { continuation ->
                val prompt = BiometricPrompt(
                    activity,
                    ContextCompat.getMainExecutor(activity),
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            if (continuation.isActive) continuation.resume(true)
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            if (continuation.isActive) continuation.resume(false)
                        }
                    },
                )
                prompt.authenticate(
                    BiometricPrompt.PromptInfo.Builder()
                        .setTitle("DDS administrator step")
                        .setSubtitle(reason)
                        .setAllowedAuthenticators(Authenticators.BIOMETRIC_WEAK or Authenticators.DEVICE_CREDENTIAL)
                        .build(),
                )
                continuation.invokeOnCancellation { ContextCompat.getMainExecutor(activity).execute { prompt.cancelAuthentication() } }
            }
            if (ok) until = SystemClock.elapsedRealtime() + VALID_MILLIS
            return if (ok) Unlock.OK else Unlock.REFUSED
        } finally {
            asking = false
        }
    }

    private companion object {
        const val VALID_MILLIS = 60_000L
    }
}
