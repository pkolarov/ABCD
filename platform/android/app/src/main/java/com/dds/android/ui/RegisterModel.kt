package com.dds.android.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.dds.android.core.Claim
import com.dds.android.core.Errors
import com.dds.android.core.Ids
import com.dds.android.core.Times
import com.dds.android.key.ClientData
import com.dds.android.key.KeyFailed
import com.dds.android.key.NewCredential
import com.dds.android.node.Enrolled
import com.dds.android.node.RunState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** "Register a security key, then wait for approval". */
class RegisterModel(private val app: AppModel) {
    private val store get() = app.graph.store

    var username by mutableStateOf(store.string(DRAFT_USER).orEmpty())
    var fullName by mutableStateOf(store.string(DRAFT_NAME).orEmpty())

    /** 1 who the key is for, 2 the touch, 3 waiting for approval, 4 approved. */
    var step by mutableIntStateOf(if (store.string(URN) == null) 1 else 3)
        private set
    var message by mutableStateOf("")
        private set
    var waitStatus by mutableStateOf("")
        private set

    val urn: String get() = store.string(URN).orEmpty()
    val registeredName: String get() = store.string(NAME).orEmpty()

    private var watch: Job? = null

    fun saveDraft() {
        store.putAll(mapOf(DRAFT_USER to username, DRAFT_NAME to fullName))
    }

    fun entered() {
        if (urn.isNotEmpty() && step != 4) {
            step = 3
            watchApproval()
        }
    }

    /** "Register another key": the one that waits stays registered. */
    fun another() {
        watch?.cancel()
        store.putAll(mapOf(URN to null, NAME to null, DRAFT_USER to null, DRAFT_NAME to null))
        username = ""
        fullName = ""
        message = ""
        waitStatus = ""
        step = 1
    }

    fun reset() {
        another()
    }

    /** Checks the two fields; returns the problem in the words of the console. */
    fun check(user: String, full: String): String? = when {
        !Claim.isValidUsername(user) ->
            "Enter a valid Windows username first (1-20 chars: letters, numbers, . - _; no spaces)."
        full.isBlank() -> "Enter the person's full name first (it becomes the DDS user's name)."
        !Ids.isSafe(full) -> "The full name contains characters that cannot be used."
        else -> null
    }

    fun register() {
        val user = username.trim()
        val full = fullName.trim()
        val problem = check(user, full)
        if (problem != null) {
            message = problem
            return
        }
        message = ""
        app.step("Registering a security key", { text ->
            step = 1
            message = "Your key was not registered. $text"
        }) {
            step = 2
            try {
                val enrolled = registerKey(user, full, "Step 2 of 3 — Touch your security key")
                store.putAll(mapOf(URN to enrolled.urn, NAME to full))
                step = 3
                waitStatus = ""
                watchApproval()
            } catch (e: KeyFailed) {
                step = 1
                message = if (e.cancelled) "Cancelled. Your key was not registered." else "Your key was not registered. ${e.message}"
            }
        }
    }

    /** One key, one touch: MakeCredential and POST /v1/enroll/user. */
    suspend fun registerKey(user: String, full: String, title: String): Enrolled {
        val challenge = app.graph.api.enrollChallenge()
        val rpId = app.rpId
        val clientData = ClientData.json(ClientData.CREATE, challenge.b64Url, rpId)
        val hash = ClientData.sha256(clientData)
        val made = app.withKey {
            app.graph.ceremony.register(
                NewCredential(
                    title = title,
                    rpId = rpId,
                    userId = user.toByteArray().copyOf(minOf(64, user.toByteArray().size)),
                    userName = user,
                    displayName = full,
                    clientDataHash = hash,
                    requireUserVerification = false,
                    hmacSecret = true,
                ),
            )
        }
        return app.graph.api.enrollUser(
            buildJsonObject {
                put("label", user)
                put("credential_id", ClientData.b64Url(made.credentialId))
                put("attestation_object_b64", ClientData.b64Url(made.attestationObject))
                put("client_data_hash_b64", ClientData.b64Url(hash))
                put("client_data_json_b64", ClientData.b64Url(clientData))
                put("challenge_id", challenge.id)
                put("rp_id", rpId)
                put("display_name", full)
                put("authenticator_type", "cross-platform")
            },
        )
    }

    /** Looks every 5 seconds whether an administrator approved, while the page is open. */
    private fun watchApproval() {
        if (watch?.isActive == true) return
        val waiting = urn
        watch = app.graph.scope.launch {
            while (isActive && urn == waiting && step == 3) {
                if (app.screen == Screen.REGISTER) {
                    look(waiting)
                }
                delay(5_000)
            }
        }
    }

    private suspend fun look(waiting: String) {
        val at = { Times.clock(System.currentTimeMillis()) }
        try {
            if (app.graph.controller.state.value !is RunState.Running) return
            val person = app.graph.api.people().items.firstOrNull { it.urn == waiting }
            if (person?.vouched == true) {
                step = 4
                waitStatus = "Approved. An administrator now creates the account under Users & Policy (pick " +
                    "the person, then Publish — create this account). After that, sign in with the key."
            } else {
                waitStatus = "Waiting for approval. Last checked ${at()}."
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            waitStatus = "Waiting for approval. Could not check at ${at()}; trying again. ${Errors.of(e)}"
        }
    }

    companion object {
        const val URN = "register.urn"
        private const val NAME = "register.name"
        private const val DRAFT_USER = "register.draft_user"
        private const val DRAFT_NAME = "register.draft_name"
    }
}
