package com.dds.android.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.dds.android.core.AdminTexts
import com.dds.android.core.DdsToml
import com.dds.android.core.Ids
import com.dds.android.core.Journal
import com.dds.android.core.JournalEntry
import com.dds.android.key.AssertionRequest
import com.dds.android.key.ClientData
import com.dds.android.key.NewCredential
import com.dds.android.node.AdminRoot
import com.dds.android.node.Person
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File
import java.security.SecureRandom

/** "Approve enrollments" and "Manage people & administrators". */
class AdminModel(private val app: AppModel) {
    private val store get() = app.graph.store
    private val api get() = app.graph.api

    var people by mutableStateOf(listOf<Person>())
        private set
    var peopleLoaded by mutableStateOf(false)
        private set
    var leftOut by mutableStateOf("")
        private set
    var admins by mutableStateOf(listOf<AdminRoot>())
        private set
    private var adminsLoaded by mutableStateOf(false)
    var bootstrapUrn by mutableStateOf("")
        private set
    var expiry by mutableStateOf(AdminTexts.Expiry("", false))
        private set

    var selectedUrn by mutableStateOf("")
    var selectedAdminUrn by mutableStateOf("")
    var showRemoved by mutableStateOf(false)
    var newAdminName by mutableStateOf("")

    var approveMessage by mutableStateOf("")
    var approveBlocked by mutableStateOf<String?>(null)
        private set
    var manageMessage by mutableStateOf("")

    val selected: Person? get() = people.firstOrNull { it.urn == selectedUrn }
    val selectedAdmin: AdminRoot? get() = admins.firstOrNull { it.urn == selectedAdminUrn }

    /** The admin ID that was made on this phone, to compare it on the other device. */
    var adminUrn by mutableStateOf(store.string(URN).orEmpty())
        private set
    val hasAdminKey: Boolean get() = store.string(CREDENTIAL) != null

    /** There is no admin ID on this phone, or the one here cannot approve. */
    val mayRequestAdmin: Boolean
        get() = !hasAdminKey ||
            (adminsLoaded && !AdminTexts.canStillApprove(adminUrn, admins, System.currentTimeMillis() / 1000))

    fun enteredApprove() {
        approveMessage = ""
        app.load({ approveMessage = it }) {
            reloadPeople(includeRevoked = false)
            approveBlocked = blockedReason()
        }
    }

    fun enteredManage() {
        app.load({ manageMessage = it }) { reload() }
    }

    fun refresh() {
        app.load({ manageMessage = it }) { reload() }
    }

    fun refreshApprove() {
        app.load({ approveMessage = it }) {
            reloadPeople(includeRevoked = false)
            approveBlocked = blockedReason()
        }
    }

    suspend fun reload() {
        reloadPeople(showRemoved)
        val (listed, bootstrap) = api.adminRoots()
        admins = listed.items
        adminsLoaded = true
        bootstrapUrn = bootstrap
        expiry = AdminTexts.expiry(listed.items, System.currentTimeMillis() / 1000)
    }

    suspend fun reloadPeople(includeRevoked: Boolean) {
        val listed = api.people(includeRevoked)
        people = listed.items
        leftOut = listed.leftOut
        peopleLoaded = true
        recoverAdmin(listed.items)
    }

    /** Why nobody can be approved on this phone, or null. */
    private suspend fun blockedReason(): String? {
        val trustedRoots = api.status().trustedRoots
        return when {
            trustedRoots == 0 -> AdminTexts.NO_ADMIN_YET
            !hasAdminKey -> AdminTexts.NO_ADMIN_KEY_HERE
            else -> null
        }
    }

    /**
     * The app ended between the node's answer and saving the admin key: take it
     * up again, also when it was to replace an older one.
     */
    private fun recoverAdmin(listed: List<Person>) {
        val pending = store.string(PENDING) ?: return
        val bytes = runCatching { ClientData.fromB64(pending) }.getOrNull() ?: return
        val match = listed.firstOrNull {
            runCatching { ClientData.fromB64(it.credentialId).contentEquals(bytes) }.getOrDefault(false)
        } ?: return
        store.putAll(mapOf(CREDENTIAL to pending, URN to match.urn, PENDING to null))
        adminUrn = match.urn
    }

    /** One touch of the ADMIN key: the fields every signed request has. */
    suspend fun signed(title: String, action: String): JsonObject {
        val saved = store.string(CREDENTIAL) ?: throw Stopped(AdminTexts.NO_ADMIN_KEY_HERE)
        val challenge = api.adminChallenge()
        val rpId = app.rpId
        val clientData = ClientData.json(ClientData.GET, challenge.b64Url, rpId)
        val hash = ClientData.sha256(clientData)
        val assertion = app.withKey {
            app.graph.ceremony.assert(AssertionRequest(title, action, rpId, ClientData.fromB64(saved), hash))
        }
        return buildJsonObject {
            put("credential_id", ClientData.b64Url(assertion.credentialId))
            put("challenge_id", challenge.id)
            put("authenticator_data", ClientData.b64Url(assertion.authenticatorData))
            put("client_data_hash", ClientData.b64Url(hash))
            put("client_data_json_b64", ClientData.b64Url(clientData))
            put("signature", ClientData.b64Url(assertion.signature))
        }
    }

    private fun JsonObject.with(vararg fields: Pair<String, String>) =
        JsonObject(this + fields.map { it.first to JsonPrimitive(it.second) })

    // ---- approve ----

    fun approve(person: Person) {
        if (!Ids.isSafe(person.urn)) {
            approveMessage = Ids.UNSAFE_ID_TEXT
            return
        }
        approveMessage = ""
        app.step("Approving", { approveMessage = it }) {
            val (summary, confirmation) = approveNow(person.urn, person.name) { approveMessage = it }
            approveMessage = "$summary $confirmation"
            reloadPeople(includeRevoked = false)
        }
    }

    /** Asks, unlocks, signs and confirms. Returns what was done and what the other nodes say. */
    suspend fun approveNow(urn: String, name: String, progress: (String) -> Unit): Pair<String, String> {
        val who = Ids.cleanName(name).ifEmpty { "this person" }
        if (!app.ask(
                "DDS - Approve Enrollments",
                "Approve $who?\n\nID: $urn\n\nChoose OK, then hold the ADMINISTRATOR key to the phone or " +
                    "plug it in.",
                "OK",
                "Cancel",
            )
        ) {
            throw Stopped("Cancelled. Nothing was changed.")
        }
        app.unlock("Approve $who")
        return app.changeWithJournal(Journal.APPROVE, urn, who, progress) {
            val body = signed("Touch the ADMINISTRATOR key", "Approving")
            val vouched = api.vouch(body.with("subject_urn" to urn, "purpose" to "dds:session"))
            val text = "$who is approved. This phone knows it now. Other machines know it as soon as the " +
                "approval reaches them, normally within a minute." +
                AdminTexts.shared(vouched.published, vouched.peersReached)
            text to listOf(vouched.jti).filter { it.isNotEmpty() }
        }
    }

    // ---- manage ----

    private fun show(text: String) {
        manageMessage = text
    }

    private fun failed(text: String) {
        manageMessage = "This was not completed. $text"
    }

    private suspend fun done(result: Pair<String, String>) {
        manageMessage = "${result.first}  ${result.second}"
        reload()
    }

    fun offboard(person: Person) {
        manageMessage = ""
        app.step("Removing access", ::failed) {
            val name = Ids.cleanName(person.name)
            if (!app.ask("Confirm offboarding", AdminTexts.offboardQuestion(name))) return@step
            app.unlock("Remove access of $name")
            done(
                app.changeWithJournal(Journal.OFFBOARD, person.urn, name, ::show) {
                    val body = signed("Touch the ADMINISTRATOR key", "Removing")
                    val result = api.revokeVouch(body.with("subject_urn" to person.urn))
                    AdminTexts.revoked(result) to result.revokeJtis
                },
            )
        }
    }

    fun makeAdmin(person: Person) {
        if (!AdminTexts.canMakeAdmin(person, admins)) return
        manageMessage = ""
        app.step("Making an admin", ::failed) {
            val name = Ids.cleanName(person.name)
            // An administrator already is compared: nothing new is trusted.
            val agreed = if (AdminTexts.isAdminAlready(person, admins)) {
                app.ask("Administrator for another year", AdminTexts.adminAgainQuestion(name))
            } else {
                app.ask("Compare the ID", AdminTexts.makeAdminQuestion(name, person.urn))
            }
            if (!agreed) return@step
            app.unlock("Make $name an admin")
            done(
                app.changeWithJournal(Journal.MAKE_ADMIN, person.urn, name, ::show) {
                    val body = signed("Touch the ADMINISTRATOR key", "Approving")
                    val vouched = api.vouch(body.with("subject_urn" to person.urn, "purpose" to "dds:admin"))
                    AdminTexts.MADE_ADMIN + AdminTexts.shared(vouched.published, vouched.peersReached) to
                        listOf(vouched.jti).filter { it.isNotEmpty() }
                },
            )
        }
    }

    fun removeAdmin(admin: AdminRoot) {
        if (admin.isBootstrap) {
            manageMessage = FOUNDING_ADMIN
            return
        }
        manageMessage = ""
        app.step("Removing admin rights", ::failed) {
            val name = Ids.cleanName(admin.name).ifEmpty { admin.urn }
            if (!app.ask("Confirm remove admin", AdminTexts.removeAdminQuestion(name))) return@step
            app.unlock("Remove admin rights of $name")
            done(
                app.changeWithJournal(Journal.REMOVE_ADMIN, admin.urn, name, ::show) {
                    val body = signed("Touch the ADMINISTRATOR key", "Removing")
                    val result = api.revokeVouch(body.with("subject_urn" to admin.urn, "purpose" to "dds:admin"))
                    AdminTexts.revoked(result) to result.revokeJtis
                },
            )
        }
    }

    /** "Make THIS phone able to approve": POST /v1/admin/request. */
    fun requestAdmin() {
        val name = Ids.cleanName(newAdminName).trim()
        if (name.isEmpty()) {
            manageMessage = "Type the new admin's name first."
            return
        }
        manageMessage = ""
        app.step("Making this phone able to approve", ::failed) {
            val question = AdminTexts.adminRequestQuestion(name, replaces = hasAdminKey)
            if (!app.ask("Make this phone able to approve", question)) return@step
            app.unlock("Make this phone able to approve")
            if (api.status().trustedRoots == 0) throw Stopped(AdminTexts.NO_ADMIN_YET)
            val journal = app.graph.journal
            journal.write(JournalEntry(JournalEntry.STARTED, Journal.REQUEST_ADMIN, label = name))
            // The node takes the request only while this file is there; it removes it itself.
            val sentinel = File(DdsToml.dataDirectory(app.graph.nodeDir), ".bootstrap")
            var made = false
            try {
                val challenge = api.enrollChallenge()
                val rpId = app.rpId
                val clientData = ClientData.json(ClientData.CREATE, challenge.b64Url, rpId)
                val hash = ClientData.sha256(clientData)
                // Its own user ID: with the one of the first administrator the same
                // key could replace that registration.
                val userId = "admin".toByteArray() + ByteArray(16).also { SecureRandom().nextBytes(it) }
                val display = AdminTexts.adminDisplayName(name)
                val key = app.withKey {
                    app.graph.ceremony.register(
                        NewCredential(
                            title = "Touch the key of the new administrator",
                            rpId = rpId,
                            userId = userId,
                            userName = "admin",
                            displayName = display,
                            clientDataHash = hash,
                            requireUserVerification = true,
                            hmacSecret = false,
                        ),
                    )
                }
                val credential = ClientData.b64Url(key.credentialId)
                // Saved before it is posted, so that it is not lost if the app ends now.
                store.put(PENDING, credential)
                made = !sentinel.exists() && sentinel.createNewFile()
                val enrolled = api.registerAdmin(
                    buildJsonObject {
                        put("label", "admin")
                        put("credential_id", credential)
                        put("attestation_object_b64", ClientData.b64Url(key.attestationObject))
                        put("client_data_hash_b64", ClientData.b64Url(hash))
                        put("client_data_json_b64", ClientData.b64Url(clientData))
                        put("challenge_id", challenge.id)
                        put("rp_id", rpId)
                        put("display_name", display)
                        put("authenticator_type", "cross-platform")
                    },
                    anotherAdmin = true,
                )
                store.putAll(mapOf(CREDENTIAL to credential, URN to enrolled.urn, PENDING to null))
                adminUrn = enrolled.urn
            } catch (e: Exception) {
                if (made) sentinel.delete()
                if (e !is CancellationException) {
                    store.put(PENDING, null)
                    journal.clear(Journal.REQUEST_ADMIN)
                }
                throw e
            }
            journal.clear(Journal.REQUEST_ADMIN)
            newAdminName = ""
            manageMessage = AdminTexts.adminRequested(name)
            reload()
        }
    }

    fun renew() {
        manageMessage = ""
        app.step("Renewing", ::failed) {
            if (!app.ask("Renew my admin rights", AdminTexts.RENEW_QUESTION)) return@step
            app.unlock("Renew my admin rights")
            val journal = app.graph.journal
            journal.write(JournalEntry(JournalEntry.STARTED, Journal.RENEW))
            val result = try {
                api.renew(signed("Touch the ADMINISTRATOR key", "Renewing"))
            } catch (e: Exception) {
                if (e !is CancellationException) journal.clear(Journal.RENEW)
                throw e
            }
            journal.clear(Journal.RENEW)
            if (result.adminUrn.isNotEmpty()) {
                store.put(URN, result.adminUrn)
                adminUrn = result.adminUrn
            }
            manageMessage = AdminTexts.renewed(result)
            reload()
        }
    }

    fun reset() {
        people = emptyList()
        peopleLoaded = false
        admins = emptyList()
        adminsLoaded = false
        bootstrapUrn = ""
        expiry = AdminTexts.Expiry("", false)
        selectedUrn = ""
        selectedAdminUrn = ""
        approveMessage = ""
        approveBlocked = null
        manageMessage = ""
        adminUrn = ""
    }

    companion object {
        const val CREDENTIAL = "admin.credential"
        private const val URN = "admin.urn"
        private const val PENDING = "admin.pending_credential"
        const val FOUNDING_ADMIN =
            "The founding (bootstrap) admin can't be removed here — its authority is anchored in each " +
                "node's config, not a vouch."
    }
}
