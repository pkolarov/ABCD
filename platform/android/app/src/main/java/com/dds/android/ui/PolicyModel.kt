package com.dds.android.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.dds.android.core.Claim
import com.dds.android.core.Errors
import com.dds.android.core.Ids
import com.dds.android.core.Journal
import com.dds.android.core.Templates
import com.dds.android.node.DdsApiError
import com.dds.android.node.Person
import com.dds.android.node.PublisherStatus
import com.dds.android.node.parseObject
import com.dds.android.node.string
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** "Users & Policy": a Windows account for a person, and the policy editor. */
class PolicyModel(private val app: AppModel) {
    private val store get() = app.graph.store
    private val api get() = app.graph.api

    var publisher by mutableStateOf<PublisherStatus?>(null)
        private set
    var publisherProblem by mutableStateOf("")
        private set
    var authorizeMessage by mutableStateOf("")
        private set

    var username by mutableStateOf(store.string(USERNAME).orEmpty())
    var fullName by mutableStateOf(store.string(FULL_NAME).orEmpty())
    var subjectUrn by mutableStateOf(store.string(SUBJECT).orEmpty())
    var groups by mutableStateOf(store.string(GROUPS) ?: "Users")
    var allComputers by mutableStateOf(!store.bool(ONE_COMPUTER))
    var deviceUrn by mutableStateOf(store.string(DEVICE).orEmpty())
    var passwordNeverExpires by mutableStateOf(store.string(NEVER_EXPIRES) != "false")

    var people by mutableStateOf(listOf<Person>())
        private set
    var devices by mutableStateOf(listOf<Claim.DeviceChoice>())
        private set

    var registerMessage by mutableStateOf("")
        private set
    var approveMessage by mutableStateOf("")
        private set
    var createMessage by mutableStateOf("")
        private set

    var platform by mutableStateOf(store.string(PLATFORM) ?: "windows")
    var template by mutableStateOf(Templates.all.first().first)
    var json by mutableStateOf(store.string(JSON).orEmpty())
    var output by mutableStateOf(listOf<String>())
        private set

    val subject: Person? get() = people.firstOrNull { it.urn == subjectUrn }
    val subjectApproved: Boolean get() = subject?.let { it.vouched && !it.revoked } == true

    fun saveDraft() {
        store.putAll(
            mapOf(
                USERNAME to username,
                FULL_NAME to fullName,
                SUBJECT to subjectUrn,
                GROUPS to groups,
                ONE_COMPUTER to !allComputers,
                DEVICE to deviceUrn,
                NEVER_EXPIRES to passwordNeverExpires,
                PLATFORM to platform,
                JSON to json,
            ),
        )
    }

    fun entered() {
        app.load(::log) {
            refreshPublisherNow()
            reloadPeople()
            devices = Claim.deviceChoices(api.devices().items)
        }
    }

    fun refreshPeople() {
        app.load(::log) {
            reloadPeople()
            devices = Claim.deviceChoices(api.devices().items)
        }
    }

    private suspend fun reloadPeople() {
        val listed = api.people()
        people = listed.items
        if (listed.leftOut.isNotEmpty()) log(listed.leftOut)
        app.admin.reloadPeople(includeRevoked = app.admin.showRemoved)
    }

    fun refreshPublisher() {
        app.load(::log) { refreshPublisherNow() }
    }

    private suspend fun refreshPublisherNow() {
        try {
            publisher = api.publisherStatus("windows")
            publisherProblem = ""
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            publisher = null
            publisherProblem = "Could not check whether this phone may publish policy. ${Errors.of(e)}"
        }
    }

    private fun log(text: String) {
        output = (output + text).takeLast(200)
    }

    /** One-time: the admin key says that this phone may publish for [platform]. */
    fun authorize(platform: String = "windows") {
        authorizeMessage = ""
        app.step("Authorizing this phone", { authorizeMessage = it }) {
            app.unlock("Authorize this phone to publish policy")
            api.publisherInit(platform)
            val node = api.publisherStatus(platform)
            if (!Ids.isSafe(node.nodeUrn)) throw Stopped(Ids.UNSAFE_ID_TEXT)
            val (summary, confirmation) = app.changeWithJournal(
                Journal.AUTHORIZE,
                node.nodeUrn,
                "this phone",
                { authorizeMessage = it },
            ) {
                val body = app.admin.signed("Touch the ADMINISTRATOR key", "Approving")
                val vouched = api.vouch(
                    JsonObject(
                        body + mapOf(
                            "subject_urn" to JsonPrimitive(node.nodeUrn),
                            "purpose" to JsonPrimitive(Templates.publisherPurpose(platform)),
                        ),
                    ),
                )
                "This phone is authorized to publish $platform policy." to
                    listOf(vouched.jti).filter { it.isNotEmpty() }
            }
            authorizeMessage = "$summary $confirmation"
            refreshPublisherNow()
        }
    }

    // ---- create a Windows account for a person ----

    fun registerPerson() {
        val user = username.trim()
        val full = fullName.trim()
        val problem = app.register.check(user, full)
        if (problem != null) {
            registerMessage = problem
            return
        }
        app.step("Registering a security key", { registerMessage = it }) {
            registerMessage = "Ask $full to plug in THEIR security key (or hold it to the phone) and touch it..."
            val enrolled = app.register.registerKey(user, full, "Their own security key, not the admin key")
            subjectUrn = enrolled.urn
            createMessage = ""
            approveMessage = ""
            registerMessage =
                "Registered. Now do step 4: Approve (touch the ADMIN key), then step 5: Create the account."
            saveDraft()
            reloadPeople()
        }
    }

    fun pick(person: Person) {
        subjectUrn = person.urn
        if (fullName.isBlank() && person.name.isNotEmpty()) fullName = Ids.cleanName(person.name)
        registerMessage = ""
        createMessage = ""
        val needUser = username.isBlank()
        approveMessage = when {
            !person.vouched -> "Not yet approved — do step 4 (Approve) first."
            needUser -> "Already approved. Enter a Windows username in step 1 to create the account."
            else -> "Already approved — go straight to step 5 (Create)."
        }
    }

    fun approve() {
        val urn = subjectUrn
        if (!Ids.isSafe(urn)) {
            approveMessage = Ids.UNSAFE_ID_TEXT
            return
        }
        app.step("Approving", { approveMessage = it }) {
            val name = subject?.name ?: fullName
            val (_, confirmation) = app.admin.approveNow(urn, name) { approveMessage = it }
            reloadPeople()
            val next = if (username.isBlank()) {
                "Enter a Windows username in step 1, then do step 5 (Create)."
            } else {
                "Now do step 5: 'Publish — create this account'."
            }
            approveMessage = "Approved. $confirmation $next"
        }
    }

    fun createAccount() {
        val user = username.trim()
        val person = subjectUrn.trim()
        val full = fullName.trim()
        val wanted = Claim.parseGroups(groups)
        val device = deviceUrn.takeIf { !allComputers && it.isNotEmpty() }
        createMessage = when {
            user.isEmpty() -> "Windows username is required"
            !Claim.isValidUsername(user) ->
                "Invalid username: 1-20 chars, letters/digits/._- only, not ending in a dot"
            person.isEmpty() -> "Register this person's key, or pick them from the list, first."
            !Ids.isSafe(person) -> Ids.UNSAFE_ID_TEXT
            wanted == null -> "Invalid group name: avoid / \\ [ ] : ; | = , + * ? < > @ and double-quotes; " +
                "max 256 chars, no trailing dot/space"
            !allComputers && devices.none { it.urn == device } ->
                "That computer is not known to DDS. Pick one from the list."
            else -> ""
        }
        if (createMessage.isNotEmpty() || wanted == null) return
        val never = passwordNeverExpires
        app.step("Publishing", { createMessage = it }) {
            app.unlock("Create the account $user")
            var current: JsonObject? = null
            var currentError = ""
            try {
                current = api.currentPolicy("windows", Claim.policyId(user))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                currentError = Errors.of(e)
            }
            val plan = Claim.resolve(user, person, device, current, currentError, wanted, full, never)
            val names = devices.associate { it.urn to it.name }
            when (plan.action) {
                Claim.Action.UNKNOWN -> throw Stopped(plan.message)
                Claim.Action.CONFLICT -> {
                    val owner = people.firstOrNull { it.urn == plan.ownerUrn }?.name?.ifEmpty { null }
                        ?: plan.ownerUrn
                    val where = Claim.reach(plan.ownerEverywhere, plan.ownerDevices, names)
                    throw Stopped(
                        "Not published. The account name '$user' is already assigned to " +
                            "${Ids.cleanName(owner)} on $where. Choose another username or edit that policy.",
                    )
                }
                Claim.Action.PUBLISH -> Unit
            }
            val reach = Claim.reach(plan.allComputers, plan.deviceUrns, names, plan.tags, plan.orgUnits)
            if (plan.changes) {
                val before = Ids.cleanText(plan.currentGroups.joinToString(", ").ifEmpty { "none" })
                val after = wanted.joinToString(", ").ifEmpty { "none" }
                val agreed = app.ask(
                    "Create the account",
                    "The account '$user' already exists in the domain with other settings (groups: $before). " +
                        "The new settings (groups: $after) will apply to: $reach. Continue?",
                )
                if (!agreed) throw Stopped("Cancelled. Nothing was published.")
            }
            val document = Claim.policy(user, person, full, wanted, never, plan.scope(), plan.version)
            val (summary, confirmation) = app.changeWithJournal(
                Journal.CREATE_ACCOUNT,
                person,
                user,
                { createMessage = it },
            ) {
                val published = try {
                    api.publish("windows", document, autoVersion = false)
                } catch (e: DdsApiError) {
                    if (e.code != "version_not_newer") throw e
                    throw Stopped(
                        "Nothing was changed. If someone else changed this account at the same moment, " +
                            "click Publish again.",
                    )
                }
                var text = "'$user' now applies to: $reach (policy version ${published.version}). The account " +
                    "is created there within about two minutes. After that the person can sign in with their " +
                    "security key."
                for (warning in published.warnings) text += " Warning: ${Ids.cleanText(warning)}"
                text to listOf(published.jti).filter { it.isNotEmpty() }
            }
            createMessage = "$summary $confirmation"
        }
    }

    // ---- author any policy ----

    fun insertTemplate() {
        json = Templates.all.firstOrNull { it.first == template }?.second.orEmpty()
    }

    fun publishJson() {
        val text = json
        val chosen = platform
        if (text.isBlank()) {
            log("[publish] nothing to publish (JSON is empty)")
            return
        }
        val document = parseObject(text)
        if (document == null) {
            log("[publish] invalid JSON: the text is not a JSON object.")
            return
        }
        val id = document.string("policy_id")
        if (id.isBlank()) {
            log("[publish] NOT published: the policy has no policy_id.")
            return
        }
        app.step("Publishing", { log("[publish] NOT published: $it") }) {
            app.unlock("Publish policy ${Ids.cleanName(id)}")
            val current = try {
                api.currentPolicy(chosen, id)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                null
            }
            var toPublish: JsonObject = document
            val question = Claim.staleVersionQuestion(document, current)
            if (question != null) {
                if (!app.ask("Publish policy", question)) throw Stopped("Cancelled. Nothing was published.")
                toPublish = JsonObject(document + ("version" to JsonPrimitive(Claim.nextVersion(current))))
                json = toPublish.toString()
            }
            log("[publish] $chosen policy...")
            val (summary, confirmation) = app.changeWithJournal(
                Journal.PUBLISH,
                id,
                Ids.cleanName(id),
                ::log,
            ) {
                val published = api.publish(chosen, toPublish, autoVersion = false)
                var result = if (published.outcome == "unchanged") {
                    "Nothing changed: this policy is already published as version ${published.version}."
                } else {
                    "Published '${Ids.cleanName(published.policyId)}' version ${published.version}."
                }
                published.matchingDevices?.let { result += " It applies to $it computer(s)." }
                for (warning in published.warnings) result += " Warning: ${Ids.cleanText(warning)}"
                result to listOf(published.jti).filter { it.isNotEmpty() }
            }
            log("[publish] $summary $confirmation")
            log("[publish] Done. Other nodes normally have it within about a minute.")
        }
    }

    fun reset() {
        publisher = null
        publisherProblem = ""
        authorizeMessage = ""
        username = ""
        fullName = ""
        subjectUrn = ""
        groups = "Users"
        allComputers = true
        deviceUrn = ""
        passwordNeverExpires = true
        people = emptyList()
        devices = emptyList()
        registerMessage = ""
        approveMessage = ""
        createMessage = ""
        json = ""
        output = emptyList()
    }

    private companion object {
        const val USERNAME = "policy.username"
        const val FULL_NAME = "policy.full_name"
        const val SUBJECT = "policy.subject"
        const val GROUPS = "policy.groups"
        const val ONE_COMPUTER = "policy.one_computer"
        const val DEVICE = "policy.device"
        const val NEVER_EXPIRES = "policy.never_expires"
        const val PLATFORM = "policy.platform"
        const val JSON = "policy.json"
    }
}
