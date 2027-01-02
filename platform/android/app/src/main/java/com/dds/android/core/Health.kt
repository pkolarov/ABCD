package com.dds.android.core

import com.dds.android.node.NodeStatus

/** What the status of the node says, in the words of the console and Verify-DdsReplication. */
object Health {
    fun summary(status: NodeStatus, nowSeconds: Long): String {
        if (status.admittedPeers < 0) return ""
        var text = "Connected machines of this domain: ${status.admittedPeers}."
        val end = status.admissionExpiresAt ?: 0
        text += if (end > 0) {
            " The certificate of this phone ${if (end < nowSeconds) "was" else "is"} valid until ${Times.day(end)}."
        } else {
            " The certificate of this phone has no end date."
        }
        return text
    }

    fun warnings(status: NodeStatus): List<String> = status.warnings.map { "Warning: " + Ids.cleanText(it) }

    val connectionSteps = listOf(
        "The other machines are switched on and DDS runs there.",
        "This phone has a network connection.",
        "A machine in another network connects through the address in bootstrap_peers; the join file " +
            "brings the first machine's. If that address has changed, leave the domain (Status > Leave " +
            "domain), then join again with a new join file.",
    ).mapIndexed { i, s -> "${i + 1}. $s" }.joinToString("\n")

    fun joinConnectionText(connected: Int): String = when {
        connected > 0 -> "This phone is connected to the domain."
        connected < 0 -> "Looking for the other machines..."
        else -> "No other machine is connected yet. Until one is, this phone does not know the people and " +
            "policies. It can take a minute. If it stays like this, check, in this order:\n$connectionSteps"
    }

    /** The lines about a sync with errors in the node log (Select-SyncErrors). */
    fun syncErrors(lines: List<String>): List<String> {
        val found = mutableListOf<String>()
        val failed = Regex("err_count=[1-9]")
        var held: String? = null
        for (line in lines) {
            if (failed.containsMatchIn(line)) {
                held?.let { found.add(it) }
                held = line
            } else if (held != null && line.contains("payload apply errors")) {
                // A token that arrives twice, as news and by sync, is no error.
                val reasons = line.replace(Regex("\"trust graph add: duplicate JTI rejected: [^\"]*\""), "")
                if (!Regex("err_count=[1-3]\\b").containsMatchIn(held) ||
                    !Regex("errors=\\[[, ]*]").containsMatchIn(reasons)
                ) {
                    found.add(held)
                }
                held = null
            }
        }
        held?.let { found.add(it) }
        return found
    }

    /** The replication check, as text. */
    fun replicationReport(status: NodeStatus, log: List<String>): String {
        val out = mutableListOf<String>()
        out.add("Peer ID: ${Ids.cleanText(status.peerId)}")
        out.add("machines : ${status.connectedPeers} connected, ${status.admittedPeers} of them admitted")
        out.add("trusted roots : ${status.trustedRoots} (admins this phone trusts)")
        out.add(
            "tokens : ${status.trustGraphTokens} in graph, ${status.storeTokens} in store, " +
                "${status.storeRevoked} revoked",
        )
        val errors = syncErrors(log)
        val lastSync = log.lastOrNull { it.contains("reconciled stored tokens") }
        if (lastSync != null) out.add("last sync : ${Ids.cleanText(lastSync)}")
        errors.takeLast(3).forEach { out.add("sync error : ${Ids.cleanText(it)}") }

        val problems = mutableListOf<String>()
        if (status.trustedRoots == 0) {
            problems.add(
                "This phone trusts no admin, so nothing an admin approves counts here. It joined with a file " +
                    "from before the first admin. Leave the domain and join again with a new file.",
            )
        }
        val strangers = status.connectedPeers - status.admittedPeers
        if (strangers > 0) {
            problems.add("$strangers machine(s) are connected but not admitted. Both must belong to the same domain.")
        }
        if (errors.isNotEmpty()) problems.add("The log shows failed syncs, see the lines above.")
        problems.addAll(warnings(status))
        out.addAll(problems.map { "PROBLEM: $it" })

        if (status.connectedPeers == 0) {
            out.add(
                "No other machine is connected right now. With one machine in the domain that is normal. " +
                    "Otherwise check, in this order:\n$connectionSteps",
            )
        }
        out.add(
            when {
                problems.isNotEmpty() -> "Replication: PROBLEM (see above)"
                status.connectedPeers == 0 -> "Replication: OK, but no other machine is connected right now."
                else -> "Replication: OK (${status.admittedPeers} other machine(s) connected)"
            },
        )
        return out.joinToString("\n")
    }
}
