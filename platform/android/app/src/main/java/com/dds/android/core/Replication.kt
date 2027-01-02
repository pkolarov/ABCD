package com.dds.android.core

import com.dds.android.node.ReplicationAnswer
import kotlinx.coroutines.delay

/** Asks whether another node holds a change. The wording is that of the console. */
object Replication {
    suspend fun confirm(
        jtis: List<String>,
        ask: suspend (List<String>) -> ReplicationAnswer,
        tries: Int = 3,
        delayMillis: Long = 1000,
    ): String {
        if (jtis.isEmpty()) return "(nothing to confirm)"
        var problem = ""
        var connected = -1
        for (attempt in 1..tries) {
            try {
                val answer = ask(jtis)
                problem = ""
                connected = answer.admittedConnected
                if (connected == 0) {
                    return "No other nodes are connected right now, so replication could not be confirmed. " +
                        "The change is saved on THIS node and will sync when a peer connects."
                }
                if (answer.confirmedJtis.containsAll(jtis.take(32))) {
                    return "Confirmed: at least one of $connected connected node(s) has the change. " +
                        "The others normally follow within about a minute."
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                problem = Errors.of(e)
            }
            if (attempt < tries) delay(delayMillis)
        }
        return when {
            connected < 0 && problem.isNotEmpty() ->
                "The change is saved on this phone and will still reach the other nodes, " +
                    "but that could not be checked now. $problem"
            problem.isNotEmpty() -> "Could not check whether other nodes have the change. $problem"
            else -> "Peers are connected but have not confirmed the change yet (still replicating). " +
                "It should converge within a minute."
        }
    }
}
