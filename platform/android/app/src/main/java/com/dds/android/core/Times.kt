package com.dds.android.core

import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

object Times {
    private val day = DateTimeFormatter.ofPattern("yyyy-MM-dd", Locale.ROOT)
    private val clock = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT)

    /** The day of a Unix time in UTC, "" when there is none. */
    fun day(epochSeconds: Long?): String {
        if (epochSeconds == null || epochSeconds <= 0) return ""
        return runCatching { day.format(Instant.ofEpochSecond(epochSeconds).atZone(ZoneOffset.UTC)) }
            .getOrDefault("")
    }

    fun clock(epochMillis: Long, zone: ZoneId = ZoneId.systemDefault()): String =
        clock.format(Instant.ofEpochMilli(epochMillis).atZone(zone))

    /** "just now", "5 minutes ago", "3 hours ago", "2 days ago". */
    fun ago(thenMillis: Long, nowMillis: Long): String {
        val seconds = ((nowMillis - thenMillis) / 1000).coerceAtLeast(0)
        fun plural(n: Long, unit: String) = "$n $unit${if (n == 1L) "" else "s"} ago"
        return when {
            seconds < 60 -> "just now"
            seconds < 3600 -> plural(seconds / 60, "minute")
            seconds < 86400 -> plural(seconds / 3600, "hour")
            else -> plural(seconds / 86400, "day")
        }
    }
}
