package com.dds.android.key

import java.io.File

/** Release builds have real security keys only. */
@Suppress("UNUSED_PARAMETER", "FunctionOnlyReturningConstant")
object ExtraKeys {
    fun list(): List<ExtraKey> = emptyList()

    fun open(directory: File, id: String): PresentedKey? = null
}
