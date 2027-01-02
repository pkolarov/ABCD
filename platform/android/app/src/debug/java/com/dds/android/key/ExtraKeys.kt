package com.dds.android.key

import com.yubico.yubikit.fido.ctap.Ctap2Session
import java.io.File

/** Debug builds only: two security keys in software, for tests. */
object ExtraKeys {
    private val keys = listOf(
        ExtraKey("person", "Test key: person"),
        ExtraKey("admin", "Test key: admin"),
    )

    fun list(): List<ExtraKey> = keys

    fun open(directory: File, id: String): PresentedKey? {
        if (keys.none { it.id == id }) return null
        val key = VirtualKey(File(directory, "test-keys/$id.json"))
        return object : PresentedKey {
            override val isNfc = false

            override fun openSession(): Ctap2Session = Ctap2Session(key)

            override fun close() {}
        }
    }
}
