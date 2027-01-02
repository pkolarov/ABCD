package com.dds.android.core

import com.dds.android.node.NodeException
import com.dds.android.security.KeyWrapper
import com.dds.android.security.Passphrase
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class PassphraseTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val wrapper = object : KeyWrapper {
        var destroyed = false
        override fun wrap(plain: ByteArray) = plain.map { (it.toInt() xor 0x5a).toByte() }.toByteArray()
        override fun unwrap(blob: ByteArray) = wrap(blob)
        override fun destroy() {
            destroyed = true
        }
    }

    @Test
    fun madeOnceAndKeptOnlyWrapped() {
        val file = File(folder.root, "p.bin")
        val passphrase = Passphrase(file, wrapper, folder.newFolder())
        val first = passphrase.get()
        assertEquals(43, first.size)
        assertArrayEquals(first, passphrase.get())
        assertEquals(false, file.readBytes().contentEquals(first))
        passphrase.destroy()
        assertEquals(false, file.exists())
        assertEquals(true, wrapper.destroyed)
    }

    @Test
    fun aJoinedPhoneGetsNoNewOne() {
        val node = folder.newFolder()
        File(node, "dds.toml").writeText("")
        assertThrows(NodeException::class.java) { Passphrase(File(folder.root, "p"), wrapper, node).get() }
    }
}
