package com.dds.android.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.dds.android.core.writeAtomically
import com.dds.android.node.NodeException
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Encrypts the passphrase of the node's key files. Tests use a fake. */
interface KeyWrapper {
    fun wrap(plain: ByteArray): ByteArray
    fun unwrap(blob: ByteArray): ByteArray
    fun destroy()
}

/** AES-GCM with a key that stays in the Android Keystore. */
class KeystoreWrapper(private val alias: String = "dds.node.passphrase") : KeyWrapper {
    private val store get() = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun key(create: Boolean): SecretKey {
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        if (!create) throw NodeException(LOST)
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    override fun wrap(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key(create = true))
        val sealed = cipher.doFinal(plain)
        return byteArrayOf(cipher.iv.size.toByte()) + cipher.iv + sealed
    }

    override fun unwrap(blob: ByteArray): ByteArray {
        val length = blob.firstOrNull()?.toInt() ?: throw NodeException(LOST)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        return try {
            cipher.init(Cipher.DECRYPT_MODE, key(create = false), GCMParameterSpec(128, blob, 1, length))
            cipher.doFinal(blob, 1 + length, blob.size - 1 - length)
        } catch (e: NodeException) {
            throw e
        } catch (e: Exception) {
            throw NodeException(LOST)
        }
    }

    override fun destroy() {
        runCatching { store.deleteEntry(alias) }
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val LOST =
            "The key that protects the DDS files of this phone is gone. Leave the domain and join again."
    }
}

/** The random text that encrypts the node's key files, kept only wrapped. */
class Passphrase(private val file: File, private val wrapper: KeyWrapper, private val nodeDir: File) {
    /** The caller wipes the array after use. */
    @Synchronized
    fun get(): ByteArray {
        if (file.isFile) return wrapper.unwrap(file.readBytes())
        // A new passphrase could not open what an old one has encrypted.
        if (File(nodeDir, "dds.toml").isFile) {
            throw NodeException(
                "The key that protects the DDS files of this phone is gone. Leave the domain and join again.",
            )
        }
        val random = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val text = Base64.getEncoder().withoutPadding().encode(random)
        random.fill(0)
        file.writeAtomically(wrapper.wrap(text))
        return text
    }

    @Synchronized
    fun destroy() {
        file.delete()
        wrapper.destroy()
    }
}
