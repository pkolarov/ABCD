package com.dds.android.key

import com.dds.android.core.writeAtomically
import com.dds.android.node.long
import com.dds.android.node.objects
import com.dds.android.node.parseObject
import com.dds.android.node.string
import com.yubico.yubikit.core.fido.FidoConnection
import com.yubico.yubikit.fido.Cbor
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * A CTAP2 security key with a PIN, in software, answering CTAPHID packets as a
 * USB key would. Its keys are kept in [file] and survive restarts of the app.
 * It is in debug builds only: its private keys are not protected at all.
 */
class VirtualKey(private val file: File, private val protocols: List<Int> = listOf(2, 1)) : FidoConnection {
    private class Credential(val id: ByteArray, val rpId: String, val privateKey: ByteArray)

    private val random = SecureRandom()
    private var pin = TEST_PIN
    private var retries = MAX_RETRIES
    private var counter = 0L
    private var aaguid = ByteArray(16).also { random.nextBytes(it) }
    private val credentials = mutableListOf<Credential>()

    // Lost when the key is "unplugged", as in a real key.
    private var agreement: KeyPair = newKeyPair()
    private var token: ByteArray? = null
    private var tokenPermissions = 0
    private var tokenRpId: String? = null
    private var wrongInARow = 0

    private var request: ByteBuffer? = null
    private var command = 0
    private var channel = 0
    private val answers = ArrayDeque<ByteArray>()

    init {
        load()
    }

    override fun send(packet: ByteArray) {
        val buffer = ByteBuffer.wrap(packet)
        val cid = buffer.int
        val first = buffer.get().toInt() and 0xff
        if (first and 0x80 != 0) {
            command = first
            channel = cid
            request = ByteBuffer.allocate(buffer.short.toInt() and 0xffff)
        }
        val message = request ?: throw IOException("a packet without a start")
        val part = ByteArray(minOf(buffer.remaining(), message.remaining()))
        buffer.get(part)
        message.put(part)
        if (!message.hasRemaining()) {
            request = null
            handle(channel, command, message.array())
        }
    }

    override fun receive(packet: ByteArray) {
        val next = answers.removeFirstOrNull() ?: throw IOException("the test key has nothing to say")
        next.copyInto(packet)
    }

    override fun close() {}

    private fun handle(cid: Int, cmd: Int, data: ByteArray) {
        when (cmd) {
            CTAPHID_INIT -> {
                val channelId = ByteArray(4).also { random.nextBytes(it) }
                // Protocol 2, version 1.0.0, capabilities CBOR and NMSG.
                reply(cid, cmd, data + channelId + byteArrayOf(2, 1, 0, 0, 0x0c))
            }
            CTAPHID_CBOR -> reply(cid, cmd, ctap(data))
            CTAPHID_CANCEL -> Unit
            else -> reply(cid, CTAPHID_ERROR, byteArrayOf(0x01))
        }
    }

    private fun reply(cid: Int, cmd: Int, data: ByteArray) {
        var offset = 0
        var sequence = -1
        do {
            val packet = ByteBuffer.allocate(FidoConnection.PACKET_SIZE)
            packet.putInt(cid)
            if (sequence < 0) {
                packet.put(cmd.toByte()).putShort(data.size.toShort())
            } else {
                packet.put(sequence.toByte())
            }
            val count = minOf(packet.remaining(), data.size - offset)
            packet.put(data, offset, count)
            offset += count
            sequence++
            answers.addLast(packet.array())
        } while (offset < data.size)
    }

    private class Refused(val code: Int) : Exception()

    private fun ctap(data: ByteArray): ByteArray = try {
        val parameters: Map<*, *> = if (data.size > 1) Cbor.decode(data, 1, data.size - 1) as Map<*, *> else emptyMap<Any, Any>()
        val answer = when (data[0].toInt()) {
            0x01 -> makeCredential(parameters)
            0x02 -> getAssertion(parameters)
            0x04 -> getInfo()
            0x06 -> clientPin(parameters)
            else -> throw Refused(0x01)
        }
        byteArrayOf(0) + Cbor.encode(answer)
    } catch (e: Refused) {
        byteArrayOf(e.code.toByte())
    }

    private fun getInfo(): Map<Int, Any> = mapOf(
        1 to listOf("FIDO_2_0", "FIDO_2_1"),
        3 to aaguid,
        4 to mapOf("rk" to false, "up" to true, "clientPin" to true, "pinUvAuthToken" to true),
        5 to 2048,
        6 to protocols,
    )

    private fun clientPin(p: Map<*, *>): Map<Int, Any> {
        val protocol = p[1] as? Int ?: 1
        return when (p[2] as? Int) {
            0x01 -> mapOf(3 to retries, 4 to false)
            0x02 -> {
                val point = (agreement.public as ECPublicKey).w
                mapOf(1 to mapOf(1 to 2, 3 to -25, -1 to 1, -2 to fixed(point.affineX), -3 to fixed(point.affineY)))
            }
            0x05, 0x09 -> {
                val secret = sharedSecret(p[3] as Map<*, *>, protocol)
                if (retries <= 0) throw Refused(0x32)
                if (wrongInARow >= 3) throw Refused(0x34)
                retries--
                save()
                val hash = decrypt(protocol, secret, p[6] as ByteArray)
                val expected = sha256(pin.toByteArray()).copyOf(16)
                if (!MessageDigest.isEqual(hash, expected)) {
                    agreement = newKeyPair()
                    wrongInARow++
                    if (retries == 0) throw Refused(0x32)
                    if (wrongInARow >= 3) throw Refused(0x34)
                    throw Refused(0x31)
                }
                retries = MAX_RETRIES
                wrongInARow = 0
                save()
                token = ByteArray(32).also { random.nextBytes(it) }
                tokenPermissions = if (p[2] == 0x09) p[9] as Int else 0x03
                tokenRpId = p[10] as? String
                mapOf(2 to encrypt(protocol, secret, token!!))
            }
            else -> throw Refused(0x3e)
        }
    }

    /** True when the request carries a valid proof of the PIN. */
    private fun verified(p: Map<*, *>, paramKey: Int, protocolKey: Int, hash: ByteArray, permission: Int, rpId: String): Boolean {
        val param = p[paramKey] as? ByteArray ?: return false
        val current = token ?: throw Refused(0x33)
        val protocol = p[protocolKey] as? Int ?: 1
        val expected = hmac(current, hash).let { if (protocol == 1) it.copyOf(16) else it }
        if (!MessageDigest.isEqual(param, expected)) throw Refused(0x33)
        if (tokenPermissions and permission == 0 || (tokenRpId != null && tokenRpId != rpId)) throw Refused(0x33)
        return true
    }

    private fun makeCredential(p: Map<*, *>): Map<Int, Any> {
        val hash = p[1] as ByteArray
        val rpId = (p[2] as Map<*, *>)["id"] as String
        val algorithms = (p[4] as List<*>).map { (it as Map<*, *>)["alg"] }
        if (-7 !in algorithms) throw Refused(0x26)
        val excluded = (p[5] as? List<*>).orEmpty().map { (it as Map<*, *>)["id"] as ByteArray }
        if (credentials.any { c -> c.rpId == rpId && excluded.any { it.contentEquals(c.id) } }) throw Refused(0x19)
        // A key with a PIN makes a credential only after the PIN.
        if (!verified(p, 8, 9, hash, 0x01, rpId)) throw Refused(0x36)

        val pair = newKeyPair()
        val id = ByteArray(32).also { random.nextBytes(it) }
        credentials.add(Credential(id, rpId, pair.private.encoded))
        counter++
        save()

        val point = (pair.public as ECPublicKey).w
        val publicKey = Cbor.encode(
            mapOf(1 to 2, 3 to -7, -1 to 1, -2 to fixed(point.affineX), -3 to fixed(point.affineY)),
        )
        val authData = header(rpId, 0x01 or 0x04 or 0x40) + aaguid +
            byteArrayOf(0, id.size.toByte()) + id + publicKey
        val signature = sign(pair.private.encoded, authData + hash)
        return mapOf(1 to "packed", 2 to authData, 3 to mapOf("alg" to -7, "sig" to signature))
    }

    private fun getAssertion(p: Map<*, *>): Map<Int, Any> {
        val rpId = p[1] as String
        val hash = p[2] as ByteArray
        val allowed = (p[3] as? List<*>).orEmpty().map { (it as Map<*, *>)["id"] as ByteArray }
        val credential = credentials.firstOrNull { c -> c.rpId == rpId && allowed.any { it.contentEquals(c.id) } }
        val userVerified = verified(p, 6, 7, hash, 0x02, rpId)
        if (credential == null) throw Refused(0x2e)
        counter++
        save()
        val authData = header(rpId, if (userVerified) 0x01 or 0x04 else 0x01)
        val signature = sign(credential.privateKey, authData + hash)
        return mapOf(
            1 to mapOf("type" to "public-key", "id" to credential.id),
            2 to authData,
            3 to signature,
        )
    }

    private fun header(rpId: String, flags: Int): ByteArray =
        ByteBuffer.allocate(37).put(sha256(rpId.toByteArray())).put(flags.toByte()).putInt(counter.toInt()).array()

    private fun sign(privateKey: ByteArray, data: ByteArray): ByteArray {
        val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(privateKey))
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(data)
            sign()
        }
    }

    private fun newKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }

    private fun sharedSecret(peer: Map<*, *>, protocol: Int): ByteArray {
        val point = ECPoint(BigInteger(1, peer[-2] as ByteArray), BigInteger(1, peer[-3] as ByteArray))
        val parameters = (agreement.public as ECPublicKey).params
        val publicKey = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, parameters))
        val z = KeyAgreement.getInstance("ECDH").run {
            init(agreement.private)
            doPhase(publicKey, true)
            generateSecret()
        }
        if (protocol == 1) return sha256(z)
        val extracted = hmac(ByteArray(32), z)
        return hmac(extracted, "CTAP2 HMAC key".toByteArray() + byteArrayOf(1)) +
            hmac(extracted, "CTAP2 AES key".toByteArray() + byteArrayOf(1))
    }

    private fun cipher(mode: Int, key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray =
        Cipher.getInstance("AES/CBC/NoPadding").run {
            init(mode, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            doFinal(data)
        }

    private fun encrypt(protocol: Int, secret: ByteArray, data: ByteArray): ByteArray {
        if (protocol == 1) return cipher(Cipher.ENCRYPT_MODE, secret, ByteArray(16), data)
        val iv = ByteArray(16).also { random.nextBytes(it) }
        return iv + cipher(Cipher.ENCRYPT_MODE, secret.copyOfRange(32, 64), iv, data)
    }

    private fun decrypt(protocol: Int, secret: ByteArray, data: ByteArray): ByteArray =
        if (protocol == 1) {
            cipher(Cipher.DECRYPT_MODE, secret, ByteArray(16), data)
        } else {
            cipher(Cipher.DECRYPT_MODE, secret.copyOfRange(32, 64), data.copyOf(16), data.copyOfRange(16, data.size))
        }

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256"))
        doFinal(data)
    }

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    private fun fixed(value: BigInteger): ByteArray {
        val bytes = value.toByteArray()
        return when {
            bytes.size == 32 -> bytes
            bytes.size > 32 -> bytes.copyOfRange(bytes.size - 32, bytes.size)
            else -> ByteArray(32 - bytes.size) + bytes
        }
    }

    private fun load() {
        val saved = if (file.isFile) parseObject(file.readText()) else null
        if (saved == null) {
            save()
            return
        }
        val decode = Base64.getDecoder()
        pin = saved.string("pin")
        retries = saved.long("retries").toInt()
        counter = saved.long("counter")
        aaguid = decode.decode(saved.string("aaguid"))
        saved.objects("credentials").forEach {
            credentials.add(
                Credential(decode.decode(it.string("id")), it.string("rp"), decode.decode(it.string("key"))),
            )
        }
    }

    private fun save() {
        val encode = Base64.getEncoder()
        val json = buildJsonObject {
            put("pin", pin)
            put("retries", retries)
            put("counter", counter)
            put("aaguid", encode.encodeToString(aaguid))
            put(
                "credentials",
                JsonArray(
                    credentials.map {
                        buildJsonObject {
                            put("id", encode.encodeToString(it.id))
                            put("rp", it.rpId)
                            put("key", encode.encodeToString(it.privateKey))
                        }
                    },
                ),
            )
        }
        file.writeAtomically(json.toString().toByteArray())
    }

    companion object {
        /** The PIN of every test key. Tests read it from here. */
        const val TEST_PIN = "123456"
        const val MAX_RETRIES = 8

        private const val CTAPHID_INIT = 0x86
        private const val CTAPHID_CBOR = 0x90
        private const val CTAPHID_CANCEL = 0x91
        private const val CTAPHID_ERROR = 0xbf
    }
}
