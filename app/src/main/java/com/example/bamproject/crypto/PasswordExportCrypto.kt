package com.example.bamproject.crypto

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

class PasswordExportCrypto {
    private val rng = SecureRandom()

    fun encryptForExport(plaintext: ByteArray, password: CharArray): ByteArray {
        val salt = ByteArray(16).also { rng.nextBytes(it) }
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val iterations = 150_000

        val (kdfId, keyLenBits, keyBytes) = deriveKey(password, salt, iterations)
        val key = SecretKeySpec(keyBytes, "AES")

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        val ciphertext = cipher.doFinal(plaintext)

        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { out ->
            out.writeInt(MAGIC)
            out.writeInt(VERSION)
            out.writeInt(kdfId)
            out.writeInt(iterations)
            out.writeInt(keyLenBits)

            out.writeInt(salt.size)
            out.write(salt)

            out.writeInt(iv.size)
            out.write(iv)

            out.writeInt(ciphertext.size)
            out.write(ciphertext)
        }
        return bos.toByteArray()
    }

    fun decryptFromExport(blob: ByteArray, password: CharArray): ByteArray {
        val input = DataInputStream(ByteArrayInputStream(blob))

        val magic = input.readInt()
        require(magic == MAGIC) { "To nie jest plik eksportu" }

        val version = input.readInt()
        require(version == VERSION) { "Nieobsługiwana wersja eksportu" }

        val kdfId = input.readInt()
        val iterations = input.readInt()
        val keyLenBits = input.readInt()

        val saltLen = input.readInt()
        val salt = ByteArray(saltLen)
        input.readFully(salt)

        val ivLen = input.readInt()
        val iv = ByteArray(ivLen)
        input.readFully(iv)

        val ctLen = input.readInt()
        val ciphertext = ByteArray(ctLen)
        input.readFully(ciphertext)

        val keyBytes = deriveKeyWithId(password, salt, iterations, keyLenBits, kdfId)
        val key = SecretKeySpec(keyBytes, "AES")

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher.doFinal(ciphertext)
    }

    private fun deriveKey(
        password: CharArray,
        salt: ByteArray,
        iterations: Int
    ): Triple<Int, Int, ByteArray> {
        val keyLenBits = 256
        return try {
            Triple(
                KDF_PBKDF2_SHA256,
                keyLenBits,
                pbkdf2("PBKDF2WithHmacSHA256", password, salt, iterations, keyLenBits)
            )
        } catch (_: Exception) {
            Triple(
                KDF_PBKDF2_SHA1,
                keyLenBits,
                pbkdf2("PBKDF2WithHmacSHA1", password, salt, iterations, keyLenBits)
            )
        }
    }

    private fun deriveKeyWithId(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        keyLenBits: Int,
        kdfId: Int
    ): ByteArray {
        val algo = when (kdfId) {
            KDF_PBKDF2_SHA256 -> "PBKDF2WithHmacSHA256"
            KDF_PBKDF2_SHA1 -> "PBKDF2WithHmacSHA1"
            else -> error("Nieznany KDF")
        }
        return pbkdf2(algo, password, salt, iterations, keyLenBits)
    }

    private fun pbkdf2(
        algo: String,
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        keyLenBits: Int
    ): ByteArray {
        val spec = PBEKeySpec(password, salt, iterations, keyLenBits)
        val skf = SecretKeyFactory.getInstance(algo)
        return skf.generateSecret(spec).encoded
    }

    private companion object {
        private const val MAGIC = 0x534E4558 // "SNEX"
        private const val VERSION = 1
        private const val KDF_PBKDF2_SHA256 = 1
        private const val KDF_PBKDF2_SHA1 = 2
    }
}