package com.rays.connect.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.FileNotFoundException
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Stores only AES-GCM ciphertext under noBackupFilesDir; the key never leaves AndroidKeyStore. */
internal object AdminCredentialStore {
    private const val KEY_ALIAS = "rays.admin.credentials.v1"
    private const val MAX_ORIGIN_CHARS = 2048
    private const val MAX_PASSWORD_BYTES = 4096
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128
    private const val VERSION: Byte = 1
    private val lock = Any()

    fun save(context: Context, origin: String, password: String) = synchronized(lock) {
        val normalizedOrigin = normalizeOrigin(origin)
        val passwordBytes = passwordBytes(password)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            cipher.updateAAD(normalizedOrigin.toByteArray(StandardCharsets.UTF_8))
            val encrypted = cipher.doFinal(passwordBytes)
            val record = byteArrayOf(VERSION) + cipher.iv + encrypted

            val atomicFile = AtomicFile(fileFor(context, normalizedOrigin))
            var output: java.io.FileOutputStream? = null
            try {
                output = atomicFile.startWrite()
                output.write(record)
                output.fd.sync()
                atomicFile.finishWrite(output)
                output = null
            } finally {
                if (output != null) atomicFile.failWrite(output)
                record.fill(0)
                encrypted.fill(0)
            }
        } finally {
            passwordBytes.fill(0)
        }
    }

    fun load(context: Context, origin: String): String? = synchronized(lock) {
        val normalizedOrigin = normalizeOrigin(origin)
        val atomicFile = AtomicFile(fileFor(context, normalizedOrigin))
        val input = try {
            atomicFile.openRead()
        } catch (_: FileNotFoundException) {
            return@synchronized null
        }
        val record = input.use {
            if (it.channel.size() > 1 + IV_BYTES + MAX_PASSWORD_BYTES + 16) {
                throw IllegalArgumentException("Invalid credential record")
            }
            it.readBytes()
        }
        if (record.size < 1 + IV_BYTES + 16 || record.size > 1 + IV_BYTES + MAX_PASSWORD_BYTES + 16 || record[0] != VERSION) {
            record.fill(0)
            throw IllegalArgumentException("Invalid credential record")
        }
        val iv = record.copyOfRange(1, 1 + IV_BYTES)
        val encrypted = record.copyOfRange(1 + IV_BYTES, record.size)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BITS, iv))
            cipher.updateAAD(normalizedOrigin.toByteArray(StandardCharsets.UTF_8))
            val plain = cipher.doFinal(encrypted)
            try {
                String(plain, StandardCharsets.UTF_8)
            } finally {
                plain.fill(0)
            }
        } finally {
            record.fill(0)
            iv.fill(0)
            encrypted.fill(0)
        }
    }

    fun clear(context: Context, origin: String) = synchronized(lock) {
        val normalizedOrigin = normalizeOrigin(origin)
        AtomicFile(fileFor(context, normalizedOrigin)).delete()
    }

    internal fun normalizeOrigin(origin: String): String {
        require(origin.length in 1..MAX_ORIGIN_CHARS)
        require(origin.toByteArray(StandardCharsets.UTF_8).size <= MAX_ORIGIN_CHARS)
        val uri = URI(origin)
        val scheme = uri.scheme?.lowercase(Locale.ROOT)
            ?: throw IllegalArgumentException("Invalid origin")
        require(uri.isAbsolute && !uri.isOpaque)
        require(scheme == "https" || scheme == "http")
        require(uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null)
        require(uri.rawPath.isNullOrEmpty() || uri.rawPath == "/")
        val host = uri.host?.lowercase(Locale.ROOT)
            ?: throw IllegalArgumentException("Invalid origin")
        require(host.matches(Regex("[a-z0-9.-]+")))
        require(!host.startsWith('.') && !host.endsWith('.') && ".." !in host)
        val port = uri.port
        require(port == -1 || port in 1..65535)
        if (scheme == "http") require(host == "localhost" || host == "127.0.0.1")
        val normalizedPort = when {
            port == -1 -> ""
            scheme == "https" && port == 443 -> ""
            scheme == "http" && port == 80 -> ""
            else -> ":$port"
        }
        return "$scheme://$host$normalizedPort"
    }

    private fun passwordBytes(password: String): ByteArray {
        require(password.isNotEmpty() && password.length <= MAX_PASSWORD_BYTES)
        val bytes = password.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size in 1..MAX_PASSWORD_BYTES)
        return bytes
    }

    private fun fileFor(context: Context, origin: String): java.io.File {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(origin.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        return java.io.File(context.noBackupFilesDir, "admin-credential-$digest.bin")
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }
}
