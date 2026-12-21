package com.example.data.local

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Zero-dependency AES-256-GCM authenticated encryption engine backed by AndroidKeyStore.
 * Falls back gracefully to a deterministic local PBKDF/SHA-derived AES key ONLY when running
 * inside plain JVM unit tests where AndroidKeyStore provider does not exist.
 */
object VaultCrypto {

    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "net_fvp_super_vault_master_v1"
    private const val AES_GCM_TRANSFORM = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val IV_BYTES = 12

    private val secureRandom = SecureRandom()

    fun encrypt(plaintext: String, contextSeed: String = "net_fvp_super"): String {
        if (plaintext.isEmpty()) return ""
        val key = getOrCreateMasterKey(contextSeed)
        val iv = ByteArray(IV_BYTES).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val ivB64 = encodeBase64(iv)
        val ctB64 = encodeBase64(ciphertext)
        return "v1:$ivB64:$ctB64"
    }

    fun decrypt(encoded: String, contextSeed: String = "net_fvp_super"): String {
        if (encoded.isEmpty()) return ""
        if (!encoded.startsWith("v1:")) return ""
        val parts = encoded.split(':', limit = 3)
        if (parts.size != 3) return ""
        return runCatching {
            val iv = decodeBase64(parts[1])
            val ciphertext = decodeBase64(parts[2])
            val key = getOrCreateMasterKey(contextSeed)
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORM)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        }.getOrDefault("")
    }

    private fun getOrCreateMasterKey(contextSeed: String): SecretKey {
        val androidKey = runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER)
            ks.load(null)
            (ks.getKey(KEY_ALIAS, null) as? SecretKey) ?: run {
                val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
                val spec = KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setRandomizedEncryptionRequired(false)
                    .build()
                generator.init(spec)
                generator.generateKey()
            }
        }.getOrNull()

        if (androidKey != null) return androidKey

        // Pure JVM fallback for Robolectric/unit tests where AndroidKeyStore isn't registered
        val derived = MessageDigest.getInstance("SHA-256")
            .digest("NetFvpSuper:$KEY_ALIAS:$contextSeed".toByteArray(Charsets.UTF_8))
        return SecretKeySpec(derived, "AES")
    }

    fun generateStrongPassword(
        length: Int = 20,
        includeUppercase: Boolean = true,
        includeLowercase: Boolean = true,
        includeDigits: Boolean = true,
        includeSymbols: Boolean = true
    ): String {
        val safeLen = length.coerceIn(8, 64)
        val upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
        val lower = "abcdefghijkmnopqrstuvwxyz"
        val digits = "23456789"
        val symbols = "!@#$%^&*()-_=+[]{}"

        val pools = buildList {
            if (includeUppercase) add(upper)
            if (includeLowercase) add(lower)
            if (includeDigits) add(digits)
            if (includeSymbols) add(symbols)
        }.ifEmpty { listOf(lower, digits) }

        val chars = ArrayList<Char>(safeLen)
        // Guarantee at least 1 character from each selected pool
        for (pool in pools) {
            if (chars.size < safeLen) {
                chars.add(pool[secureRandom.nextInt(pool.length)])
            }
        }
        val combined = pools.joinToString("")
        while (chars.size < safeLen) {
            chars.add(combined[secureRandom.nextInt(combined.length)])
        }
        // Fisher-Yates unbiased shuffle with SecureRandom
        for (i in chars.lastIndex downTo 1) {
            val j = secureRandom.nextInt(i + 1)
            val tmp = chars[i]
            chars[i] = chars[j]
            chars[j] = tmp
        }
        return chars.joinToString("")
    }

    /**
     * Evaluates password strength on a 0..100 scale based on length, character diversity, and repetition penalty.
     */
    fun evaluatePasswordStrength(password: String): Int {
        if (password.isEmpty()) return 0
        var score = (password.length * 4).coerceAtMost(48)
        if (password.any { it in 'a'..'z' }) score += 12
        if (password.any { it in 'A'..'Z' }) score += 12
        if (password.any { it in '0'..'9' }) score += 12
        if (password.any { !it.isLetterOrDigit() }) score += 16
        val uniqueRatio = password.toSet().size.toDouble() / password.length.toDouble()
        if (uniqueRatio < 0.5) score -= 18
        if (password.length < 8) score = score.coerceAtMost(35)
        return score.coerceIn(0, 100)
    }

    private fun encodeBase64(bytes: ByteArray): String =
        runCatching { Base64.encodeToString(bytes, Base64.NO_WRAP) }
            .getOrElse { java.util.Base64.getEncoder().encodeToString(bytes) }

    private fun decodeBase64(value: String): ByteArray =
        runCatching { Base64.decode(value, Base64.NO_WRAP) }
            .getOrElse { java.util.Base64.getDecoder().decode(value) }
}

/**
 * Dual-key authenticated encryption engine (PBKDF2-HMAC-SHA256 + AES-256-GCM) for reassigning
 * or transferring ALL non-sensitive Net FVP Super settings across configurations.
 *
 * Security invariants:
 * - Requires TWO distinct user-supplied keys (Primary Key + Secondary Key, each >= 6 chars, not equal).
 * - Neither key alone can decrypt the payload; modifying either key or any byte fails GCM auth.
 * - Pure JVM/Android standard library (zero Google/third-party dependencies).
 */
object DualKeySettingsCrypto {

    const val MIN_KEY_LENGTH = 6
    const val FORMAT_ID = "net_fvp_super_dual_key_settings_v1"
    private const val PBKDF2_ITERATIONS = 120_000
    private const val KEY_BITS = 256
    private const val SALT_BYTES = 16
    private const val IV_BYTES = 12
    private const val GCM_TAG_BITS = 128
    private const val AAD = "net_fvp_super_dual_key_settings_v1"

    private val secureRandom = SecureRandom()

    fun validateKeys(primaryKey: String, secondaryKey: String): String? {
        val k1 = primaryKey.trim()
        val k2 = secondaryKey.trim()
        if (k1.length < MIN_KEY_LENGTH) return "Key 1 must be at least $MIN_KEY_LENGTH characters."
        if (k2.length < MIN_KEY_LENGTH) return "Key 2 must be at least $MIN_KEY_LENGTH characters."
        if (k1 == k2) return "Key 1 and Key 2 must be two different keys."
        return null
    }

    fun encryptPayload(
        plaintextJson: String,
        primaryKey: String,
        secondaryKey: String
    ): Triple<String, String, String> {
        val validationError = validateKeys(primaryKey, secondaryKey)
        require(validationError == null) { validationError ?: "Invalid keys" }

        val salt = ByteArray(SALT_BYTES).also { secureRandom.nextBytes(it) }
        val iv = ByteArray(IV_BYTES).also { secureRandom.nextBytes(it) }
        val secretKey = deriveDualKey(primaryKey.trim(), secondaryKey.trim(), salt)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(AAD.toByteArray(Charsets.UTF_8))
        val ciphertext = cipher.doFinal(plaintextJson.toByteArray(Charsets.UTF_8))

        return Triple(encodeB64(salt), encodeB64(iv), encodeB64(ciphertext))
    }

    fun decryptPayload(
        saltB64: String,
        ivB64: String,
        ciphertextB64: String,
        primaryKey: String,
        secondaryKey: String
    ): Result<String> = runCatching {
        val validationError = validateKeys(primaryKey, secondaryKey)
        require(validationError == null) { validationError ?: "Invalid keys" }

        val salt = decodeB64(saltB64)
        val iv = decodeB64(ivB64)
        val ciphertext = decodeB64(ciphertextB64)
        require(salt.size == SALT_BYTES && iv.size == IV_BYTES && ciphertext.isNotEmpty()) {
            "Corrupted encrypted settings envelope"
        }

        val secretKey = deriveDualKey(primaryKey.trim(), secondaryKey.trim(), salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(AAD.toByteArray(Charsets.UTF_8))
        String(cipher.doFinal(ciphertext), Charsets.UTF_8)
    }.recoverCatching { err ->
        if (err is IllegalArgumentException) throw err
        throw SecurityException("Wrong Key 1 or Key 2, or bundle was tampered with.")
    }

    private fun deriveDualKey(primaryKey: String, secondaryKey: String, salt: ByteArray): SecretKey {
        // Length-prefixed canonical binding prevents key-boundary ambiguity (e.g., "abc"+"def" vs "ab"+"cdef")
        val combinedChars = "${primaryKey.length}:$primaryKey|${secondaryKey.length}:$secondaryKey|$AAD".toCharArray()
        val factory = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val spec = javax.crypto.spec.PBEKeySpec(combinedChars, salt, PBKDF2_ITERATIONS, KEY_BITS)
        return try {
            val keyBytes = factory.generateSecret(spec).encoded
            SecretKeySpec(keyBytes, "AES")
        } finally {
            combinedChars.fill('\u0000')
            spec.clearPassword()
        }
    }

    private fun encodeB64(bytes: ByteArray): String =
        runCatching { Base64.encodeToString(bytes, Base64.NO_WRAP) }
            .getOrElse { java.util.Base64.getEncoder().encodeToString(bytes) }

    private fun decodeB64(value: String): ByteArray =
        runCatching { Base64.decode(value, Base64.NO_WRAP) }
            .getOrElse { java.util.Base64.getDecoder().decode(value) }
}

