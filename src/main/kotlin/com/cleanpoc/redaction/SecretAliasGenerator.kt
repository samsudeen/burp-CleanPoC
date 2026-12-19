package com.cleanpoc.redaction

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Generates deterministic, non-reversible secret aliases derived from SHA-256
 * (first 3 uppercase hex characters of `ruleType + ":" + secretValue`).
 *
 * Example:
 * - `format("COOKIE", "abc123", consistentAliases = true, "[REDACTED_COOKIE]")` -> `"[COOKIE_#A1F]"`
 * - `format("COOKIE", "abc123", consistentAliases = false, "[REDACTED_COOKIE]")` -> `"[REDACTED_COOKIE]"`
 *
 * Same secret + rule type always maps to the exact same alias across captures without
 * exposing any characters of the original secret.
 */
object SecretAliasGenerator {
    private const val HASH_HEX_LENGTH = 3

    fun format(
        aliasType: String,
        originalSecret: String,
        consistentAliases: Boolean,
        genericPlaceholder: String,
    ): String {
        if (!consistentAliases) return genericPlaceholder
        val normalizedType = aliasType.uppercase()
        val hex = shortHash(normalizedType, originalSecret)
        return "[${normalizedType}_#$hex]"
    }

    fun shortHash(aliasType: String, originalSecret: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val input = "${aliasType.uppercase()}:$originalSecret".toByteArray(StandardCharsets.UTF_8)
        val hash = digest.digest(input)
        // First 2 bytes give 4 hex characters; take first 3 uppercase hex chars.
        val hex4 = String.format("%02X%02X", hash[0].toInt() and 0xFF, hash[1].toInt() and 0xFF)
        return hex4.substring(0, HASH_HEX_LENGTH)
    }
}
