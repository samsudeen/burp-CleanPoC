package com.cleanpoc.settings

import burp.api.montoya.persistence.Preferences
import com.cleanpoc.redaction.DefaultRuleId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SettingsStoreTest {

    @Test
    fun `loads safe defaults and round-trips preferences through Montoya Preferences API`() {
        val fakePrefs = FakeMontoyaPreferences()
        val store = MontoyaPreferencesStore(fakePrefs)

        val defaults = store.load()
        assertTrue(defaults.prettyPrintJson)
        assertTrue(defaults.consistentAliases)
        assertTrue(defaults.truncateLargeBodies)
        assertTrue(defaults.includeResponse)
        assertEquals(2, defaults.normalizedPngScale)
        assertTrue(DefaultRuleId.QUERY_SECRETS.id in defaults.enabledRuleIds)
        assertFalse(DefaultRuleId.PRIVATE_IPV4.id in defaults.enabledRuleIds)

        val updated = CleanPoCSettings(
            enabledRuleIds = setOf(
                DefaultRuleId.AUTHORIZATION.id,
                DefaultRuleId.PRIVATE_IPV4.id,
                DefaultRuleId.CUSTOM_REGEX.id,
            ),
            prettyPrintJson = false,
            consistentAliases = false,
            customRegexPattern = """ACCT-\d{6}""",
            customRegexReplacement = "[REDACTED_ACCT]",
            pngScale = 1,
            truncateLargeBodies = false,
            includeResponse = false,
        )
        store.save(updated)

        val reloaded = store.load()
        assertEquals(updated, reloaded)
    }

    private class FakeMontoyaPreferences : Preferences {
        private val strings = mutableMapOf<String, String>()
        private val booleans = mutableMapOf<String, Boolean>()
        private val bytes = mutableMapOf<String, Byte>()
        private val shorts = mutableMapOf<String, Short>()
        private val integers = mutableMapOf<String, Int>()
        private val longs = mutableMapOf<String, Long>()

        override fun getString(key: String): String? = strings[key]
        override fun setString(key: String, value: String) { strings[key] = value }
        override fun deleteString(key: String) { strings.remove(key) }
        override fun stringKeys(): Set<String> = strings.keys.toSet()

        override fun getBoolean(key: String): Boolean? = booleans[key]
        override fun setBoolean(key: String, value: Boolean) { booleans[key] = value }
        override fun deleteBoolean(key: String) { booleans.remove(key) }
        override fun booleanKeys(): Set<String> = booleans.keys.toSet()

        override fun getByte(key: String): Byte? = bytes[key]
        override fun setByte(key: String, value: Byte) { bytes[key] = value }
        override fun deleteByte(key: String) { bytes.remove(key) }
        override fun byteKeys(): Set<String> = bytes.keys.toSet()

        override fun getShort(key: String): Short? = shorts[key]
        override fun setShort(key: String, value: Short) { shorts[key] = value }
        override fun deleteShort(key: String) { shorts.remove(key) }
        override fun shortKeys(): Set<String> = shorts.keys.toSet()

        override fun getInteger(key: String): Int? = integers[key]
        override fun setInteger(key: String, value: Int) { integers[key] = value }
        override fun deleteInteger(key: String) { integers.remove(key) }
        override fun integerKeys(): Set<String> = integers.keys.toSet()

        override fun getLong(key: String): Long? = longs[key]
        override fun setLong(key: String, value: Long) { longs[key] = value }
        override fun deleteLong(key: String) { longs.remove(key) }
        override fun longKeys(): Set<String> = longs.keys.toSet()
    }
}
