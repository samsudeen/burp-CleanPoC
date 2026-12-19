package com.cleanpoc.settings

import burp.api.montoya.persistence.Preferences
import com.cleanpoc.model.ExportOptions
import com.cleanpoc.redaction.DefaultRuleId
import com.cleanpoc.redaction.RedactionConfig

/**
 * Persistent user preferences stored offline via Burp Suite's Montoya Preferences API.
 */
data class CleanPoCSettings(
    val enabledRuleIds: Set<String> = RedactionConfig.DEFAULT_ENABLED_RULES,
    val prettyPrintJson: Boolean = true,
    val consistentAliases: Boolean = true,
    val customRegexPattern: String = "",
    val customRegexReplacement: String = RedactionConfig.DEFAULT_CUSTOM_REPLACEMENT,
    val pngScale: Int = ExportOptions.DEFAULT_PNG_SCALE,
    val truncateLargeBodies: Boolean = true,
    val includeResponse: Boolean = true,
) {
    val normalizedPngScale: Int
        get() = if (pngScale == 1) 1 else 2

    fun toRedactionConfig(): RedactionConfig = RedactionConfig(
        enabledRuleIds = enabledRuleIds,
        customRegexPattern = customRegexPattern,
        customRegexReplacement = customRegexReplacement.ifBlank { RedactionConfig.DEFAULT_CUSTOM_REPLACEMENT },
        prettyPrintJson = prettyPrintJson,
        consistentAliases = consistentAliases,
    )
}

interface SettingsStore {
    fun load(): CleanPoCSettings
    fun save(settings: CleanPoCSettings)
}

/**
 * Offline-only persistence backed by `api.persistence().preferences()`.
 */
class MontoyaPreferencesStore(
    private val preferences: Preferences,
) : SettingsStore {

    override fun load(): CleanPoCSettings {
        val enabledRules = linkedSetOf<String>()
        for (rule in DefaultRuleId.entries) {
            val saved = runCatching { preferences.getBoolean(ruleKey(rule)) }.getOrNull()
            if (saved ?: rule.defaultEnabled) {
                enabledRules.add(rule.id)
            }
        }

        val prettyPrint = runCatching { preferences.getBoolean(KEY_PRETTY_PRINT_JSON) }.getOrNull() ?: true
        val consistentAliases = runCatching { preferences.getBoolean(KEY_CONSISTENT_ALIASES) }.getOrNull() ?: true
        val customPattern = runCatching { preferences.getString(KEY_CUSTOM_REGEX_PATTERN) }.getOrNull() ?: ""
        val customReplacement = runCatching { preferences.getString(KEY_CUSTOM_REGEX_REPLACEMENT) }
            .getOrNull()
            ?.takeIf { it.isNotBlank() }
            ?: RedactionConfig.DEFAULT_CUSTOM_REPLACEMENT
        val pngScale = (runCatching { preferences.getInteger(KEY_PNG_SCALE) }.getOrNull()
            ?: ExportOptions.DEFAULT_PNG_SCALE).let { if (it == 1) 1 else 2 }
        val truncateLargeBodies = runCatching { preferences.getBoolean(KEY_TRUNCATE_LARGE_BODIES) }.getOrNull() ?: true
        val includeResponse = runCatching { preferences.getBoolean(KEY_INCLUDE_RESPONSE) }.getOrNull() ?: true

        return CleanPoCSettings(
            enabledRuleIds = enabledRules.toSet(),
            prettyPrintJson = prettyPrint,
            consistentAliases = consistentAliases,
            customRegexPattern = customPattern,
            customRegexReplacement = customReplacement,
            pngScale = pngScale,
            truncateLargeBodies = truncateLargeBodies,
            includeResponse = includeResponse,
        )
    }

    override fun save(settings: CleanPoCSettings) {
        for (rule in DefaultRuleId.entries) {
            runCatching {
                preferences.setBoolean(ruleKey(rule), rule.id in settings.enabledRuleIds)
            }
        }
        runCatching { preferences.setBoolean(KEY_PRETTY_PRINT_JSON, settings.prettyPrintJson) }
        runCatching { preferences.setBoolean(KEY_CONSISTENT_ALIASES, settings.consistentAliases) }
        runCatching { preferences.setString(KEY_CUSTOM_REGEX_PATTERN, settings.customRegexPattern) }
        runCatching {
            preferences.setString(
                KEY_CUSTOM_REGEX_REPLACEMENT,
                settings.customRegexReplacement.ifBlank { RedactionConfig.DEFAULT_CUSTOM_REPLACEMENT },
            )
        }
        runCatching { preferences.setInteger(KEY_PNG_SCALE, settings.normalizedPngScale) }
        runCatching { preferences.setBoolean(KEY_TRUNCATE_LARGE_BODIES, settings.truncateLargeBodies) }
        runCatching { preferences.setBoolean(KEY_INCLUDE_RESPONSE, settings.includeResponse) }
    }

    companion object {
        private const val KEY_PREFIX = "cleanpoc."
        private const val KEY_PRETTY_PRINT_JSON = "${KEY_PREFIX}pretty_print_json"
        private const val KEY_CONSISTENT_ALIASES = "${KEY_PREFIX}consistent_aliases"
        private const val KEY_CUSTOM_REGEX_PATTERN = "${KEY_PREFIX}custom_regex.pattern"
        private const val KEY_CUSTOM_REGEX_REPLACEMENT = "${KEY_PREFIX}custom_regex.replacement"
        private const val KEY_PNG_SCALE = "${KEY_PREFIX}png_scale"
        private const val KEY_TRUNCATE_LARGE_BODIES = "${KEY_PREFIX}truncate_large_bodies"
        private const val KEY_INCLUDE_RESPONSE = "${KEY_PREFIX}include_response"

        fun ruleKey(rule: DefaultRuleId): String = "${KEY_PREFIX}rule.${rule.id}"
    }
}

/**
 * In-memory fallback store used in unit tests and standalone previews.
 */
class InMemorySettingsStore(
    initial: CleanPoCSettings = CleanPoCSettings(),
) : SettingsStore {
    @Volatile
    private var current: CleanPoCSettings = initial

    override fun load(): CleanPoCSettings = current

    override fun save(settings: CleanPoCSettings) {
        current = settings
    }
}
