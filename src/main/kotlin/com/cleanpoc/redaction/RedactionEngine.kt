package com.cleanpoc.redaction

import com.cleanpoc.format.BodyPrettyPrinter
import com.cleanpoc.model.PoCCapture
import com.cleanpoc.model.RedactedPoC
import java.util.regex.PatternSyntaxException

/**
 * Stateless, thread-safe formatting and redaction pipeline that optionally pretty-prints
 * valid JSON bodies and executes enabled [RedactionRule]s plus per-capture manual overrides.
 */
class RedactionEngine(
    private val extraRules: List<RedactionRule> = emptyList(),
) {
    private val builtInRules: List<RedactionRule> = listOf(
        AuthorizationRedactionRule(),
        CookieRedactionRule(),
        QuerySecretsRedactionRule(),
        ApiKeyRedactionRule(),
        JwtRedactionRule(),
        EmailRedactionRule(),
        PrivateIpv4RedactionRule(),
    )

    fun redact(capture: PoCCapture, config: RedactionConfig): RedactedPoC {
        val counts = linkedMapOf<String, Int>()
        val manualTerms = capture.manualRedactions

        val redactedRequest = redactMessage(capture.rawRequest, config, manualTerms, counts)
        val redactedResponse = capture.rawResponse?.let { response ->
            redactMessage(response, config, manualTerms, counts)
        }
        val redactedDisplayUrl = redactMessage(
            rawMessage = capture.displayUrl,
            config = config.copy(prettyPrintJson = false),
            manualRedactions = manualTerms,
            aggregateCounts = mutableMapOf(),
        )

        return RedactedPoC(
            capture = capture,
            redactedRequest = redactedRequest,
            redactedResponse = redactedResponse,
            redactionsByRule = counts.toMap(),
            redactedDisplayUrl = redactedDisplayUrl,
        )
    }

    fun redactText(
        rawHttpMessage: String,
        config: RedactionConfig,
        manualRedactions: List<String> = emptyList(),
    ): RedactionResult {
        val counts = linkedMapOf<String, Int>()
        val redacted = redactMessage(rawHttpMessage, config, manualRedactions, counts)
        return RedactionResult(text = redacted, replacements = counts.values.sum())
    }

    private fun redactMessage(
        rawMessage: String,
        config: RedactionConfig,
        manualRedactions: List<String>,
        aggregateCounts: MutableMap<String, Int>,
    ): String {
        var current = normalizeLineEndings(rawMessage)
        if (config.prettyPrintJson) {
            current = BodyPrettyPrinter.prettyPrintHttpMessage(current)
        }

        val activeRules = buildActiveRuleList(config, manualRedactions)

        for (rule in activeRules) {
            val result = rule.apply(current, config.consistentAliases)
            current = result.text
            if (result.replacements > 0) {
                aggregateCounts[rule.id] = (aggregateCounts[rule.id] ?: 0) + result.replacements
            }
        }

        return current
    }

    private fun buildActiveRuleList(
        config: RedactionConfig,
        manualRedactions: List<String>,
    ): List<RedactionRule> {
        val rules = mutableListOf<RedactionRule>()
        for (rule in builtInRules) {
            if (rule.id in config.enabledRuleIds) {
                rules.add(rule)
            }
        }
        for (rule in extraRules) {
            if (rule.id in config.enabledRuleIds) {
                rules.add(rule)
            }
        }
        if (DefaultRuleId.CUSTOM_REGEX.id in config.enabledRuleIds && config.customRegexPattern.isNotBlank()) {
            rules.add(
                CustomRegexRedactionRule(
                    pattern = config.customRegexPattern,
                    replacementLabel = config.customRegexReplacement,
                )
            )
        }
        if (manualRedactions.isNotEmpty()) {
            rules.add(ManualSelectionRedactionRule(manualRedactions))
        }
        return rules
    }

    companion object {
        fun normalizeLineEndings(text: String): String =
            text.replace("\r\n", "\n").replace("\r", "\n")

        /**
         * Validates a custom regular expression. Returns null if valid or blank,
         * otherwise returns a concise single-line error description for display in the UI.
         */
        fun validateCustomRegex(pattern: String): String? {
            if (pattern.isBlank()) return null
            return try {
                Regex(pattern)
                null
            } catch (ex: PatternSyntaxException) {
                ex.description ?: ex.message ?: "Invalid regular expression"
            }
        }
    }
}
