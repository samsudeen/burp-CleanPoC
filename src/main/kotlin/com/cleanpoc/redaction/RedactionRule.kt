package com.cleanpoc.redaction

/**
 * Identifiers and metadata for built-in CleanPoC redaction rules.
 */
enum class DefaultRuleId(
    val id: String,
    val displayName: String,
    val description: String,
    val defaultEnabled: Boolean,
) {
    AUTHORIZATION(
        id = "authorization",
        displayName = "Authorization / Bearer Tokens",
        description = "Masks Bearer, Basic, Api-Key, and Token values in Authorization headers.",
        defaultEnabled = true,
    ),
    COOKIES(
        id = "cookies",
        displayName = "Cookies & Set-Cookie",
        description = "Masks cookie values while preserving cookie names and Set-Cookie attributes.",
        defaultEnabled = true,
    ),
    API_KEYS(
        id = "api_keys",
        displayName = "API Keys & Secrets",
        description = "Masks API key/CSRF/auth headers, secret form/JSON fields, and cloud provider tokens.",
        defaultEnabled = true,
    ),
    QUERY_SECRETS(
        id = "query_secrets",
        displayName = "URL Query Secrets",
        description = "Masks sensitive URL query parameters (access_token=, code=, secret=, password=, token=).",
        defaultEnabled = true,
    ),
    EMAILS(
        id = "emails",
        displayName = "Email Addresses",
        description = "Partially masks email addresses (alice.smith@client.com -> a***@client.com).",
        defaultEnabled = true,
    ),
    JWTS(
        id = "jwts",
        displayName = "JWTs in JSON / Body",
        description = "Masks compact JSON Web Tokens anywhere in headers, query strings, or bodies.",
        defaultEnabled = true,
    ),
    PRIVATE_IPV4(
        id = "private_ipv4",
        displayName = "Private / Internal IPv4",
        description = "Masks RFC 1918 private IPv4 addresses (10.x.x.x, 172.16-31.x.x, 192.168.x.x).",
        defaultEnabled = false,
    ),
    CUSTOM_REGEX(
        id = "custom_regex",
        displayName = "Custom Regex",
        description = "Masks matches of a user-defined regular expression with a custom label.",
        defaultEnabled = false,
    ),
}

/**
 * Outcome of executing a single [RedactionRule] on an HTTP message.
 */
data class RedactionResult(
    val text: String,
    val replacements: Int,
)

/**
 * User-configurable formatting and redaction pipeline configuration.
 */
data class RedactionConfig(
    val enabledRuleIds: Set<String> = DEFAULT_ENABLED_RULES,
    val customRegexPattern: String = "",
    val customRegexReplacement: String = DEFAULT_CUSTOM_REPLACEMENT,
    val prettyPrintJson: Boolean = true,
    val consistentAliases: Boolean = true,
) {
    fun isEnabled(ruleId: DefaultRuleId): Boolean = ruleId.id in enabledRuleIds

    fun withRuleToggled(ruleId: DefaultRuleId, enabled: Boolean): RedactionConfig {
        val updated = if (enabled) enabledRuleIds + ruleId.id else enabledRuleIds - ruleId.id
        return copy(enabledRuleIds = updated)
    }

    companion object {
        const val DEFAULT_CUSTOM_REPLACEMENT = "[REDACTED_CUSTOM]"
        const val MANUAL_REDACTION_RULE_ID = "manual_selection"
        const val MANUAL_REDACTION_LABEL = "[REDACTED]"

        val DEFAULT_ENABLED_RULES: Set<String> = DefaultRuleId.entries
            .filter { it.defaultEnabled }
            .map { it.id }
            .toSet()
    }
}

/**
 * Modular, stateless redaction rule contract.
 * All implementations must be thread-safe and treat input as untrusted text.
 */
interface RedactionRule {
    val id: String
    val displayName: String
    val description: String

    fun apply(httpMessage: String, consistentAliases: Boolean = false): RedactionResult
}

internal data class HttpMessageParts(
    val startLine: String,
    val headerLines: List<String>,
    val hasBodySeparator: Boolean,
    val body: String,
) {
    fun reassemble(): String {
        val sb = StringBuilder()
        sb.append(startLine)
        for (line in headerLines) {
            sb.append('\n').append(line)
        }
        if (hasBodySeparator) {
            sb.append("\n\n").append(body)
        }
        return sb.toString()
    }
}

internal object HttpMessageSplitter {
    /**
     * Matches both generic redaction labels (`[REDACTED]`, `[REDACTED_JWT]`, ...) and
     * deterministic hash aliases (`[JWT_#B4C]`, `[COOKIE_#A1F]`, `[API_KEY_#9F2]`, ...).
     */
    const val PLACEHOLDER_PATTERN = """\[(?:REDACTED(?:_[A-Z0-9_]+)?|[A-Z][A-Z0-9_]*_#[0-9A-F]{3,8})]"""

    private val ALREADY_REDACTED_REGEX = Regex("^$PLACEHOLDER_PATTERN$")
    private val CONTAINS_PLACEHOLDER_REGEX = Regex(PLACEHOLDER_PATTERN)

    fun isAlreadyRedacted(value: String): Boolean = ALREADY_REDACTED_REGEX.matches(value.trim())

    fun containsPlaceholder(value: String): Boolean = CONTAINS_PLACEHOLDER_REGEX.containsMatchIn(value)

    fun split(normalizedMessage: String): HttpMessageParts {
        if (normalizedMessage.isEmpty()) {
            return HttpMessageParts("", emptyList(), false, "")
        }

        val separatorIndex = normalizedMessage.indexOf("\n\n")
        val headBlock: String
        val hasBodySeparator: Boolean
        val body: String

        if (separatorIndex >= 0) {
            headBlock = normalizedMessage.substring(0, separatorIndex)
            hasBodySeparator = true
            body = normalizedMessage.substring(separatorIndex + 2)
        } else {
            headBlock = normalizedMessage
            hasBodySeparator = false
            body = ""
        }

        val lines = headBlock.split('\n')
        val startLine = lines.firstOrNull().orEmpty()
        val headerLines = if (lines.size > 1) lines.subList(1, lines.size) else emptyList()

        return HttpMessageParts(
            startLine = startLine,
            headerLines = headerLines,
            hasBodySeparator = hasBodySeparator,
            body = body,
        )
    }
}

/**
 * Rule 1: Masks Authorization and Proxy-Authorization headers (Bearer, Basic, Api-Key, Token, etc.).
 */
class AuthorizationRedactionRule : RedactionRule {
    override val id: String = DefaultRuleId.AUTHORIZATION.id
    override val displayName: String = DefaultRuleId.AUTHORIZATION.displayName
    override val description: String = DefaultRuleId.AUTHORIZATION.description

    override fun apply(httpMessage: String, consistentAliases: Boolean): RedactionResult {
        val parts = HttpMessageSplitter.split(httpMessage)
        var count = 0

        val updatedHeaders = parts.headerLines.map { line ->
            val match = AUTH_HEADER_REGEX.matchEntire(line) ?: return@map line
            val headerName = match.groupValues[1]
            val rawValue = match.groupValues[2].trim()
            if (rawValue.isEmpty() || HttpMessageSplitter.containsPlaceholder(rawValue)) {
                return@map line
            }

            count++
            val schemeMatch = SCHEME_VALUE_REGEX.matchEntire(rawValue)
            if (schemeMatch != null) {
                val scheme = schemeMatch.groupValues[1]
                val credential = schemeMatch.groupValues[2].trim()
                val (aliasType, generic) = when (scheme.lowercase()) {
                    "bearer" -> "JWT" to "[REDACTED_JWT]"
                    "basic" -> "BASIC" to "[REDACTED_BASIC]"
                    "api-key", "apikey" -> "API_KEY" to "[REDACTED_API_KEY]"
                    "token" -> "TOKEN" to "[REDACTED_TOKEN]"
                    "digest" -> "DIGEST" to "[REDACTED_DIGEST]"
                    "aws4-hmac-sha256" -> "AWS_SIG" to "[REDACTED_AWS_SIG]"
                    else -> "AUTH" to "[REDACTED_AUTH]"
                }
                val replacement = SecretAliasGenerator.format(aliasType, credential, consistentAliases, generic)
                "$headerName: $scheme $replacement"
            } else {
                val replacement = SecretAliasGenerator.format("AUTH", rawValue, consistentAliases, "[REDACTED_AUTH]")
                "$headerName: $replacement"
            }
        }

        return RedactionResult(
            text = parts.copy(headerLines = updatedHeaders).reassemble(),
            replacements = count,
        )
    }

    companion object {
        private val AUTH_HEADER_REGEX = Regex("""^(Authorization|Proxy-Authorization)\s*:\s*(.*)$""", RegexOption.IGNORE_CASE)
        private val SCHEME_VALUE_REGEX = Regex("""^([A-Za-z0-9._-]+)\s+(.+)$""")
    }
}

/**
 * Rule 2: Masks Cookie and Set-Cookie values while preserving cookie names and attributes.
 */
class CookieRedactionRule : RedactionRule {
    override val id: String = DefaultRuleId.COOKIES.id
    override val displayName: String = DefaultRuleId.COOKIES.displayName
    override val description: String = DefaultRuleId.COOKIES.description

    override fun apply(httpMessage: String, consistentAliases: Boolean): RedactionResult {
        val parts = HttpMessageSplitter.split(httpMessage)
        var count = 0

        val updatedHeaders = parts.headerLines.map { line ->
            val cookieMatch = COOKIE_HEADER_REGEX.matchEntire(line)
            if (cookieMatch != null) {
                val headerName = cookieMatch.groupValues[1]
                val rawValue = cookieMatch.groupValues[2]
                val segments = rawValue.split(';')
                val maskedSegments = segments.map { segment ->
                    val eqIdx = segment.indexOf('=')
                    if (eqIdx <= 0) {
                        segment
                    } else {
                        val namePart = segment.substring(0, eqIdx)
                        val valuePart = segment.substring(eqIdx + 1)
                        val trimmedName = namePart.trim().lowercase()
                        val trimmedVal = valuePart.trim()
                        if (trimmedName in COOKIE_ATTRIBUTES || trimmedVal.isEmpty() || HttpMessageSplitter.isAlreadyRedacted(trimmedVal)) {
                            segment
                        } else {
                            count++
                            val replacement = SecretAliasGenerator.format(
                                aliasType = "COOKIE",
                                originalSecret = trimmedVal,
                                consistentAliases = consistentAliases,
                                genericPlaceholder = "[REDACTED_COOKIE]",
                            )
                            "$namePart=$replacement"
                        }
                    }
                }
                return@map "$headerName: ${maskedSegments.joinToString(";")}"
            }

            val setCookieMatch = SET_COOKIE_HEADER_REGEX.matchEntire(line)
            if (setCookieMatch != null) {
                val headerName = setCookieMatch.groupValues[1]
                val rawValue = setCookieMatch.groupValues[2]
                val semiIdx = rawValue.indexOf(';')
                val firstPair = if (semiIdx >= 0) rawValue.substring(0, semiIdx) else rawValue
                val attributesSuffix = if (semiIdx >= 0) rawValue.substring(semiIdx) else ""

                val eqIdx = firstPair.indexOf('=')
                if (eqIdx <= 0) {
                    return@map line
                }
                val cookieName = firstPair.substring(0, eqIdx)
                val cookieVal = firstPair.substring(eqIdx + 1).trim()
                if (cookieVal.isEmpty() || HttpMessageSplitter.isAlreadyRedacted(cookieVal)) {
                    return@map line
                }
                count++
                val replacement = SecretAliasGenerator.format(
                    aliasType = "COOKIE",
                    originalSecret = cookieVal,
                    consistentAliases = consistentAliases,
                    genericPlaceholder = "[REDACTED_COOKIE]",
                )
                return@map "$headerName: $cookieName=$replacement$attributesSuffix"
            }

            line
        }

        return RedactionResult(
            text = parts.copy(headerLines = updatedHeaders).reassemble(),
            replacements = count,
        )
    }

    companion object {
        private val COOKIE_HEADER_REGEX = Regex("""^(Cookie)\s*:\s*(.*)$""", RegexOption.IGNORE_CASE)
        private val SET_COOKIE_HEADER_REGEX = Regex("""^(Set-Cookie)\s*:\s*(.*)$""", RegexOption.IGNORE_CASE)
        val COOKIE_ATTRIBUTES = setOf("path", "domain", "expires", "max-age", "samesite", "priority")
    }
}

/**
 * Rule 3: Masks common API key / auth / CSRF headers, secret query/form parameters,
 * JSON secret fields, and known cloud/SaaS token formats.
 */
class ApiKeyRedactionRule : RedactionRule {
    override val id: String = DefaultRuleId.API_KEYS.id
    override val displayName: String = DefaultRuleId.API_KEYS.displayName
    override val description: String = DefaultRuleId.API_KEYS.description

    override fun apply(httpMessage: String, consistentAliases: Boolean): RedactionResult {
        val parts = HttpMessageSplitter.split(httpMessage)
        var count = 0

        // 1. Mask api_key/token params in start line
        val (redactedStartLine, startLineCount) = maskKeyValueParams(parts.startLine, consistentAliases)
        count += startLineCount

        // 2. Mask sensitive HTTP headers
        val updatedHeaders = parts.headerLines.map { line ->
            val colonIdx = line.indexOf(':')
            if (colonIdx <= 0) return@map line

            val headerName = line.substring(0, colonIdx).trim()
            val rawValue = line.substring(colonIdx + 1).trim()
            if (rawValue.isEmpty() || HttpMessageSplitter.isAlreadyRedacted(rawValue)) {
                return@map line
            }

            val lowerName = headerName.lowercase()
            if (isSensitiveHeader(lowerName)) {
                count++
                val (aliasType, generic) = when {
                    lowerName.contains("api") && lowerName.contains("key") -> "API_KEY" to "[REDACTED_API_KEY]"
                    lowerName == "ocp-apim-subscription-key" || lowerName == "x-functions-key" -> "API_KEY" to "[REDACTED_API_KEY]"
                    lowerName.contains("csrf") || lowerName.contains("xsrf") -> "CSRF_TOKEN" to "[REDACTED_CSRF_TOKEN]"
                    lowerName.contains("token") -> "TOKEN" to "[REDACTED_TOKEN]"
                    else -> "SECRET" to "[REDACTED_SECRET]"
                }
                val replacement = SecretAliasGenerator.format(aliasType, rawValue, consistentAliases, generic)
                "$headerName: $replacement"
            } else if (lowerName == "referer" || lowerName == "location") {
                val (maskedVal, c) = maskKeyValueParams(rawValue, consistentAliases)
                count += c
                "$headerName: $maskedVal"
            } else {
                line
            }
        }

        // 3. Mask body form/query params and JSON secrets
        var body = parts.body
        if (body.isNotEmpty()) {
            val (jsonMasked, jsonCount) = maskJsonSecrets(body, consistentAliases)
            body = jsonMasked
            count += jsonCount

            val (kvMasked, kvCount) = maskKeyValueParams(body, consistentAliases)
            body = kvMasked
            count += kvCount
        }

        // 4. Mask standalone provider tokens anywhere in the message
        val reassembled = parts.copy(
            startLine = redactedStartLine,
            headerLines = updatedHeaders,
            body = body,
        ).reassemble()

        val (finalText, providerCount) = maskProviderSecrets(reassembled, consistentAliases)
        count += providerCount

        return RedactionResult(text = finalText, replacements = count)
    }

    private fun isSensitiveHeader(lowerHeaderName: String): Boolean {
        if (lowerHeaderName in EXACT_SENSITIVE_HEADERS) return true
        return SENSITIVE_HEADER_SUFFIXES.any { lowerHeaderName.endsWith(it) }
    }

    private fun maskKeyValueParams(input: String, consistentAliases: Boolean): Pair<String, Int> {
        var count = 0
        val result = PARAM_SECRET_REGEX.replace(input) { match ->
            val key = match.groupValues[1]
            val value = match.groupValues[2]
            if (HttpMessageSplitter.isAlreadyRedacted(value)) {
                match.value
            } else {
                count++
                val (aliasType, generic) = if (key.lowercase().contains("api")) {
                    "API_KEY" to "[REDACTED_API_KEY]"
                } else {
                    "SECRET" to "[REDACTED_SECRET]"
                }
                val replacement = SecretAliasGenerator.format(aliasType, value, consistentAliases, generic)
                "$key=$replacement"
            }
        }
        return result to count
    }

    private fun maskJsonSecrets(input: String, consistentAliases: Boolean): Pair<String, Int> {
        var count = 0
        val result = JSON_SECRET_REGEX.replace(input) { match ->
            val key = match.groupValues[1]
            val separator = match.groupValues[2]
            val value = match.groupValues[3]
            if (value.isEmpty() || HttpMessageSplitter.isAlreadyRedacted(value)) {
                match.value
            } else {
                count++
                val (aliasType, generic) = when {
                    key.lowercase().contains("api") -> "API_KEY" to "[REDACTED_API_KEY]"
                    key.lowercase().contains("password") || key.lowercase().contains("passwd") -> "PASSWORD" to "[REDACTED_PASSWORD]"
                    else -> "SECRET" to "[REDACTED_SECRET]"
                }
                val replacement = SecretAliasGenerator.format(aliasType, value, consistentAliases, generic)
                "\"$key\"$separator\"$replacement\""
            }
        }
        return result to count
    }

    private fun maskProviderSecrets(input: String, consistentAliases: Boolean): Pair<String, Int> {
        var text = input
        var count = 0
        for (spec in PROVIDER_SECRET_PATTERNS) {
            text = spec.regex.replace(text) { match ->
                count++
                SecretAliasGenerator.format(spec.aliasType, match.value, consistentAliases, spec.genericPlaceholder)
            }
        }
        return text to count
    }

    private data class ProviderPatternSpec(
        val regex: Regex,
        val aliasType: String,
        val genericPlaceholder: String,
    )

    companion object {
        val EXACT_SENSITIVE_HEADERS = setOf(
            "x-api-key",
            "api-key",
            "apikey",
            "x-auth-token",
            "x-csrf-token",
            "x-xsrf-token",
            "csrf-token",
            "xsrf-token",
            "x-access-token",
            "access-token",
            "x-secret-key",
            "x-session-token",
            "x-amz-security-token",
            "x-amz-credential",
            "x-functions-key",
            "ocp-apim-subscription-key",
            "private-token",
            "x-private-token",
            "x-client-secret",
            "x-master-key",
            "x-token",
        )

        val SENSITIVE_HEADER_SUFFIXES = listOf(
            "-api-key",
            "-auth-token",
            "-access-token",
            "-secret-key",
            "-csrf-token",
            "-xsrf-token",
            "-client-secret",
        )

        private val PARAM_SECRET_REGEX = Regex(
            """(?<![A-Za-z0-9_])(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|csrf[_-]?token|xsrf[_-]?token|session[_-]?token)=(?!${HttpMessageSplitter.PLACEHOLDER_PATTERN})([^&\s#"',;)}\]]+)""",
            RegexOption.IGNORE_CASE,
        )

        private val JSON_SECRET_REGEX = Regex(
            """"(api[_-]?key|apiKey|apikey|access[_-]?token|accessToken|auth[_-]?token|authToken|refresh[_-]?token|refreshToken|client[_-]?secret|clientSecret|secret[_-]?key|secretKey|private[_-]?key|privateKey|csrf[_-]?token|csrfToken|password|passwd)"(\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"""",
            RegexOption.IGNORE_CASE,
        )

        private val PROVIDER_SECRET_PATTERNS: List<ProviderPatternSpec> = listOf(
            ProviderPatternSpec(Regex("""\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"""), "AWS_KEY", "[REDACTED_AWS_KEY]"),
            ProviderPatternSpec(Regex("""\b(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"""), "GITHUB_TOKEN", "[REDACTED_GITHUB_TOKEN]"),
            ProviderPatternSpec(Regex("""\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"""), "STRIPE_KEY", "[REDACTED_STRIPE_KEY]"),
            ProviderPatternSpec(Regex("""\bxox[baprs]-[0-9A-Za-z-]{10,}\b"""), "SLACK_TOKEN", "[REDACTED_SLACK_TOKEN]"),
            ProviderPatternSpec(Regex("""\bAIza[0-9A-Za-z\-_]{35}\b"""), "API_KEY", "[REDACTED_API_KEY]"),
        )
    }
}

/**
 * Rule 4: Masks sensitive URL query parameters (access_token=, code=, secret=, password=, token=, etc.)
 * in request lines, Location/Referer headers, and embedded URLs within bodies.
 */
class QuerySecretsRedactionRule : RedactionRule {
    override val id: String = DefaultRuleId.QUERY_SECRETS.id
    override val displayName: String = DefaultRuleId.QUERY_SECRETS.displayName
    override val description: String = DefaultRuleId.QUERY_SECRETS.description

    override fun apply(httpMessage: String, consistentAliases: Boolean): RedactionResult {
        val parts = HttpMessageSplitter.split(httpMessage)
        var count = 0

        // 1. Request line query string (e.g., GET /oauth/callback?code=abc&state=1 HTTP/1.1)
        val (maskedStartLine, startCount) = maskQueryStringInSegment(parts.startLine, consistentAliases)
        count += startCount

        // 2. URL-bearing headers (Referer, Location, Origin, Refresh, etc.)
        val updatedHeaders = parts.headerLines.map { line ->
            val colonIdx = line.indexOf(':')
            if (colonIdx <= 0) return@map line
            val headerName = line.substring(0, colonIdx).trim()
            val lower = headerName.lowercase()
            if (lower in URL_HEADERS || line.contains("://")) {
                val rawValue = line.substring(colonIdx + 1)
                val (maskedVal, c) = maskQueryStringInSegment(rawValue, consistentAliases)
                count += c
                "$headerName:$maskedVal"
            } else {
                line
            }
        }

        // 3. Embedded http(s):// URLs inside response/request bodies
        val maskedBody = if (parts.body.contains('?')) {
            EMBEDDED_URL_REGEX.replace(parts.body) { urlMatch ->
                val (maskedUrl, c) = maskQueryStringInSegment(urlMatch.value, consistentAliases)
                count += c
                maskedUrl
            }
        } else {
            parts.body
        }

        return RedactionResult(
            text = parts.copy(
                startLine = maskedStartLine,
                headerLines = updatedHeaders,
                body = maskedBody,
            ).reassemble(),
            replacements = count,
        )
    }

    private fun maskQueryStringInSegment(segment: String, consistentAliases: Boolean): Pair<String, Int> {
        val qIdx = segment.indexOf('?')
        if (qIdx < 0 || qIdx == segment.lastIndex) return segment to 0

        val prefix = segment.substring(0, qIdx + 1)
        val rest = segment.substring(qIdx + 1)
        var count = 0

        val maskedRest = QUERY_SECRET_PARAM_REGEX.replace(rest) { match ->
            val delimiter = match.groupValues[1]
            val key = match.groupValues[2]
            val value = match.groupValues[3]
            if (value.isEmpty() || HttpMessageSplitter.isAlreadyRedacted(value)) {
                match.value
            } else {
                count++
                val (aliasType, generic) = when (key.lowercase()) {
                    "password", "passwd", "pwd" -> "PASSWORD" to "[REDACTED_PASSWORD]"
                    "api_key", "apikey", "api-key" -> "API_KEY" to "[REDACTED_API_KEY]"
                    "code" -> "CODE" to "[REDACTED_CODE]"
                    else -> "SECRET" to "[REDACTED_SECRET]"
                }
                val replacement = SecretAliasGenerator.format(aliasType, value, consistentAliases, generic)
                "$delimiter$key=$replacement"
            }
        }

        return (prefix + maskedRest) to count
    }

    companion object {
        private val URL_HEADERS = setOf("referer", "location", "content-location", "link", "refresh")

        private val EMBEDDED_URL_REGEX = Regex("""https?://[^\s"'<>\\]+""")

        private val QUERY_SECRET_PARAM_REGEX = Regex(
            """(^|&)(access_token|code|secret|password|passwd|pwd|token|auth_token|id_token|refresh_token|client_secret|api_key|apikey|api-key|private_key|secret_key|session_token|csrf_token|xsrf_token|sig|signature)=(?!${HttpMessageSplitter.PLACEHOLDER_PATTERN})([^&\s#"',;<>)}\]\\]+)""",
            RegexOption.IGNORE_CASE,
        )
    }
}

/**
 * Rule 5: Partially masks email addresses (alice.smith@client.com -> a***@client.com).
 */
class EmailRedactionRule : RedactionRule {
    override val id: String = DefaultRuleId.EMAILS.id
    override val displayName: String = DefaultRuleId.EMAILS.displayName
    override val description: String = DefaultRuleId.EMAILS.description

    override fun apply(httpMessage: String, consistentAliases: Boolean): RedactionResult {
        var count = 0
        val result = EMAIL_REGEX.replace(httpMessage) { match ->
            val firstChar = match.groupValues[1]
            val domain = match.groupValues[3]
            val tld = domain.substringAfterLast('.').lowercase()
            if (tld in IGNORED_ASSET_EXTENSIONS) {
                match.value
            } else {
                count++
                "$firstChar***@$domain"
            }
        }
        return RedactionResult(text = result, replacements = count)
    }

    companion object {
        val EMAIL_REGEX = Regex(
            """(?<![A-Za-z0-9._%+\-*])([A-Za-z0-9])([A-Za-z0-9._%+\-]*)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)"""
        )

        val IGNORED_ASSET_EXTENSIONS = setOf(
            "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "woff", "woff2",
        )
    }
}

/**
 * Rule 6: Masks compact JSON Web Tokens anywhere in the HTTP message.
 */
class JwtRedactionRule : RedactionRule {
    override val id: String = DefaultRuleId.JWTS.id
    override val displayName: String = DefaultRuleId.JWTS.displayName
    override val description: String = DefaultRuleId.JWTS.description

    override fun apply(httpMessage: String, consistentAliases: Boolean): RedactionResult {
        var count = 0
        val result = JWT_REGEX.replace(httpMessage) { match ->
            count++
            SecretAliasGenerator.format("JWT", match.value, consistentAliases, "[REDACTED_JWT]")
        }
        return RedactionResult(text = result, replacements = count)
    }

    companion object {
        val JWT_REGEX = Regex("""eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+""")
    }
}

/**
 * Rule 7 (default OFF): Masks RFC 1918 private/internal IPv4 addresses
 * (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).
 */
class PrivateIpv4RedactionRule : RedactionRule {
    override val id: String = DefaultRuleId.PRIVATE_IPV4.id
    override val displayName: String = DefaultRuleId.PRIVATE_IPV4.displayName
    override val description: String = DefaultRuleId.PRIVATE_IPV4.description

    override fun apply(httpMessage: String, consistentAliases: Boolean): RedactionResult {
        var count = 0
        val result = PRIVATE_IPV4_REGEX.replace(httpMessage) { match ->
            count++
            SecretAliasGenerator.format("INTERNAL_IP", match.value, consistentAliases, "[REDACTED_INTERNAL_IP]")
        }
        return RedactionResult(text = result, replacements = count)
    }

    companion object {
        private const val OCTET = """(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"""
        private val PRIVATE_IPV4_REGEX = Regex(
            """(?<![0-9.])(?:10\.$OCTET\.$OCTET\.$OCTET|172\.(?:1[6-9]|2\d|3[01])\.$OCTET\.$OCTET|192\.168\.$OCTET\.$OCTET)(?![0-9.])"""
        )
    }
}

/**
 * Rule 8: User-supplied regular expression and replacement label.
 */
class CustomRegexRedactionRule(
    pattern: String,
    replacementLabel: String,
) : RedactionRule {
    override val id: String = DefaultRuleId.CUSTOM_REGEX.id
    override val displayName: String = DefaultRuleId.CUSTOM_REGEX.displayName
    override val description: String = DefaultRuleId.CUSTOM_REGEX.description

    private val compiledRegex: Regex? = pattern
        .takeIf { it.isNotBlank() }
        ?.let { runCatching { Regex(it) }.getOrNull() }

    private val safeReplacement: String = replacementLabel.ifBlank { RedactionConfig.DEFAULT_CUSTOM_REPLACEMENT }

    override fun apply(httpMessage: String, consistentAliases: Boolean): RedactionResult {
        val regex = compiledRegex ?: return RedactionResult(httpMessage, 0)
        var count = 0
        val result = regex.replace(httpMessage) { match ->
            if (match.value.isEmpty()) {
                ""
            } else {
                count++
                safeReplacement
            }
        }
        return RedactionResult(text = result, replacements = count)
    }
}

/**
 * Per-capture literal redaction rule driven by user text selections in the preview pane.
 * Matches terms longest-first using exact literal matching (regex metacharacters are escaped).
 */
class ManualSelectionRedactionRule(
    terms: List<String>,
    private val replacementLabel: String = RedactionConfig.MANUAL_REDACTION_LABEL,
) : RedactionRule {
    override val id: String = RedactionConfig.MANUAL_REDACTION_RULE_ID
    override val displayName: String = "Manual Selection"
    override val description: String = "Masks user-selected text spans for the current capture."

    private val normalizedTerms: List<String> = terms
        .map { it.replace("\r\n", "\n").replace("\r", "\n") }
        .filter { it.isNotEmpty() && !HttpMessageSplitter.isAlreadyRedacted(it) }
        .distinct()
        .sortedByDescending { it.length }

    override fun apply(httpMessage: String, consistentAliases: Boolean): RedactionResult {
        if (normalizedTerms.isEmpty()) return RedactionResult(httpMessage, 0)

        var current = httpMessage
        var count = 0
        for (term in normalizedTerms) {
            val literalRegex = Regex(Regex.escape(term))
            current = literalRegex.replace(current) {
                count++
                replacementLabel
            }
        }
        return RedactionResult(text = current, replacements = count)
    }
}
