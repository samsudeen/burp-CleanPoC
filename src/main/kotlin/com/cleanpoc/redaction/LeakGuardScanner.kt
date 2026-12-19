package com.cleanpoc.redaction

import com.cleanpoc.model.RedactedPoC

/**
 * A single category of potential unredacted sensitive data detected by [LeakGuardScanner].
 */
data class LeakFinding(
    val category: String,
    val count: Int,
    val suggestedRule: DefaultRuleId?,
)

/**
 * Result of running [LeakGuardScanner] on an already-redacted PoC prior to export.
 */
data class LeakScanReport(
    val findings: List<LeakFinding>,
) {
    val hasLeaks: Boolean
        get() = findings.isNotEmpty()

    val totalCount: Int
        get() = findings.sumOf { it.count }

    val suggestedRules: Set<DefaultRuleId>
        get() = findings.mapNotNull { it.suggestedRule }.toSet()

    fun formatBannerMessage(): String {
        if (!hasLeaks) return ""
        val noun = if (totalCount == 1) "secret" else "secrets"
        val categories = findings.joinToString(", ") { it.category }
        val actionHint = when {
            suggestedRules.size == 1 -> "click to enable rule"
            suggestedRules.size > 1 -> "click to enable rules"
            else -> "use Redact Selection or Custom Regex"
        }
        return "\u26A0 Leak Guard: $totalCount potential unredacted $noun ($categories) — $actionHint"
    }

    companion object {
        val EMPTY = LeakScanReport(emptyList())
    }
}

/**
 * Lightweight, zero-latency scanner that inspects already-redacted HTTP output to warn
 * pentesters before exporting if sensitive data slipped through (e.g., after disabling a rule).
 */
object LeakGuardScanner {
    private val AUTH_HEADER_REGEX = Regex(
        """^(Authorization|Proxy-Authorization)\s*:\s*(Bearer|Basic|Api-Key|ApiKey|Token|Digest|AWS4-HMAC-SHA256)\s+(.+)$""",
        RegexOption.IGNORE_CASE,
    )
    private val COOKIE_HEADER_REGEX = Regex("""^Cookie\s*:\s*(.*)$""", RegexOption.IGNORE_CASE)
    private val SET_COOKIE_HEADER_REGEX = Regex("""^Set-Cookie\s*:\s*(.*)$""", RegexOption.IGNORE_CASE)
    private val AWS_KEY_REGEX = Regex("""\b(?:AKIA|ASIA)[0-9A-Z]{16}\b""")
    private val OTHER_PROVIDER_KEY_REGEX = Regex(
        """\b(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z\-_]{35})\b"""
    )
    private val PEM_PRIVATE_KEY_REGEX = Regex("""-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----""")
    private val URL_QUERY_SECRET_REGEX = Regex(
        """(?:\?|&)(?:access_token|code|secret|password|passwd|pwd|client_secret|api_key|apikey)=(?!${HttpMessageSplitter.PLACEHOLDER_PATTERN})([^&\s#"',;<>)}\]\\]+)""",
        RegexOption.IGNORE_CASE,
    )

    fun scan(redactedPoC: RedactedPoC, includeResponse: Boolean = true): LeakScanReport {
        val messages = buildList {
            add(redactedPoC.redactedRequest)
            if (includeResponse && redactedPoC.redactedResponse != null) {
                add(redactedPoC.redactedResponse)
            }
        }
        return scanMessages(messages)
    }

    fun scanText(redactedHttpMessage: String): LeakScanReport =
        scanMessages(listOf(redactedHttpMessage))

    private fun scanMessages(messages: List<String>): LeakScanReport {
        var authHeaders = 0
        var jwts = 0
        var awsKeys = 0
        var privateKeys = 0
        var apiKeys = 0
        var cookies = 0
        var querySecrets = 0
        var emails = 0

        for (raw in messages) {
            val normalized = RedactionEngine.normalizeLineEndings(raw)
            val parts = HttpMessageSplitter.split(normalized)

            // Start line: check URL query secrets
            if (parts.startLine.contains('?')) {
                querySecrets += URL_QUERY_SECRET_REGEX.findAll(parts.startLine).count()
            }

            // Headers: check Authorization, Cookie/Set-Cookie, API key headers, URL headers
            val nonAuthHeaderLines = mutableListOf<String>()
            for (line in parts.headerLines) {
                val authMatch = AUTH_HEADER_REGEX.matchEntire(line)
                if (authMatch != null) {
                    val credential = authMatch.groupValues[3].trim()
                    if (credential.isNotEmpty() && !HttpMessageSplitter.containsPlaceholder(credential)) {
                        authHeaders++
                    }
                    // Skip double-counting a JWT on an already-flagged Authorization header line
                    continue
                }
                nonAuthHeaderLines.add(line)

                val cookieMatch = COOKIE_HEADER_REGEX.matchEntire(line)
                if (cookieMatch != null) {
                    for (seg in cookieMatch.groupValues[1].split(';')) {
                        val eqIdx = seg.indexOf('=')
                        if (eqIdx <= 0) continue
                        val name = seg.substring(0, eqIdx).trim().lowercase()
                        val value = seg.substring(eqIdx + 1).trim()
                        if (name !in CookieRedactionRule.COOKIE_ATTRIBUTES &&
                            value.isNotEmpty() &&
                            !HttpMessageSplitter.isAlreadyRedacted(value)
                        ) {
                            cookies++
                        }
                    }
                    continue
                }

                val setCookieMatch = SET_COOKIE_HEADER_REGEX.matchEntire(line)
                if (setCookieMatch != null) {
                    val firstPair = setCookieMatch.groupValues[1].substringBefore(';')
                    val eqIdx = firstPair.indexOf('=')
                    if (eqIdx > 0) {
                        val value = firstPair.substring(eqIdx + 1).trim()
                        if (value.isNotEmpty() && !HttpMessageSplitter.isAlreadyRedacted(value)) {
                            cookies++
                        }
                    }
                    continue
                }

                val colonIdx = line.indexOf(':')
                if (colonIdx > 0) {
                    val headerName = line.substring(0, colonIdx).trim().lowercase()
                    val headerVal = line.substring(colonIdx + 1).trim()
                    if (headerVal.isNotEmpty() && !HttpMessageSplitter.isAlreadyRedacted(headerVal)) {
                        val isSensitiveApiHeader = headerName in ApiKeyRedactionRule.EXACT_SENSITIVE_HEADERS ||
                            ApiKeyRedactionRule.SENSITIVE_HEADER_SUFFIXES.any { headerName.endsWith(it) }
                        if (isSensitiveApiHeader) {
                            apiKeys++
                        } else if ((headerName == "location" || headerName == "referer") && headerVal.contains('?')) {
                            querySecrets += URL_QUERY_SECRET_REGEX.findAll(headerVal).count()
                        }
                    }
                }
            }

            // Scan start line + non-auth headers + body for JWTs, AWS keys, provider keys, PEM keys, and emails
            val scanSurface = buildString {
                append(parts.startLine)
                for (h in nonAuthHeaderLines) {
                    append('\n').append(h)
                }
                if (parts.hasBodySeparator) {
                    append("\n\n").append(parts.body)
                }
            }

            jwts += JwtRedactionRule.JWT_REGEX.findAll(scanSurface).count()
            awsKeys += AWS_KEY_REGEX.findAll(scanSurface).count()
            privateKeys += PEM_PRIVATE_KEY_REGEX.findAll(scanSurface).count()
            apiKeys += OTHER_PROVIDER_KEY_REGEX.findAll(scanSurface).count()
            emails += EmailRedactionRule.EMAIL_REGEX.findAll(scanSurface).count { match ->
                val domain = match.groupValues[3]
                val tld = domain.substringAfterLast('.').lowercase()
                tld !in EmailRedactionRule.IGNORED_ASSET_EXTENSIONS
            }
        }

        val findings = buildList {
            if (privateKeys > 0) add(LeakFinding("Private Key", privateKeys, null))
            if (authHeaders > 0) add(LeakFinding("Bearer/Auth Token", authHeaders, DefaultRuleId.AUTHORIZATION))
            if (jwts > 0) add(LeakFinding("JWT", jwts, DefaultRuleId.JWTS))
            if (awsKeys > 0) add(LeakFinding("AWS Key", awsKeys, DefaultRuleId.API_KEYS))
            if (apiKeys > 0) add(LeakFinding("API Key", apiKeys, DefaultRuleId.API_KEYS))
            if (cookies > 0) add(LeakFinding("Cookie", cookies, DefaultRuleId.COOKIES))
            if (querySecrets > 0) add(LeakFinding("Query Secret", querySecrets, DefaultRuleId.QUERY_SECRETS))
            if (emails > 0) add(LeakFinding("Email", emails, DefaultRuleId.EMAILS))
        }

        return LeakScanReport(findings)
    }
}
