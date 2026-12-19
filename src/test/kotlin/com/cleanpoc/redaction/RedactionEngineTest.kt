package com.cleanpoc.redaction

import com.cleanpoc.model.PoCCapture
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RedactionEngineTest {
    private val engine = RedactionEngine()

    @Test
    fun `masks Authorization Bearer, Basic, and Api-Key headers`() {
        val raw = """
            GET /api/v1/profile HTTP/1.1
            Host: app.client.com
            Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signature123
            Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=
        """.trimIndent()

        val result = engine.redactText(
            raw,
            RedactionConfig(enabledRuleIds = setOf(DefaultRuleId.AUTHORIZATION.id), consistentAliases = false),
        )

        assertContains(result.text, "Authorization: Bearer [REDACTED_JWT]")
        assertContains(result.text, "Proxy-Authorization: Basic [REDACTED_BASIC]")
        assertFalse(result.text.contains("signature123"))
        assertFalse(result.text.contains("dXNlcjpzZWNyZXQ="))
        assertEquals(2, result.replacements)
    }

    @Test
    fun `masks Cookie values and Set-Cookie value while preserving attributes`() {
        val raw = """
            HTTP/1.1 200 OK
            Cookie: session=abc123; Path=/; theme=dark; _csrf=xyz789
            Set-Cookie: session=abc123; Path=/; HttpOnly; Secure; SameSite=Strict
            Set-Cookie: expired=; Path=/; Max-Age=0

            ok
        """.trimIndent()

        val result = engine.redactText(
            raw,
            RedactionConfig(enabledRuleIds = setOf(DefaultRuleId.COOKIES.id), consistentAliases = false),
        )

        assertContains(result.text, "Cookie: session=[REDACTED_COOKIE]; Path=/; theme=[REDACTED_COOKIE]; _csrf=[REDACTED_COOKIE]")
        assertContains(result.text, "Set-Cookie: session=[REDACTED_COOKIE]; Path=/; HttpOnly; Secure; SameSite=Strict")
        assertContains(result.text, "Set-Cookie: expired=; Path=/; Max-Age=0")
        assertEquals(4, result.replacements)
    }

    @Test
    fun `masks API keys, CSRF headers, query params, JSON secrets, and provider keys`() {
        val raw = """
            POST /v1/export?api_key=sk_999888&id=42 HTTP/1.1
            Host: api.client.com
            X-API-Key: super-secret-key
            X-Auth-Token: tok-12345
            X-CSRF-Token: csrf-98765
            Content-Type: application/json

            {"user_id":1337,"client_secret":"topsecret","aws":"AKIAIOSFODNN7EXAMPLE"}
        """.trimIndent()

        val result = engine.redactText(
            raw,
            RedactionConfig(
                enabledRuleIds = setOf(DefaultRuleId.API_KEYS.id),
                prettyPrintJson = true,
                consistentAliases = false,
            ),
        )

        assertContains(result.text, "/v1/export?api_key=[REDACTED_API_KEY]&id=42")
        assertContains(result.text, "X-API-Key: [REDACTED_API_KEY]")
        assertContains(result.text, "X-Auth-Token: [REDACTED_TOKEN]")
        assertContains(result.text, "X-CSRF-Token: [REDACTED_CSRF_TOKEN]")
        assertContains(result.text, "\"user_id\": 1337")
        assertContains(result.text, "\"client_secret\": \"[REDACTED_SECRET]\"")
        assertContains(result.text, "\"aws\": \"[REDACTED_AWS_KEY]\"")
    }

    @Test
    fun `masks URL query secrets while preserving non-sensitive parameters`() {
        val raw = """
            GET /oauth/callback?code=oauth_code_987&access_token=tok_abc&secret=s3cr3t&password=P@ss123&page=2&user_id=1337 HTTP/1.1
            Host: auth.client.com
            Location: https://app.client.com/done?token=redir_tok&view=compact

            {"redirect":"https://app.client.com/next?access_token=body_tok&tab=home"}
        """.trimIndent()

        val result = engine.redactText(
            raw,
            RedactionConfig(enabledRuleIds = setOf(DefaultRuleId.QUERY_SECRETS.id), consistentAliases = false),
        )

        assertContains(result.text, "code=[REDACTED_CODE]")
        assertContains(result.text, "access_token=[REDACTED_SECRET]")
        assertContains(result.text, "secret=[REDACTED_SECRET]")
        assertContains(result.text, "password=[REDACTED_PASSWORD]")
        assertContains(result.text, "page=2&user_id=1337")
        assertContains(result.text, "Location: https://app.client.com/done?token=[REDACTED_SECRET]&view=compact")
        assertContains(result.text, "https://app.client.com/next?access_token=[REDACTED_SECRET]&tab=home")
        assertFalse(result.text.contains("oauth_code_987"))
        assertFalse(result.text.contains("P@ss123"))
        assertFalse(result.text.contains("body_tok"))
        assertEquals(6, result.replacements)
    }

    @Test
    fun `private IPv4 rule is OFF by default and masks RFC 1918 addresses when enabled`() {
        assertFalse(DefaultRuleId.PRIVATE_IPV4.id in RedactionConfig.DEFAULT_ENABLED_RULES)
        assertTrue(DefaultRuleId.QUERY_SECRETS.id in RedactionConfig.DEFAULT_ENABLED_RULES)

        val raw = """
            GET /internal HTTP/1.1
            Host: 10.24.8.12:8080
            X-Forwarded-For: 192.168.1.42, 172.16.0.1, 172.31.255.254, 172.15.0.1, 172.32.0.1, 8.8.8.8

            {"invalid":"10.256.0.1","version":"10.0.1.2.3","backend":"http://192.168.100.5/api"}
        """.trimIndent()

        // Default config preserves internal IPs
        val defaultResult = engine.redactText(raw, RedactionConfig())
        assertContains(defaultResult.text, "10.24.8.12:8080")
        assertContains(defaultResult.text, "192.168.1.42")

        // Enabling PRIVATE_IPV4 masks RFC 1918 ranges only
        val maskedResult = engine.redactText(
            raw,
            RedactionConfig(enabledRuleIds = setOf(DefaultRuleId.PRIVATE_IPV4.id), consistentAliases = false),
        )
        assertContains(maskedResult.text, "Host: [REDACTED_INTERNAL_IP]:8080")
        assertContains(maskedResult.text, "X-Forwarded-For: [REDACTED_INTERNAL_IP], [REDACTED_INTERNAL_IP], [REDACTED_INTERNAL_IP], 172.15.0.1, 172.32.0.1, 8.8.8.8")
        assertContains(maskedResult.text, "\"invalid\": \"10.256.0.1\"")
        assertContains(maskedResult.text, "\"version\": \"10.0.1.2.3\"")
        assertContains(maskedResult.text, "http://[REDACTED_INTERNAL_IP]/api")
        assertEquals(5, maskedResult.replacements)
    }

    @Test
    fun `partially masks email addresses without touching retina asset names`() {
        val raw = """
            POST /api/users HTTP/1.1
            Host: client.com

            {"email":"alice.smith@client.com","avatar":"/img/logo@2x.png"}
        """.trimIndent()

        val result = engine.redactText(raw, RedactionConfig(enabledRuleIds = setOf(DefaultRuleId.EMAILS.id)))

        assertContains(result.text, "\"email\": \"a***@client.com\"")
        assertContains(result.text, "\"avatar\": \"/img/logo@2x.png\"")
        assertEquals(1, result.replacements)
    }

    @Test
    fun `masks JWTs embedded in JSON bodies`() {
        val raw = """
            HTTP/1.1 200 OK
            Content-Type: application/json

            {"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}
        """.trimIndent()

        val result = engine.redactText(
            raw,
            RedactionConfig(enabledRuleIds = setOf(DefaultRuleId.JWTS.id), consistentAliases = false),
        )

        assertContains(result.text, "\"token\": \"[REDACTED_JWT]\"")
        assertEquals(1, result.replacements)
    }

    @Test
    fun `supports custom regex with literal replacement label and validates syntax`() {
        assertNull(RedactionEngine.validateCustomRegex("""SSN-\d{4}"""))
        assertNotNull(RedactionEngine.validateCustomRegex("""[unclosed"""))

        val raw = "GET /records?ssn=SSN-1234 HTTP/1.1\nHost: internal.corp"
        val config = RedactionConfig(
            enabledRuleIds = setOf(DefaultRuleId.CUSTOM_REGEX.id),
            customRegexPattern = """SSN-\d{4}""",
            customRegexReplacement = "[REDACTED_\$PII]",
        )

        val result = engine.redactText(raw, config)

        assertContains(result.text, "ssn=[REDACTED_\$PII]")
        assertEquals(1, result.replacements)
    }

    @Test
    fun `applies per-capture manual redaction overrides literally and longest-first`() {
        val baseCapture = PoCCapture(
            id = 2L,
            method = "GET",
            host = "portal.acme.com",
            port = 443,
            isSecure = true,
            path = "/accounts/ACC-9948271",
            statusCode = 200,
            timestamp = Instant.parse("2026-12-18T18:00:00Z"),
            rawRequest = "GET /accounts/ACC-9948271 HTTP/1.1\nHost: portal.acme.com\nX-Tenant: AcmeCorp (Prod) [v2]",
            rawResponse = "HTTP/1.1 200 OK\n\n{\"org\":\"AcmeCorp Holdings\",\"short\":\"AcmeCorp\",\"acct\":\"ACC-9948271\"}",
        )

        val captureWithManual = baseCapture
            .withManualRedaction("AcmeCorp")
            .withManualRedaction("AcmeCorp Holdings")
            .withManualRedaction("AcmeCorp (Prod) [v2]")
            .withManualRedaction("ACC-9948271")

        val redacted = engine.redact(captureWithManual, RedactionConfig(enabledRuleIds = emptySet()))

        assertContains(redacted.redactedRequest, "GET /accounts/[REDACTED] HTTP/1.1")
        assertContains(redacted.redactedRequest, "X-Tenant: [REDACTED]")
        assertContains(redacted.redactedResponse.orEmpty(), "\"org\": \"[REDACTED]\"")
        assertContains(redacted.redactedResponse.orEmpty(), "\"short\": \"[REDACTED]\"")
        assertContains(redacted.redactedResponse.orEmpty(), "\"acct\": \"[REDACTED]\"")
        assertFalse(redacted.redactedResponse.orEmpty().contains("Holdings"))

        // Unmodified sibling capture has no manual overrides
        val untouched = engine.redact(baseCapture, RedactionConfig(enabledRuleIds = emptySet()))
        assertContains(untouched.redactedRequest, "ACC-9948271")
        assertContains(untouched.redactedResponse.orEmpty(), "AcmeCorp Holdings")
    }

    @Test
    fun `redacts full capture and remains idempotent across runs`() {
        val capture = PoCCapture(
            id = 1L,
            method = "GET",
            host = "api.client.com",
            port = 443,
            isSecure = true,
            path = "/api/v1/users/1337",
            statusCode = 200,
            timestamp = Instant.parse("2026-12-18T17:30:00Z"),
            rawRequest = "GET /api/v1/users/1337 HTTP/1.1\r\nHost: api.client.com\r\nAuthorization: Bearer eyJabc.eyJdef.sig\r\nCookie: sid=secret123\r\n\r\n",
            rawResponse = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=secret123; Path=/; HttpOnly\r\n\r\n{\"id\":1337,\"email\":\"victim@client.com\"}",
        )

        val first = engine.redact(capture, RedactionConfig(consistentAliases = false))
        assertTrue(first.totalRedactions >= 4)
        assertContains(first.redactedRequest, "Authorization: Bearer [REDACTED_JWT]")
        assertContains(first.redactedRequest, "Cookie: sid=[REDACTED_COOKIE]")
        assertContains(first.redactedResponse.orEmpty(), "Set-Cookie: sid=[REDACTED_COOKIE]; Path=/; HttpOnly")
        assertContains(first.redactedResponse.orEmpty(), "v***@client.com")

        val second = engine.redactText(first.redactedRequest, RedactionConfig(consistentAliases = false))
        assertEquals(first.redactedRequest, second.text)
    }

    @Test
    fun `combined default rules do not double-bracket query secrets and redact displayUrl`() {
        val capture = PoCCapture(
            id = 9L,
            method = "GET",
            host = "api.client.com",
            port = 443,
            isSecure = true,
            path = "/v1/items?access_token=secret123&page=2",
            statusCode = 200,
            timestamp = Instant.parse("2026-12-18T18:00:00Z"),
            rawRequest = "GET /v1/items?access_token=secret123&page=2 HTTP/1.1\nHost: api.client.com",
            rawResponse = null,
        )

        val redacted = engine.redact(capture, RedactionConfig(consistentAliases = false))

        assertContains(redacted.redactedRequest, "access_token=[REDACTED_SECRET]&page=2")
        assertFalse(redacted.redactedRequest.contains("]]"))
        assertEquals("https://api.client.com/v1/items?access_token=[REDACTED_SECRET]&page=2", redacted.redactedDisplayUrl)
        assertFalse(redacted.redactedDisplayUrl.contains("secret123"))
    }
}
