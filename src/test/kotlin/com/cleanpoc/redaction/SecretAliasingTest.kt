package com.cleanpoc.redaction

import com.cleanpoc.export.HtmlExporter
import com.cleanpoc.export.HttpSyntaxTokenizer
import com.cleanpoc.export.TokenStyle
import com.cleanpoc.model.PoCCapture
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class SecretAliasingTest {
    private val engine = RedactionEngine()
    private val aliasRegex = Regex("""^\[[A-Z0-9_]+_#[0-9A-F]{3}]$""")

    @Test
    fun `same secret produces identical deterministic alias across different captures`() {
        val jwtUserA = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyX2EifQ.sig_user_a_999"
        val jwtUserB = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyX2IifQ.sig_user_b_777"

        val capture1 = PoCCapture(
            id = 1L,
            method = "GET",
            host = "api.client.com",
            port = 443,
            isSecure = true,
            path = "/api/v1/orders/101",
            statusCode = 200,
            timestamp = Instant.parse("2026-12-19T07:00:00Z"),
            rawRequest = "GET /api/v1/orders/101 HTTP/1.1\nHost: api.client.com\nAuthorization: Bearer $jwtUserA\nCookie: session=sess_alpha_111",
            rawResponse = "HTTP/1.1 200 OK\nSet-Cookie: session=sess_alpha_111; Path=/\n\n{\"issued_jwt\":\"$jwtUserA\"}",
        )
        val capture2 = capture1.copy(
            id = 2L,
            path = "/api/v1/orders/102",
            rawRequest = "GET /api/v1/orders/102 HTTP/1.1\nHost: api.client.com\nAuthorization: Bearer $jwtUserA\nCookie: session=sess_alpha_111",
            rawResponse = null,
        )
        val captureUserB = capture1.copy(
            id = 3L,
            rawRequest = "GET /api/v1/orders/101 HTTP/1.1\nHost: api.client.com\nAuthorization: Bearer $jwtUserB\nCookie: session=sess_beta_222",
            rawResponse = null,
        )

        val configOn = RedactionConfig(consistentAliases = true)
        val r1 = engine.redact(capture1, configOn)
        val r2 = engine.redact(capture2, configOn)
        val rB = engine.redact(captureUserB, configOn)

        val expectedJwtA = SecretAliasGenerator.format("JWT", jwtUserA, true, "[REDACTED_JWT]")
        val expectedJwtB = SecretAliasGenerator.format("JWT", jwtUserB, true, "[REDACTED_JWT]")
        val expectedCookieA = SecretAliasGenerator.format("COOKIE", "sess_alpha_111", true, "[REDACTED_COOKIE]")
        val expectedCookieB = SecretAliasGenerator.format("COOKIE", "sess_beta_222", true, "[REDACTED_COOKIE]")

        assertTrue(aliasRegex.matches(expectedJwtA), "Unexpected alias format: $expectedJwtA")
        assertTrue(aliasRegex.matches(expectedCookieA), "Unexpected alias format: $expectedCookieA")
        assertNotEquals(expectedJwtA, expectedJwtB)
        assertNotEquals(expectedCookieA, expectedCookieB)

        // Same token matches across Capture 1 request, Capture 1 JSON response, and Capture 2 request
        assertContains(r1.redactedRequest, "Authorization: Bearer $expectedJwtA")
        assertContains(r1.redactedResponse.orEmpty(), "\"issued_jwt\": \"$expectedJwtA\"")
        assertContains(r2.redactedRequest, "Authorization: Bearer $expectedJwtA")

        // Same cookie matches across Cookie request header, Set-Cookie response header, and Capture 2
        assertContains(r1.redactedRequest, "Cookie: session=$expectedCookieA")
        assertContains(r1.redactedResponse.orEmpty(), "Set-Cookie: session=$expectedCookieA; Path=/")
        assertContains(r2.redactedRequest, "Cookie: session=$expectedCookieA")

        // Distinct User B credentials get distinct aliases (BOLA/IDOR clarity)
        assertContains(rB.redactedRequest, "Authorization: Bearer $expectedJwtB")
        assertContains(rB.redactedRequest, "Cookie: session=$expectedCookieB")

        // Raw secrets never leak
        assertFalse(r1.redactedRequest.contains("sig_user_a_999"))
        assertFalse(r1.redactedRequest.contains("sess_alpha_111"))

        // Idempotency: re-running redaction over already-aliased output leaves aliases untouched
        val secondPass = engine.redactText(r1.redactedRequest, configOn)
        assertEquals(r1.redactedRequest, secondPass.text)
        assertEquals(0, secondPass.replacements)
    }

    @Test
    fun `disabling consistentAliases restores generic REDACTED labels`() {
        val raw = """
            GET /v1/me?access_token=tok_secret HTTP/1.1
            Host: api.client.com
            Authorization: Bearer eyJabc.eyJdef.sig123
            Cookie: session=abc123; Path=/
            X-API-Key: key_999
        """.trimIndent()

        val result = engine.redactText(raw, RedactionConfig(consistentAliases = false))

        assertContains(result.text, "access_token=[REDACTED_SECRET]")
        assertContains(result.text, "Authorization: Bearer [REDACTED_JWT]")
        assertContains(result.text, "Cookie: session=[REDACTED_COOKIE]; Path=/")
        assertContains(result.text, "X-API-Key: [REDACTED_API_KEY]")
    }

    @Test
    fun `tokenizer and HTML exporter style hash aliases with rose redaction pills`() {
        val raw = "GET / HTTP/1.1\nAuthorization: Bearer [JWT_#B4C]\nCookie: sid=[COOKIE_#A1F]"
        val lines = HttpSyntaxTokenizer.tokenize(raw, isRequest = true)

        val jwtSpan = lines[1].spans.first { it.text == "[JWT_#B4C]" }
        val cookieSpan = lines[2].spans.first { it.text == "[COOKIE_#A1F]" }
        assertEquals(TokenStyle.REDACTED, jwtSpan.style)
        assertEquals(TokenStyle.REDACTED, cookieSpan.style)

        val capture = PoCCapture(
            id = 5L,
            method = "GET",
            host = "api.client.com",
            port = 443,
            isSecure = true,
            path = "/",
            statusCode = 200,
            timestamp = Instant.parse("2026-12-19T07:00:00Z"),
            rawRequest = "GET / HTTP/1.1\nAuthorization: Bearer eyJabc.eyJdef.sig123",
            rawResponse = null,
        )
        val redacted = engine.redact(capture, RedactionConfig(consistentAliases = true))
        val html = HtmlExporter.export(redacted)
        assertContains(html, "background-color:#fff1f2")
        assertContains(html, "[JWT_#")
    }
}
