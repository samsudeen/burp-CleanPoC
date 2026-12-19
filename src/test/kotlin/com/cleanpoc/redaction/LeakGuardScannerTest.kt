package com.cleanpoc.redaction

import com.cleanpoc.model.PoCCapture
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class LeakGuardScannerTest {
    private val engine = RedactionEngine()

    private fun richCapture(): PoCCapture = PoCCapture(
        id = 1L,
        method = "POST",
        host = "api.client.com",
        port = 443,
        isSecure = true,
        path = "/v1/keys?access_token=raw_tok_123",
        statusCode = 200,
        timestamp = Instant.parse("2026-12-19T07:00:00Z"),
        rawRequest = """
            POST /v1/keys?access_token=raw_tok_123 HTTP/1.1
            Host: api.client.com
            Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456
            Cookie: session=raw_cookie_val
            X-API-Key: raw_api_key_val
            Content-Type: application/json

            {"aws":"AKIAIOSFODNN7EXAMPLE","email":"alice@client.com"}
        """.trimIndent(),
        rawResponse = """
            HTTP/1.1 200 OK
            Content-Type: application/json

            {"jwt":"eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.sig987654"}
        """.trimIndent(),
    )

    @Test
    fun `reports zero findings when default redaction rules are active with or without aliases`() {
        val capture = richCapture()

        val aliased = engine.redact(capture, RedactionConfig(consistentAliases = true))
        val aliasedReport = LeakGuardScanner.scan(aliased, includeResponse = true)
        assertFalse(aliasedReport.hasLeaks, "Expected 0 leaks with aliases ON, got: ${aliasedReport.findings}")
        assertEquals(0, aliasedReport.totalCount)

        val generic = engine.redact(capture, RedactionConfig(consistentAliases = false))
        val genericReport = LeakGuardScanner.scan(generic, includeResponse = true)
        assertFalse(genericReport.hasLeaks, "Expected 0 leaks with aliases OFF, got: ${genericReport.findings}")
    }

    @Test
    fun `detects unmasked email, JWT, AWS key, Bearer, Cookie, and Query Secret when rules are disabled`() {
        val capture = richCapture()

        // Only Email rule disabled
        val noEmailConfig = RedactionConfig().withRuleToggled(DefaultRuleId.EMAILS, false)
        val emailLeak = LeakGuardScanner.scan(engine.redact(capture, noEmailConfig))
        assertTrue(emailLeak.hasLeaks)
        assertEquals(setOf(DefaultRuleId.EMAILS), emailLeak.suggestedRules)
        assertContains(emailLeak.formatBannerMessage(), "Email")
        assertContains(emailLeak.formatBannerMessage(), "click to enable rule")

        // JWT + API Keys rules disabled
        val noJwtOrApi = RedactionConfig()
            .withRuleToggled(DefaultRuleId.JWTS, false)
            .withRuleToggled(DefaultRuleId.API_KEYS, false)
        val multiLeak = LeakGuardScanner.scan(engine.redact(capture, noJwtOrApi))
        assertTrue(multiLeak.hasLeaks)
        assertTrue(DefaultRuleId.JWTS in multiLeak.suggestedRules)
        assertTrue(DefaultRuleId.API_KEYS in multiLeak.suggestedRules)
        assertContains(multiLeak.formatBannerMessage(), "JWT")
        assertContains(multiLeak.formatBannerMessage(), "AWS Key")
        assertContains(multiLeak.formatBannerMessage(), "click to enable rules")

        // All rules disabled detects every category cleanly
        val allOff = engine.redact(capture, RedactionConfig(enabledRuleIds = emptySet()))
        val allOffReport = LeakGuardScanner.scan(allOff)
        assertTrue(DefaultRuleId.AUTHORIZATION in allOffReport.suggestedRules)
        assertTrue(DefaultRuleId.JWTS in allOffReport.suggestedRules)
        assertTrue(DefaultRuleId.API_KEYS in allOffReport.suggestedRules)
        assertTrue(DefaultRuleId.COOKIES in allOffReport.suggestedRules)
        assertTrue(DefaultRuleId.QUERY_SECRETS in allOffReport.suggestedRules)
        assertTrue(DefaultRuleId.EMAILS in allOffReport.suggestedRules)
    }

    @Test
    fun `detects PEM private key blocks even when standard rules are enabled`() {
        val raw = """
            HTTP/1.1 200 OK
            Content-Type: text/plain

            -----BEGIN RSA PRIVATE KEY-----
            MIIEowIBAAKCAQEAtest
            -----END RSA PRIVATE KEY-----
        """.trimIndent()

        val report = LeakGuardScanner.scanText(raw)
        assertTrue(report.hasLeaks)
        assertEquals(1, report.totalCount)
        assertEquals("Private Key", report.findings.single().category)
        assertTrue(report.suggestedRules.isEmpty())
        assertContains(report.formatBannerMessage(), "Private Key")
    }
}
