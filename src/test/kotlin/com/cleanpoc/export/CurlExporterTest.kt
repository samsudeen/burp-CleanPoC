package com.cleanpoc.export

import com.cleanpoc.model.PoCCapture
import com.cleanpoc.redaction.RedactionConfig
import com.cleanpoc.redaction.RedactionEngine
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class CurlExporterTest {
    private val engine = RedactionEngine()

    @Test
    fun `exports clean redacted GET cURL omitting default Host and hop-by-hop headers`() {
        val capture = PoCCapture(
            id = 1L,
            method = "GET",
            host = "api.client.com",
            port = 443,
            isSecure = true,
            path = "/v1/orders?access_token=secret123&page=2",
            statusCode = 200,
            timestamp = Instant.parse("2026-12-19T07:00:00Z"),
            rawRequest = """
                GET /v1/orders?access_token=secret123&page=2 HTTP/1.1
                Host: api.client.com
                Authorization: Bearer eyJabc.eyJdef.sig999
                Cookie: session=abc123
                Connection: keep-alive
                Content-Length: 0
            """.trimIndent(),
            rawResponse = null,
        )

        val redacted = engine.redact(capture, RedactionConfig(consistentAliases = false))
        val curl = CurlExporter.export(redacted)

        assertContains(curl, "curl 'https://api.client.com/v1/orders?access_token=[REDACTED_SECRET]&page=2'")
        assertFalse(curl.contains("-X 'GET'"))
        assertContains(curl, "-H 'Authorization: Bearer [REDACTED_JWT]'")
        assertContains(curl, "-H 'Cookie: session=[REDACTED_COOKIE]'")
        assertFalse(curl.contains("Content-Length"))
        assertFalse(curl.contains("Connection:"))
        assertFalse(curl.contains("-H 'Host:"))
        assertFalse(curl.contains("secret123"))
        assertFalse(curl.contains("abc123"))
    }

    @Test
    fun `exports POST with redacted JSON body, skips Content-Length, and preserves spoofed Host`() {
        val capture = PoCCapture(
            id = 2L,
            method = "POST",
            host = "api.client.com",
            port = 443,
            isSecure = true,
            path = "/v1/transfer",
            statusCode = 200,
            timestamp = Instant.parse("2026-12-19T07:00:00Z"),
            rawRequest = """
                POST /v1/transfer HTTP/1.1
                Host: evil.attacker.test
                Content-Type: application/json
                Content-Length: 74
                Transfer-Encoding: chunked
                X-API-Key: super_secret_key

                {"from":"alice@client.com","note":"O'Reilly $(id) `uname`"}
            """.trimIndent(),
            rawResponse = null,
        )

        val redacted = engine.redact(capture, RedactionConfig(prettyPrintJson = false, consistentAliases = false))
        val curl = CurlExporter.export(redacted)

        assertContains(curl, "curl -X 'POST' 'https://api.client.com/v1/transfer'")
        assertContains(curl, "-H 'Host: evil.attacker.test'")
        assertContains(curl, "-H 'Content-Type: application/json'")
        assertContains(curl, "-H 'X-API-Key: [REDACTED_API_KEY]'")
        assertContains(curl, """--data-raw '{"from":"a***@client.com","note":"O'\''Reilly $(id) `uname`"}'""")
        assertFalse(curl.contains("Content-Length"))
        assertFalse(curl.contains("Transfer-Encoding"))
        assertFalse(curl.contains("super_secret_key"))
        assertFalse(curl.contains("alice@client.com"))
    }

    @Test
    fun `escapes POSIX single quotes safely`() {
        assertEquals("'hello'", CurlExporter.posixSingleQuote("hello"))
        assertEquals("'a'\\''b'\\''c'", CurlExporter.posixSingleQuote("a'b'c"))
        assertEquals("'$(whoami) \"quoted\"'", CurlExporter.posixSingleQuote("\$(whoami) \"quoted\""))
    }
}
