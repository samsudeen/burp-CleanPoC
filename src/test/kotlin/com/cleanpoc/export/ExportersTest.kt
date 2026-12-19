package com.cleanpoc.export

import com.cleanpoc.model.ExportOptions
import com.cleanpoc.model.PoCCapture
import com.cleanpoc.redaction.RedactionConfig
import com.cleanpoc.redaction.RedactionEngine
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ExportersTest {
    private val engine = RedactionEngine()

    private fun sampleCapture(
        path: String = "/api/v1/orders?user_id=1337",
        responseBody: String = """{"order_id":9001,"owner":"alice.smith@client.com","client":"AcmeCorp","role":"admin"}""",
        manualRedactions: List<String> = emptyList(),
    ): PoCCapture = PoCCapture(
        id = 1L,
        method = "GET",
        host = "api.client.com",
        port = 443,
        isSecure = true,
        path = path,
        statusCode = 200,
        timestamp = Instant.parse("2026-12-18T17:30:00Z"),
        rawRequest = """
            GET $path HTTP/1.1
            Host: api.client.com
            Authorization: Bearer eyJhdr.eyJpay.sig999
            X-API-Key: secret-api-key
        """.trimIndent(),
        rawResponse = """
            HTTP/1.1 200 OK
            Content-Type: application/json
            Set-Cookie: session=abc123; Path=/; HttpOnly

            $responseBody
        """.trimIndent(),
        manualRedactions = manualRedactions,
    )

    @Test
    fun `markdown exporter formats pretty JSON, manual redactions, redacted target URL, and safe dynamic fences`() {
        val capture = sampleCapture(
            path = "/api/v1/orders?access_token=tok_secret&user_id=1337",
            responseBody = "Payload with ``` embedded triple backticks ``` and AcmeCorp",
            manualRedactions = listOf("AcmeCorp"),
        )
        val redacted = engine.redact(capture, RedactionConfig(consistentAliases = false))
        val options = ExportOptions(
            title = "FINDING-001: IDOR on Orders",
            highlightQuery = "user_id=1337",
        )

        val md = MarkdownExporter.export(redacted, options)

        assertContains(md, "### FINDING-001: IDOR on Orders")
        assertContains(md, "https://api.client.com/api/v1/orders?access_token=[REDACTED_SECRET]&user_id=1337")
        assertFalse(md.contains("tok_secret"))
        assertContains(md, "#### HTTP Request")
        assertContains(md, "#### HTTP Response")
        assertContains(md, "````http")
        assertContains(md, "Authorization: Bearer [REDACTED_JWT]")
        assertContains(md, "[REDACTED]")
        assertFalse(md.contains("AcmeCorp"))
        assertFalse(md.contains("secret-api-key"))
    }

    @Test
    fun `html exporter escapes untrusted markup, styles manual redactions, and renders amber highlight`() {
        val xssPayload = """<script>alert("xss")</script>'&"""
        val capture = sampleCapture(
            path = "/search?q=$xssPayload",
            responseBody = """{"echo":"$xssPayload","org":"AcmeCorp","user_id":1337}""",
            manualRedactions = listOf("AcmeCorp"),
        )
        val redacted = engine.redact(capture, RedactionConfig(prettyPrintJson = false))
        val options = ExportOptions(
            title = "XSS <img src=x onerror=alert(1)>",
            highlightQuery = "user_id",
        )

        val html = HtmlExporter.export(redacted, options)

        assertFalse(html.contains("<script>"))
        assertFalse(html.contains("<img "))
        assertFalse(html.contains("AcmeCorp"))
        assertContains(html, "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;&#39;&amp;")
        assertContains(html, "&lt;img src=x onerror=alert(1)&gt;")
        assertContains(html, "background-color:#ffffff")
        assertContains(html, "background-color:#fff1f2")
        assertContains(html, "[REDACTED]")
        assertContains(html, "<mark style=\"background-color:#fef08a;")
    }

    @Test
    fun `tokenizer highlights cross-token queries and styles truncation markers`() {
        val raw = "GET /admin HTTP/1.1\nHost: api.client.com\n\nline1\n... [truncated 42 lines]"
        val lines = HttpSyntaxTokenizer.tokenize(raw, isRequest = true, highlightQuery = "Host: api.client.com")

        val hostLine = lines[1]
        val highlightedText = hostLine.spans.filter { it.isHighlighted }.joinToString("") { it.text }
        assertEquals("Host: api.client.com", highlightedText)

        val truncLine = lines.last()
        assertEquals(TokenStyle.TRUNCATION_NOTE, truncLine.spans.single().style)
    }

    @Test
    fun `png exporter supports 1x and 2x DPI scales and truncates oversized bodies`() {
        val giantBody = (1..320).joinToString("\n") { "item-$it: sample payload line" }
        val capture = sampleCapture(responseBody = giantBody, manualRedactions = listOf("item-1"))
        val redacted = engine.redact(capture, RedactionConfig(consistentAliases = false))

        val options1x = ExportOptions(
            title = "FINDING-001: IDOR Proof of Concept",
            highlightQuery = "user_id=1337",
            truncateLargeBodies = true,
            maxBodyLines = 60,
            pngScale = 1,
        )
        val options2x = options1x.copy(pngScale = 2)

        val img1x = PngExporter.renderImage(redacted, options1x)
        val img2x = PngExporter.renderImage(redacted, options2x)

        assertEquals(img1x.width * 2, img2x.width)
        assertEquals(img1x.height * 2, img2x.height)
        assertTrue(img2x.width >= 1600, "Expected 2x width >= 1600px, got ${img2x.width}")

        val bytes = PngExporter.exportToBytes(redacted, options2x)
        assertTrue(bytes.size > 1000)
        assertEquals(0x89.toByte(), bytes[0])
        assertEquals('P'.code.toByte(), bytes[1])
        assertEquals('N'.code.toByte(), bytes[2])
        assertEquals('G'.code.toByte(), bytes[3])
    }
}
