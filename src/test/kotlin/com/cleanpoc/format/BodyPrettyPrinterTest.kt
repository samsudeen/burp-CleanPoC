package com.cleanpoc.format

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class BodyPrettyPrinterTest {

    @Test
    fun `pretty-prints valid nested JSON while preserving escapes, key order, and 64-bit numbers`() {
        val raw = """{"id":9007199254740993,"name":"Alice \"Admin\"","tags":["a","b"],"meta":{},"empty":[],"escaped":"\u003cscript\u003e"}"""

        val formatted = BodyPrettyPrinter.formatJsonOrNull(raw)

        assertNotNull(formatted)
        val expected = """
            {
              "id": 9007199254740993,
              "name": "Alice \"Admin\"",
              "tags": [
                "a",
                "b"
              ],
              "meta": {},
              "empty": [],
              "escaped": "\u003cscript\u003e"
            }
        """.trimIndent()
        assertEquals(expected, formatted)
    }

    @Test
    fun `leaves malformed or non-JSON bodies untouched without throwing`() {
        val malformedCases = listOf(
            """{"broken": true,}""",
            """{"unterminated": "abc""",
            """{unquoted: 1}""",
            """{"ok": 1} trailing""",
            """<html><body>not json</body></html>""",
            """user=alice&role=admin""",
            """""",
        )

        for (body in malformedCases) {
            assertNull(BodyPrettyPrinter.formatJsonOrNull(body), "Expected null for: $body")
            val message = "POST /test HTTP/1.1\nHost: example.com\n\n$body"
            assertEquals(message, BodyPrettyPrinter.prettyPrintHttpMessage(message))
        }
    }

    @Test
    fun `safely rejects deeply nested hostile JSON without stack overflow`() {
        val depth = 250
        val hostile = "[".repeat(depth) + "1" + "]".repeat(depth)
        assertNull(BodyPrettyPrinter.formatJsonOrNull(hostile))
    }

    @Test
    fun `truncates oversized bodies cleanly while preserving HTTP headers`() {
        val bodyLines = (1..250).joinToString("\n") { "line-$it" }
        val message = "HTTP/1.1 200 OK\nContent-Type: text/plain\nX-Custom: keep-me\n\n$bodyLines"

        val truncated = BodyPrettyPrinter.truncateBodyLines(message, maxBodyLines = 200)

        assertContains(truncated, "HTTP/1.1 200 OK\nContent-Type: text/plain\nX-Custom: keep-me\n\nline-1\n")
        assertContains(truncated, "line-200\n... [truncated 50 lines]")
        assertEquals(false, truncated.contains("line-201"))
    }
}
