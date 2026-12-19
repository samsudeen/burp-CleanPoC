package com.cleanpoc.export

import com.cleanpoc.model.RedactedPoC
import com.cleanpoc.redaction.HttpMessageSplitter
import com.cleanpoc.redaction.RedactionEngine

/**
 * Generates clean, copy-pasteable, POSIX shell-safe redacted `curl` commands
 * from an already-redacted HTTP request.
 *
 * Design highlights:
 * - Uses strict POSIX single-quote escaping (`'` -> `'\''`) so untrusted payloads containing
 *   `$()`, backticks, quotes, or shell metacharacters cannot cause command injection when pasted.
 * - Uses `--data-raw` instead of `-d` so bodies beginning with `@` never read local files.
 * - Omits hop-by-hop and replay-breaking headers (`Content-Length`, `Transfer-Encoding`, `Connection`, etc.).
 * - Omits redundant `Host` headers matching the URL host, while preserving spoofed `Host` headers
 *   for Host Header Injection PoCs.
 */
object CurlExporter {
    private val SKIPPED_HEADERS = setOf(
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "upgrade",
        "http2-settings",
    )

    fun export(redactedPoC: RedactedPoC): String {
        val capture = redactedPoC.capture
        val normalizedRequest = RedactionEngine.normalizeLineEndings(redactedPoC.redactedRequest)
        val parts = HttpMessageSplitter.split(normalizedRequest)

        val method = extractMethod(parts.startLine, fallback = capture.method)
        val url = redactedPoC.redactedDisplayUrl
        val body = if (parts.hasBodySeparator) parts.body else ""
        val hasBody = body.isNotEmpty()

        val headers = mutableListOf<Pair<String, String>>()
        for (line in parts.headerLines) {
            if (line.isBlank() || line.startsWith(':')) continue
            val colonIdx = line.indexOf(':')
            if (colonIdx <= 0) continue

            val name = line.substring(0, colonIdx).trim()
            val value = line.substring(colonIdx + 1).trim()
            val lowerName = name.lowercase()

            if (lowerName in SKIPPED_HEADERS) continue
            if (lowerName == "host" && isDefaultHostHeader(value, capture.host, capture.hostWithPort)) {
                continue
            }

            headers.add(name to value)
        }

        val lines = mutableListOf<String>()
        val firstLine = buildString {
            append("curl")
            if (!method.equals("GET", ignoreCase = true) || hasBody) {
                append(" -X ").append(posixSingleQuote(method))
            }
            append(' ').append(posixSingleQuote(url))
        }
        lines.add(firstLine)

        for ((name, value) in headers) {
            lines.add("  -H ${posixSingleQuote("$name: $value")}")
        }

        if (hasBody) {
            lines.add("  --data-raw ${posixSingleQuote(body)}")
        }

        return lines.joinToString(" \\\n")
    }

    /**
     * Wraps [value] in POSIX single quotes, escaping embedded single quotes as `'\''`.
     */
    fun posixSingleQuote(value: String): String =
        "'" + value.replace("'", "'\\''") + "'"

    private fun extractMethod(startLine: String, fallback: String): String {
        val firstToken = startLine.trim().substringBefore(' ', missingDelimiterValue = "")
        return if (firstToken.matches(Regex("^[A-Z][A-Z0-9_-]{0,19}$"))) {
            firstToken
        } else {
            fallback.ifBlank { "GET" }
        }
    }

    private fun isDefaultHostHeader(headerValue: String, host: String, hostWithPort: String): Boolean {
        val normalized = headerValue.trim()
        return normalized.equals(host, ignoreCase = true) ||
            normalized.equals(hostWithPort, ignoreCase = true)
    }
}
