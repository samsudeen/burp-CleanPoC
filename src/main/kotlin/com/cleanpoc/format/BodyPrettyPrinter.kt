package com.cleanpoc.format

import com.cleanpoc.redaction.HttpMessageSplitter

/**
 * Safe, zero-dependency RFC-8259 JSON pretty-printer and body line truncator.
 *
 * Design guarantees:
 * - Never throws on malformed or hostile input; non-JSON or invalid JSON bodies are returned unchanged.
 * - Preserves exact string escape sequences, exact numeric literals (no 64-bit precision loss),
 *   and exact object key ordering.
 * - Enforces nesting-depth and size caps to guard against malicious payloads.
 */
object BodyPrettyPrinter {
    private const val MAX_JSON_BYTES = 2 * 1024 * 1024
    private const val MAX_NESTING_DEPTH = 128

    /**
     * Pretty-prints the body of a normalized HTTP message with 2-space indentation if and only if
     * the body is strictly valid JSON. Headers and non-JSON/malformed bodies are left untouched.
     */
    fun prettyPrintHttpMessage(normalizedHttpMessage: String): String {
        val parts = HttpMessageSplitter.split(normalizedHttpMessage)
        if (!parts.hasBodySeparator || parts.body.isBlank()) {
            return normalizedHttpMessage
        }

        val formattedBody = formatJsonOrNull(parts.body) ?: return normalizedHttpMessage
        return parts.copy(body = formattedBody).reassemble()
    }

    /**
     * Formats [raw] with 2-space indentation if it is a strictly valid JSON object or array.
     * Returns `null` for malformed JSON, primitive-only values, or payloads exceeding safety limits.
     */
    fun formatJsonOrNull(raw: String): String? {
        if (raw.length > MAX_JSON_BYTES) return null

        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val first = trimmed[0]
        if (first != '{' && first != '[') return null

        val parser = StrictJsonFormatter(trimmed, MAX_NESTING_DEPTH)
        return parser.format()
    }

    /**
     * Truncates the body section of a normalized HTTP message to at most [maxBodyLines] lines,
     * preserving all HTTP headers and appending a `... [truncated N lines]` marker when clipped.
     */
    fun truncateBodyLines(normalizedHttpMessage: String, maxBodyLines: Int): String {
        if (maxBodyLines <= 0) return normalizedHttpMessage
        val parts = HttpMessageSplitter.split(normalizedHttpMessage)
        if (!parts.hasBodySeparator || parts.body.isEmpty()) {
            return normalizedHttpMessage
        }

        val bodyLines = parts.body.split('\n')
        if (bodyLines.size <= maxBodyLines) {
            return normalizedHttpMessage
        }

        val omitted = bodyLines.size - maxBodyLines
        val kept = bodyLines.subList(0, maxBodyLines).joinToString("\n")
        val noun = if (omitted == 1) "line" else "lines"
        val truncatedBody = "$kept\n... [truncated $omitted $noun]"
        return parts.copy(body = truncatedBody).reassemble()
    }

    private class StrictJsonFormatter(
        private val src: String,
        private val maxDepth: Int,
    ) {
        private var pos = 0
        private val out = StringBuilder(src.length + 64)

        fun format(): String? {
            skipWhitespace()
            if (!parseValue(depth = 0)) return null
            skipWhitespace()
            if (pos != src.length) return null
            return out.toString()
        }

        private fun parseValue(depth: Int): Boolean {
            if (depth > maxDepth || pos >= src.length) return false
            return when (src[pos]) {
                '{' -> parseObject(depth)
                '[' -> parseArray(depth)
                '"' -> parseString()
                't' -> parseLiteral("true")
                'f' -> parseLiteral("false")
                'n' -> parseLiteral("null")
                '-', in '0'..'9' -> parseNumber()
                else -> false
            }
        }

        private fun parseObject(depth: Int): Boolean {
            if (depth >= maxDepth) return false
            pos++ // consume '{'
            skipWhitespace()
            if (pos >= src.length) return false

            if (src[pos] == '}') {
                pos++
                out.append("{}")
                return true
            }

            out.append("{\n")
            val childIndent = "  ".repeat(depth + 1)
            val closeIndent = "  ".repeat(depth)

            while (true) {
                skipWhitespace()
                if (pos >= src.length || src[pos] != '"') return false
                out.append(childIndent)
                if (!parseString()) return false

                skipWhitespace()
                if (pos >= src.length || src[pos] != ':') return false
                pos++ // consume ':'
                out.append(": ")

                skipWhitespace()
                if (!parseValue(depth + 1)) return false

                skipWhitespace()
                if (pos >= src.length) return false
                when (src[pos]) {
                    ',' -> {
                        pos++
                        out.append(",\n")
                    }
                    '}' -> {
                        pos++
                        out.append('\n').append(closeIndent).append('}')
                        return true
                    }
                    else -> return false
                }
            }
        }

        private fun parseArray(depth: Int): Boolean {
            if (depth >= maxDepth) return false
            pos++ // consume '['
            skipWhitespace()
            if (pos >= src.length) return false

            if (src[pos] == ']') {
                pos++
                out.append("[]")
                return true
            }

            out.append("[\n")
            val childIndent = "  ".repeat(depth + 1)
            val closeIndent = "  ".repeat(depth)

            while (true) {
                skipWhitespace()
                out.append(childIndent)
                if (!parseValue(depth + 1)) return false

                skipWhitespace()
                if (pos >= src.length) return false
                when (src[pos]) {
                    ',' -> {
                        pos++
                        out.append(",\n")
                    }
                    ']' -> {
                        pos++
                        out.append('\n').append(closeIndent).append(']')
                        return true
                    }
                    else -> return false
                }
            }
        }

        private fun parseString(): Boolean {
            if (pos >= src.length || src[pos] != '"') return false
            val start = pos
            pos++ // opening quote
            while (pos < src.length) {
                val ch = src[pos]
                when {
                    ch == '"' -> {
                        pos++
                        out.append(src, start, pos)
                        return true
                    }
                    ch == '\\' -> {
                        pos++
                        if (pos >= src.length) return false
                        when (src[pos]) {
                            '"', '\\', '/', 'b', 'f', 'n', 'r', 't' -> pos++
                            'u' -> {
                                pos++
                                if (pos + 4 > src.length) return false
                                for (i in 0 until 4) {
                                    if (!isHexDigit(src[pos + i])) return false
                                }
                                pos += 4
                            }
                            else -> return false
                        }
                    }
                    ch.code < 0x20 -> return false
                    else -> pos++
                }
            }
            return false
        }

        private fun parseNumber(): Boolean {
            val start = pos
            if (pos < src.length && src[pos] == '-') pos++
            if (pos >= src.length) return false

            if (src[pos] == '0') {
                pos++
            } else if (src[pos] in '1'..'9') {
                pos++
                while (pos < src.length && src[pos] in '0'..'9') pos++
            } else {
                return false
            }

            if (pos < src.length && src[pos] == '.') {
                pos++
                if (pos >= src.length || src[pos] !in '0'..'9') return false
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }

            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
                if (pos >= src.length || src[pos] !in '0'..'9') return false
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }

            out.append(src, start, pos)
            return true
        }

        private fun parseLiteral(expected: String): Boolean {
            if (!src.startsWith(expected, startIndex = pos)) return false
            pos += expected.length
            out.append(expected)
            return true
        }

        private fun skipWhitespace() {
            while (pos < src.length) {
                when (src[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        private fun isHexDigit(ch: Char): Boolean =
            ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F'
    }
}
