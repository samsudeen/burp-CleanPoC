package com.cleanpoc.export

import java.awt.Color

/**
 * Print-ready Light-Mode palette shared consistently across the Swing preview,
 * HTML exporter, and 2x-DPI PNG renderer.
 */
object LightPoCTheme {
    val BACKGROUND = Color(0xFF, 0xFF, 0xFF)
    val SURFACE = Color(0xF6, 0xF8, 0xFA)
    val BORDER = Color(0xD0, 0xD7, 0xDE)
    val SUBTLE_DIVIDER = Color(0xE5, 0xE7, 0xEB)
    val GUTTER_TEXT = Color(0x8C, 0x95, 0x9F)

    val TEXT_PRIMARY = Color(0x1F, 0x23, 0x28)
    val TEXT_MUTED = Color(0x57, 0x60, 0x6A)

    val METHOD = Color(0x05, 0x50, 0xAE)
    val HEADER_NAME = Color(0x0A, 0x30, 0x69)

    val STATUS_2XX = Color(0x11, 0x63, 0x29)
    val STATUS_3XX = Color(0x05, 0x50, 0xAE)
    val STATUS_4XX = Color(0x9A, 0x67, 0x00)
    val STATUS_5XX = Color(0xCF, 0x22, 0x2E)

    val REDACTED_FG = Color(0xB4, 0x23, 0x18)
    val REDACTED_BG = Color(0xFF, 0xF1, 0xF2)
    val REDACTED_BORDER = Color(0xFE, 0xCD, 0xD3)

    val HIGHLIGHT_BG = Color(0xFE, 0xF0, 0x8A)
    val HIGHLIGHT_UNDERLINE = Color(0xCA, 0x8A, 0x04)
    val HIGHLIGHT_FG = Color(0x1F, 0x23, 0x28)

    val JSON_KEY = Color(0x05, 0x50, 0xAE)
    val JSON_STRING = Color(0x0A, 0x30, 0x69)
    val JSON_NUMBER = Color(0x95, 0x38, 0x00)
    val JSON_LITERAL = Color(0x82, 0x50, 0xDF)

    fun toHex(color: Color): String =
        String.format("#%02x%02x%02x", color.red, color.green, color.blue)
}

enum class TokenStyle(
    val color: Color,
    val isBold: Boolean = false,
    val isItalic: Boolean = false,
    val background: Color? = null,
) {
    PLAIN(LightPoCTheme.TEXT_PRIMARY),
    METHOD(LightPoCTheme.METHOD, isBold = true),
    PATH(LightPoCTheme.TEXT_PRIMARY),
    HTTP_VERSION(LightPoCTheme.TEXT_MUTED),
    STATUS_2XX(LightPoCTheme.STATUS_2XX, isBold = true),
    STATUS_3XX(LightPoCTheme.STATUS_3XX, isBold = true),
    STATUS_4XX(LightPoCTheme.STATUS_4XX, isBold = true),
    STATUS_5XX(LightPoCTheme.STATUS_5XX, isBold = true),
    HEADER_NAME(LightPoCTheme.HEADER_NAME, isBold = true),
    HEADER_COLON(LightPoCTheme.TEXT_MUTED),
    HEADER_VALUE(LightPoCTheme.TEXT_PRIMARY),
    REDACTED(LightPoCTheme.REDACTED_FG, isBold = true, background = LightPoCTheme.REDACTED_BG),
    JSON_KEY(LightPoCTheme.JSON_KEY),
    JSON_STRING(LightPoCTheme.JSON_STRING),
    JSON_NUMBER(LightPoCTheme.JSON_NUMBER),
    JSON_LITERAL(LightPoCTheme.JSON_LITERAL, isBold = true),
    TRUNCATION_NOTE(LightPoCTheme.TEXT_MUTED, isItalic = true),
}

data class StyledSpan(
    val text: String,
    val style: TokenStyle,
    val isHighlighted: Boolean = false,
)

data class TokenizedLine(
    val lineNumber: Int,
    val spans: List<StyledSpan>,
)

/**
 * Pure-Kotlin HTTP syntax + redaction + highlight tokenizer.
 * Highlights match across syntax token boundaries (case-insensitive literal substring match).
 */
object HttpSyntaxTokenizer {
    private val REQUEST_LINE_REGEX = Regex("""^([A-Z][A-Z0-9_-]{0,19})(\s+)(\S+)(\s+)(HTTP/\S+)(.*)$""")
    private val RESPONSE_LINE_REGEX = Regex("""^(HTTP/\S+)(\s+)(\d{3})(.*)$""")
    private val REDACTED_TOKEN_REGEX = Regex(
        """\[(?:REDACTED(?:_[A-Z0-9_]+)?|[A-Z][A-Z0-9_]*_#[0-9A-F]{3,8})]|(?<![A-Za-z0-9._%+\-])[A-Za-z0-9]\*\*\*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"""
    )
    private val TRUNCATION_LINE_REGEX = Regex("""^\.\.\. \[truncated \d+ lines?]$""")
    private val JSON_TOKEN_REGEX = Regex(
        """("(?:[^"\\]|\\.)*")(\s*:)?|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b"""
    )

    fun tokenize(
        httpMessage: String,
        isRequest: Boolean,
        highlightQuery: String = "",
    ): List<TokenizedLine> {
        val normalized = httpMessage.replace("\r\n", "\n").replace("\r", "\n")
        val rawLines = normalized.split('\n')

        val blankLineIndex = rawLines.indexOfFirst { it.isEmpty() }
        val bodyLooksLikeJson = if (blankLineIndex >= 0 && blankLineIndex + 1 < rawLines.size) {
            val firstBodyLine = rawLines.subList(blankLineIndex + 1, rawLines.size)
                .firstOrNull { it.isNotBlank() }
                ?.trimStart()
                .orEmpty()
            firstBodyLine.startsWith("{") || firstBodyLine.startsWith("[")
        } else {
            false
        }

        val needle = highlightQuery.trim()

        return rawLines.mapIndexed { idx, rawLine ->
            val line = sanitizeDisplayLine(rawLine)
            val baseSpans = when {
                idx == 0 -> tokenizeStartLine(line, isRequest)
                blankLineIndex < 0 || idx < blankLineIndex -> tokenizeHeaderLine(line)
                idx == blankLineIndex -> emptyList()
                TRUNCATION_LINE_REGEX.matches(line) -> listOf(StyledSpan(line, TokenStyle.TRUNCATION_NOTE))
                bodyLooksLikeJson -> tokenizeJsonLine(line)
                else -> if (line.isEmpty()) emptyList() else listOf(StyledSpan(line, TokenStyle.PLAIN))
            }

            val withRedactions = applyRedactionStyling(baseSpans)
            val withHighlights = if (needle.isNotEmpty() && line.isNotEmpty()) {
                applyCrossSpanHighlight(line, withRedactions, needle)
            } else {
                withRedactions
            }

            TokenizedLine(lineNumber = idx + 1, spans = withHighlights)
        }
    }

    /**
     * Replaces tabs with 4 spaces and strips unsafe control characters so Swing and Java2D
     * never render control glyphs or corrupt metrics.
     */
    fun sanitizeDisplayLine(line: String): String {
        val sb = StringBuilder(line.length)
        for (ch in line) {
            when {
                ch == '\t' -> sb.append("    ")
                ch.code < 0x20 || ch.code == 0x7F -> sb.append('.')
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    private fun tokenizeStartLine(line: String, isRequest: Boolean): List<StyledSpan> {
        if (line.isEmpty()) return emptyList()
        if (isRequest) {
            val match = REQUEST_LINE_REGEX.matchEntire(line) ?: return listOf(StyledSpan(line, TokenStyle.PLAIN))
            val spans = mutableListOf(
                StyledSpan(match.groupValues[1], TokenStyle.METHOD),
                StyledSpan(match.groupValues[2], TokenStyle.PLAIN),
                StyledSpan(match.groupValues[3], TokenStyle.PATH),
                StyledSpan(match.groupValues[4], TokenStyle.PLAIN),
                StyledSpan(match.groupValues[5], TokenStyle.HTTP_VERSION),
            )
            val tail = match.groupValues[6]
            if (tail.isNotEmpty()) {
                spans.add(StyledSpan(tail, TokenStyle.PLAIN))
            }
            return spans
        } else {
            val match = RESPONSE_LINE_REGEX.matchEntire(line) ?: return listOf(StyledSpan(line, TokenStyle.PLAIN))
            val statusCode = match.groupValues[3]
            val statusStyle = statusStyleFor(statusCode.toIntOrNull())
            val spans = mutableListOf(
                StyledSpan(match.groupValues[1], TokenStyle.HTTP_VERSION),
                StyledSpan(match.groupValues[2], TokenStyle.PLAIN),
                StyledSpan(statusCode, statusStyle),
            )
            val reason = match.groupValues[4]
            if (reason.isNotEmpty()) {
                spans.add(StyledSpan(reason, statusStyle))
            }
            return spans
        }
    }

    private fun tokenizeHeaderLine(line: String): List<StyledSpan> {
        if (line.isEmpty()) return emptyList()
        val colonIdx = line.indexOf(':')
        if (colonIdx <= 0) return listOf(StyledSpan(line, TokenStyle.PLAIN))
        val name = line.substring(0, colonIdx)
        val rest = line.substring(colonIdx + 1)
        val spans = mutableListOf(
            StyledSpan(name, TokenStyle.HEADER_NAME),
            StyledSpan(":", TokenStyle.HEADER_COLON),
        )
        if (rest.isNotEmpty()) {
            spans.add(StyledSpan(rest, TokenStyle.HEADER_VALUE))
        }
        return spans
    }

    private fun tokenizeJsonLine(line: String): List<StyledSpan> {
        if (line.isEmpty()) return emptyList()
        val spans = mutableListOf<StyledSpan>()
        var cursor = 0

        for (match in JSON_TOKEN_REGEX.findAll(line)) {
            if (match.range.first > cursor) {
                spans.add(StyledSpan(line.substring(cursor, match.range.first), TokenStyle.PLAIN))
            }

            val stringGroup = match.groups[1]
            val colonSuffix = match.groups[2]
            val numberGroup = match.groups[3]
            val literalGroup = match.groups[4]

            when {
                stringGroup != null && colonSuffix != null -> {
                    spans.add(StyledSpan(stringGroup.value, TokenStyle.JSON_KEY))
                    spans.add(StyledSpan(colonSuffix.value, TokenStyle.PLAIN))
                }
                stringGroup != null -> {
                    spans.add(StyledSpan(stringGroup.value, TokenStyle.JSON_STRING))
                }
                numberGroup != null -> {
                    spans.add(StyledSpan(numberGroup.value, TokenStyle.JSON_NUMBER))
                }
                literalGroup != null -> {
                    spans.add(StyledSpan(literalGroup.value, TokenStyle.JSON_LITERAL))
                }
                else -> {
                    spans.add(StyledSpan(match.value, TokenStyle.PLAIN))
                }
            }
            cursor = match.range.last + 1
        }

        if (cursor < line.length) {
            spans.add(StyledSpan(line.substring(cursor), TokenStyle.PLAIN))
        }
        return spans
    }

    private fun applyRedactionStyling(spans: List<StyledSpan>): List<StyledSpan> {
        val result = mutableListOf<StyledSpan>()
        for (span in spans) {
            if (span.style == TokenStyle.TRUNCATION_NOTE || span.style == TokenStyle.REDACTED) {
                result.add(span)
                continue
            }

            var cursor = 0
            val text = span.text
            for (match in REDACTED_TOKEN_REGEX.findAll(text)) {
                if (match.range.first > cursor) {
                    result.add(span.copy(text = text.substring(cursor, match.range.first)))
                }
                result.add(StyledSpan(match.value, TokenStyle.REDACTED, span.isHighlighted))
                cursor = match.range.last + 1
            }
            if (cursor < text.length) {
                result.add(span.copy(text = text.substring(cursor)))
            }
        }
        return result
    }

    private fun applyCrossSpanHighlight(
        fullLine: String,
        spans: List<StyledSpan>,
        needle: String,
    ): List<StyledSpan> {
        val highlightRanges = findCaseInsensitiveRanges(fullLine, needle)
        if (highlightRanges.isEmpty()) return spans

        val result = mutableListOf<StyledSpan>()
        var spanStart = 0

        for (span in spans) {
            val spanEnd = spanStart + span.text.length
            var cursor = spanStart

            for (range in highlightRanges) {
                if (range.last < spanStart) continue
                if (range.first >= spanEnd) break

                val overlapStart = maxOf(cursor, range.first)
                val overlapEnd = minOf(spanEnd, range.last + 1)

                if (overlapStart > cursor) {
                    result.add(
                        span.copy(
                            text = fullLine.substring(cursor, overlapStart),
                            isHighlighted = span.isHighlighted,
                        )
                    )
                }
                if (overlapEnd > overlapStart) {
                    result.add(
                        span.copy(
                            text = fullLine.substring(overlapStart, overlapEnd),
                            isHighlighted = true,
                        )
                    )
                }
                cursor = overlapEnd
            }

            if (cursor < spanEnd) {
                result.add(
                    span.copy(
                        text = fullLine.substring(cursor, spanEnd),
                        isHighlighted = span.isHighlighted,
                    )
                )
            }
            spanStart = spanEnd
        }

        return result
    }

    private fun findCaseInsensitiveRanges(haystack: String, needle: String): List<IntRange> {
        val ranges = mutableListOf<IntRange>()
        var startIdx = 0
        while (startIdx <= haystack.length - needle.length) {
            val found = haystack.indexOf(needle, startIndex = startIdx, ignoreCase = true)
            if (found < 0) break
            ranges.add(found until (found + needle.length))
            startIdx = found + needle.length
        }
        return ranges
    }

    fun statusStyleFor(statusCode: Int?): TokenStyle = when (statusCode) {
        null -> TokenStyle.PLAIN
        in 200..299 -> TokenStyle.STATUS_2XX
        in 300..399 -> TokenStyle.STATUS_3XX
        in 400..499 -> TokenStyle.STATUS_4XX
        in 500..599 -> TokenStyle.STATUS_5XX
        else -> TokenStyle.PLAIN
    }
}
