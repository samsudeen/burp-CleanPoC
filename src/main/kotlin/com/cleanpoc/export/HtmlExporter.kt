package com.cleanpoc.export

import com.cleanpoc.model.ExportOptions
import com.cleanpoc.model.RedactedPoC

/**
 * Generates a print-ready, self-contained Light-Mode HTML snippet with 100% inline CSS.
 * All HTTP data and user metadata are strictly HTML-escaped before insertion.
 */
object HtmlExporter {
    private const val MONO_FONT_STACK =
        "'JetBrains Mono','Cascadia Mono','Fira Code','SFMono-Regular',Consolas,'Liberation Mono',Menlo,monospace"
    private const val SANS_FONT_STACK =
        "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"

    fun export(redactedPoC: RedactedPoC, options: ExportOptions = ExportOptions()): String {
        val capture = redactedPoC.capture
        val highlight = options.highlightQuery.trim()
        val title = options.title.trim()

        val sb = StringBuilder()
        sb.append(
            """<section style="background-color:#ffffff;color:#1f2328;border:1px solid #d0d7de;border-radius:8px;overflow:hidden;font-family:$SANS_FONT_STACK;margin:12px 0;max-width:100%;-webkit-print-color-adjust:exact;print-color-adjust:exact;">"""
        )

        // Header metadata banner
        sb.append(
            """<div style="background-color:#f6f8fa;border-bottom:1px solid #d0d7de;padding:10px 14px;">"""
        )
        if (title.isNotEmpty()) {
            sb.append(
                """<div style="font-size:14px;font-weight:700;color:#1f2328;margin-bottom:6px;">${escapeHtml(title)}</div>"""
            )
        }

        sb.append("""<div style="font-size:12px;line-height:1.5;color:#57606a;word-break:break-all;">""")
        sb.append(
            """<span style="display:inline-block;background-color:#ddf4ff;color:#0550ae;border:1px solid #b6e3ff;border-radius:4px;padding:1px 6px;font-weight:700;font-family:$MONO_FONT_STACK;margin-right:6px;">${escapeHtml(capture.method)}</span>"""
        )
        sb.append(
            """<span style="font-family:$MONO_FONT_STACK;color:#1f2328;font-weight:600;margin-right:8px;">${escapeHtml(redactedPoC.redactedDisplayUrl)}</span>"""
        )
        capture.statusCode?.let { status ->
            val statusColor = LightPoCTheme.toHex(HttpSyntaxTokenizer.statusStyleFor(status).color)
            sb.append(
                """<span style="display:inline-block;background-color:#ffffff;color:$statusColor;border:1px solid #d0d7de;border-radius:4px;padding:1px 6px;font-weight:700;font-family:$MONO_FONT_STACK;margin-right:8px;">HTTP ${escapeHtml(status.toString())}</span>"""
            )
        }
        sb.append("""<span style="color:#57606a;margin-right:8px;">${escapeHtml(capture.formattedUtcTimestamp)}</span>""")
        if (redactedPoC.totalRedactions > 0) {
            sb.append(
                """<span style="display:inline-block;background-color:#fff1f2;color:#b42318;border:1px solid #fecdd3;border-radius:4px;padding:1px 6px;font-weight:600;">${redactedPoC.totalRedactions} redacted</span>"""
            )
        }
        sb.append("</div></div>")

        // Request section
        appendHttpSection(
            sb = sb,
            sectionLabel = "HTTP REQUEST",
            rawMessage = redactedPoC.redactedRequest,
            isRequest = true,
            highlightQuery = highlight,
            hasTopBorder = false,
        )

        // Response section
        if (options.includeResponse && redactedPoC.redactedResponse != null) {
            appendHttpSection(
                sb = sb,
                sectionLabel = "HTTP RESPONSE",
                rawMessage = redactedPoC.redactedResponse,
                isRequest = false,
                highlightQuery = highlight,
                hasTopBorder = true,
            )
        }

        sb.append("</section>")
        return sb.toString()
    }

    private fun appendHttpSection(
        sb: StringBuilder,
        sectionLabel: String,
        rawMessage: String,
        isRequest: Boolean,
        highlightQuery: String,
        hasTopBorder: Boolean,
    ) {
        val topBorderCss = if (hasTopBorder) "border-top:1px solid #d0d7de;" else ""
        sb.append(
            """<div style="background-color:#f6f8fa;${topBorderCss}border-bottom:1px solid #e5e7eb;padding:5px 14px;font-size:11px;font-weight:700;letter-spacing:0.06em;color:#57606a;">${escapeHtml(sectionLabel)}</div>"""
        )

        sb.append(
            """<pre style="margin:0;padding:12px 14px;background-color:#ffffff;color:#1f2328;font-family:$MONO_FONT_STACK;font-size:12px;line-height:1.55;white-space:pre-wrap;word-break:break-word;overflow-wrap:anywhere;"><code>"""
        )

        val lines = HttpSyntaxTokenizer.tokenize(rawMessage, isRequest = isRequest, highlightQuery = highlightQuery)
        lines.forEachIndexed { idx, line ->
            for (span in line.spans) {
                sb.append(renderSpan(span))
            }
            if (idx < lines.lastIndex) {
                sb.append('\n')
            }
        }

        sb.append("</code></pre>")
    }

    private fun renderSpan(span: StyledSpan): String {
        val escaped = escapeHtml(span.text)
        if (span.isHighlighted) {
            return """<mark style="background-color:#fef08a;color:#1f2328;font-weight:700;padding:0 2px;border-radius:2px;border-bottom:1px solid #ca8a04;">$escaped</mark>"""
        }

        if (span.style == TokenStyle.PLAIN || span.style == TokenStyle.PATH || span.style == TokenStyle.HEADER_VALUE) {
            return escaped
        }

        val styles = mutableListOf<String>()
        styles.add("color:${LightPoCTheme.toHex(span.style.color)}")
        if (span.style.isBold) styles.add("font-weight:700")
        if (span.style.isItalic) styles.add("font-style:italic")
        if (span.style == TokenStyle.REDACTED) {
            styles.add("background-color:#fff1f2")
            styles.add("border:1px solid #fecdd3")
            styles.add("border-radius:3px")
            styles.add("padding:0 3px")
        }

        return """<span style="${styles.joinToString(";")}">$escaped</span>"""
    }

    /**
     * Escapes all HTML-significant characters so untrusted HTTP payloads can never inject markup.
     */
    fun escapeHtml(input: String): String {
        val sb = StringBuilder(input.length + 16)
        for (ch in input) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&#39;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }
}
