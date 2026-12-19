package com.cleanpoc.export

import com.cleanpoc.model.ExportOptions
import com.cleanpoc.model.RedactedPoC

/**
 * Formats a [RedactedPoC] into clean, report-ready Markdown with safe dynamic code fences.
 */
object MarkdownExporter {
    private val BACKTICK_RUN_REGEX = Regex("`+")

    fun export(redactedPoC: RedactedPoC, options: ExportOptions = ExportOptions()): String {
        val capture = redactedPoC.capture
        val sb = StringBuilder()

        val title = sanitizeSingleLine(options.title)
        if (title.isNotEmpty()) {
            sb.append("### ").append(title).append("\n\n")
        }

        sb.append("- **Target:** ").append(inlineCode(redactedPoC.redactedDisplayUrl)).append('\n')
        sb.append("- **Method:** ").append(inlineCode(capture.method))
        capture.statusCode?.let { code ->
            sb.append(" | **Status:** ").append(inlineCode(code.toString()))
        }
        sb.append(" | **Captured:** ").append(inlineCode(capture.formattedUtcTimestamp)).append('\n')

        val highlight = sanitizeSingleLine(options.highlightQuery)
        if (highlight.isNotEmpty()) {
            sb.append("- **Highlighted Proof:** ").append(inlineCode(highlight)).append('\n')
        }
        if (redactedPoC.totalRedactions > 0) {
            val noun = if (redactedPoC.totalRedactions == 1) "value" else "values"
            sb.append("- **Sanitization:** ${redactedPoC.totalRedactions} sensitive $noun redacted\n")
        }

        sb.append("\n#### HTTP Request\n\n")
        appendCodeBlock(sb, redactedPoC.redactedRequest)

        if (options.includeResponse && redactedPoC.redactedResponse != null) {
            sb.append("\n#### HTTP Response\n\n")
            appendCodeBlock(sb, redactedPoC.redactedResponse)
        }

        return sb.toString().trimEnd() + "\n"
    }

    private fun appendCodeBlock(sb: StringBuilder, content: String) {
        val cleanContent = content.replace("\r\n", "\n").replace("\r", "\n")
        val fence = safeFenceFor(cleanContent)
        sb.append(fence).append("http\n")
        sb.append(cleanContent)
        if (!cleanContent.endsWith('\n')) {
            sb.append('\n')
        }
        sb.append(fence).append('\n')
    }

    internal fun safeFenceFor(content: String): String {
        val maxRun = BACKTICK_RUN_REGEX.findAll(content).maxOfOrNull { it.value.length } ?: 0
        return "`".repeat(maxOf(3, maxRun + 1))
    }

    private fun inlineCode(value: String): String {
        val singleLine = sanitizeSingleLine(value)
        val maxRun = BACKTICK_RUN_REGEX.findAll(singleLine).maxOfOrNull { it.value.length } ?: 0
        val delim = "`".repeat(maxRun + 1)
        val needsPadding = singleLine.startsWith('`') || singleLine.endsWith('`')
        return if (needsPadding) "$delim $singleLine $delim" else "$delim$singleLine$delim"
    }

    private fun sanitizeSingleLine(text: String): String =
        text.replace("\r\n", " ").replace('\n', ' ').replace('\r', ' ').trim()
}
