package com.cleanpoc.model

import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Immutable snapshot of an HTTP request/response pair sent to CleanPoC.
 * Captures are detached from live Burp objects so background rendering and exporting
 * never touch Proxy or Swing EDT threads.
 */
data class PoCCapture(
    val id: Long,
    val method: String,
    val host: String,
    val port: Int,
    val isSecure: Boolean,
    val path: String,
    val statusCode: Int?,
    val timestamp: Instant,
    val rawRequest: String,
    val rawResponse: String?,
    val sourceTool: String? = null,
    val isBinaryResponse: Boolean = false,
    val manualRedactions: List<String> = emptyList(),
) {
    val scheme: String
        get() = if (isSecure) "https" else "http"

    val hostWithPort: String
        get() {
            val isDefaultPort = (isSecure && port == 443) || (!isSecure && port == 80) || port <= 0
            return if (isDefaultPort) host else "$host:$port"
        }

    val displayUrl: String
        get() = "$scheme://$hostWithPort$path"

    val statusDisplay: String
        get() = statusCode?.toString() ?: "-"

    val formattedLocalTime: String
        get() = LOCAL_TIME_FORMATTER.format(timestamp)

    val formattedUtcTimestamp: String
        get() = UTC_TIMESTAMP_FORMATTER.format(timestamp)

    val filenameTimestamp: String
        get() = FILENAME_TIMESTAMP_FORMATTER.format(timestamp)

    fun withManualRedaction(term: String): PoCCapture {
        if (term.isEmpty() || term in manualRedactions) return this
        return copy(manualRedactions = manualRedactions + term)
    }

    fun withoutManualRedactions(): PoCCapture =
        if (manualRedactions.isEmpty()) this else copy(manualRedactions = emptyList())

    companion object {
        private val LOCAL_TIME_FORMATTER: DateTimeFormatter =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault())

        private val UTC_TIMESTAMP_FORMATTER: DateTimeFormatter =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC)

        private val FILENAME_TIMESTAMP_FORMATTER: DateTimeFormatter =
            DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC)
    }
}

/**
 * Result of applying the configured formatting and redaction pipeline to a [PoCCapture].
 */
data class RedactedPoC(
    val capture: PoCCapture,
    val redactedRequest: String,
    val redactedResponse: String?,
    val redactionsByRule: Map<String, Int>,
    val redactedDisplayUrl: String = capture.displayUrl,
) {
    val totalRedactions: Int
        get() = redactionsByRule.values.sum()
}

/**
 * Options controlling preview rendering and Markdown / HTML / PNG exports.
 */
data class ExportOptions(
    val title: String = "",
    val highlightQuery: String = "",
    val includeResponse: Boolean = true,
    val truncateLargeBodies: Boolean = true,
    val maxBodyLines: Int = DEFAULT_MAX_BODY_LINES,
    val pngScale: Int = DEFAULT_PNG_SCALE,
    val maxPreviewChars: Int = DEFAULT_MAX_PREVIEW_CHARS,
) {
    val normalizedPngScale: Int
        get() = if (pngScale == 1) 1 else 2

    companion object {
        const val DEFAULT_MAX_BODY_LINES = 200
        const val DEFAULT_PNG_SCALE = 2
        const val DEFAULT_MAX_PREVIEW_CHARS = 128_000
    }
}
