package com.cleanpoc

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.extension.ExtensionUnloadingHandler
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import com.cleanpoc.model.PoCCapture
import com.cleanpoc.redaction.RedactionEngine
import com.cleanpoc.settings.MontoyaPreferencesStore
import com.cleanpoc.settings.SettingsStore
import com.cleanpoc.ui.CleanPoCTab
import java.awt.Component
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ExecutorService
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.swing.JMenuItem
import javax.swing.SwingUtilities

/**
 * CleanPoC Burp Suite Extension entry point built on the modern Montoya API.
 *
 * Offline-first: performs zero outbound network requests and zero telemetry.
 */
class CleanPoCExtension : BurpExtension {
    private val captureSequence = AtomicLong(0L)

    override fun initialize(api: MontoyaApi) {
        api.extension().setName(EXTENSION_NAME)

        val workerExecutor = createBoundedWorkerExecutor()
        val redactionEngine = RedactionEngine()
        val settingsStore = MontoyaPreferencesStore(api.persistence().preferences())
        val initialSettings = settingsStore.load()

        val uiTab = createTabOnEdt(
            workerExecutor = workerExecutor,
            redactionEngine = redactionEngine,
            settingsStore = settingsStore,
            initialSettings = initialSettings,
            api = api,
        )

        api.userInterface().registerSuiteTab(TAB_CAPTION, uiTab)
        api.userInterface().registerContextMenuItemsProvider(
            CleanPoCContextMenuProvider(
                api = api,
                workerExecutor = workerExecutor,
                uiTab = uiTab,
                nextId = { captureSequence.incrementAndGet() },
            )
        )

        api.extension().registerUnloadingHandler(
            ExtensionUnloadingHandler {
                uiTab.dispose()
                shutdownExecutorCleanly(workerExecutor, api)
                api.logging().logToOutput("$EXTENSION_NAME unloaded cleanly.")
            }
        )

        api.logging().logToOutput("$EXTENSION_NAME loaded (Montoya API, offline-first).")
    }

    private fun createTabOnEdt(
        workerExecutor: ExecutorService,
        redactionEngine: RedactionEngine,
        settingsStore: SettingsStore,
        initialSettings: com.cleanpoc.settings.CleanPoCSettings,
        api: MontoyaApi,
    ): CleanPoCTab {
        val errorLogger: (String, Throwable?) -> Unit = { msg, ex ->
            if (ex != null) {
                api.logging().logToError(msg, ex)
            } else {
                api.logging().logToError(msg)
            }
        }

        if (SwingUtilities.isEventDispatchThread()) {
            return CleanPoCTab(workerExecutor, redactionEngine, settingsStore, errorLogger, initialSettings)
        }

        var created: CleanPoCTab? = null
        SwingUtilities.invokeAndWait {
            created = CleanPoCTab(workerExecutor, redactionEngine, settingsStore, errorLogger, initialSettings)
        }
        return requireNotNull(created) { "Failed to initialize CleanPoCTab on Swing EDT." }
    }

    private fun createBoundedWorkerExecutor(): ExecutorService {
        val threadCounter = AtomicInteger(1)
        val daemonFactory = ThreadFactory { runnable ->
            Thread(runnable, "CleanPoC-Worker-${threadCounter.getAndIncrement()}").apply {
                isDaemon = true
            }
        }
        return ThreadPoolExecutor(
            1,
            2,
            30L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(64),
            daemonFactory,
            ThreadPoolExecutor.AbortPolicy(),
        ).apply {
            allowCoreThreadTimeOut(true)
        }
    }

    private fun shutdownExecutorCleanly(executor: ExecutorService, api: MontoyaApi) {
        executor.shutdownNow()
        try {
            if (!executor.awaitTermination(2, TimeUnit.SECONDS)) {
                api.logging().logToError("$EXTENSION_NAME worker executor did not terminate within 2s.")
            }
        } catch (ex: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    private class CleanPoCContextMenuProvider(
        private val api: MontoyaApi,
        private val workerExecutor: ExecutorService,
        private val uiTab: CleanPoCTab,
        private val nextId: () -> Long,
    ) : ContextMenuItemsProvider {

        override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
            val targets = extractTargets(event)
            if (targets.isEmpty()) return emptyList()

            val label = if (targets.size == 1) {
                "Send to CleanPoC"
            } else {
                "Send to CleanPoC (${targets.size} items)"
            }

            val menuItem = JMenuItem(label).apply {
                putClientProperty("html.disable", true)
            }
            menuItem.addActionListener {
                val capturedAt = Instant.now()
                try {
                    workerExecutor.execute {
                        try {
                            val snapshots = targets.mapNotNull { rr ->
                                toPoCCapture(rr, capturedAt)
                            }
                            if (snapshots.isNotEmpty()) {
                                uiTab.addCaptures(snapshots)
                            }
                        } catch (ex: Throwable) {
                            api.logging().logToError("Failed to capture HTTP message for CleanPoC", ex)
                        }
                    }
                } catch (ex: Throwable) {
                    api.logging().logToError("CleanPoC worker unavailable for context menu capture", ex)
                }
            }

            return listOf(menuItem)
        }

        private fun extractTargets(event: ContextMenuEvent): List<HttpRequestResponse> {
            val fromEditor = event.messageEditorRequestResponse()
            if (fromEditor.isPresent) {
                val rr = fromEditor.get().requestResponse()
                if (rr != null && rr.request() != null) {
                    return listOf(rr)
                }
            }

            val selected = event.selectedRequestResponses()
            if (!selected.isNullOrEmpty()) {
                return selected.filter { it != null && it.request() != null }
            }

            return emptyList()
        }

        private fun toPoCCapture(rr: HttpRequestResponse, capturedAt: Instant): PoCCapture? {
            val request = rr.request() ?: return null
            val service = request.httpService() ?: rr.httpService()

            val method = runCatching { request.method() }.getOrNull().orEmpty().ifBlank { "HTTP" }
            val path = runCatching { request.path() }.getOrNull().orEmpty().ifBlank { "/" }
            val host = service?.host().orEmpty().ifBlank {
                runCatching { request.headerValue("Host") }.getOrNull().orEmpty().ifBlank { "unknown-host" }
            }
            val port = service?.port() ?: if (service?.secure() == true) 443 else 80
            val isSecure = service?.secure() ?: false

            val rawRequest = decodeRequestSafely(request.toByteArray().bytes)

            val hasResp = runCatching { rr.hasResponse() }.getOrDefault(false)
            val response = if (hasResp) rr.response() else null
            val statusCode = response?.let { runCatching { it.statusCode().toInt() }.getOrNull() }
            val (rawResponse, isBinary) = if (response != null) {
                decodeResponseSafely(response)
            } else {
                null to false
            }

            return PoCCapture(
                id = nextId(),
                method = method,
                host = host,
                port = port,
                isSecure = isSecure,
                path = path,
                statusCode = statusCode,
                timestamp = capturedAt,
                rawRequest = rawRequest,
                rawResponse = rawResponse,
                isBinaryResponse = isBinary,
            )
        }

        private fun decodeRequestSafely(bytes: ByteArray): String =
            String(bytes, StandardCharsets.UTF_8)

        private fun decodeResponseSafely(response: HttpResponse): Pair<String, Boolean> {
            val bodyBytes = runCatching { response.body().bytes }.getOrNull() ?: ByteArray(0)
            val contentType = runCatching { response.headerValue("Content-Type") }.getOrNull().orEmpty()

            if (isLikelyBinary(contentType, bodyBytes)) {
                val head = buildResponseHead(response)
                val ctDisplay = contentType.substringBefore(';').ifBlank { "binary" }
                val placeholder = "[Binary response body omitted — ${bodyBytes.size} bytes ($ctDisplay)]"
                return "$head\n\n$placeholder" to true
            }

            val fullBytes = runCatching { response.toByteArray().bytes }.getOrNull()
            val text = if (fullBytes != null) {
                String(fullBytes, StandardCharsets.UTF_8)
            } else {
                response.toString()
            }
            return text to false
        }

        private fun buildResponseHead(response: HttpResponse): String {
            val sb = StringBuilder()
            val version = runCatching { response.httpVersion() }.getOrNull().orEmpty().ifBlank { "HTTP/1.1" }
            val status = runCatching { response.statusCode().toInt() }.getOrNull() ?: 0
            val reason = runCatching { response.reasonPhrase() }.getOrNull().orEmpty()
            sb.append(version).append(' ').append(status)
            if (reason.isNotBlank()) {
                sb.append(' ').append(reason)
            }
            for (header in response.headers()) {
                sb.append('\n').append(header.name()).append(": ").append(header.value())
            }
            return sb.toString()
        }

        private fun isLikelyBinary(contentType: String, bodyBytes: ByteArray): Boolean {
            if (bodyBytes.isEmpty()) return false
            val ct = contentType.lowercase()
            if (BINARY_CONTENT_TYPE_PREFIXES.any { ct.startsWith(it) } || ct in BINARY_CONTENT_TYPES) {
                return true
            }

            val sampleLen = minOf(bodyBytes.size, 4096)
            var suspiciousCount = 0
            for (i in 0 until sampleLen) {
                val b = bodyBytes[i].toInt() and 0xFF
                if (b == 0) return true
                if (b < 0x09 || (b in 0x0E..0x1F && b != 0x1B)) {
                    suspiciousCount++
                }
            }
            return suspiciousCount.toDouble() / sampleLen.toDouble() > 0.12
        }
    }

    companion object {
        const val EXTENSION_NAME = "CleanPoC – HTTP Request Sanitiser & Exporter"
        const val TAB_CAPTION = "CleanPoC"

        private val BINARY_CONTENT_TYPE_PREFIXES = listOf(
            "image/",
            "audio/",
            "video/",
            "font/",
        )

        private val BINARY_CONTENT_TYPES = setOf(
            "application/octet-stream",
            "application/pdf",
            "application/zip",
            "application/gzip",
            "application/x-gzip",
            "application/wasm",
        )
    }
}
