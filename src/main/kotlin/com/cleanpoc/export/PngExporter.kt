package com.cleanpoc.export

import com.cleanpoc.format.BodyPrettyPrinter
import com.cleanpoc.model.ExportOptions
import com.cleanpoc.model.RedactedPoC
import java.awt.BasicStroke
import java.awt.Color
import java.awt.Font
import java.awt.FontMetrics
import java.awt.Graphics2D
import java.awt.GraphicsEnvironment
import java.awt.RenderingHints
import java.awt.geom.RoundRectangle2D
import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.io.File
import javax.imageio.ImageIO

/**
 * High-DPI (1x or 2x scale) Java2D BufferedImage renderer for crisp, print-ready Light-Mode
 * HTTP PoC screenshots with syntax coloring, redaction pills, and amber proof highlights.
 */
object PngExporter {
    private const val HARD_MAX_VISUAL_LINES = 1200
    private const val OUTER_MARGIN = 20
    private const val CARD_CORNER_RADIUS = 10f
    private const val CODE_PADDING_X = 14
    private const val CODE_PADDING_Y = 12
    private const val GUTTER_WIDTH = 44
    private const val SECTION_HEADER_HEIGHT = 26
    private const val MAX_COLUMNS = 104
    private const val MIN_LOGICAL_WIDTH = 820
    private const val MAX_LOGICAL_WIDTH = 1040

    private val PREFERRED_MONO_FONTS = listOf(
        "JetBrains Mono",
        "Cascadia Mono",
        "Fira Code",
        "Consolas",
        "SF Mono",
        "DejaVu Sans Mono",
        "Liberation Mono",
        "Menlo",
        "Courier New",
    )

    private val PREFERRED_SANS_FONTS = listOf(
        "Segoe UI",
        "Inter",
        "SF Pro Text",
        "Helvetica Neue",
        "DejaVu Sans",
        "Arial",
    )

    private data class VisualLine(
        val lineNumber: Int?,
        val spans: List<StyledSpan>,
    )

    private data class RenderedSection(
        val title: String,
        val visualLines: List<VisualLine>,
    )

    fun renderImage(redactedPoC: RedactedPoC, options: ExportOptions = ExportOptions()): BufferedImage {
        val monoFamily = resolveFontFamily(PREFERRED_MONO_FONTS, Font.MONOSPACED)
        val sansFamily = resolveFontFamily(PREFERRED_SANS_FONTS, Font.SANS_SERIF)

        val codeFontPlain = Font(monoFamily, Font.PLAIN, 13)
        val codeFontBold = Font(monoFamily, Font.BOLD, 13)
        val codeFontItalic = Font(monoFamily, Font.ITALIC, 12)
        val gutterFont = Font(monoFamily, Font.PLAIN, 11)
        val titleFont = Font(sansFamily, Font.BOLD, 15)
        val metaFont = Font(sansFamily, Font.PLAIN, 12)
        val badgeFont = Font(monoFamily, Font.BOLD, 11)
        val sectionFont = Font(sansFamily, Font.BOLD, 11)

        // Probe metrics using a tiny 1x1 offscreen Graphics2D
        val probeImage = BufferedImage(1, 1, BufferedImage.TYPE_INT_RGB)
        val probeG2 = probeImage.createGraphics()
        configureHints(probeG2)
        val codeMetrics = probeG2.getFontMetrics(codeFontPlain)
        val charWidth = maxOf(7, codeMetrics.charWidth('W'))
        val lineHeight = maxOf(19, codeMetrics.height + 4)
        val titleMetrics = probeG2.getFontMetrics(titleFont)
        val metaMetrics = probeG2.getFontMetrics(metaFont)
        val badgeMetrics = probeG2.getFontMetrics(badgeFont)
        probeG2.dispose()

        val highlight = options.highlightQuery.trim()
        val scale = options.normalizedPngScale.toDouble()
        val maxBodyLines = options.maxBodyLines.coerceAtLeast(20)
        val visualCap = if (options.truncateLargeBodies) {
            maxOf(maxBodyLines + 60, 260)
        } else {
            HARD_MAX_VISUAL_LINES
        }

        val requestText = if (options.truncateLargeBodies) {
            BodyPrettyPrinter.truncateBodyLines(redactedPoC.redactedRequest, maxBodyLines)
        } else {
            redactedPoC.redactedRequest
        }

        val sections = mutableListOf<RenderedSection>()
        val requestTokens = HttpSyntaxTokenizer.tokenize(
            httpMessage = requestText,
            isRequest = true,
            highlightQuery = highlight,
        )
        sections.add(
            RenderedSection(
                title = "HTTP REQUEST",
                visualLines = wrapAndTruncate(requestTokens, MAX_COLUMNS, visualCap),
            )
        )

        if (options.includeResponse && redactedPoC.redactedResponse != null) {
            val responseText = if (options.truncateLargeBodies) {
                BodyPrettyPrinter.truncateBodyLines(redactedPoC.redactedResponse, maxBodyLines)
            } else {
                redactedPoC.redactedResponse
            }
            val responseTokens = HttpSyntaxTokenizer.tokenize(
                httpMessage = responseText,
                isRequest = false,
                highlightQuery = highlight,
            )
            sections.add(
                RenderedSection(
                    title = "HTTP RESPONSE",
                    visualLines = wrapAndTruncate(responseTokens, MAX_COLUMNS, visualCap),
                )
            )
        }

        val maxVisualCols = sections
            .flatMap { it.visualLines }
            .maxOfOrNull { line -> line.spans.sumOf { it.text.length } }
            ?: 60

        val contentWidth = GUTTER_WIDTH + CODE_PADDING_X * 2 + (maxVisualCols.coerceIn(60, MAX_COLUMNS) + 2) * charWidth
        val cardWidth = contentWidth.coerceIn(MIN_LOGICAL_WIDTH, MAX_LOGICAL_WIDTH)
        val logicalWidth = cardWidth + OUTER_MARGIN * 2

        val findingTitle = options.title.trim()
        val hasTitle = findingTitle.isNotEmpty()
        val headerHeight = if (hasTitle) 68 else 40

        var cardHeight = headerHeight
        for (section in sections) {
            val linesHeight = maxOf(1, section.visualLines.size) * lineHeight
            cardHeight += SECTION_HEADER_HEIGHT + CODE_PADDING_Y * 2 + linesHeight
        }
        val logicalHeight = cardHeight + OUTER_MARGIN * 2

        val pixelWidth = (logicalWidth * scale).toInt()
        val pixelHeight = (logicalHeight * scale).toInt()

        val image = BufferedImage(pixelWidth, pixelHeight, BufferedImage.TYPE_INT_RGB)
        val g = image.createGraphics()
        try {
            configureHints(g)
            g.scale(scale, scale)

            // Crisp pure white background canvas
            g.color = LightPoCTheme.BACKGROUND
            g.fillRect(0, 0, logicalWidth, logicalHeight)

            val cardX = OUTER_MARGIN
            val cardY = OUTER_MARGIN
            val cardShape = RoundRectangle2D.Float(
                cardX.toFloat(),
                cardY.toFloat(),
                cardWidth.toFloat(),
                cardHeight.toFloat(),
                CARD_CORNER_RADIUS,
                CARD_CORNER_RADIUS,
            )

            // Clip inside rounded card for clean top/bottom fills
            val previousClip = g.clip
            g.clip(cardShape)

            // Card fill
            g.color = LightPoCTheme.BACKGROUND
            g.fill(cardShape)

            // Top metadata header bar
            g.color = LightPoCTheme.SURFACE
            g.fillRect(cardX, cardY, cardWidth, headerHeight)

            drawHeaderBanner(
                g = g,
                redactedPoC = redactedPoC,
                findingTitle = findingTitle,
                x = cardX,
                y = cardY,
                width = cardWidth,
                height = headerHeight,
                titleFont = titleFont,
                titleMetrics = titleMetrics,
                metaFont = metaFont,
                metaMetrics = metaMetrics,
                badgeFont = badgeFont,
                badgeMetrics = badgeMetrics,
            )

            var currentY = cardY + headerHeight

            for (section in sections) {
                // Top border line
                g.color = LightPoCTheme.BORDER
                g.drawLine(cardX, currentY, cardX + cardWidth, currentY)

                // Section subheader bar
                g.color = LightPoCTheme.SURFACE
                g.fillRect(cardX, currentY + 1, cardWidth, SECTION_HEADER_HEIGHT - 1)
                g.color = LightPoCTheme.TEXT_MUTED
                g.font = sectionFont
                val secFm = g.fontMetrics
                val secTextY = currentY + ((SECTION_HEADER_HEIGHT - secFm.height) / 2) + secFm.ascent
                g.drawString(section.title, cardX + CODE_PADDING_X, secTextY)

                currentY += SECTION_HEADER_HEIGHT
                g.color = LightPoCTheme.SUBTLE_DIVIDER
                g.drawLine(cardX, currentY, cardX + cardWidth, currentY)

                val bodyHeight = CODE_PADDING_Y * 2 + maxOf(1, section.visualLines.size) * lineHeight

                // Subtle line-number gutter strip
                g.color = Color(0xFA, 0xFB, 0xFC)
                g.fillRect(cardX, currentY + 1, GUTTER_WIDTH, bodyHeight - 1)
                g.color = LightPoCTheme.SUBTLE_DIVIDER
                g.drawLine(cardX + GUTTER_WIDTH, currentY, cardX + GUTTER_WIDTH, currentY + bodyHeight)

                // Render code lines
                var lineY = currentY + CODE_PADDING_Y
                val codeStartX = cardX + GUTTER_WIDTH + CODE_PADDING_X
                val gutterFm = g.getFontMetrics(gutterFont)

                for (visualLine in section.visualLines) {
                    val baselineY = lineY + codeMetrics.ascent + 2

                    // Line number
                    if (visualLine.lineNumber != null) {
                        val numStr = visualLine.lineNumber.toString()
                        val numWidth = gutterFm.stringWidth(numStr)
                        g.font = gutterFont
                        g.color = LightPoCTheme.GUTTER_TEXT
                        g.drawString(numStr, cardX + GUTTER_WIDTH - 10 - numWidth, baselineY)
                    }

                    // Styled spans
                    var cursorX = codeStartX
                    for (span in visualLine.spans) {
                        val font = when {
                            span.isHighlighted -> codeFontBold
                            span.style.isBold -> codeFontBold
                            span.style.isItalic -> codeFontItalic
                            else -> codeFontPlain
                        }
                        g.font = font
                        val fm = g.fontMetrics
                        val textWidth = fm.stringWidth(span.text)

                        if (span.isHighlighted) {
                            g.color = LightPoCTheme.HIGHLIGHT_BG
                            g.fillRoundRect(cursorX - 1, lineY + 1, textWidth + 2, lineHeight - 2, 4, 4)
                            g.color = LightPoCTheme.HIGHLIGHT_UNDERLINE
                            g.fillRect(cursorX - 1, lineY + lineHeight - 2, textWidth + 2, 2)
                            g.color = LightPoCTheme.HIGHLIGHT_FG
                        } else if (span.style == TokenStyle.REDACTED) {
                            g.color = LightPoCTheme.REDACTED_BG
                            g.fillRoundRect(cursorX - 2, lineY + 1, textWidth + 4, lineHeight - 2, 5, 5)
                            g.color = LightPoCTheme.REDACTED_BORDER
                            g.stroke = BasicStroke(0.75f)
                            g.drawRoundRect(cursorX - 2, lineY + 1, textWidth + 4, lineHeight - 2, 5, 5)
                            g.stroke = BasicStroke(1f)
                            g.color = span.style.color
                        } else {
                            g.color = span.style.color
                        }

                        g.drawString(span.text, cursorX, baselineY)
                        cursorX += textWidth
                    }

                    lineY += lineHeight
                }

                currentY += bodyHeight
            }

            // Restore clip and draw crisp outer card border
            g.clip = previousClip
            g.color = LightPoCTheme.BORDER
            g.stroke = BasicStroke(1f)
            g.draw(cardShape)
        } finally {
            g.dispose()
        }

        return image
    }

    fun exportToBytes(redactedPoC: RedactedPoC, options: ExportOptions = ExportOptions()): ByteArray {
        val image = renderImage(redactedPoC, options)
        val out = ByteArrayOutputStream()
        ImageIO.write(image, "png", out)
        return out.toByteArray()
    }

    fun exportToFile(
        redactedPoC: RedactedPoC,
        options: ExportOptions = ExportOptions(),
        outputFile: File,
    ) {
        val image = renderImage(redactedPoC, options)
        ImageIO.write(image, "png", outputFile)
    }

    private fun drawHeaderBanner(
        g: Graphics2D,
        redactedPoC: RedactedPoC,
        findingTitle: String,
        x: Int,
        y: Int,
        width: Int,
        height: Int,
        titleFont: Font,
        titleMetrics: FontMetrics,
        metaFont: Font,
        metaMetrics: FontMetrics,
        badgeFont: Font,
        badgeMetrics: FontMetrics,
    ) {
        val capture = redactedPoC.capture
        val padX = CODE_PADDING_X
        var metaRowCenterY = y + height / 2

        if (findingTitle.isNotEmpty()) {
            g.font = titleFont
            g.color = LightPoCTheme.TEXT_PRIMARY
            val clippedTitle = clipText(findingTitle, titleMetrics, width - padX * 2)
            g.drawString(clippedTitle, x + padX, y + 14 + titleMetrics.ascent)
            metaRowCenterY = y + 48
        }

        // Right-aligned tags (timestamp + redacted count)
        var rightCursor = x + width - padX
        if (redactedPoC.totalRedactions > 0) {
            val tag = "${redactedPoC.totalRedactions} redacted"
            val tagW = badgeMetrics.stringWidth(tag) + 12
            rightCursor -= tagW
            drawPill(
                g = g,
                text = tag,
                font = badgeFont,
                fm = badgeMetrics,
                x = rightCursor,
                centerY = metaRowCenterY,
                bg = LightPoCTheme.REDACTED_BG,
                border = LightPoCTheme.REDACTED_BORDER,
                fg = LightPoCTheme.REDACTED_FG,
            )
            rightCursor -= 8
        }

        val tsText = capture.formattedUtcTimestamp
        val tsWidth = metaMetrics.stringWidth(tsText)
        rightCursor -= tsWidth
        g.font = metaFont
        g.color = LightPoCTheme.TEXT_MUTED
        g.drawString(tsText, rightCursor, metaRowCenterY + (metaMetrics.ascent - metaMetrics.descent) / 2)
        rightCursor -= 12

        // Left-aligned Method badge + Status badge + Target URL
        var leftCursor = x + padX
        val methodWidth = drawPill(
            g = g,
            text = capture.method,
            font = badgeFont,
            fm = badgeMetrics,
            x = leftCursor,
            centerY = metaRowCenterY,
            bg = Color(0xDD, 0xF4, 0xFF),
            border = Color(0xB6, 0xE3, 0xFF),
            fg = LightPoCTheme.METHOD,
        )
        leftCursor += methodWidth + 8

        capture.statusCode?.let { code ->
            val statusColor = HttpSyntaxTokenizer.statusStyleFor(code).color
            val statusW = drawPill(
                g = g,
                text = "HTTP $code",
                font = badgeFont,
                fm = badgeMetrics,
                x = leftCursor,
                centerY = metaRowCenterY,
                bg = LightPoCTheme.BACKGROUND,
                border = LightPoCTheme.BORDER,
                fg = statusColor,
            )
            leftCursor += statusW + 8
        }

        val availableUrlWidth = (rightCursor - leftCursor).coerceAtLeast(80)
        g.font = badgeFont
        g.color = LightPoCTheme.TEXT_PRIMARY
        val clippedUrl = clipText(redactedPoC.redactedDisplayUrl, badgeMetrics, availableUrlWidth)
        g.drawString(clippedUrl, leftCursor, metaRowCenterY + (badgeMetrics.ascent - badgeMetrics.descent) / 2)
    }

    private fun drawPill(
        g: Graphics2D,
        text: String,
        font: Font,
        fm: FontMetrics,
        x: Int,
        centerY: Int,
        bg: Color,
        border: Color,
        fg: Color,
    ): Int {
        val padX = 6
        val pillH = 20
        val pillW = fm.stringWidth(text) + padX * 2
        val pillY = centerY - pillH / 2

        g.color = bg
        g.fillRoundRect(x, pillY, pillW, pillH, 6, 6)
        g.color = border
        g.stroke = BasicStroke(0.9f)
        g.drawRoundRect(x, pillY, pillW, pillH, 6, 6)
        g.stroke = BasicStroke(1f)

        g.font = font
        g.color = fg
        val textY = pillY + ((pillH - fm.height) / 2) + fm.ascent
        g.drawString(text, x + padX, textY)
        return pillW
    }

    private fun wrapAndTruncate(
        tokenizedLines: List<TokenizedLine>,
        maxCols: Int,
        maxVisualLines: Int,
    ): List<VisualLine> {
        val wrapped = mutableListOf<VisualLine>()
        for (line in tokenizedLines) {
            if (line.spans.isEmpty()) {
                wrapped.add(VisualLine(lineNumber = line.lineNumber, spans = emptyList()))
                continue
            }

            var currentSpans = mutableListOf<StyledSpan>()
            var currentCol = 0
            var isFirstChunk = true

            for (span in line.spans) {
                var remaining = span.text
                while (remaining.isNotEmpty()) {
                    val spaceLeft = maxCols - currentCol
                    if (spaceLeft <= 0) {
                        wrapped.add(
                            VisualLine(
                                lineNumber = if (isFirstChunk) line.lineNumber else null,
                                spans = currentSpans,
                            )
                        )
                        currentSpans = mutableListOf()
                        currentCol = 0
                        isFirstChunk = false
                        continue
                    }

                    if (remaining.length <= spaceLeft) {
                        currentSpans.add(span.copy(text = remaining))
                        currentCol += remaining.length
                        remaining = ""
                    } else {
                        val cut = findWrapPoint(remaining, spaceLeft)
                        currentSpans.add(span.copy(text = remaining.substring(0, cut)))
                        wrapped.add(
                            VisualLine(
                                lineNumber = if (isFirstChunk) line.lineNumber else null,
                                spans = currentSpans,
                            )
                        )
                        currentSpans = mutableListOf()
                        currentCol = 0
                        isFirstChunk = false
                        remaining = remaining.substring(cut)
                    }
                }
            }

            if (currentSpans.isNotEmpty() || isFirstChunk) {
                wrapped.add(
                    VisualLine(
                        lineNumber = if (isFirstChunk) line.lineNumber else null,
                        spans = currentSpans,
                    )
                )
            }
        }

        if (wrapped.size <= maxVisualLines) {
            return wrapped
        }

        val omitted = wrapped.size - (maxVisualLines - 1)
        val noun = if (omitted == 1) "line" else "lines"
        val truncated = wrapped.subList(0, maxVisualLines - 1).toMutableList()
        truncated.add(
            VisualLine(
                lineNumber = null,
                spans = listOf(
                    StyledSpan(
                        text = "... [truncated $omitted $noun]",
                        style = TokenStyle.TRUNCATION_NOTE,
                    )
                ),
            )
        )
        return truncated
    }

    private fun findWrapPoint(text: String, maxLen: Int): Int {
        if (text.length <= maxLen) return text.length
        // Prefer breaking after whitespace or punctuation near the end of the line
        val searchFloor = maxOf(1, maxLen - 18)
        for (i in maxLen downTo searchFloor) {
            val ch = text[i - 1]
            if (ch == ' ' || ch == '&' || ch == ',' || ch == ';' || ch == '/') {
                return i
            }
        }
        return maxLen
    }

    private fun clipText(text: String, fm: FontMetrics, maxWidth: Int): String {
        if (fm.stringWidth(text) <= maxWidth) return text
        val ellipsis = "..."
        val ellipsisW = fm.stringWidth(ellipsis)
        var end = text.length
        while (end > 1 && fm.stringWidth(text.substring(0, end)) + ellipsisW > maxWidth) {
            end--
        }
        return text.substring(0, end) + ellipsis
    }

    private fun configureHints(g: Graphics2D) {
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
        g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY)
        g.setRenderingHint(RenderingHints.KEY_FRACTIONALMETRICS, RenderingHints.VALUE_FRACTIONALMETRICS_ON)
        g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE)
    }

    private fun resolveFontFamily(preferred: List<String>, fallback: String): String {
        val available = runCatching {
            GraphicsEnvironment.getLocalGraphicsEnvironment().availableFontFamilyNames.toSet()
        }.getOrDefault(emptySet())
        return preferred.firstOrNull { it in available } ?: fallback
    }
}
