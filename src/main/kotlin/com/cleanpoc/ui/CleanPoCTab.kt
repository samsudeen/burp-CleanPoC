package com.cleanpoc.ui

import com.cleanpoc.export.CurlExporter
import com.cleanpoc.export.HtmlExporter
import com.cleanpoc.export.HttpSyntaxTokenizer
import com.cleanpoc.export.LightPoCTheme
import com.cleanpoc.export.MarkdownExporter
import com.cleanpoc.export.PngExporter
import com.cleanpoc.export.StyledSpan
import com.cleanpoc.export.TokenStyle
import com.cleanpoc.format.BodyPrettyPrinter
import com.cleanpoc.model.ExportOptions
import com.cleanpoc.model.PoCCapture
import com.cleanpoc.model.RedactedPoC
import com.cleanpoc.redaction.DefaultRuleId
import com.cleanpoc.redaction.LeakGuardScanner
import com.cleanpoc.redaction.LeakScanReport
import com.cleanpoc.redaction.RedactionConfig
import com.cleanpoc.redaction.RedactionEngine
import com.cleanpoc.settings.CleanPoCSettings
import com.cleanpoc.settings.InMemorySettingsStore
import com.cleanpoc.settings.SettingsStore
import java.awt.BorderLayout
import java.awt.Color
import java.awt.Component
import java.awt.Cursor
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Font
import java.awt.Graphics
import java.awt.GridBagConstraints
import java.awt.GridBagLayout
import java.awt.Insets
import java.awt.Toolkit
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
import java.awt.datatransfer.Transferable
import java.awt.datatransfer.UnsupportedFlavorException
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import java.awt.image.BufferedImage
import java.io.File
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicLong
import javax.swing.BorderFactory
import javax.swing.Box
import javax.swing.BoxLayout
import javax.swing.JButton
import javax.swing.JCheckBox
import javax.swing.JComboBox
import javax.swing.JFileChooser
import javax.swing.JLabel
import javax.swing.JMenuItem
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JPopupMenu
import javax.swing.JScrollPane
import javax.swing.JSeparator
import javax.swing.JSplitPane
import javax.swing.JTable
import javax.swing.JTextField
import javax.swing.JTextPane
import javax.swing.ListSelectionModel
import javax.swing.SwingConstants
import javax.swing.SwingUtilities
import javax.swing.Timer
import javax.swing.event.DocumentEvent
import javax.swing.event.DocumentListener
import javax.swing.event.PopupMenuEvent
import javax.swing.event.PopupMenuListener
import javax.swing.filechooser.FileNameExtensionFilter
import javax.swing.table.AbstractTableModel
import javax.swing.table.DefaultTableCellRenderer
import javax.swing.text.DefaultStyledDocument
import javax.swing.text.SimpleAttributeSet
import javax.swing.text.StyleConstants

/**
 * Main Suite Tab for CleanPoC.
 *
 * Security & Threading invariants:
 * - All untrusted HTTP strings displayed in Swing labels/tables have HTML rendering disabled (`html.disable = true`).
 * - The preview pane uses [DefaultStyledDocument] (never HTML) and forces a crisp Light-Mode appearance
 *   regardless of Burp Suite's active Dark/Light Look & Feel.
 * - Redaction, JSON formatting, preference writes, and Markdown/HTML/PNG rendering execute on the
 *   bounded [workerExecutor], never blocking the Swing EDT.
 */
class CleanPoCTab(
    private val workerExecutor: ExecutorService,
    private val redactionEngine: RedactionEngine = RedactionEngine(),
    private val settingsStore: SettingsStore = InMemorySettingsStore(),
    private val errorLogger: (String, Throwable?) -> Unit = { _, _ -> },
    private val initialSettings: CleanPoCSettings = settingsStore.load(),
) : JPanel(BorderLayout()) {

    private val tableModel = CaptureTableModel()
    private val captureTable = JTable(tableModel)
    private val captureCountLabel = safeLabel("0 captures")

    private val highlightField = JTextField(18)
    private val titleField = JTextField(18)
    private val prettyPrintJsonCheckBox = JCheckBox("Pretty-print JSON", initialSettings.prettyPrintJson)
    private val consistentAliasesCheckBox = JCheckBox("Consistent Aliases", initialSettings.consistentAliases)
    private val includeResponseCheckBox = JCheckBox("Include Response", initialSettings.includeResponse)
    private val truncateLargeBodiesCheckBox = JCheckBox("Truncate Large Bodies", initialSettings.truncateLargeBodies)
    private val pngScaleCombo = JComboBox(arrayOf(PNG_SCALE_2X_LABEL, PNG_SCALE_1X_LABEL)).apply {
        selectedIndex = if (initialSettings.normalizedPngScale == 1) 1 else 0
    }
    private val redactSelectionButton = JButton("Redact Selection")

    private val previewHeaderMethodLabel = safeLabel("CLEANPOC")
    private val previewHeaderUrlLabel = safeLabel("Right-click any request in Proxy, Repeater, or Intruder -> Send to CleanPoC")
    private val previewHeaderStatusLabel = safeLabel("")
    private val previewHeaderRedactedLabel = safeLabel("")
    private val previewPane = LightModePreviewPane()

    private val ruleCheckBoxes = linkedMapOf<DefaultRuleId, JCheckBox>()
    private val customRegexField = JTextField(initialSettings.customRegexPattern)
    private val customReplacementField = JTextField(initialSettings.customRegexReplacement)
    private val customRegexErrorLabel = safeLabel(" ")
    private val redactionSummaryLabel = safeLabel("No capture selected")

    private val manualRedactionsLabel = safeLabel("0 manual terms")
    private val undoManualButton = JButton("Undo Last")
    private val clearManualButton = JButton("Clear Manual")

    private val copyMarkdownButton = JButton("Copy Markdown")
    private val copyHtmlButton = JButton("Copy HTML")
    private val copyCurlButton = JButton("Copy cURL")
    private val savePngButton = JButton("Save PNG")
    private val copyPngButton = JButton("Copy PNG to Clipboard")
    private val deleteButton = JButton("Delete")
    private val clearButton = JButton("Clear All")
    private val statusLabel = safeLabel("Ready")

    private val leakGuardBanner = ForcedLightPanel(BorderLayout(8, 0), LEAK_GUARD_BG)
    private val leakGuardLabel = safeLabel("")
    private val leakGuardFixButton = JButton("Enable Rule")
    private var currentLeakReport: LeakScanReport = LeakScanReport.EMPTY

    private val renderGeneration = AtomicLong(0L)

    @Volatile
    private var lastDirectory: File? = null

    private var suppressPersistence = false

    private val previewDebounceTimer = Timer(120) {
        persistSettingsAsync()
        triggerPreviewRefresh()
    }.apply { isRepeats = false }

    private val statusClearTimer = Timer(4500) {
        statusLabel.text = "Ready"
    }.apply { isRepeats = false }

    init {
        border = BorderFactory.createEmptyBorder(6, 6, 6, 6)
        buildLayout()
        installPreviewContextMenu()
        wireListeners()
        validateCustomRegexField()
        updateButtonStates()
        renderEmptyPreview()
    }

    /**
     * Adds one or more captures on the EDT and selects the newest one automatically.
     */
    fun addCaptures(captures: List<PoCCapture>) {
        if (captures.isEmpty()) return
        val runnable = Runnable {
            val lastIndex = tableModel.addAll(captures)
            updateCaptureCount()
            if (lastIndex >= 0) {
                captureTable.setRowSelectionInterval(lastIndex, lastIndex)
                captureTable.scrollRectToVisible(captureTable.getCellRect(lastIndex, 0, true))
            }
            updateButtonStates()
            val noun = if (captures.size == 1) "capture" else "captures"
            showStatus("Added ${captures.size} $noun to CleanPoC")
        }
        if (SwingUtilities.isEventDispatchThread()) {
            runnable.run()
        } else {
            SwingUtilities.invokeLater(runnable)
        }
    }

    /**
     * Cleanly stops Swing timers when Burp unloads the extension.
     */
    fun dispose() {
        val stopTimers = Runnable {
            previewDebounceTimer.stop()
            statusClearTimer.stop()
        }
        if (SwingUtilities.isEventDispatchThread()) {
            stopTimers.run()
        } else {
            SwingUtilities.invokeLater(stopTimers)
        }
    }

    private fun buildLayout() {
        val leftPane = buildLeftCapturesPane()
        val rightPane = buildRightWorkspacePane()

        val mainSplit = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftPane, rightPane).apply {
            resizeWeight = 0.28
            dividerLocation = 390
            isContinuousLayout = true
            isOneTouchExpandable = true
            border = null
        }

        add(mainSplit, BorderLayout.CENTER)
    }

    private fun buildLeftCapturesPane(): JPanel {
        captureTable.apply {
            selectionModel.selectionMode = ListSelectionModel.MULTIPLE_INTERVAL_SELECTION
            autoResizeMode = JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS
            rowHeight = 24
            fillsViewportHeight = true
            tableHeader.reorderingAllowed = false

            val safeCellRenderer = SafeTableCellRenderer()
            setDefaultRenderer(Any::class.java, safeCellRenderer)
            setDefaultRenderer(String::class.java, safeCellRenderer)

            columnModel.getColumn(0).apply { preferredWidth = 36; maxWidth = 52 }
            columnModel.getColumn(1).apply { preferredWidth = 64; maxWidth = 84 }
            columnModel.getColumn(2).preferredWidth = 135
            columnModel.getColumn(3).preferredWidth = 155
            columnModel.getColumn(4).apply { preferredWidth = 54; maxWidth = 72 }
            columnModel.getColumn(5).apply { preferredWidth = 70; maxWidth = 90 }
        }

        val headerBar = JPanel(BorderLayout()).apply {
            border = BorderFactory.createEmptyBorder(2, 2, 6, 2)
            val heading = safeLabel("PoC Captures").apply {
                font = font.deriveFont(Font.BOLD, 13f)
            }
            captureCountLabel.foreground = LightPoCTheme.TEXT_MUTED
            add(heading, BorderLayout.WEST)
            add(captureCountLabel, BorderLayout.EAST)
        }

        val actionsBar = JPanel(FlowLayout(FlowLayout.LEFT, 6, 4)).apply {
            add(deleteButton)
            add(clearButton)
        }

        return JPanel(BorderLayout()).apply {
            preferredSize = Dimension(370, 600)
            minimumSize = Dimension(250, 300)
            add(headerBar, BorderLayout.NORTH)
            add(JScrollPane(captureTable), BorderLayout.CENTER)
            add(actionsBar, BorderLayout.SOUTH)
        }
    }

    private fun buildRightWorkspacePane(): JPanel {
        val topToolbar = buildTopToolbar()
        val previewCard = buildLightModePreviewCard()
        val rulesPanel = buildRedactionRulesPanel()

        val centerSplit = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, previewCard, rulesPanel).apply {
            resizeWeight = 0.74
            isContinuousLayout = true
            isOneTouchExpandable = true
            border = null
        }

        val bottomArea = JPanel(BorderLayout(0, 4)).apply {
            add(buildLeakGuardBanner(), BorderLayout.NORTH)
            add(buildExportToolbar(), BorderLayout.CENTER)
        }

        return JPanel(BorderLayout(0, 6)).apply {
            add(topToolbar, BorderLayout.NORTH)
            add(centerSplit, BorderLayout.CENTER)
            add(bottomArea, BorderLayout.SOUTH)
        }
    }

    private fun buildTopToolbar(): JPanel {
        val panel = JPanel(GridBagLayout()).apply {
            border = BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, LightPoCTheme.BORDER),
                BorderFactory.createEmptyBorder(2, 2, 6, 2),
            )
        }

        val gbc = GridBagConstraints().apply {
            insets = Insets(2, 4, 2, 4)
            anchor = GridBagConstraints.WEST
            fill = GridBagConstraints.NONE
            gridy = 0
        }

        // Row 0: Highlight Keyword / Param + Finding Title / ID
        val highlightBadge = safeLabel("Highlight Keyword / Param:").apply {
            font = font.deriveFont(Font.BOLD)
            toolTipText = "Highlights matching text in amber/yellow across Preview, HTML, and PNG exports."
        }
        highlightField.toolTipText = "e.g., user_id=1337, role=admin, ../etc/passwd"

        val clearHighlightBtn = JButton("×").apply {
            toolTipText = "Clear highlight keyword"
            margin = Insets(1, 6, 1, 6)
            addActionListener {
                highlightField.text = ""
                highlightField.requestFocusInWindow()
            }
        }

        val titleLabel = safeLabel("Finding Title / ID:").apply {
            font = font.deriveFont(Font.BOLD)
            toolTipText = "Optional header title included in Markdown, HTML, and PNG exports."
        }
        titleField.toolTipText = "Optional, e.g., FINDING-001: IDOR in /api/v1/profile"

        gbc.gridx = 0; gbc.weightx = 0.0
        panel.add(highlightBadge, gbc)

        gbc.gridx = 1; gbc.weightx = 0.48; gbc.fill = GridBagConstraints.HORIZONTAL
        panel.add(highlightField, gbc)

        gbc.gridx = 2; gbc.weightx = 0.0; gbc.fill = GridBagConstraints.NONE
        panel.add(clearHighlightBtn, gbc)

        gbc.gridx = 3; gbc.weightx = 0.0; gbc.insets = Insets(2, 12, 2, 4)
        panel.add(titleLabel, gbc)

        gbc.gridx = 4; gbc.weightx = 0.52; gbc.fill = GridBagConstraints.HORIZONTAL; gbc.insets = Insets(2, 4, 2, 4)
        panel.add(titleField, gbc)

        // Row 1: Formatting toggles, aliasing toggle, PNG scale selector, and Redact Selection button
        prettyPrintJsonCheckBox.toolTipText =
            "Formats valid JSON request/response bodies with 2-space indentation before redaction and rendering."
        consistentAliasesCheckBox.toolTipText =
            "Replaces secrets with deterministic SHA-256 aliases ([JWT_#B4C], [COOKIE_#A1F]) so identical tokens match across captures."
        truncateLargeBodiesCheckBox.toolTipText =
            "Caps Preview and PNG bodies at ${ExportOptions.DEFAULT_MAX_BODY_LINES} lines with a '... [truncated N lines]' marker."
        pngScaleCombo.toolTipText = "Choose PNG export resolution: 2x (High-DPI print-ready) or 1x (Standard)."
        redactSelectionButton.toolTipText =
            "Select any text in the Light-Mode preview and click to mask it with [REDACTED] for this capture."

        val optionsRow = JPanel(FlowLayout(FlowLayout.LEFT, 8, 2)).apply {
            add(prettyPrintJsonCheckBox)
            add(consistentAliasesCheckBox)
            add(includeResponseCheckBox)
            add(truncateLargeBodiesCheckBox)
            add(safeLabel("PNG Scale:").apply { font = font.deriveFont(Font.BOLD) })
            add(pngScaleCombo)
            add(redactSelectionButton)
        }

        gbc.gridx = 0
        gbc.gridy = 1
        gbc.gridwidth = 5
        gbc.weightx = 1.0
        gbc.fill = GridBagConstraints.HORIZONTAL
        gbc.insets = Insets(4, 0, 0, 0)
        panel.add(optionsRow, gbc)

        return panel
    }

    private fun buildLightModePreviewCard(): JPanel {
        val previewHeader = ForcedLightPanel(BorderLayout(8, 0), LightPoCTheme.SURFACE).apply {
            border = BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, LightPoCTheme.BORDER),
                BorderFactory.createEmptyBorder(7, 10, 7, 10),
            )

            previewHeaderMethodLabel.apply {
                font = Font(Font.MONOSPACED, Font.BOLD, 11)
                foreground = LightPoCTheme.METHOD
                isOpaque = true
                background = Color(0xDD, 0xF4, 0xFF)
                border = BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(Color(0xB6, 0xE3, 0xFF)),
                    BorderFactory.createEmptyBorder(2, 6, 2, 6),
                )
            }

            previewHeaderUrlLabel.apply {
                font = Font(Font.MONOSPACED, Font.BOLD, 12)
                foreground = LightPoCTheme.TEXT_PRIMARY
            }

            previewHeaderStatusLabel.apply {
                font = Font(Font.MONOSPACED, Font.BOLD, 11)
                foreground = LightPoCTheme.TEXT_MUTED
            }

            previewHeaderRedactedLabel.apply {
                font = Font(Font.SANS_SERIF, Font.BOLD, 11)
                foreground = LightPoCTheme.REDACTED_FG
            }

            val leftMeta = ForcedLightPanel(FlowLayout(FlowLayout.LEFT, 8, 0), LightPoCTheme.SURFACE).apply {
                add(previewHeaderMethodLabel)
                add(previewHeaderUrlLabel)
            }
            val rightMeta = ForcedLightPanel(FlowLayout(FlowLayout.RIGHT, 10, 0), LightPoCTheme.SURFACE).apply {
                add(previewHeaderStatusLabel)
                add(previewHeaderRedactedLabel)
            }

            add(leftMeta, BorderLayout.CENTER)
            add(rightMeta, BorderLayout.EAST)
        }

        val scrollPane = JScrollPane(previewPane).apply {
            border = null
            background = LightPoCTheme.BACKGROUND
            viewport.background = LightPoCTheme.BACKGROUND
            viewport.isOpaque = true
            verticalScrollBar.unitIncrement = 16
        }

        return ForcedLightPanel(BorderLayout(), LightPoCTheme.BACKGROUND).apply {
            border = BorderFactory.createLineBorder(LightPoCTheme.BORDER)
            minimumSize = Dimension(320, 260)
            add(previewHeader, BorderLayout.NORTH)
            add(scrollPane, BorderLayout.CENTER)
        }
    }

    private fun buildRedactionRulesPanel(): JPanel {
        val inner = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            border = BorderFactory.createEmptyBorder(8, 10, 8, 10)
        }

        val heading = safeLabel("Redaction Rules").apply {
            font = font.deriveFont(Font.BOLD, 13f)
            alignmentX = Component.LEFT_ALIGNMENT
        }
        inner.add(heading)
        inner.add(Box.createVerticalStrut(4))

        redactionSummaryLabel.apply {
            font = font.deriveFont(Font.PLAIN, 11.5f)
            foreground = LightPoCTheme.TEXT_MUTED
            alignmentX = Component.LEFT_ALIGNMENT
        }
        inner.add(redactionSummaryLabel)
        inner.add(Box.createVerticalStrut(8))

        val quickToggleRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 0)).apply {
            alignmentX = Component.LEFT_ALIGNMENT
            maximumSize = Dimension(Int.MAX_VALUE, 28)
            val defaultsBtn = JButton("Defaults").apply {
                margin = Insets(2, 7, 2, 7)
                toolTipText = "Restore recommended default redaction rules"
                addActionListener { restoreDefaultRules() }
            }
            val allOnBtn = JButton("All On").apply {
                margin = Insets(2, 7, 2, 7)
                addActionListener { setBuiltInRulesEnabled(true) }
            }
            val allOffBtn = JButton("All Off").apply {
                margin = Insets(2, 7, 2, 7)
                addActionListener { setBuiltInRulesEnabled(false) }
            }
            add(defaultsBtn)
            add(allOnBtn)
            add(allOffBtn)
        }
        inner.add(quickToggleRow)
        inner.add(Box.createVerticalStrut(8))

        for (ruleId in DefaultRuleId.entries) {
            val isSelected = ruleId.id in initialSettings.enabledRuleIds
            val checkBox = JCheckBox(ruleId.displayName, isSelected).apply {
                toolTipText = ruleId.description
                alignmentX = Component.LEFT_ALIGNMENT
            }
            ruleCheckBoxes[ruleId] = checkBox
            inner.add(checkBox)
            inner.add(Box.createVerticalStrut(4))
        }

        // Custom regex controls
        inner.add(Box.createVerticalStrut(6))
        val patternLabel = safeLabel("Custom Regex Pattern:").apply {
            font = font.deriveFont(Font.BOLD, 11.5f)
            alignmentX = Component.LEFT_ALIGNMENT
        }
        inner.add(patternLabel)
        inner.add(Box.createVerticalStrut(2))

        customRegexField.apply {
            toolTipText = "Java/Kotlin regex, e.g., SSN:\\s*\\d{3}-\\d{2}-\\d{4} or internal-[a-z0-9]+\\.corp"
            alignmentX = Component.LEFT_ALIGNMENT
            maximumSize = Dimension(Int.MAX_VALUE, 28)
        }
        inner.add(customRegexField)
        inner.add(Box.createVerticalStrut(6))

        val replacementLabel = safeLabel("Replacement Label:").apply {
            font = font.deriveFont(Font.BOLD, 11.5f)
            alignmentX = Component.LEFT_ALIGNMENT
        }
        inner.add(replacementLabel)
        inner.add(Box.createVerticalStrut(2))

        customReplacementField.apply {
            toolTipText = "Literal replacement text, e.g., [REDACTED_PII]"
            alignmentX = Component.LEFT_ALIGNMENT
            maximumSize = Dimension(Int.MAX_VALUE, 28)
        }
        inner.add(customReplacementField)
        inner.add(Box.createVerticalStrut(4))

        customRegexErrorLabel.apply {
            font = font.deriveFont(Font.PLAIN, 11f)
            foreground = LightPoCTheme.REDACTED_FG
            alignmentX = Component.LEFT_ALIGNMENT
        }
        inner.add(customRegexErrorLabel)

        // Per-capture manual selection overrides
        inner.add(Box.createVerticalStrut(8))
        inner.add(JSeparator().apply {
            alignmentX = Component.LEFT_ALIGNMENT
            maximumSize = Dimension(Int.MAX_VALUE, 2)
        })
        inner.add(Box.createVerticalStrut(8))

        val manualHeading = safeLabel("Manual Redactions (This Capture)").apply {
            font = font.deriveFont(Font.BOLD, 12f)
            alignmentX = Component.LEFT_ALIGNMENT
        }
        inner.add(manualHeading)
        inner.add(Box.createVerticalStrut(3))

        manualRedactionsLabel.apply {
            font = font.deriveFont(Font.PLAIN, 11.5f)
            foreground = LightPoCTheme.TEXT_MUTED
            alignmentX = Component.LEFT_ALIGNMENT
        }
        inner.add(manualRedactionsLabel)
        inner.add(Box.createVerticalStrut(6))

        val manualActionsRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 0)).apply {
            alignmentX = Component.LEFT_ALIGNMENT
            maximumSize = Dimension(Int.MAX_VALUE, 28)
            undoManualButton.margin = Insets(2, 8, 2, 8)
            clearManualButton.margin = Insets(2, 8, 2, 8)
            add(undoManualButton)
            add(clearManualButton)
        }
        inner.add(manualActionsRow)
        inner.add(Box.createVerticalGlue())

        val scroll = JScrollPane(inner).apply {
            border = BorderFactory.createLineBorder(LightPoCTheme.BORDER)
            horizontalScrollBarPolicy = JScrollPane.HORIZONTAL_SCROLLBAR_NEVER
        }

        return JPanel(BorderLayout()).apply {
            preferredSize = Dimension(285, 420)
            minimumSize = Dimension(225, 220)
            add(scroll, BorderLayout.CENTER)
        }
    }

    private fun buildLeakGuardBanner(): JPanel {
        leakGuardBanner.apply {
            border = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(LEAK_GUARD_BORDER),
                BorderFactory.createEmptyBorder(5, 10, 5, 10),
            )
            cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
            isVisible = false

            leakGuardLabel.apply {
                font = font.deriveFont(Font.BOLD, 12f)
                foreground = LEAK_GUARD_FG
                cursor = Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
            }

            leakGuardFixButton.apply {
                margin = Insets(2, 10, 2, 10)
                isFocusable = false
            }

            add(leakGuardLabel, BorderLayout.CENTER)
            add(leakGuardFixButton, BorderLayout.EAST)
        }
        return leakGuardBanner
    }

    private fun buildExportToolbar(): JPanel {
        val buttons = JPanel(FlowLayout(FlowLayout.LEFT, 8, 4)).apply {
            add(copyMarkdownButton)
            add(copyHtmlButton)
            add(copyCurlButton)
            add(savePngButton)
            add(copyPngButton)
        }

        statusLabel.apply {
            horizontalAlignment = SwingConstants.RIGHT
            border = BorderFactory.createEmptyBorder(0, 8, 0, 8)
            foreground = LightPoCTheme.TEXT_MUTED
        }

        return JPanel(BorderLayout()).apply {
            border = BorderFactory.createMatteBorder(1, 0, 0, 0, LightPoCTheme.BORDER)
            add(buttons, BorderLayout.WEST)
            add(statusLabel, BorderLayout.CENTER)
        }
    }

    private fun installPreviewContextMenu() {
        val popup = JPopupMenu()
        val redactItem = JMenuItem("Redact Selection")
        val highlightItem = JMenuItem("Highlight Selection")
        val copyItem = JMenuItem("Copy Selection")
        val clearManualItem = JMenuItem("Clear Manual Redactions")

        redactItem.addActionListener { redactSelectedPreviewText() }
        highlightItem.addActionListener {
            val selected = previewPane.selectedText?.trim().orEmpty()
            if (selected.isNotEmpty()) {
                highlightField.text = selected
                showStatus("Highlighting selected text")
            }
        }
        copyItem.addActionListener { previewPane.copy() }
        clearManualItem.addActionListener { clearManualRedactionsForSelectedCapture() }

        popup.add(redactItem)
        popup.add(highlightItem)
        popup.addSeparator()
        popup.add(copyItem)
        popup.add(clearManualItem)

        popup.addPopupMenuListener(object : PopupMenuListener {
            override fun popupMenuWillBecomeVisible(e: PopupMenuEvent?) {
                val hasSelection = !previewPane.selectedText.isNullOrBlank()
                val capture = selectedCapture()
                val manualCount = capture?.manualRedactions?.size ?: 0
                redactItem.isEnabled = capture != null && hasSelection
                highlightItem.isEnabled = hasSelection
                copyItem.isEnabled = hasSelection
                clearManualItem.text = if (manualCount > 0) {
                    "Clear Manual Redactions ($manualCount)"
                } else {
                    "Clear Manual Redactions"
                }
                clearManualItem.isEnabled = manualCount > 0
            }

            override fun popupMenuWillBecomeInvisible(e: PopupMenuEvent?) = Unit
            override fun popupMenuCanceled(e: PopupMenuEvent?) = Unit
        })

        previewPane.componentPopupMenu = popup
    }

    private fun wireListeners() {
        captureTable.selectionModel.addListSelectionListener { event ->
            if (!event.valueIsAdjusting) {
                updateButtonStates()
                triggerPreviewRefresh()
            }
        }

        previewPane.addCaretListener {
            updateRedactSelectionState()
        }

        deleteButton.addActionListener { deleteSelectedCaptures() }
        clearButton.addActionListener { clearAllCaptures() }

        redactSelectionButton.addActionListener { redactSelectedPreviewText() }
        undoManualButton.addActionListener { undoLastManualRedaction() }
        clearManualButton.addActionListener { clearManualRedactionsForSelectedCapture() }

        prettyPrintJsonCheckBox.addActionListener { onPersistentControlChanged() }
        consistentAliasesCheckBox.addActionListener { onPersistentControlChanged() }
        includeResponseCheckBox.addActionListener { onPersistentControlChanged() }
        truncateLargeBodiesCheckBox.addActionListener { onPersistentControlChanged() }
        pngScaleCombo.addActionListener {
            persistSettingsAsync()
            showStatus("PNG export scale set to ${currentPngScale()}x")
        }

        leakGuardFixButton.addActionListener { handleLeakGuardAction() }
        val bannerClickListener = object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent?) {
                handleLeakGuardAction()
            }
        }
        leakGuardBanner.addMouseListener(bannerClickListener)
        leakGuardLabel.addMouseListener(bannerClickListener)

        for ((_, checkBox) in ruleCheckBoxes) {
            checkBox.addActionListener { onPersistentControlChanged() }
        }

        val debouncedRefreshListener = object : DocumentListener {
            override fun insertUpdate(e: DocumentEvent?) = scheduleDebouncedRefresh()
            override fun removeUpdate(e: DocumentEvent?) = scheduleDebouncedRefresh()
            override fun changedUpdate(e: DocumentEvent?) = scheduleDebouncedRefresh()
        }

        highlightField.document.addDocumentListener(debouncedRefreshListener)
        titleField.document.addDocumentListener(debouncedRefreshListener)
        customReplacementField.document.addDocumentListener(debouncedRefreshListener)

        customRegexField.document.addDocumentListener(object : DocumentListener {
            override fun insertUpdate(e: DocumentEvent?) = onCustomRegexEdited()
            override fun removeUpdate(e: DocumentEvent?) = onCustomRegexEdited()
            override fun changedUpdate(e: DocumentEvent?) = onCustomRegexEdited()
        })

        copyMarkdownButton.addActionListener { exportMarkdownToClipboard() }
        copyHtmlButton.addActionListener { exportHtmlToClipboard() }
        copyCurlButton.addActionListener { exportCurlToClipboard() }
        savePngButton.addActionListener { exportPngToFile() }
        copyPngButton.addActionListener { exportPngToClipboard() }
    }

    private fun onPersistentControlChanged() {
        persistSettingsAsync()
        triggerPreviewRefresh()
    }

    private fun onCustomRegexEdited() {
        validateCustomRegexField()
        val pattern = customRegexField.text
        val customCheckbox = ruleCheckBoxes[DefaultRuleId.CUSTOM_REGEX]
        if (pattern.isNotBlank() && customCheckbox != null && !customCheckbox.isSelected) {
            customCheckbox.isSelected = true
        }
        scheduleDebouncedRefresh()
    }

    private fun validateCustomRegexField() {
        val error = RedactionEngine.validateCustomRegex(customRegexField.text)
        customRegexErrorLabel.text = if (error != null) "Invalid regex: $error" else " "
    }

    private fun scheduleDebouncedRefresh() {
        previewDebounceTimer.restart()
    }

    private fun restoreDefaultRules() {
        suppressPersistence = true
        try {
            for ((ruleId, checkBox) in ruleCheckBoxes) {
                checkBox.isSelected = ruleId.defaultEnabled
            }
        } finally {
            suppressPersistence = false
        }
        onPersistentControlChanged()
        showStatus("Restored default redaction rules")
    }

    private fun setBuiltInRulesEnabled(enabled: Boolean) {
        suppressPersistence = true
        try {
            for ((ruleId, checkBox) in ruleCheckBoxes) {
                if (ruleId != DefaultRuleId.CUSTOM_REGEX) {
                    checkBox.isSelected = enabled
                }
            }
        } finally {
            suppressPersistence = false
        }
        onPersistentControlChanged()
    }

    private fun redactSelectedPreviewText() {
        val modelRow = selectedModelRow()
        if (modelRow < 0) {
            showStatus("Select a capture first")
            return
        }

        val rawSelection = previewPane.selectedText
        if (rawSelection.isNullOrBlank()) {
            showStatus("Highlight text in the preview pane first, then click Redact Selection")
            return
        }

        val term = rawSelection.trim('\r', '\n')
        if (term.isBlank()) {
            showStatus("Selection must contain non-whitespace characters")
            return
        }
        if (term == RedactionConfig.MANUAL_REDACTION_LABEL) {
            showStatus("Selected text is already redacted")
            return
        }

        val current = tableModel.getAt(modelRow) ?: return
        val updated = current.withManualRedaction(term)
        if (updated === current) {
            showStatus("That selection is already in the manual redaction list")
            return
        }

        tableModel.updateAt(modelRow, updated)
        updateButtonStates()
        triggerPreviewRefresh()

        val previewSnippet = if (term.length > 28) term.take(25) + "..." else term
        showStatus("Redacted selection \"$previewSnippet\" -> ${RedactionConfig.MANUAL_REDACTION_LABEL}")
    }

    private fun undoLastManualRedaction() {
        val modelRow = selectedModelRow()
        if (modelRow < 0) return
        val current = tableModel.getAt(modelRow) ?: return
        if (current.manualRedactions.isEmpty()) return

        val updated = current.copy(manualRedactions = current.manualRedactions.dropLast(1))
        tableModel.updateAt(modelRow, updated)
        updateButtonStates()
        triggerPreviewRefresh()
        showStatus("Removed last manual redaction")
    }

    private fun clearManualRedactionsForSelectedCapture() {
        val modelRow = selectedModelRow()
        if (modelRow < 0) return
        val current = tableModel.getAt(modelRow) ?: return
        if (current.manualRedactions.isEmpty()) return

        val clearedCount = current.manualRedactions.size
        tableModel.updateAt(modelRow, current.withoutManualRedactions())
        updateButtonStates()
        triggerPreviewRefresh()
        showStatus("Cleared $clearedCount manual redaction(s)")
    }

    private fun currentPngScale(): Int =
        if (pngScaleCombo.selectedItem == PNG_SCALE_1X_LABEL) 1 else 2

    private fun currentSettings(): CleanPoCSettings {
        val enabled = ruleCheckBoxes
            .filterValues { it.isSelected }
            .keys
            .map { it.id }
            .toSet()

        return CleanPoCSettings(
            enabledRuleIds = enabled,
            prettyPrintJson = prettyPrintJsonCheckBox.isSelected,
            consistentAliases = consistentAliasesCheckBox.isSelected,
            customRegexPattern = customRegexField.text,
            customRegexReplacement = customReplacementField.text.ifBlank { RedactionConfig.DEFAULT_CUSTOM_REPLACEMENT },
            pngScale = currentPngScale(),
            truncateLargeBodies = truncateLargeBodiesCheckBox.isSelected,
            includeResponse = includeResponseCheckBox.isSelected,
        )
    }

    private fun persistSettingsAsync() {
        if (suppressPersistence) return
        val snapshot = currentSettings()
        submitBackground("Persist settings") {
            settingsStore.save(snapshot)
        }
    }

    private fun currentRedactionConfig(): RedactionConfig = currentSettings().toRedactionConfig()

    private fun currentExportOptions(): ExportOptions = ExportOptions(
        title = titleField.text.trim(),
        highlightQuery = highlightField.text.trim(),
        includeResponse = includeResponseCheckBox.isSelected,
        truncateLargeBodies = truncateLargeBodiesCheckBox.isSelected,
        maxBodyLines = ExportOptions.DEFAULT_MAX_BODY_LINES,
        pngScale = currentPngScale(),
    )

    private fun selectedModelRow(): Int {
        val viewRow = captureTable.selectedRow
        if (viewRow < 0) return -1
        return captureTable.convertRowIndexToModel(viewRow)
    }

    private fun selectedCapture(): PoCCapture? {
        val modelRow = selectedModelRow()
        return if (modelRow >= 0) tableModel.getAt(modelRow) else null
    }

    private fun deleteSelectedCaptures() {
        val selectedRows = captureTable.selectedRows
            .map { captureTable.convertRowIndexToModel(it) }
            .sortedDescending()
        if (selectedRows.isEmpty()) return

        val previousLead = selectedRows.last()
        tableModel.removeIndices(selectedRows)
        updateCaptureCount()

        if (tableModel.rowCount > 0) {
            val nextIdx = previousLead.coerceAtMost(tableModel.rowCount - 1)
            captureTable.setRowSelectionInterval(nextIdx, nextIdx)
        } else {
            renderEmptyPreview()
        }
        updateButtonStates()
        triggerPreviewRefresh()
        showStatus("Deleted ${selectedRows.size} capture(s)")
    }

    private fun clearAllCaptures() {
        if (tableModel.rowCount == 0) return
        tableModel.clear()
        updateCaptureCount()
        updateButtonStates()
        renderEmptyPreview()
        showStatus("Cleared all captures")
    }

    private fun updateCaptureCount() {
        val count = tableModel.rowCount
        captureCountLabel.text = if (count == 1) "1 capture" else "$count captures"
    }

    private fun updateRedactSelectionState() {
        val hasCapture = selectedCapture() != null
        val hasTextSelected = !previewPane.selectedText.isNullOrBlank()
        redactSelectionButton.isEnabled = hasCapture && hasTextSelected
    }

    private fun updateButtonStates() {
        val capture = selectedCapture()
        val hasSelection = capture != null
        val hasAny = tableModel.rowCount > 0
        val manualCount = capture?.manualRedactions?.size ?: 0

        copyMarkdownButton.isEnabled = hasSelection
        copyHtmlButton.isEnabled = hasSelection
        copyCurlButton.isEnabled = hasSelection
        savePngButton.isEnabled = hasSelection
        copyPngButton.isEnabled = hasSelection
        deleteButton.isEnabled = captureTable.selectedRowCount > 0
        clearButton.isEnabled = hasAny

        undoManualButton.isEnabled = manualCount > 0
        clearManualButton.isEnabled = manualCount > 0
        manualRedactionsLabel.text = when (manualCount) {
            0 -> "0 manual terms"
            1 -> "1 manual term active"
            else -> "$manualCount manual terms active"
        }

        updateRedactSelectionState()
    }

    private fun triggerPreviewRefresh() {
        val capture = selectedCapture()
        if (capture == null) {
            renderEmptyPreview()
            return
        }

        val config = currentRedactionConfig()
        val options = currentExportOptions()
        val generation = renderGeneration.incrementAndGet()

        submitBackground("Preview render") {
            val redacted = redactionEngine.redact(capture, config)
            val leakReport = LeakGuardScanner.scan(redacted, includeResponse = options.includeResponse)

            val preparedReq = preparePreviewText(redacted.redactedRequest, options)
            val preparedResp = if (options.includeResponse && redacted.redactedResponse != null) {
                preparePreviewText(redacted.redactedResponse, options)
            } else {
                null
            }

            val reqLines = HttpSyntaxTokenizer.tokenize(preparedReq, isRequest = true, highlightQuery = options.highlightQuery)
            val respLines = preparedResp?.let {
                HttpSyntaxTokenizer.tokenize(it, isRequest = false, highlightQuery = options.highlightQuery)
            }

            val doc = buildPreviewDocument(
                title = options.title,
                reqLines = reqLines,
                respLines = respLines,
            )

            SwingUtilities.invokeLater {
                if (renderGeneration.get() != generation) return@invokeLater
                applyRenderedPreview(redacted, doc, leakReport)
            }
        }
    }

    private fun preparePreviewText(text: String, options: ExportOptions): String {
        val lineBounded = if (options.truncateLargeBodies) {
            BodyPrettyPrinter.truncateBodyLines(text, options.maxBodyLines)
        } else {
            text
        }
        return truncateForPreviewChars(lineBounded, options.maxPreviewChars)
    }

    private fun applyRenderedPreview(
        redacted: RedactedPoC,
        document: DefaultStyledDocument,
        leakReport: LeakScanReport,
    ) {
        val capture = redacted.capture
        previewHeaderMethodLabel.text = capture.method
        previewHeaderUrlLabel.text = redacted.redactedDisplayUrl

        if (capture.statusCode != null) {
            previewHeaderStatusLabel.text = "HTTP ${capture.statusCode}"
            previewHeaderStatusLabel.foreground = HttpSyntaxTokenizer.statusStyleFor(capture.statusCode).color
        } else {
            previewHeaderStatusLabel.text = "No response"
            previewHeaderStatusLabel.foreground = LightPoCTheme.TEXT_MUTED
        }

        val total = redacted.totalRedactions
        previewHeaderRedactedLabel.text = if (total > 0) "$total redacted" else "0 redacted"
        previewHeaderRedactedLabel.foreground = if (total > 0) LightPoCTheme.REDACTED_FG else LightPoCTheme.TEXT_MUTED

        redactionSummaryLabel.text = if (total == 0) {
            "0 sensitive items matched"
        } else {
            val noun = if (total == 1) "item" else "items"
            "$total sensitive $noun redacted"
        }

        updateLeakGuardBanner(leakReport)
        previewPane.document = document
        previewPane.caretPosition = 0
        updateButtonStates()
    }

    private fun updateLeakGuardBanner(report: LeakScanReport) {
        currentLeakReport = report
        if (!report.hasLeaks) {
            leakGuardBanner.isVisible = false
            return
        }

        leakGuardLabel.text = report.formatBannerMessage()
        val ruleCount = report.suggestedRules.size
        leakGuardFixButton.isVisible = ruleCount > 0
        leakGuardFixButton.text = if (ruleCount == 1) "Enable Rule" else "Enable Rules ($ruleCount)"
        leakGuardBanner.isVisible = true
        leakGuardBanner.revalidate()
        leakGuardBanner.repaint()
    }

    private fun handleLeakGuardAction() {
        val suggested = currentLeakReport.suggestedRules
        if (suggested.isEmpty()) {
            showStatus("Use 'Redact Selection' or Custom Regex to mask remaining sensitive data")
            return
        }

        suppressPersistence = true
        try {
            for (ruleId in suggested) {
                ruleCheckBoxes[ruleId]?.isSelected = true
            }
        } finally {
            suppressPersistence = false
        }

        val enabledNames = suggested.joinToString(", ") { it.displayName }
        onPersistentControlChanged()
        showStatus("Leak Guard enabled: $enabledNames")
    }

    private fun renderEmptyPreview() {
        updateLeakGuardBanner(LeakScanReport.EMPTY)
        previewHeaderMethodLabel.text = "CLEANPOC"
        previewHeaderUrlLabel.text = "Right-click any request in Proxy, Repeater, or Intruder -> Send to CleanPoC"
        previewHeaderStatusLabel.text = ""
        previewHeaderRedactedLabel.text = ""
        redactionSummaryLabel.text = "No capture selected"

        val doc = DefaultStyledDocument()
        val attrs = SimpleAttributeSet().apply {
            StyleConstants.setFontFamily(this, Font.MONOSPACED)
            StyleConstants.setFontSize(this, 13)
            StyleConstants.setForeground(this, LightPoCTheme.TEXT_MUTED)
        }
        doc.insertString(
            0,
            "\n  No HTTP capture selected.\n\n" +
                "  1. Right-click any request/response in Proxy, Repeater, Intruder, or Target.\n" +
                "  2. Select \"Send to CleanPoC\".\n" +
                "  3. Toggle redaction rules, select any client-specific text -> Redact Selection,\n" +
                "     highlight the vulnerable parameter, and export in 1 click.\n",
            attrs,
        )
        previewPane.document = doc
    }

    private fun buildPreviewDocument(
        title: String,
        reqLines: List<com.cleanpoc.export.TokenizedLine>,
        respLines: List<com.cleanpoc.export.TokenizedLine>?,
    ): DefaultStyledDocument {
        val doc = DefaultStyledDocument()
        val monoFamily = previewPane.resolvedMonoFamily

        val titleAttrs = SimpleAttributeSet().apply {
            StyleConstants.setFontFamily(this, Font.SANS_SERIF)
            StyleConstants.setFontSize(this, 14)
            StyleConstants.setBold(this, true)
            StyleConstants.setForeground(this, LightPoCTheme.TEXT_PRIMARY)
        }

        val sectionBannerAttrs = SimpleAttributeSet().apply {
            StyleConstants.setFontFamily(this, Font.SANS_SERIF)
            StyleConstants.setFontSize(this, 11)
            StyleConstants.setBold(this, true)
            StyleConstants.setForeground(this, LightPoCTheme.TEXT_MUTED)
            StyleConstants.setBackground(this, LightPoCTheme.SURFACE)
        }

        val plainAttrs = SimpleAttributeSet().apply {
            StyleConstants.setFontFamily(this, monoFamily)
            StyleConstants.setFontSize(this, 13)
            StyleConstants.setForeground(this, LightPoCTheme.TEXT_PRIMARY)
        }

        if (title.isNotEmpty()) {
            doc.insertString(doc.length, "$title\n\n", titleAttrs)
        }

        doc.insertString(doc.length, " HTTP REQUEST \n", sectionBannerAttrs)
        appendTokenizedLines(doc, reqLines, monoFamily, plainAttrs)

        if (respLines != null) {
            doc.insertString(doc.length, "\n\n HTTP RESPONSE \n", sectionBannerAttrs)
            appendTokenizedLines(doc, respLines, monoFamily, plainAttrs)
        }

        return doc
    }

    private fun appendTokenizedLines(
        doc: DefaultStyledDocument,
        lines: List<com.cleanpoc.export.TokenizedLine>,
        monoFamily: String,
        newlineAttrs: SimpleAttributeSet,
    ) {
        val styleCache = HashMap<Pair<TokenStyle, Boolean>, SimpleAttributeSet>()

        fun attrsFor(span: StyledSpan): SimpleAttributeSet =
            styleCache.getOrPut(span.style to span.isHighlighted) {
                SimpleAttributeSet().apply {
                    StyleConstants.setFontFamily(this, monoFamily)
                    StyleConstants.setFontSize(this, 13)
                    if (span.isHighlighted) {
                        StyleConstants.setForeground(this, LightPoCTheme.HIGHLIGHT_FG)
                        StyleConstants.setBackground(this, LightPoCTheme.HIGHLIGHT_BG)
                        StyleConstants.setBold(this, true)
                        StyleConstants.setUnderline(this, true)
                    } else {
                        StyleConstants.setForeground(this, span.style.color)
                        StyleConstants.setBold(this, span.style.isBold)
                        StyleConstants.setItalic(this, span.style.isItalic)
                        span.style.background?.let { StyleConstants.setBackground(this, it) }
                    }
                }
            }

        lines.forEachIndexed { idx, line ->
            for (span in line.spans) {
                doc.insertString(doc.length, span.text, attrsFor(span))
            }
            if (idx < lines.lastIndex) {
                doc.insertString(doc.length, "\n", newlineAttrs)
            }
        }
    }

    private fun exportMarkdownToClipboard() {
        val capture = selectedCapture() ?: return
        val config = currentRedactionConfig()
        val options = currentExportOptions()

        showStatus("Generating Markdown...")
        submitBackground("Copy Markdown") {
            val redacted = redactionEngine.redact(capture, config)
            val markdown = MarkdownExporter.export(redacted, options)
            SwingUtilities.invokeLater {
                copyToClipboard(StringSelection(markdown))
                showStatus("Copied Markdown (${markdown.length} chars) to clipboard")
            }
        }
    }

    private fun exportHtmlToClipboard() {
        val capture = selectedCapture() ?: return
        val config = currentRedactionConfig()
        val options = currentExportOptions()

        showStatus("Generating HTML...")
        submitBackground("Copy HTML") {
            val redacted = redactionEngine.redact(capture, config)
            val html = HtmlExporter.export(redacted, options)
            SwingUtilities.invokeLater {
                copyToClipboard(HtmlTransferable(html))
                showStatus("Copied print-ready HTML (${html.length} chars) to clipboard")
            }
        }
    }

    private fun exportCurlToClipboard() {
        val capture = selectedCapture() ?: return
        val config = currentRedactionConfig()

        showStatus("Generating redacted cURL...")
        submitBackground("Copy cURL") {
            val redacted = redactionEngine.redact(capture, config)
            val curlCommand = CurlExporter.export(redacted)
            SwingUtilities.invokeLater {
                copyToClipboard(StringSelection(curlCommand))
                showStatus("Copied redacted cURL (${curlCommand.length} chars) to clipboard")
            }
        }
    }

    private fun exportPngToClipboard() {
        val capture = selectedCapture() ?: return
        val config = currentRedactionConfig()
        val options = currentExportOptions()
        val scale = options.normalizedPngScale

        showStatus("Rendering ${scale}x PNG...")
        submitBackground("Copy PNG to Clipboard") {
            val redacted = redactionEngine.redact(capture, config)
            val image = PngExporter.renderImage(redacted, options)
            SwingUtilities.invokeLater {
                copyToClipboard(ImageTransferable(image))
                showStatus("Copied ${scale}x PNG (${image.width}x${image.height}px) to clipboard")
            }
        }
    }

    private fun exportPngToFile() {
        val capture = selectedCapture() ?: return
        val config = currentRedactionConfig()
        val options = currentExportOptions()
        val scale = options.normalizedPngScale

        val chooser = JFileChooser(lastDirectory).apply {
            dialogTitle = "Save CleanPoC Screenshot (${scale}x PNG)"
            fileFilter = FileNameExtensionFilter("PNG Image (*.png)", "png")
            selectedFile = File(defaultPngFileName(capture))
        }

        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return

        val rawFile = chooser.selectedFile ?: return
        val targetFile = if (rawFile.name.endsWith(".png", ignoreCase = true)) {
            rawFile
        } else {
            File(rawFile.parentFile, "${rawFile.name}.png")
        }
        lastDirectory = targetFile.parentFile

        showStatus("Saving ${scale}x PNG...")
        submitBackground("Save PNG") {
            val redacted = redactionEngine.redact(capture, config)
            PngExporter.exportToFile(redacted, options, targetFile)
            SwingUtilities.invokeLater {
                showStatus("Saved ${scale}x PNG to ${targetFile.name}")
            }
        }
    }

    private fun submitBackground(taskName: String, task: () -> Unit) {
        try {
            workerExecutor.execute {
                try {
                    task()
                } catch (ex: Throwable) {
                    errorLogger("CleanPoC background task failed [$taskName]: ${ex.message}", ex)
                    SwingUtilities.invokeLater {
                        showStatus("$taskName failed: ${ex.message ?: ex.javaClass.simpleName}")
                    }
                }
            }
        } catch (ex: RejectedExecutionException) {
            errorLogger("CleanPoC worker queue full or shutting down during [$taskName]", ex)
            showStatus("Worker busy; please retry")
        }
    }

    private fun copyToClipboard(transferable: Transferable) {
        try {
            Toolkit.getDefaultToolkit().systemClipboard.setContents(transferable, null)
        } catch (ex: Throwable) {
            errorLogger("Failed to write to system clipboard", ex)
            JOptionPane.showMessageDialog(
                this,
                safeLabel("Could not access the system clipboard: ${ex.message ?: ex.javaClass.simpleName}"),
                "CleanPoC Clipboard Error",
                JOptionPane.ERROR_MESSAGE,
            )
        }
    }

    private fun showStatus(message: String) {
        statusLabel.text = message
        statusClearTimer.restart()
    }

    private fun truncateForPreviewChars(text: String, maxChars: Int): String {
        if (text.length <= maxChars) return text
        val omitted = text.length - maxChars
        return text.substring(0, maxChars) +
            "\n\n... [truncated $omitted characters in live preview — Markdown/HTML export contains full payload]"
    }

    private fun defaultPngFileName(capture: PoCCapture): String {
        val safeMethod = capture.method.replace(Regex("[^A-Za-z0-9_-]"), "")
        val safeHost = capture.host.replace(Regex("[^A-Za-z0-9._-]"), "_").take(40)
        return "CleanPoC-${safeMethod.ifEmpty { "HTTP" }}-${safeHost.ifEmpty { "target" }}-${capture.filenameTimestamp}.png"
    }

    private fun safeLabel(text: String): JLabel = JLabel(text).apply {
        // Prevent Swing HTML engine from ever parsing untrusted HTTP text inside JLabels.
        putClientProperty("html.disable", true)
    }

    private class ForcedLightPanel(
        layout: java.awt.LayoutManager,
        private val forcedBg: Color,
    ) : JPanel(layout) {
        init {
            isOpaque = true
            background = forcedBg
        }

        override fun paintComponent(g: Graphics) {
            g.color = forcedBg
            g.fillRect(0, 0, width, height)
            super.paintComponent(g)
        }
    }

    private class LightModePreviewPane : JTextPane() {
        val resolvedMonoFamily: String = listOf(
            "JetBrains Mono",
            "Cascadia Mono",
            "Consolas",
            "SF Mono",
            "DejaVu Sans Mono",
            "Liberation Mono",
        ).firstOrNull { candidate ->
            runCatching {
                java.awt.GraphicsEnvironment.getLocalGraphicsEnvironment()
                    .availableFontFamilyNames
                    .contains(candidate)
            }.getOrDefault(false)
        } ?: Font.MONOSPACED

        init {
            isEditable = false
            isOpaque = true
            background = LightPoCTheme.BACKGROUND
            foreground = LightPoCTheme.TEXT_PRIMARY
            caretColor = LightPoCTheme.TEXT_PRIMARY
            selectionColor = Color(0xBD, 0xDF, 0xFF)
            selectedTextColor = LightPoCTheme.TEXT_PRIMARY
            margin = Insets(10, 12, 10, 12)
            font = Font(resolvedMonoFamily, Font.PLAIN, 13)
            putClientProperty("JEditorPane.honorDisplayProperties", true)
        }

        override fun paintComponent(g: Graphics) {
            // Explicitly paint crisp white background so Dark-Mode Look & Feels (e.g., FlatLaf Dark)
            // cannot override the print-ready Light-Mode preview.
            g.color = LightPoCTheme.BACKGROUND
            g.fillRect(0, 0, width, height)
            super.paintComponent(g)
        }
    }

    private class SafeTableCellRenderer : DefaultTableCellRenderer() {
        init {
            putClientProperty("html.disable", true)
        }

        override fun getTableCellRendererComponent(
            table: JTable,
            value: Any?,
            isSelected: Boolean,
            hasFocus: Boolean,
            row: Int,
            column: Int,
        ): Component {
            val comp = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column)
            if (comp is JLabel) {
                comp.putClientProperty("html.disable", true)
                comp.horizontalAlignment = when (column) {
                    0, 4, 5 -> SwingConstants.CENTER
                    else -> SwingConstants.LEFT
                }
            }
            return comp
        }
    }

    private class CaptureTableModel : AbstractTableModel() {
        private val columns = arrayOf("#", "Method", "Host", "Path", "Status", "Time")
        private val captures = mutableListOf<PoCCapture>()

        override fun getRowCount(): Int = captures.size
        override fun getColumnCount(): Int = columns.size
        override fun getColumnName(column: Int): String = columns[column]

        override fun getValueAt(rowIndex: Int, columnIndex: Int): Any {
            val item = captures[rowIndex]
            return when (columnIndex) {
                0 -> item.id.toString()
                1 -> item.method
                2 -> item.hostWithPort
                3 -> item.path
                4 -> item.statusDisplay
                5 -> item.formattedLocalTime
                else -> ""
            }
        }

        fun getAt(index: Int): PoCCapture? = captures.getOrNull(index)

        fun updateAt(index: Int, updated: PoCCapture) {
            if (index !in captures.indices) return
            captures[index] = updated
            fireTableRowsUpdated(index, index)
        }

        fun addAll(items: List<PoCCapture>): Int {
            if (items.isEmpty()) return -1
            val start = captures.size
            captures.addAll(items)
            val end = captures.lastIndex
            fireTableRowsInserted(start, end)
            return end
        }

        fun removeIndices(descendingIndices: List<Int>) {
            for (idx in descendingIndices) {
                if (idx in captures.indices) {
                    captures.removeAt(idx)
                }
            }
            fireTableDataChanged()
        }

        fun clear() {
            if (captures.isEmpty()) return
            captures.clear()
            fireTableDataChanged()
        }
    }

    /**
     * Clipboard transferable providing both HTML (for pasting rendered PoCs into Word/Docs/Confluence)
     * and plain text (for pasting raw HTML markup into code editors).
     */
    private class HtmlTransferable(private val html: String) : Transferable {
        override fun getTransferDataFlavors(): Array<DataFlavor> = FLAVORS.clone()

        override fun isDataFlavorSupported(flavor: DataFlavor): Boolean =
            FLAVORS.any { it.equals(flavor) }

        override fun getTransferData(flavor: DataFlavor): Any = when {
            flavor.equals(DataFlavor.stringFlavor) -> html
            flavor.equals(HTML_STRING_FLAVOR) -> html
            flavor.equals(DataFlavor.fragmentHtmlFlavor) -> html
            flavor.equals(DataFlavor.allHtmlFlavor) -> "<html><body>$html</body></html>"
            else -> throw UnsupportedFlavorException(flavor)
        }

        companion object {
            private val HTML_STRING_FLAVOR = DataFlavor("text/html;class=java.lang.String")
            private val FLAVORS = arrayOf(
                DataFlavor.allHtmlFlavor,
                DataFlavor.fragmentHtmlFlavor,
                HTML_STRING_FLAVOR,
                DataFlavor.stringFlavor,
            )
        }
    }

    /**
     * Clipboard transferable placing a rendered [BufferedImage] on the OS clipboard.
     */
    private class ImageTransferable(private val image: BufferedImage) : Transferable {
        override fun getTransferDataFlavors(): Array<DataFlavor> = arrayOf(DataFlavor.imageFlavor)

        override fun isDataFlavorSupported(flavor: DataFlavor): Boolean =
            DataFlavor.imageFlavor.equals(flavor)

        override fun getTransferData(flavor: DataFlavor): Any {
            if (!isDataFlavorSupported(flavor)) {
                throw UnsupportedFlavorException(flavor)
            }
            return image
        }
    }

    companion object {
        private const val PNG_SCALE_2X_LABEL = "2x (High-DPI)"
        private const val PNG_SCALE_1X_LABEL = "1x (Standard)"

        private val LEAK_GUARD_BG = Color(0xFE, 0xF3, 0xC7)
        private val LEAK_GUARD_BORDER = Color(0xF5, 0x9E, 0x0B)
        private val LEAK_GUARD_FG = Color(0x92, 0x40, 0x0E)
    }
}
